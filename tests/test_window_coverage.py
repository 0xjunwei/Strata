"""Exact indexed window counts on synthetic cases only."""
from contextlib import closing
import csv
from hashlib import sha256
from http.client import HTTPConnection
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from strata import case, manager, notebook, sample, sample_unix, timeline, web, window_coverage
from tests.test_report import clock_case

WINDOW = {"start": "2025-01-01T12:00", "end": "2025-01-01T12:00:00"}


class WindowCoverage(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('OMIT_TITLE',0)")

    def add(self, sid, *times, kind="Linux authentication"):
        self.db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (?,?,?,?)",
                        (sid, kind, "//invalid.example/OMIT_PATH", "a"*64))
        self.db.executemany("INSERT INTO events(source_id,time,locator,details) VALUES (?,?,?,?)",
                            [(sid, t, str(i), "{}") for i, t in enumerate(times)])

    def test_whole_second_edges_independent_sources_and_gaps(self):
        before, after = "2025-01-01T11:59:59.999999999Z", "2025-01-01T12:00:01.0000000Z"
        self.add(2**53+1, before, "2025-01-01T12:00:00.0000000Z", "2025-01-01T12:00:00.000000001Z",
                 "2025-01-01T12:00:00.999999999Z", "2025-01-01T12:00:00.9999999Z", after, None)
        self.add(2, before, after)
        self.add(3, after)
        self.add(4, None, kind=case.TRANSCRIPTS)
        self.add(5)
        self.db.executescript(case.SOURCE_TOTALS)
        data = window_coverage.review(self.db, WINDOW)
        self.assertEqual((data["total"], data["matching_sources"]), (4, 1))
        self.assertEqual(data["start"], data["end"])
        first, *rest = data["sources"]
        self.assertEqual((first["source_id"], first["count"], first["undated"]), (str(2**53+1), 4, 1))
        self.assertEqual([row["status"] for row in rest],
                         ["Gap between observations", "Outside range", "No indexed records", "Undated only"])
        for row in data["sources"]:
            scoped = timeline.page(self.db, dict(WINDOW, source_id=row["source_id"]))
            self.assertEqual(row["count"], scoped["total"])
        self.assertNotIn("OMIT", str(data))

    def test_legacy_and_untrusted_bounds(self):
        self.add(1, "2025-01-01T12:00:00.000000001Z")
        self.add(2, None, kind="=OMIT_FORMULA")
        old = window_coverage.review(self.db, WINDOW)
        self.assertEqual(old["total"], 1)
        self.assertTrue(all(r["status"] == "Bounds unavailable" for r in old["sources"]))
        self.assertIsNone(old["sources"][0]["undated"])
        self.db.executescript(case.SOURCE_TOTALS)
        self.db.execute("UPDATE source_totals SET first='=OMIT_FORMULA' WHERE source_id=1")
        self.db.execute("UPDATE sources SET sha256='=OMIT_FORMULA', issues=1")
        data = window_coverage.review(self.db, WINDOW)
        row, other = data["sources"]
        self.assertEqual(row["status"], "Unverified bounds")
        self.assertTrue(row["issues"])
        self.assertIsNone(row["first"])
        self.assertEqual(other["kind"], "Unknown")
        for fmt in ("json", "csv"):
            body = window_coverage.export(self.db, dict(WINDOW, reviewed=data["fingerprint"]), fmt)
            self.assertNotIn(b"OMIT", body)
        self.db.execute("UPDATE source_totals SET first='2025-01-01T11:59:00.0000000Z' WHERE source_id=1")
        self.assertEqual(window_coverage.review(self.db, WINDOW)["sources"][0]["status"], "Unverified bounds")
        self.db.execute("ALTER TABLE source_totals DROP COLUMN undated")
        self.assertIsNone(window_coverage.review(self.db, WINDOW)["sources"][1]["undated"])

    def test_invalid_scope_or_inventory_rejected(self):
        for bad in ({}, {"start": WINDOW["start"]}, dict(WINDOW, start=""), dict(WINDOW, offset="1"),
                    dict(WINDOW, start="2025-02-30T00:00"), dict(WINDOW, end="2025-01-01T11:59:59"),
                    dict(WINDOW, start=WINDOW["start"]+":00.000000001"), dict(WINDOW, end=WINDOW["end"]+"Z")):
            with self.assertRaises(ValueError):
                window_coverage.review(self.db, bad)
        self.add(1, None)
        with patch.object(window_coverage, "MAX_SOURCES", 0), self.assertRaises(ValueError):
            window_coverage.review(self.db, WINDOW)
        self.db.execute("INSERT INTO events(source_id,time) VALUES (2,'2025-01-01T12:00:00.0000000Z')")
        with self.assertRaises(ValueError):
            window_coverage.review(self.db, WINDOW)

    def test_mixed_platform_filters_findings_and_citations(self):
        folder, path = self.root/"OMIT_sources", self.root/"mixed.sqlite"
        sample.generate(folder)
        sample_unix.fixtures(folder)
        case.build(folder, path)
        before = sha256(path.read_bytes()).digest()
        bounds = dict(start="1970-01-01T00:00", end="2030-01-01T00:00")
        with closing(manager.readonly(path)) as db:
            data = window_coverage.review(db, bounds)
            page = timeline.page(db, bounds)
            self.assertEqual(data["total"], page["total"])
            kinds = {r["kind"] for r in data["sources"] if r["count"]}
            self.assertIn("USN Journal", kinds)
            self.assertIn("Linux authentication", kinds)
            self.assertTrue(any(k.startswith("macOS") for k in kinds))
            self.assertTrue(any(r["undated"] for r in data["sources"]))
            for source in data["sources"]:
                args = dict(bounds, source_id=source["source_id"], kind=source["kind"])
                self.assertEqual(source["count"], timeline.page(db, args)["total"])
            record = page["records"][0]
            args = dict(bounds, source_id=record["source_id"])
            first = json.loads(b"".join(timeline.export(db, args, "json")))["records"][0]
            for field in ("id", "time", "source_id", "sha256", "locator"):
                self.assertEqual(first[field], record[field])
        book = notebook.Notebook(self.root)
        book.save(path, record["id"], "OMIT_NOTE")
        prior = book.report(path)
        with closing(manager.readonly(path)) as db:
            args = dict(bounds, reviewed=data["fingerprint"])
            self.assertEqual(json.loads(window_coverage.export(db, args, "json")), data)
            table = window_coverage.export(db, args, "csv").decode("utf-8-sig")
            rows = list(csv.DictReader(io.StringIO(table)))
            self.assertEqual(sum(int(row["count"]) for row in rows), page["total"])
            self.assertNotIn("OMIT", table+str(data))
        self.assertEqual(prior["findings"], book.report(path)["findings"])
        self.assertEqual(before, sha256(path.read_bytes()).digest())

    def test_routes_require_reviewed_interval(self):
        path = clock_case(self.root)
        app = manager.Manager(self.root/"library", recent_limit=0)
        self.addCleanup(app.close)
        try:
            http, base = web.server(manager=app)
        except PermissionError:
            self.skipTest("Loopback unavailable")
        self.addCleanup(http.server_close)
        worker = Thread(target=http.serve_forever, args=(0.02,))
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(http.shutdown)
        route = urlsplit(base).path+app.register(path, remember=False)+"window-coverage"

        def get(suffix, status=200):
            with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as client:
                client.request("GET", route+suffix)
                reply = client.getresponse()
                body = reply.read(8192)
                self.assertEqual(reply.status, status, body[:90])
                return body

        query = "?start=2025-01-01T12:00&end=2025-01-01T12:00"
        data = json.loads(get(query))
        self.assertEqual(data["total"], 3)
        reviewed = query+"&reviewed="+data["fingerprint"]
        self.assertEqual(json.loads(get(".json"+reviewed)), data)
        self.assertIn(b"Linux authentication", get(".csv"+reviewed))
        for bad in (query+"&start=", query+"&q=x", query+"&end=1", ".json"+query,
                    ".csv"+reviewed.replace("end=2025", "end=2026")):
            get(bad, 400)
        with closing(sqlite3.connect(path)) as db:
            db.execute("UPDATE sources SET sha256=NULL")
            db.commit()
        get(".csv"+reviewed, 400)
