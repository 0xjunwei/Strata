"""One indexed source is narrower than a kind, path, profile or digest."""
import csv
from contextlib import closing
from http.client import HTTPConnection
from io import StringIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from strata import assistant, case, combined, manager, notebook, report, sample, timeline, web


class SourceTimeline(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root / "one.sqlite"
        sample.generate(self.root / "sample")
        case.build(self.root / "sample", self.path, title="Synthetic")
        with closing(sqlite3.connect(self.path)) as db, db:
            self.sid, = db.execute("SELECT id FROM sources WHERE kind='USN Journal' LIMIT 1").fetchone()
            # Deliberately indistinguishable names, locators and source hashes.
            self.twin = 2**53 + 1
            db.execute("""INSERT INTO sources(id,kind,path,bytes,sha256)
                          SELECT ?,kind,path,bytes,sha256 FROM sources WHERE id=?""", (self.twin, self.sid))
            db.execute("""INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details)
                          SELECT ?,entity,name,folded,path,action,time,locator,details
                          FROM events WHERE source_id=?""", (self.twin, self.sid))
            db.execute("UPDATE events SET time=NULL WHERE source_id=? AND id=(SELECT max(id) FROM events)",
                       (self.twin,))
            db.execute("DROP TABLE source_totals")
        self.args = {"source_id": str(self.twin)}

    def test_exact_id_in_pages_histogram_and_full_exports(self):
        original = self.path.read_bytes()
        with closing(manager.readonly(self.path)) as db:
            inventory = web.query(db, "summary", {})["sources"]
            self.assertIn(str(self.twin), [s["id"] for s in inventory])
            first = timeline.page(db, {"source_id": self.sid})
            second = timeline.page(db, self.args)
            self.assertGreater(second["total"], 1)
            self.assertEqual(first["total"], second["total"])
            self.assertEqual({r["sha256"] for r in first["records"]}, {r["sha256"] for r in second["records"]})
            ids = [r["id"] for r in second["records"]]
            self.assertTrue(set(ids).isdisjoint(r["id"] for r in first["records"]))
            self.assertEqual({r["source_id"] for r in second["records"]}, {str(self.twin)})
            self.assertIsNone(second["records"][-1]["time"])
            self.assertEqual(timeline.histogram(db, self.args)["undated"], 1)
            for scope in ("dated", "undated"):
                args = dict(self.args, time_scope=scope)
                hist = timeline.histogram(db, args)
                self.assertEqual(hist[scope], timeline.page(db, args)["total"])
                self.assertEqual(hist["dated"] + hist["undated"], hist[scope])
            self.assertEqual(timeline.page(db, dict(self.args, kind=case.EVENTS))["total"], 0)
            with patch.object(timeline, "PAGE_SIZE", 1):
                self.assertEqual(timeline.page(db, dict(self.args, offset=1))["records"][0]["id"], ids[1])
                data = json.loads(b"".join(timeline.export(db, self.args, "json")))
                self.assertEqual(data["filters"], self.args)
                self.assertEqual([r["id"] for r in data["records"]], ids)
                rows = list(csv.DictReader(StringIO(b"".join(timeline.export(db, self.args, "csv")).decode("utf-8-sig"))))
                self.assertEqual([r["id"] for r in rows], list(map(str, ids)))
                for row, record in zip(rows, data["records"], strict=True):
                    for key in ("source_id", "source", "locator", "sha256"):
                        self.assertEqual(row[key], record[key])
        self.assertEqual(self.path.read_bytes(), original)

    def test_findings_combined_and_preview_boundaries(self):
        book = notebook.Notebook(self.root)
        with closing(manager.readonly(self.path)) as db:
            events = timeline.page(db, self.args)["records"]
        saved = book.save(self.path, events[0]["id"], "SYNTHETIC NOTE")
        self.assertEqual(saved["findings"][0]["record"]["source_id"], str(self.twin))
        self.assertIn(b"Case source ID", report.render(book.report(self.path)))
        other = self.root / "two.sqlite"
        case.build(self.root / "sample", other, title="Other")
        paths = [self.path, other]
        with self.assertRaises(ValueError):
            combined.page(paths, self.args, lambda _: book)
        args = {"scope": "findings"}
        page = combined.page(paths, args, lambda _: book)
        self.assertEqual(page["records"][0]["case_index"], 0)
        self.assertEqual(page["records"][0]["source_id"], str(self.twin))
        for fmt in ("csv", "json"):
            output = b"".join(combined.export(paths, args, lambda _: book, fmt, page["fingerprint"]))
            self.assertIn(b"source_id", output)
            self.assertIn(str(self.twin).encode(), output)
        preview = assistant.preview(self.path, book, {"scope": "timeline", "filters": self.args})
        self.assertEqual([r["id"] for r in preview["records"]], [r["id"] for r in events])
        self.assertFalse(any("source_id" in r or "sha256" in r for r in preview["records"]))
        self.assertNotIn("SYNTHETIC NOTE", json.dumps(preview))
        self.assertNotIn("source_id", assistant.PLAN_FIELDS)

    def test_browser_source_and_full_profile_are_distinct(self):
        with closing(manager.readonly(self.path)) as db:
            sid, peer = db.execute("SELECT downloads,visits FROM browser_profiles LIMIT 1").fetchone()
            only = timeline.page(db, {"source_id": str(sid)})
            profile = timeline.page(db, {"history_source": str(sid)})
            self.assertEqual({r["source_id"] for r in only["records"]}, {str(sid)})
            self.assertEqual({r["source_id"] for r in profile["records"]}, {str(sid), str(peer)})
            self.assertLess(only["total"], profile["total"])

    def test_invalid_and_missing_ids_never_widen_the_page(self):
        with closing(manager.readonly(self.path)) as db:
            for invalid in (None, True, False, 1.5, 0, -1, {}, [], 2**63, "", " ", "1.0", "1e1",
                            "1\n", "+1", "١", "9"*80, "99999999", "1 or 1=1"):
                with self.subTest(value=invalid):
                    args = {"source_id": invalid}
                    for method in (timeline.page, timeline.histogram):
                        with self.assertRaises(ValueError):
                            method(db, args)
                    with self.assertRaises(ValueError):
                        timeline.export(db, args, "csv")
                    with self.assertRaises(ValueError):
                        assistant.preview(self.path, None, {"scope": "timeline", "filters": args})

    def test_empty_and_duplicate_source_queries_are_rejected_offline(self):
        http, base = web.server(self.path)
        self.addCleanup(http.server_close)
        Thread(target=http.serve_forever, daemon=True).start()
        self.addCleanup(http.shutdown)
        url = urlsplit(base)
        for route in ("timeline", "histogram", "timeline.json", "timeline.csv"):
            for query in ("source_id", "source_id=", "source_id=1&source_id=2", "source_id=%20",
                          "source_id=" + str(self.twin)):
                with self.subTest(route=route, query=query), closing(HTTPConnection(url.hostname, url.port, timeout=5)) as conn:
                    conn.request("GET", url.path + route + "?" + query)
                    response = conn.getresponse()
                    response.read()
                    self.assertEqual(response.status, 200 if query.endswith(str(self.twin)) else 400)
