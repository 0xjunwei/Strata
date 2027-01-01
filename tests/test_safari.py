"""Synthetic Safari History.db inputs only. Never inspect a browser profile."""
from contextlib import closing
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, indicators, investigation, notebook, observables, relationship_keys,
                    sample_apfs, sample_unix, timeline, unix_artifacts as ua)
from strata.manager import readonly
from tests.test_visit_import import browsing_history


class SafariVisits(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "input"
        self.main = self.folder / "Library/Safari/History.db"
        sample_unix.safari(self.main)
        self.dest = self.root / "case.sqlite"
        self.notes = notebook.Notebook(self.root / "library")

    def edit(self, sql):
        with closing(sqlite3.connect(self.main)) as db:
            db.executescript(sql)

    def read(self, check=lambda: None):
        rows, warnings = [], []
        def emit(path, action, loc, meta, *, time):
            rows.append((path, action, loc, meta, time))
        ua.safari(io.BytesIO(self.main.read_bytes()), emit, warnings.append, check=check)
        return rows, warnings

    def test_folder_times_hashes_flags_and_exclusions(self):
        before = self.main.read_bytes()
        sidecar = sample_unix.put(self.folder, "Library/Safari/History.db-wal", b"OMIT_TOKEN")
        with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected name lookup")):
            info = case.build(self.folder, self.dest)
        self.assertEqual(self.main.read_bytes(), before)
        self.assertEqual(sidecar.read_bytes(), b"OMIT_TOKEN")
        self.assertFalse(self.main.with_name("History.db-shm").exists())
        self.assertNotIn(b"OMIT_TOKEN", self.dest.read_bytes())
        source, = info["sources"]
        self.assertEqual(source["kind"], ua.SAFARI)
        self.assertEqual(source["issues"], 1)
        self.assertEqual(source["history"]["state"], "skipped")
        self.assertEqual(source["sha256"], sha256(before).hexdigest())
        with closing(readonly(self.dest)) as db:
            rows = timeline.page(db, {"activity": "visit"})["records"]
            early, later = rows
            self.assertEqual(early["time"], "2001-01-01T00:00:00.123456789Z")
            self.assertEqual(early["path"], "2001:db8::10")
            self.assertEqual(later["time"], "2025-01-01T00:00:00.1250000Z")
            self.assertEqual(later["path"], "Review.Example")
            self.assertEqual(later["locator"], "history_visits.id=11 · history_items.id=6")
            data = json.loads(early["details"])
            self.assertEqual(data["Recorded timestamp"], "0.123456789")
            self.assertEqual(data["Date bits"], struct.pack(">d", .123456789).hex())
            self.assertEqual((data["Load successful flag"], data["Synthesized flag"]), (0, 1))
            self.assertIn("WAL excluded", data["Database view"])
            self.assertEqual(timeline.histogram(db, {"kind": ua.SAFARI})["dated"], 2)
            self.assertEqual(timeline.page(db, {"ip": "2001:db8::10"})["records"], [early])
            for args in ({"ip": "192.0.2.17"}, {"principal": "Review.Example"}, {"activity": "network"},
                         {"q": "OMIT_TOKEN"}, {"activity": "download"}):
                self.assertEqual(timeline.page(db, args)["total"], 0)
            for fmt in ("csv", "json"):
                export = b"".join(timeline.export(db, {"activity": "visit"}, fmt))
                for marker in (b"Review.Example", b"history_visits.id=12", b"123456789Z", source["sha256"].encode()):
                    self.assertIn(marker, export)
                for marker in (b"OMIT_TOKEN", b"192.0.2.17", b"https://", b":8443"):
                    self.assertNotIn(marker, export)

    def test_host_roles_exact_matches_and_review_permissions(self):
        case.build(self.folder, self.dest)
        items = observables.parse("domain,review.example\nip,2001:db8::10\nip,192.0.2.17\n"
                                  "tcp,[2001:db8::10]:80\nfilename,Review.Example")
        result, = indicators.scan([self.dest], items)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [1, 1, 0, 0, 0])
        self.assertIn("redirect", " ".join(result["warnings"]))
        for entry in result["results"][:2]:
            self.assertEqual(entry["by_field"], {"Web host": 1})
        for mode, term in (("ip", "2001:db8::10"), ("domain", "REVIEW.EXAMPLE")):
            row, = investigation.scan([self.dest], mode, term)["records"]
            self.assertEqual(row["matches"], {"Web host": row["path"]})
            self.assertFalse(row["host"])
            self.assertEqual(row["stages"], [])
            with closing(readonly(self.dest)) as db:
                record, = notebook.records(db, [row["id"]])
            self.assertTrue(relationship_keys.extract(record, mode))
            self.assertFalse(relationship_keys.extract(record, "tcp"))
        self.assertFalse(investigation.scan([self.dest], "network")["records"])
        self.assertFalse(investigation.scan([self.dest], "domain", "example")["records"])
        for paths in (True, False):
            args = dict(scope="timeline", filters={"activity": "visit"}, paths=paths)
            masked = json.dumps(assistant.preview(self.dest, self.notes, args))
            self.assertNotIn("Review.Example", masked)
            self.assertNotIn("2001:db8", masked)
            details = json.dumps(assistant.preview(self.dest, self.notes, dict(args, details=True)))
            self.assertIn("Review.Example", details)
            self.assertNotIn("OMIT_TOKEN", details)

    def test_unsupported_and_unresolved_values_never_manufacture_hosts_or_times(self):
        self.edit("""
            DELETE FROM history_visits;
            INSERT INTO history_items VALUES(1,'file:///OMIT_TOKEN'),(2,'https://[::1]OMIT_TOKEN'),
                (3,CAST(x'FF' AS TEXT)), (4,'https://bad.example:70000/OMIT_TOKEN'),
                (5,'https://good.example/'||hex(zeroblob(33000)));
            INSERT INTO history_visits(id,history_item,visit_time,load_successful) VALUES
                (1,1,NULL,2),(2,2,0.0000000001,NULL),(3,3,1e20,0),(4,4,-0.25,1),
                (5,5,0,1),(6,999,'OMIT_TOKEN',1),(7,'OMIT_TOKEN',1,0);
        """)
        rows, warnings = self.read()
        self.assertEqual(len(rows), 7)
        self.assertTrue(all("Web host" not in r[3] for r in rows))
        self.assertNotIn("Load successful flag", rows[0][3])
        self.assertEqual(rows[1][3]["Recorded timestamp"], "1e-10")
        self.assertTrue(all(r[4] is None for r in rows[:3]))
        self.assertEqual(rows[3][4], "2000-12-31T23:59:59.7500000Z")
        self.assertEqual(rows[4][4], "2001-01-01T00:00:00.0000000Z")
        self.assertEqual(rows[5][3]["History item ID"], "999")
        self.assertEqual(rows[5][2], "history_visits.id=6")
        self.assertTrue(any("unresolved history item" in w for w in warnings))
        self.assertNotIn("OMIT_TOKEN", str((rows, warnings)))
        case.build(self.folder, self.dest)
        with closing(readonly(self.dest)) as db:
            self.assertEqual(timeline.page(db, {"time_scope": "undated"})["total"], 4)
            self.assertEqual(timeline.page(db, {"time_scope": "dated"})["total"], 3)
            self.assertEqual(timeline.page(db, {"ip": "::1"})["total"], 0)

    def test_browser_activity_spans_engines_and_excludes_downloads(self):
        browsing_history(self.folder / "History")
        with closing(sqlite3.connect(self.folder / "places.sqlite")) as db:
            db.executescript("""
                CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT);
                CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER,
                                              visit_date INTEGER, visit_type INTEGER);
                INSERT INTO moz_places VALUES(1,'https://review.example/');
                INSERT INTO moz_historyvisits VALUES(1,1,1735689600000000,1),(2,1,1735689600000000,7);
            """)
        case.build(self.folder, self.dest)
        with closing(readonly(self.dest)) as db:
            records = timeline.page(db, {"activity": "visit"})["records"]
            self.assertCountEqual([row["action"] for row in records],
                                  ["Browser visit"] * 3 + ["Firefox visit recorded"] + [ua.SAFARI_VISIT] * 2)
            self.assertEqual(timeline.page(db, {"activity": "visit", "kind": ua.SAFARI})["total"], 2)

    def test_schema_limits_and_large_ids(self):
        def cancel():
            raise InterruptedError("Cancelled")
        with self.assertRaises(InterruptedError):
            self.read(check=cancel)
        self.edit("""DROP TABLE history_visits;
            CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time INTEGER);
            INSERT INTO history_visits VALUES(9007199254740993,6,0),(9007199254740994,6,2);""")
        with patch.object(ua, "_MAX", 1):
            rows, warnings = self.read()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][3]["Visit ID"], "9007199254740993")
            self.assertNotIn("Load successful flag", rows[0][3])
            self.assertIn("limit", " ".join(warnings))
        self.edit("""DROP TABLE history_items;
            CREATE TABLE history_items (id INTEGER, url TEXT);
            INSERT INTO history_items VALUES(6,'https://first.example'),(6,'https://other.example');""")
        with self.assertRaises(ValueError):
            self.read()
        self.edit("DROP TABLE history_items; CREATE VIEW history_items AS SELECT 6 id,'https://fake.example' url;")
        with self.assertRaises(ValueError):
            self.read()

    def test_profile_scope_and_apfs_findings(self):
        raw = self.main.read_bytes()
        profile = "Library/Safari/Profiles/11111111-2222-3333-4444-555555555555/History.db"
        for name in (profile, "Elsewhere/History.db", "Safari/Profiles/unknown/History.db"):
            sample_unix.put(self.folder, name, raw)
        self.assertEqual(len(case.collect(self.folder)), 2)
        case.build(self.folder, self.dest)
        disk = sample_apfs.image(directory="Library/Safari", name="History.db", payload=raw)
        image, peer = self.root / "volume.raw", self.root / "apfs.sqlite"
        image.write_bytes(disk)
        case.build(image, peer)
        self.assertEqual(image.read_bytes(), disk)
        cases = [self.dest, peer]
        hits = investigation.scan(cases, "macos", "Review.Example")
        self.assertEqual(len(hits["records"]), 3)
        self.assertEqual(hits["records"][-1]["details"]["Inode"], "17")
        self.assertNotIn(b"OMIT_TOKEN", investigation.export_csv(hits))
        query = {"activity": "visit", "ip": "2001:db8::10"}
        page = combined.page(cases, query, lambda _: self.notes)
        self.assertEqual(len(page["records"]), 3)
        for row in page["records"]:
            self.assertEqual(row["sha256"], sha256(raw).hexdigest())
            self.notes.save(cases[row["case_index"]], row["id"], "Check device of origin")
        query["scope"] = "findings"
        findings = combined.page(cases, query, lambda _: self.notes)
        self.assertEqual(len(findings["records"]), 3)
        for fmt in ("csv", "json"):
            export = b"".join(combined.export(cases, query, lambda _: self.notes, fmt, findings["fingerprint"]))
            for value in (b"Check device of origin", b"history_items.id=8", b"2001:db8::10", b"Date bits"):
                self.assertIn(value, export)
            self.assertNotIn(b"OMIT_TOKEN", export)
