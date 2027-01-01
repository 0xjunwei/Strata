"""Synthetic Volatility labels and binary APFS names, never resolved on the examiner's host."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import apfs, case, combined, investigation, jobs, notebook, report, sample_apfs, timeline
from strata.manager import readonly

NAME = "/LaunchAgents/review.plist"
HEADER = b"PID,File Descriptor,File Path\r\n"
CSV = (HEADER + b"73,0,/LaunchAgents/review.plist\r\n73,1,/LaunchAgents/Review.plist\r\n"
       b"73,0,/Other/report \r\n0,8,/LaunchAgents/review.plist\r\n73,3,socket:[11]\r\n")


def volume(root, label="disk", **kwargs):
    raw = root / (label+".raw")
    raw.write_bytes(sample_apfs.image(**kwargs))
    disk = raw.with_suffix(".sqlite")
    case.build(raw, disk)
    return disk


def pair(root, raw=CSV, **kwargs):
    src = root / "exports"
    src.mkdir()
    (src/"mac.lsof.Lsof.csv").write_bytes(raw)
    capture = root/"snapshot.sqlite"
    case.build(src, capture)
    return volume(root, **kwargs), capture


class DescriptorPaths(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, *args, **kwargs):
        self.paths = pair(self.root, *args, **kwargs)
        self.disk, self.capture = self.paths

    def scan(self, key="73", **kw):
        return investigation.scan(self.paths, "macos-descriptors", key, **kw)

    def test_pid_reaches_disk_first_case_and_preserves_source_clocks(self):
        self.build(added=1720000000000000001)
        data = self.scan()
        self.assertEqual([r["case_index"] for r in data["records"]], [1, 1, 0, 1, 1])
        upper, match, entry, other, pseudo = data["records"]
        self.assertEqual(upper["details"]["Comparison"], "No APFS entry")
        self.assertEqual(other["path"], "/Other/report ")
        self.assertIn("trailing space", other["details"]["Spacing"])
        self.assertEqual(pseudo["details"]["Comparison"], "Label outside comparison")
        self.assertEqual(data["cases"][1]["excluded_labels"], 1)
        self.assertEqual(data["cases"][1]["undated"], 4)
        for r in (match, other):
            self.assertIsNone(r["time"])
            self.assertEqual(r["details"]["Labels for PID and FD in this CSV"], 2)
            self.assertEqual(r["sha256"], sha256(CSV).hexdigest())
            self.assertEqual(r["matches"], {"PID": "73"})
            self.assertNotIn("Inode", r["details"])
        self.assertEqual(match["details"]["CSV byte offset"], str(len(HEADER)))
        self.assertEqual(match["locator"], "CSV row 2")
        self.assertEqual(match["details"]["Comparison"], "Path only")
        self.assertEqual(entry["details"]["Inode"], "17")
        self.assertEqual(entry["details"]["Directory time (raw)"], "1720000000000000001")
        self.assertEqual(entry["time"], "2024-07-03T09:46:40.000000001Z")
        self.assertEqual(entry["matches"], {"Recorded path": NAME})
        self.assertEqual(entry["sha256"], sha256(self.disk.with_suffix(".raw").read_bytes()).hexdigest())
        self.assertIn("date_added +8", entry["locator"])
        self.assertNotIn("OMIT_TOKEN", str(data))

    def test_path_pivot_can_include_other_pids_and_standalone_entries(self):
        self.build()
        self.paths = self.paths[::-1]
        a, b, disk = self.scan(NAME)["records"]
        self.assertEqual([a["details"]["PID"], b["details"]["PID"]], [73, 0])
        self.assertEqual(disk["details"]["Descriptor rows"], 2)
        self.assertNotIn("Labels for PID and FD in this CSV", str(a))
        self.assertEqual(len(self.scan("0")["records"]), 2)
        self.assertFalse(self.scan("17")["records"])
        self.assertEqual(self.scan("/LaunchAgents")["records"][0]["details"]["Comparison"], "No descriptor")
        self.assertFalse(self.scan("/Other/report")["records"])
        self.assertEqual(len(self.scan("/Other/report ")["records"]), 1)

    def test_literal_unicode_and_non_paths(self):
        raw = HEADER + ("73,1,/LaunchAgents/Café\r\n73,2,/LaunchAgents/Cafe\u0301\r\n"
                        "73,3,//LaunchAgents/Café\r\n73,4,/LaunchAgents/./Café\r\n"
                        "73,5,/LaunchAgents/Café (deleted)\r\n73,6,relative\r\n").encode()
        self.build(raw, name="Café")
        result = self.scan()
        self.assertEqual(result["cases"][1]["excluded_labels"], 3)
        self.assertEqual(len(self.scan("/LaunchAgents/Café")["records"]), 2)
        for path in ("/LaunchAgents/Cafe\u0301", "/LaunchAgents/Café (deleted)"):
            one, = self.scan(path)["records"]
            self.assertEqual(one["details"]["Comparison"], "No APFS entry")

    def test_copies_competing_entries_and_missing_inode(self):
        self.build()
        copy = self.root / "copy.sqlite"
        copy.write_bytes(self.disk.read_bytes())
        self.paths += (copy,)
        match, *entries = self.scan("0")["records"]
        self.assertEqual(match["details"]["APFS rows"], 2)
        self.assertEqual(match["details"]["Distinct APFS citations"], 1)
        self.assertEqual(len(entries), 2)
        other = volume(self.root, "second", added=1720000000000000012)
        self.paths += (other,)
        for row in self.scan("0")["records"]:
            self.assertEqual(row["details"]["Comparison"], "Multiple APFS entries")
            self.assertEqual(row["details"]["Distinct APFS citations"], 2)
        self.paths = (volume(self.root, "unresolved", target=99), self.capture)
        match, ref = self.scan("0")["records"]
        self.assertEqual(match["details"]["Comparison"], "Inode unavailable")
        self.assertEqual(ref["details"]["Referenced file ID"], "99")
        self.assertNotIn("Inode", ref["details"])

    def test_conflicting_or_missing_citations_do_not_supply_paths(self):
        self.build()
        with closing(sqlite3.connect(self.capture)) as db:
            original, = db.execute("SELECT details FROM events WHERE id=1").fetchone()
            for raw in (original[:-1]+',"FD": 0}', "x"*270000, *(
                    json.dumps({**json.loads(original), name: value}) for name, value in
                    (("CSV first line", 3), ("CSV byte offset", "99000"), ("Inode", "17"),
                     ("FD", False), ("CSV method", "pslist"), ("Platform", "Linux")))):
                db.execute("UPDATE events SET details=? WHERE id=1", (raw,))
                db.commit()
                self.assertNotIn(NAME, [r["path"] for r in self.scan()["records"]])
            db.execute("UPDATE events SET details=? WHERE id=1", (original,))
            db.execute("UPDATE sources SET sha256='bad'")
            db.commit()
            self.assertFalse(self.scan()["records"])
        with closing(sqlite3.connect(self.disk)) as db:
            db.execute("UPDATE events SET locator='unverified' WHERE action=?", (apfs.ENTRY,))
            db.commit()
        self.assertFalse(self.scan(NAME)["records"])

    def test_pid_and_fd_counts_stay_in_one_export(self):
        src = self.root / "exports"
        src.mkdir()
        for label, target in (("first", b"/one"), ("second", b"/two")):
            (src/(label+".mac.lsof.csv")).write_bytes(HEADER + b"73,7," + target + b"\r\n")
        self.paths = (self.root/"capture.sqlite",)
        case.build(src, self.paths[0])
        rows = self.scan()["records"]
        self.assertEqual([r["path"] for r in rows], ["/one", "/two"])
        self.assertEqual(len({r["details"]["CSV source ID"] for r in rows}), 2)
        for r in rows:
            self.assertEqual(r["details"]["Labels for PID and FD in this CSV"], 1)

    def test_limits_and_cancellation(self):
        self.build()
        for value in ("", "/", "./a", "/a/../b", "/a//b", "42 ", "-1", "4294967296", "/\ufffd"):
            with self.assertRaisesRegex(ValueError, "decimal PID"):
                self.scan(value)
        with self.assertRaisesRegex(ValueError, "UTC"):
            self.scan(end="2025-01-02T12:00")
        with patch.object(investigation, "LIMIT", 1), self.assertRaises(ValueError):
            self.scan()
        with patch.object(investigation, "MAX_BYTES", 128), self.assertRaises(ValueError):
            self.scan()
        with self.assertRaises(jobs.Cancelled):
            self.scan(stopped=lambda: True)

    def test_findings_timeline_and_cli_exports_keep_separate_sources(self):
        self.build()
        before = [p.read_bytes() for p in self.paths]
        rows = self.scan("0")["records"]
        for fmt in ("csv", "json"):
            raw = subprocess.check_output([sys.executable, "-B", "-m", "strata", "trace", *self.paths,
                                           "--mode", "macos-descriptors", "--value", "0", "--format", fmt])
            self.assertNotIn(b"OMIT_TOKEN", raw)
            if fmt == "json":
                self.assertEqual(json.loads(raw)["records"], rows)
            else:
                table = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
                self.assertEqual([json.loads(r["details"]) for r in table], [r["details"] for r in rows])
        with closing(readonly(self.capture)) as db:
            self.assertEqual(timeline.page(db, {"kind": case.MEMORY, "time_scope": "undated"})["total"], 5)
        book = notebook.Notebook(self.root/"notes")
        book.save(self.capture, rows[0]["id"], "Inspect descriptor label")
        book.save(self.disk, rows[1]["id"], "Verify directory record")
        self.assertIn(b"CSV row 5", report.render(book.report(self.capture)))
        query = {"scope": "findings", "time_scope": "undated"}
        result = combined.page(self.paths, query, lambda _: book)
        self.assertEqual(len(result["records"]), 1)
        for fmt in ("csv", "json"):
            raw = b"".join(combined.export(self.paths, query, lambda _: book, fmt, result["fingerprint"]))
            for label in ("Inspect descriptor label", "CSV row 5", rows[0]["sha256"], NAME):
                self.assertIn(label.encode(), raw)
            self.assertNotIn(b"Verify directory record", raw)
        self.assertEqual([p.read_bytes() for p in self.paths], before)
