"""Only synthetic CSV rows. Never run a plugin or open a path named in a row."""
import csv
import io
import json
import unittest
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import assistant, case, combined, investigation, memory, notebook, report, sample_tasks, timeline
from strata.manager import readonly

LINUX, MAC, WINDOWS = sample_tasks.DESCRIPTORS.values()
NAME = "/srv/Team, Report (deleted)"


class MemoryDescriptors(unittest.TestCase):
    def parse(self, data, filename="lab-linux.lsof.csv"):
        events, warnings, stats = [], [], {}
        memory.read(io.BytesIO(data), lambda *a, **k: events.append((a, k["time"])),
                    warnings.append, filename=filename, csv_report=stats)
        self.assertNotIn("OMIT_", str((events, warnings, stats)))
        return events, warnings, stats

    def test_linux_clocks_are_metadata_and_never_date_the_descriptor(self):
        rows, warnings, stats = self.parse(LINUX)
        self.assertEqual((stats["indexed"], stats["invalid"]), (2, 0))
        self.assertEqual(len(warnings), 1)
        self.assertIn("Inode accessed", warnings[0])
        (name, action, locator, meta), when = rows[0]
        self.assertEqual((name, action, locator, when), (NAME, memory.DESCRIPTOR, "CSV row 2", None))
        self.assertEqual((meta["PID"], meta["TID"], meta["FD"]), (73, 81, 0))
        self.assertEqual(meta["Recorded inode changed"], "2025-04-02 01:02:03.123456789+05:45")
        self.assertEqual(meta["Inode changed (UTC)"], "2025-04-01T19:17:03.123456789Z")
        self.assertEqual(meta["Inode modified (UTC)"], "2025-04-02T01:02:03.0000000Z")
        self.assertEqual(meta["Inode accessed time status"], "Zone unspecified")
        self.assertNotIn("Inode accessed (UTC)", meta)
        self.assertEqual(meta["Size (bytes)"], "9007199254740993")
        self.assertEqual(meta["Inode"], str(2**64-1))
        self.assertEqual(meta["Device"], "8:1")
        self.assertEqual(memory.citation(meta), meta)
        self.assertEqual(rows[1][0][0], "socket:[713]")
        self.assertIsNone(rows[1][1])
        self.assertNotIn("Device", rows[1][0][3])
        rows, warnings, stats = self.parse(LINUX.replace(b"2025-04-02", b"2025-02-29"))
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(warnings), 3)
        self.assertEqual(rows[0][0][3]["Inode changed time status"], "Invalid clock")
        self.assertFalse(any("2025" in w for w in warnings))

    def test_platform_headers_required_and_bounded(self):
        for filename in ("linux.lsof.csv", "case-mac.lsof.Lsof.csv", "LINUX.LSOF.LSOF.CSV"):
            self.assertTrue(memory.supported(filename))
        for filename in ("lsof.csv", "windows.lsof.csv", "notlinux.lsof.csv"):
            self.assertFalse(memory.supported(filename))
        for raw, name in ((MAC, "linux.lsof.csv"), (LINUX, "mac.lsof.csv"), (MAC, "mac.pslist.csv"),
                          (LINUX, "linux.pslist.csv"), (MAC.replace(b"PID,", b"PID,PID,"), "mac.lsof.csv"),
                          (MAC.replace(b"PID,", b"PID,CommandLine,"), "mac.lsof.csv")):
            rows, issues, stats = self.parse(raw, name)
            self.assertEqual((rows, len(issues), stats["status"]), ([], 1, "Header rejected"))
        for key, bound in (("_UNIX_ROWS", 1), ("_UNIX_BYTES", len(LINUX)-1)):
            with patch.object(memory, key, bound):
                rows, issues, stats = self.parse(LINUX)
                self.assertEqual(len(rows), 1)
                self.assertEqual(stats["next_line"], 3)
                self.assertNotEqual(stats["status"], "End of file")

    def test_exact_label_survives_skips_and_invalid_data_is_bounded(self):
        raw = (MAC.split(b"\r\n")[0]+b'\r\n2,1,"'+b"X"*70000+b'\r\n73,2,OMIT_fake\r\n"\r\n'
               b'0,0,"/a/Case\\Leaf "\r\n2,-1,OMIT_negative\n2,4,OMIT_control\x00\n')
        rows, warnings, stats = self.parse(raw, "host.mac.lsof.Lsof.csv")
        self.assertEqual((stats["indexed"], stats["oversized"], stats["invalid"]), (1, 1, 2))
        (name, action, locator, meta), when = rows[0]
        self.assertEqual(name, "/a/Case\\Leaf ")
        self.assertEqual(meta["CSV byte offset"], str(raw.index(b"0,0,")))
        self.assertEqual((locator, meta["PID"], meta["FD"], when), ("CSV row 5", 0, 0, None))
        self.assertNotIn("Task name", meta)
        for old, new in ((b"8:1", b"8:-1"), (b"18446744073709551615", b"18446744073709551616"),
                         (b"9007199254740993", b"-1"), (b"81,worker,0", b"81,worker,2147483648")):
            rows, _, stats = self.parse(LINUX.replace(old, new))
            self.assertEqual((len(rows), stats["invalid"]), (1, 1))

    def test_cross_case_review_and_source_scope(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        paths = []
        for label, data in sample_tasks.DESCRIPTORS.items():
            src = root / label.split(".")[0]
            src.mkdir()
            (src / label).write_bytes(data)
            dbpath = src.with_suffix(".sqlite")
            source, = case.build(src, dbpath)["sources"]
            self.assertEqual(source["sha256"], sha256(data).hexdigest())
            paths.append(dbpath)
        before = [sha256(p.read_bytes()).digest() for p in paths]
        trace = investigation.scan(paths, "memory-file", "73")
        self.assertEqual([r["case_index"] for r in trace["records"]], [0, 0, 1, 2])
        self.assertNotIn("ExampleKey", str(trace))
        self.assertTrue(all(r["time"] is None for r in trace["records"]))
        self.assertEqual(investigation.scan(paths, "memory-process")["records"], [])
        self.assertEqual(investigation.scan(paths, "memory-file", "81")["records"], [])
        self.assertEqual(investigation.scan(paths, "memory-file", start="2025-01-01T00:00")["records"], [])
        self.assertEqual(investigation.scan(paths, "memory-file", NAME.lower())["records"], [])
        for name in (NAME, r"\Device\Example\Report", "/Volumes/Example/Report"):
            self.assertEqual(len(investigation.scan(paths, "memory-file", name)["records"]), 1)
        for bad in ("4294967296", "a\nb", " "):
            with self.assertRaises(ValueError):
                investigation.scan(paths, "memory-file", bad)
        table = list(csv.DictReader(io.StringIO(investigation.export_csv(trace).decode("utf-8-sig"))))
        self.assertEqual(json.loads(table[0]["details"]), trace["records"][0]["details"])
        self.assertEqual(table[0]["path"], NAME)
        self.assertEqual(json.loads(table[0]["details"])["Inode"], str(2**64-1))
        self.assertEqual(json.loads(table[3]["details"])["Handle"], "0x44")
        book = notebook.Notebook(root / "notes")
        with closing(readonly(paths[0])) as db:
            opts = {"pid": "73", "memory_source": "1"}
            rows = timeline.page(db, opts)["records"]
            self.assertEqual(len(rows), 2)
            self.assertEqual(timeline.histogram(db, opts)["undated"], 2)
            self.assertEqual(timeline.page(db, {"pid": "81"})["total"], 0)
            self.assertEqual(timeline.page(db, {"q": "Team, Report"})["total"], 1)
            cited = report.source_citations(case.MEMORY, json.loads(rows[0]["details"]))["memory"]
            self.assertIn("Inode changed (UTC)", cited)
            self.assertIn("CSV byte offset", cited)
            self.assertIn(NAME, b"".join(timeline.export(db, opts, "json")).decode())
        book.save(paths[0], rows[0]["id"], "Compare inode")
        opts = {"scope": "findings"}
        page = combined.page(paths, opts, lambda _: book)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, opts, lambda _: book, fmt, page["fingerprint"]))
            self.assertIn(b"Compare inode", data)
            self.assertIn(b"18446744073709551615", data)
        for p in paths:
            args = {"scope": "timeline", "filters": {"pid": "73"}, "details": True, "paths": True}
            preview = str(assistant.preview(p, book, args))
            self.assertIn("[memory descriptor]", preview)
            for token in ("Report", "worker", "viewer.exe", "ExampleKey", "713", "Device"):
                self.assertNotIn(token, preview)
        self.assertEqual(before, [sha256(p.read_bytes()).digest() for p in paths])
