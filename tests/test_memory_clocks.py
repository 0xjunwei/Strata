"""Volatility clocks are observation metadata, never a capture clock."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, memory, timeline
from strata.manager import readonly


class MemoryClockTests(unittest.TestCase):
    def parse(self, blob):
        records, issues = [], []

        def emit(path, action, locator, meta, *, time):
            records.append((locator, meta, time))

        memory.read(io.BytesIO(blob), emit, issues.append)
        return records, issues

    def test_unzoned_creation_and_exit_are_independent(self):
        rows, warnings = self.parse(
            b"PID,PPID,ImageFileName,CreateTime,ExitTime,CommandLine\r\n"
            b"7,0,a.exe,2025-11-02 01:30:00,2025-11-02T10:30:00Z,OMIT-ME\r\n"
            b"8,7,b.exe,2025-11-02T05:00:00.0100002+05:45,2025-11-02 08:00:00,OMIT-ME\r\n")
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(warnings), 2)
        self.assertNotIn("OMIT-ME", str((rows, warnings)))
        self.assertEqual(rows[0][0], "CSV row 2")
        self.assertIsNone(rows[0][2])
        self.assertNotIn("Created (UTC)", rows[0][1])
        self.assertEqual(rows[0][1]["Exited (UTC)"], "2025-11-02T10:30:00.0000000Z")
        self.assertEqual(rows[1][2], "2025-11-01T23:15:00.0100002Z")
        self.assertNotIn("Exited (UTC)", rows[1][1])
        self.assertEqual(rows[1][1]["Recorded creation"], "2025-11-02T05:00:00.0100002+05:45")
        self.assertIn("CSV row 3", warnings[1])
        self.assertIn("exit", warnings[1].lower())

    def test_exit_before_creation_requires_two_resolved_clocks(self):
        start = b"2025-11-02T05:00:00.0100002+05:45"
        header = b"PID,PPID,ImageFileName,CreateTime,ExitTime\r\n"
        for end, conflict in ((b"2025-11-01T23:15:00.0100001Z", True),
                              (b"2025-11-01T23:15:00.0100002Z", False),
                              (b"2025-11-01T23:15:00.0100003Z", False),
                              (b"2025-11-01T23:15:00.0100001", False),
                              (b"2025-11-01T23:15:00.01000019Z", False)):
            with self.subTest(exit=end):
                rows, warnings = self.parse(header + b"8,7,b.exe," + start + b"," + end + b"\r\n")
                (locator, meta, moment), = rows
                self.assertEqual(moment, "2025-11-01T23:15:00.0100002Z")
                self.assertEqual(meta["Recorded exit"], end.decode())
                self.assertEqual("Lifetime warning" in meta, conflict)
                if conflict:
                    self.assertEqual(warnings, [locator + " · " + meta["Lifetime warning"]])
                    self.assertIn("Exit precedes creation", warnings[0])

    def test_retain_precision_without_rounding(self):
        rows, issues = self.parse(
            b"PID,Process,Base,Size,Name,Path,LoadTime\n"
            b"10,p.exe,0x10,0x20,m.dll,-,2025-07-01T00:00:00.123456700Z\n"
            b"11,p.exe,0x10,0x20,m.dll,-,2025-07-01T00:00:00.123456789Z\n"
            b"12,p.exe,0x10,0x20,m.dll,-,1601-01-01T00:00:00+01:00\n")
        self.assertEqual([t for _, _, t in rows], ["2025-07-01T00:00:00.1234567Z", None, None])
        self.assertEqual(len(issues), 2)
        self.assertIn("100 ns", issues[0])
        self.assertIn("range", issues[1])
        self.assertEqual(rows[1][1]["Recorded load"], "2025-07-01T00:00:00.123456789Z")

    def test_unzoned_session_and_endpoint_in_default_and_bounded_views(self):
        with TemporaryDirectory() as root:
            src = Path(root) / "src"
            src.mkdir()
            paths = []
            for plugin, payload in (
                ("sessions", b"SessionId,SessionType,ProcessID,Process,UserName,CreateTime\n"
                             b"2,Console,24,tool.exe,User,2025-07-01 00:00:00\n"),
                ("netscan", b"Proto,LocalAddr,LocalPort,ForeignAddr,ForeignPort,State,PID,Owner,Created\n"
                            b"TCP,192.0.2.1,4321,198.51.100.2,443,ESTABLISHED,24,tool.exe,2025-07-01 00:00:00\n")):
                folder = src / plugin
                folder.mkdir()
                path = folder / (plugin + ".csv")
                path.write_bytes(payload)
                output = Path(root) / (plugin + ".sqlite")
                paths.append(output)
                case.build(folder, output)
                self.assertEqual(path.read_bytes(), payload)
                with closing(readonly(output)) as db:
                    args = {"pid": "24"}
                    self.assertEqual(timeline.histogram(db, args)["undated"], 1)
                    row, = timeline.page(db, args)["records"]
                    self.assertEqual(row["sha256"], sha256(payload).hexdigest())
                    self.assertEqual(row["locator"], "CSV row 2")
                    preview = assistant._record(row, {"details": True})
                    self.assertNotIn("2025-07-01", json.dumps(preview))
                    csv_data = b"".join(timeline.export(db, args, "csv")).decode("utf-8-sig")
                    exported, = csv.DictReader(io.StringIO(csv_data))
                    self.assertEqual(exported["time"], "")
                    self.assertEqual(json.loads(exported["details"])["Recorded creation"], "2025-07-01 00:00:00")
            page = combined.page(paths, args, None)
            self.assertEqual(len(page["records"]), 2)
            self.assertFalse(combined.page(paths, dict(args, end="2025-07-02T00:00:00"), None)["records"])
            data = json.loads(b"".join(combined.export(paths, args, None, "json", page["fingerprint"])))
            self.assertEqual([r["case_index"] for r in data["records"]], [0, 1])
            for row in data["records"]:
                self.assertIsNone(row["time"])
                self.assertEqual(row["details"]["Creation time status"], "Zone unspecified")
