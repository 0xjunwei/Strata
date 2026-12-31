"""Volatility clocks are observation metadata, never a capture clock."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, investigation, memory, notebook, report, timeline
from strata.manager import readonly


class MemoryClockTests(unittest.TestCase):
    def parse(self, blob):
        records, issues = [], []

        def emit(path, action, locator, meta, *, time):
            records.append((locator, meta, time))

        memory.read(io.BytesIO(blob), emit, issues.append)
        return records, issues

    def test_bad_date_or_offset_does_not_discard_the_other_clock(self):
        rows, issues = self.parse(
            b"PID,PPID,ImageFileName,CreateTime,ExitTime\r\n"
            b"4,1,a.exe,2025-02-29 01:02:03 UTC,2025-03-01T01:00:00Z\r\n"
            b"5,1,b.exe,2025-03-01T00:00:00.1234567Z,2025-03-01T01:00:00+00:60\r\n"
            b"6,1,c.exe,2025-03-01T00:00:00+2400,OMIT_PRIVATE\r\n"
            b"7,1,d.exe,2025-02-28T23:59:60Z,-\r\n"
            b"8,1,e.exe,-,-\r\n")
        self.assertEqual(len(rows), 5)
        self.assertEqual(len(issues), 5)
        self.assertEqual([r[2] for r in rows], [None, "2025-03-01T00:00:00.1234567Z", None, None, None])
        self.assertEqual(rows[0][1]["Exited (UTC)"], "2025-03-01T01:00:00.0000000Z")
        self.assertEqual(rows[1][1]["Recorded exit"], "2025-03-01T01:00:00+00:60")
        self.assertEqual(rows[1][1]["Exit time status"], "Invalid clock")
        self.assertNotIn("Exited (UTC)", rows[1][1])
        self.assertNotIn("Lifetime warning", str(rows))
        self.assertNotIn("OMIT_PRIVATE", str((rows, issues)))
        self.assertNotIn("2025", str(issues))

    def test_unreadable_exit_is_distinct_from_an_absent_clock(self):
        raw = (b"PID,PPID,ImageFileName,CreateTime,ExitTime,Threads\r\n"
               b"1,0,a.exe,2032-03-01T02:03:04.1234567891Z,Unreadable,Unreadable\r\n"
               b"2,1,b.exe,Unparsable,N/A,3\r\n"
               b"3,2,c.exe,-,-,2\r\n")
        rows, issues, coverage = [], [], {}
        memory.read(io.BytesIO(raw), lambda *a, **kw: rows.append(a[3]), issues.append,
                    filename="psscan.csv", csv_report=coverage)
        self.assertEqual(len(rows), 3)
        self.assertEqual(coverage["unresolved"], 2)
        self.assertEqual(len(issues), 3)
        self.assertEqual(rows[0]["Recorded creation"], "2032-03-01T02:03:04.1234567891Z")
        self.assertEqual(rows[0]["Creation time status"], "Unsupported precision")
        self.assertEqual(rows[0]["Exit evidence"], "Unresolved exit")
        self.assertEqual(rows[0]["Exit time status"], "Reported unreadable")
        self.assertNotIn("Threads", rows[0])
        self.assertEqual(rows[1]["Creation time status"], "Reported unparsable")
        self.assertEqual(rows[1]["Exit evidence"], "No exit recorded")
        self.assertNotIn("Creation time status", rows[2])

    def test_recover_mixed_platform_exports_and_filter_findings(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        notes = notebook.Notebook(root / "notes")
        exports = {
            "windows.pstree.csv": (
                b"TreeDepth,PID,PPID,ImageFileName,CreateTime,ExitTime,CommandLine\r\n"
                b"0,73,1,parent.exe,2032-01-02T03:04:05Z,2032-02-31T10:00:00Z,OMIT_PARENT\r\n"
                b"1,74,73,child.exe,2032-01-03T03:04:05Z,-,OMIT_CHILD\r\n"
                b"0,75,1,other.exe,-,-,OMIT_EMPTY\r\n"),
            "linux.pslist.csv": (
                b"OFFSET (V),PID,TID,PPID,COMM,UID,GID,EUID,EGID,CREATION TIME\r\n"
                b"0x100,73,73,1,demo,1000,1000,1000,1000,2032-02-31T01:02:03.123456789Z\r\n"),
            "mac.pslist.csv": (
                b"OFFSET,NAME,PID,UID,GID,Start Time,PPID\r\n"
                b"0x100,demo,73,501,20,2032-02-31T01:02:03-0800,1\r\n")}
        paths, before = [], []
        args = {"memory_clock": "unresolved"}
        for index, (filename, raw) in enumerate(exports.items()):
            folder = root / str(index)
            folder.mkdir()
            src = folder / filename
            src.write_bytes(raw)
            path = folder.with_suffix(".sqlite")
            paths.append(path)
            source, = case.build(folder, path)["sources"]
            self.assertEqual(src.read_bytes(), raw)
            self.assertEqual(source["memory_csv"]["unresolved"], 1)
            self.assertEqual(source["memory_csv"]["invalid"], 0)
            self.assertEqual(source["issues"], 1)
            before.append(path.read_bytes())
            with closing(readonly(path)) as db:
                scoped = dict(args, memory_source=str(source["id"]))
                row, = timeline.page(db, scoped)["records"]
                data = json.loads(row["details"])
                role = "Creation" if index else "Exit"
                self.assertEqual(data[role + " time status"], "Invalid clock")
                self.assertEqual(row["sha256"], sha256(raw).hexdigest())
                self.assertEqual(row["locator"], "CSV row 2")
                self.assertEqual(int(data["CSV byte offset"]), raw.index(b"\n")+1)
                self.assertEqual(row["time"], None if index else "2032-01-02T03:04:05.0000000Z")
                self.assertEqual(timeline.histogram(db, args)["undated"], int(index != 0))
                self.assertEqual(timeline.page(db, dict(args, pid="74"))["total"], 0)
                for bad in ("", "all", None, 1):
                    with self.assertRaises(ValueError):
                        timeline.page(db, {"memory_clock": bad})
                for fmt in ("csv", "json"):
                    payload = b"".join(timeline.export(db, scoped, fmt))
                    self.assertIn(b"2032-02-31", payload)
                    self.assertNotIn(b"child.exe", payload)
                    self.assertNotIn(b"OMIT_", payload)
            notes.save(path, row["id"], "Check source clock")
            preview = assistant.preview(path, notes, {"scope": "timeline", "filters": scoped, "details": True})
            self.assertEqual(preview["matched"], 1)
            self.assertNotIn("2032-02-31", json.dumps(preview))
            self.assertIn(b"Invalid clock", report.render(notes.report(path)))
        trace = investigation.scan(paths, "memory-process")["records"]
        parent = next(r for r in trace if r["path"] == "parent.exe")
        child = next(r for r in trace if r["path"] == "child.exe")
        self.assertEqual(parent["details"]["Exit evidence"], "Unresolved exit")
        self.assertNotIn("Tree parent case row", child["details"])
        # Sources with import warnings are excluded from tree annotation.
        self.assertEqual(parent["details"]["Exit time status"], "Invalid clock")
        self.assertNotIn("Tree parent image", child["details"])
        self.assertEqual(len(combined.page(paths, dict(args, start="2032-01-01T00:00"), None)["records"]), 1)
        for scope in ("events", "findings"):
            query = dict(args, scope=scope)
            page = combined.page(paths, query, lambda _: notes)
            self.assertEqual([r["case_index"] for r in page["records"]], [0, 1, 2])
            for fmt in ("csv", "json"):
                payload = b"".join(combined.export(paths, query, lambda _: notes, fmt, page["fingerprint"]))
                self.assertIn(b"2032-02-31", payload)
                self.assertNotIn(b"OMIT_", payload)
                self.assertNotIn(b"child.exe", payload)
                if scope == "findings":
                    self.assertIn(b"Check source clock", payload)
        self.assertEqual(before, [p.read_bytes() for p in paths])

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
