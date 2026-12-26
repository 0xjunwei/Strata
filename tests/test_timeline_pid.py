"""Process number filters must preserve field roles, time uncertainty and review scope."""
from contextlib import closing
import csv
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, evtx, sample, timeline, timeline_pid
from strata.manager import Manager, readonly
from tests.test_transcripts import FILENAME, footer, header, marker, raw


class ProcessNumberTests(unittest.TestCase):
    def test_role_validation(self):
        matches = [
            ("microsoft-windows-powershell", 4104, "Execution_ProcessID", 76),
            ("powershellcore", 4103, "Execution_ProcessID", 76),
            ("microsoft-windows-windows defender", 1116, "Resource process ID", 76),
            ("microsoft-windows-sysmon", 11, "ProcessId", 76),
            ("microsoft-windows-sysmon", 1, "ProcessId", "76"),
            ("microsoft-windows-taskscheduler", 129, "ProcessID", 76),
            ("microsoft-windows-security-auditing", 4688, "NewProcessId", "0x000000000000004c"),
        ]
        for p, code, key, val in matches:
            with self.subTest(provider=p, event=code):
                category, action = evtx.PROVIDERS[p][code]
                data = {"Provider": p, "Category": category, "Event ID": code, key: val,
                        "Channel": "Security" if code == 4688 else p + "/Operational"}
                def pid(record):
                    return timeline_pid.recorded(case.EVENTS, action, json.dumps(record))
                self.assertEqual(pid(data), 76)
                for mutations in ({"Channel": "other"}, {"Provider": p + "2"}, {key: False}, {key: None},
                                  {key: 0}, {key: "76 "}, {key + "_1": val}, {"Event ID": str(code)},
                                  {"Category": "Other"}, {key: 2**32}, {key.casefold(): val}):
                    self.assertIsNone(pid({**data, **mutations}))
                without = dict(data)
                del without[key]
                without.update({"ParentProcessId": 76, "ClientProcessId": 76})
                if key != "Execution_ProcessID":
                    without["Execution_ProcessID"] = 76
                if code == 4688:
                    without["ProcessId"] = 76
                self.assertIsNone(pid(without))
                self.assertIsNone(timeline_pid.recorded(case.EVENTS, "Unknown", json.dumps(data)))

    def test_other_source_fields_and_corrupt_siblings(self):
        for kind, action in [(case.MEMORY, "Memory module observed"), (case.TRANSCRIPTS, "Transcript started"),
                             (case.firewall.KIND, "Firewall allow")]:
            self.assertEqual(timeline_pid.recorded(kind, action, '{"PID":2,"PPID":3}'), 2)
            for content in ('{"PPID":2}', '{"PID":"2"}', '{"PID":2,"PID":3}', '{"PID":2,"pid":3}',
                            '{"PID":true}', '{"PID":0}', '{"PID":-1}', '{}', '[]', '{', b'\xff', '['*2000):
                self.assertIsNone(timeline_pid.recorded(kind, action, content))
            self.assertIsNone(timeline_pid.recorded(kind, "Wrong", '{"PID":2}'))
            self.assertIsNone(timeline_pid.recorded("MFT", action, '{"PID":2}'))

    def test_filter_bounds(self):
        for v in ("", "0", "0X0", "1a", "1.0", "-1", "+1", "０２", "4294967296",
                  "0xFFFFFFFFF", [], {}, False, 1, None):
            with self.assertRaises(ValueError):
                timeline_pid.number(v)
        for s in ("0xFFFFFFFF", "4294967295"):
            self.assertEqual(timeline_pid.number(s), 4294967295)


class TranscriptFilterTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.demo = self.folder / "demo.sqlite"
        sample.generate(self.folder / "demo")
        case.build(self.folder / "demo", self.demo)
        self.db = readonly(self.demo)
        self.addCleanup(self.db.close)

    def test_full_scope(self):
        args = {"pid": "0Xcd0"}
        page = timeline.page(self.db, args)
        self.assertEqual(page["total"], 5)
        self.assertEqual(timeline.page(self.db, dict(args, start="2026-03-12T00:00:00"))["total"], 2)
        self.assertEqual(timeline.page(self.db, dict(args, activity="transcript"))["total"], 3)
        self.assertEqual(timeline.page(self.db, dict(args, family="PowerShell"))["total"], 0)
        hist = timeline.histogram(self.db, args)
        self.assertEqual((hist["dated"], hist["undated"]), (2, 3))
        data = json.loads(b"".join(timeline.export(self.db, args, "json")))
        self.assertEqual(data["filters"], {"pid": "3280"})
        self.assertEqual([e["id"] for e in data["records"]], [e["id"] for e in page["records"]])
        f = io.StringIO(b"".join(timeline.export(self.db, args, "csv")).decode("utf-8-sig"))
        self.assertEqual(len(list(csv.DictReader(f))), 5)
        with self.assertRaises(ValueError):
            timeline.page(self.db, {"pid": ""})

    def test_remote_projection(self):
        markers = timeline.page(self.db, {"activity": "transcript"})["records"]
        self.assertEqual(len(markers), 3)
        for item in markers:
            projected = assistant._record(item, {"details": True, "paths": True})
            self.assertEqual(projected["details"]["PID"], 3280)
            self.assertEqual(projected["path"], "[PowerShell transcript]")
            self.assertNotIn("source", projected)
            for private in ("NORTHWIND", "Robin", "report.exe", "demo.invalid", "20260312090200"):
                self.assertNotIn(private, json.dumps(projected))
        row, = timeline.page(self.db, {"event_id": "5007"})["records"]
        self.assertNotIn("New exclusion", assistant._record(row, {"details": True})["details"])

    def test_import_and_combined(self):
        folder = self.folder / "other"
        folder.mkdir()
        body = raw(header() + marker() + ["Excluded body"] + footer())
        (folder / FILENAME).write_bytes(body)
        path = self.folder / "offset.sqlite"
        with closing(Manager(self.folder, recent_limit=0)) as manager:
            key = manager.inspect(str(folder), "folder")["key"]
            args = dict(key=key, title="offset", directory=str(self.folder))
            with self.assertRaisesRegex(ValueError, "offset"):
                manager.action("create", dict(args, transcript_offset="08:00"))
            manager.action("create", dict(args, transcript_offset="+05:30"))
            manager.worker.join(10)
            self.assertFalse(manager.worker.is_alive())
        self.assertNotIn(b"Excluded body", path.read_bytes())
        self.assertEqual((folder / FILENAME).read_bytes(), body)
        with closing(readonly(path)) as db:
            for value in ("avery", "LAB\\Avery", "nt authority\\system"):
                rows = timeline.page(db, {"principal": value})["records"]
                self.assertEqual(len(rows), 3)
                self.assertEqual(rows[0]["time"], "2025-08-01T02:30:00.0000000Z")
        files = [self.demo, path]
        args = {"pid": "77", "activity": "transcript"}
        result = combined.page(files, args, None)
        data = json.loads(b"".join(combined.export(files, args, None, "json", result["fingerprint"])))
        self.assertEqual([r["case_index"] for r in data["records"]], [1, 1, 1])
        self.assertNotIn("DO-NOT-RETAIN", json.dumps(data))
        with self.assertRaises(ValueError):
            combined.export(files, {"pid": "3280"}, None, "csv", result["fingerprint"])

    def test_wrong_offset_scope(self):
        capture = self.folder/"memory.bin"
        capture.write_bytes(b"raw")
        with self.assertRaisesRegex(ValueError, "transcript offset"):
            case.build(capture, self.folder/"bad.sqlite", fmt="memory", transcript_offset="-02:00")
        with self.assertRaisesRegex(ValueError, "offset"):
            case.build(self.folder/"demo", self.folder/"bad.sqlite", transcript_offset="+14:01")
        self.assertFalse((self.folder/"bad.sqlite").exists())
