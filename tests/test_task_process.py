"""Synthetic Scheduler 129 and process creation records in one in-memory case."""
import json
import sqlite3
import unittest
from unittest.mock import patch
from uuid import UUID

from strata import case, evtx, task_process


TASK = "Microsoft-Windows-TaskScheduler"
SYSMON = "Microsoft-Windows-Sysmon"
SECURITY = "Microsoft-Windows-Security-Auditing"
IMAGE = r"C:\Example Apps\Report.exe"
STAMP = "2026-04-11T00:00:00.0123456Z"


class TaskProcessTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA + "CREATE INDEX by_time ON events(time) WHERE time IS NOT NULL;")

    def add(self, code=129, *, time=STAMP, host="PC-1.example", overrides=None,
            action=None, kind=case.EVENTS, **fields):
        provider, channel, data = {
            129: (TASK, TASK + "/Operational", dict(ProcessID="123", Path=IMAGE, TaskName=r"\Reports")),
            1: (SYSMON, SYSMON + "/Operational", dict(ProcessId=123, Image=IMAGE)),
            5: (SYSMON, SYSMON + "/Operational", dict(ProcessId=123, Image=IMAGE)),
            4688: (SECURITY, "Security", dict(NewProcessId="0x7b", NewProcessName=IMAGE)),
        }[code]
        entry = evtx.compact(dict(provider=provider, channel=channel, event_id=code, time=time,
                                  computer=host, record_id=81, data=data))
        entry["meta"].update(fields)
        entry["meta"].update(overrides or {})
        source = self.db.execute("INSERT INTO sources(kind,path,sha256) VALUES (?,?,?)",
                                 (kind, provider + ".evtx", "d" * 64)).lastrowid
        return self.db.execute("""INSERT INTO events(source_id,time,action,path,locator,details)
                                VALUES (?,?,?,?,?,?)""",
                               (source, time, action or entry["action"], IMAGE,
                                entry["locator"], json.dumps(entry["meta"]))).lastrowid

    def view(self, key):
        return task_process.page(self.db, {"id": str(key)})

    def test_provenance_casefold_and_tick_precision(self):
        task = self.add()
        first = self.add(1, host="pc-1.EXAMPLE", time="2026-04-11T00:00:00.0123455Z",
                         Image=IMAGE.upper(), ProcessId="0X0000007B")
        second = self.add(4688, time="2026-04-11T00:00:00.0123457Z")
        self.db.execute("PRAGMA query_only=ON")
        result = self.view(task)
        self.assertEqual(result["anchor"]["image"], IMAGE)
        self.assertEqual(result["anchor"]["pid"], 123)
        self.assertFalse(result["truncated"])
        self.assertEqual(result["window_seconds"], 3)
        a, b = result["candidates"]
        self.assertEqual([a["id"], b["id"]], [first, second])
        self.assertEqual((a["delta_ticks"], a["delta_seconds"]), (-1, "-0.0000001"))
        self.assertEqual((b["delta_ticks"], b["delta_seconds"]), (1, "+0.0000001"))
        self.assertEqual(a["path_status"], "match")
        self.assertEqual(a["source"], SYSMON + ".evtx")
        self.assertEqual((a["channel"], a["pid_field"], a["pid_raw"]),
                         (SYSMON + "/Operational", "ProcessId", "0X0000007B"))
        self.assertEqual((b["pid_field"], b["pid_raw"]), ("NewProcessId", "0x7b"))
        self.assertEqual(b["provider"], SECURITY)
        self.assertEqual(b["event_id"], 4688)
        self.assertEqual(b["sha256"], "d" * 64)
        self.assertIn("81", b["locator"])
        self.assertIn("PID reuse", result["limitation"])

    def test_inclusive_window_around_midnight_and_legacy_precision(self):
        task = self.add()
        before = self.add(1, time="2026-04-10T23:59:57.0123456Z")
        after = self.add(4688, time="2026-04-11T00:00:03.0123456Z")
        legacy = self.add(1, time="2026-04-11T00:00:00.012345Z")
        self.add(1, time="2026-04-10T23:59:57.0123455Z")
        self.add(4688, time="2026-04-11T00:00:03.0123457Z")
        self.add(1, time="2026-04-11T00:00:10Z")
        self.assertEqual([(r["id"], r["delta_ticks"]) for r in self.view(task)["candidates"]],
                         [(legacy, -6), (before, -30_000_000), (after, 30_000_000)])

    def test_never_join_parent_creator_log_writer_or_other_computer(self):
        task = self.add()
        self.add(1, host="PC-1")
        self.add(4688, host="PC-1.example.")
        self.add(1, ProcessId=456, ParentProcessId=123, Execution_ProcessID=123)
        self.add(4688, NewProcessId="0x456", ProcessId="0x7b", Execution_ProcessID=123)
        self.add(4688, NewProcessId=None, ProcessID=123)
        self.add(1, ProcessId=None, ProcessID=123)
        self.add(1, Provider=SECURITY)
        self.add(4688, overrides={"Event ID": 1})
        self.add(1, action="Task started")
        self.add(1, kind=case.MEMORY)
        self.assertEqual(self.view(task)["candidates"], [])

    def test_unresolved_and_missing_images_preserve_candidates_without_arguments(self):
        task = self.add(Path='"' + IMAGE + '" --excluded')
        self.add(1, Image="Report.exe")
        self.add(1, Image=r"D:\Elsewhere\Report.exe")
        self.add(1, Image=r"%tools%\Report.exe")
        self.add(1, Image=None, ParentImage=IMAGE, CommandLine="excluded")
        self.add(4688, NewProcessName='"' + IMAGE + '" --excluded')
        result = self.view(task)
        self.assertNotIn("excluded", json.dumps(result))
        self.assertEqual([x["path_status"] for x in result["candidates"]],
                         ["unresolved", "mismatch", "unresolved", "missing", "match"])
        missing = self.add(Path=None, ActionName=IMAGE)
        self.assertTrue(all(row["path_status"] == "missing" for row in self.view(missing)["candidates"]))

    def test_placeholder_host_cannot_identify_a_process(self):
        for host in ("UNKNOWN", "unknown.", "pc..example", "host?"):
            anchor = self.add(host=host)
            self.add(1, host=host)
            with self.subTest(host=host), self.assertRaises(ValueError):
                self.view(anchor)

    def test_invalid_anchor_or_user_supplied_join_keys(self):
        for args in ({}, {"id": 0}, {"id": 2**53}, {"id": "-1"}, {"id": "1.0"}, {"id": "１"},
                     {"id": "1", "pid": "123"}, {"id": "1", "computer": "host"}, {"id": "1"}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                task_process.page(self.db, args)
        for fields in (dict(Provider=SYSMON), dict(Channel="Security"), dict(Category="Process"),
                       dict(overrides={"Event ID": "100"}), dict(host="-"), dict(host=""),
                       dict(kind=case.MEMORY), dict(action="Task started"), dict(time=None),
                       dict(time="2026-04-11T01:00:00+01:00"), dict(time="2026-04-11T00:00:00"),
                       dict(ProcessID=None, EnginePID=123, Execution_ProcessID=123)):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.view(self.add(**fields))
        for pid in (True, -1, 0, "", "0x7b", "123 ", "１２３", 123.0, 2**32):
            with self.subTest(pid=pid), self.assertRaises(ValueError):
                self.view(self.add(ProcessID=pid))

    def test_unsigned_limits_and_invalid_data_dont_hide_later_candidates(self):
        task = self.add(ProcessID=2**32 - 1)
        for pid in (0, True, -1, 2**32, "0x1ffffffff", "+4294967295", "0xffffffff "):
            self.add(4688, NewProcessId=pid)
        for bad in ("{", "[]", "x" * 131073):
            self.db.execute("UPDATE events SET details=? WHERE id=?", (bad, self.add(1)))
        valid = self.add(4688, NewProcessId="0x00000000ffffffff")
        result = self.view(task)
        self.assertEqual([row["id"] for row in result["candidates"]], [valid])
        self.assertIn("Skipped", result["notice"])

    def test_query_uses_bounded_time_index_ranges(self):
        task = self.add()
        self.add(4688)
        statements = []
        self.db.set_trace_callback(statements.append)
        self.view(task)
        self.db.set_trace_callback(None)
        steps = [row[3] for sql in statements for row in self.db.execute("EXPLAIN QUERY PLAN " + sql)]
        self.assertTrue(any("by_time" in step for step in steps), steps)
        self.assertFalse(any(step.startswith(("SCAN events ", "SCAN e ")) for step in steps), steps)

    def test_tied_pid_boundaries_are_unresolved_even_when_display_is_limited(self):
        task = self.add()
        guid = "{" + str(UUID(int=255)).upper() + "}"
        first = self.add(1, ProcessGuid=guid)
        self.add(1, ProcessGuid=str(UUID(int=255)))
        self.assertEqual(len(self.view(task)["candidates"]), 2)
        other = self.add(1, ProcessGuid=str(UUID(int=256)))
        with patch.object(task_process, "MAX_RESULTS", 1):
            page = self.view(task)
        self.assertFalse(page["candidates"])
        conflict, = page["conflicts"]
        self.assertEqual((conflict["record"]["id"], conflict["boundary"]["id"]), (first, other))
        self.assertEqual(conflict["record"]["guid_raw"], guid)
        self.assertIn("Order unresolved", conflict["reason"])

    def test_reversed_sysmon_lifetime_checks_each_clock_independently(self):
        guid = str(UUID(int=255))
        earlier = STAMP.replace("0123456", "0123455")
        later = STAMP.replace("0123456", "0123457")
        for logged, payload, basis in ((earlier, later, "Logged UTC"), (later, earlier, "Sysmon UtcTime")):
            with self.subTest(basis=basis):
                self.db.execute("DELETE FROM events")
                task = self.add()
                boundary = self.add(5, time=logged, ProcessGuid=guid, UtcTime=payload)
                creation = self.add(1, ProcessGuid="{" + guid.upper() + "}", UtcTime=STAMP)
                result = self.view(task)
                self.assertFalse(result["candidates"])
                conflict, = result["conflicts"]
                self.assertIn(basis, conflict["reason"])
                self.assertIn("predates", conflict["reason"])
                self.assertEqual((conflict["record"]["id"], conflict["boundary"]["id"]), (creation, boundary))
                self.assertEqual(conflict["boundary"]["event_time_raw"], payload)
                self.assertEqual(conflict["boundary"]["time"], logged)

    def test_unrelated_exits_and_clock_gaps_cannot_reverse_a_lifetime(self):
        guid = str(UUID(int=255))
        earlier = STAMP.replace("0123456", "0123455")
        later = STAMP.replace("0123456", "0123457")
        task = self.add()
        creation = self.add(1, ProcessGuid=guid, UtcTime=STAMP)
        self.add(5, time=earlier, ProcessGuid=str(UUID(int=256)), UtcTime=earlier)
        self.add(5, time=earlier, ProcessGuid=guid, host="other", UtcTime=earlier)
        self.add(5, time=earlier, ProcessGuid=guid, ProcessId=456, UtcTime=earlier)
        self.add(5, time=earlier, UtcTime=earlier)
        self.add(5, time=later, ProcessGuid=guid)
        self.add(5, time=later, ProcessGuid=guid, UtcTime=STAMP)
        self.assertEqual([r["id"] for r in self.view(task)["candidates"]], [creation])

    def test_tied_exit_at_either_endpoint_and_intervening_exit(self):
        task = self.add()
        self.add(4688, time=STAMP.replace("0123456", "0123453"))
        tied = self.add(5, time=STAMP.replace("0123456", "0123453"))
        self.assertIn("Order unresolved", self.view(task)["conflicts"][0]["reason"])
        self.db.execute("UPDATE events SET time=? WHERE id=?", (STAMP, tied))
        self.assertIn("Order unresolved", self.view(task)["conflicts"][0]["reason"])
        between = self.add(5, time=STAMP.replace("0123456", "0123455"))
        conflict, = self.view(task)["conflicts"]
        self.assertEqual(conflict["boundary"]["id"], between)
        self.assertIn("between", conflict["reason"])

    def test_limits_keep_nearest_logged_times_with_deterministic_ties(self):
        task = self.add()
        self.add(1, time=STAMP.replace("0123456", "0123454"))
        near = self.add(1, time=STAMP.replace("0123456", "0123455"))
        self.add(1, time=STAMP.replace("0123456", "0123455"))
        exact = self.add(4688)
        self.add(1, time=STAMP.replace("0123456", "0123457"))
        with patch.object(task_process, "MAX_RESULTS", 2):
            page = self.view(task)
        self.assertEqual([row["id"] for row in page["candidates"]], [exact, near])
        self.assertIn("nearest 2 of 5", page["notice"])

    def test_limits_announce_partial_results(self):
        task = self.add()
        self.add(1, kind=case.MEMORY)
        self.add(1)
        self.add(4688)
        for option, expected in (("MAX_RESULTS", 1), ("MAX_ROWS", 0), ("MAX_BYTES", 0)):
            with self.subTest(option=option), patch.object(task_process, option, 1):
                result = self.view(task)
                self.assertTrue(result["truncated"])
                self.assertTrue(result["notice"])
                self.assertEqual(len(result["candidates"]), expected)
