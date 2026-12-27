"""Same PID, multiple process roles and boot intervals in synthetic Windows logs."""
from contextlib import closing
import csv
import io
import json
import sqlite3
import unittest
from unittest.mock import patch

from strata import case, evtx, pids


HOST = "Desk.Example"
SYSMON = "Microsoft-Windows-Sysmon"
SECURITY = "Microsoft-Windows-Security-Auditing"
WINRM = "Microsoft-Windows-WinRM"
TASK = "Microsoft-Windows-TaskScheduler"
KERNEL = "Microsoft-Windows-Kernel-General"
IMAGE = r"C:\Lab\Viewer.exe"
GUID = "{AC18938A-09CF-4F7B-B49F-4C2BD3998EC1}"
SECOND = "{85D868F8-0C4E-4A64-B937-2762EB75E568}"
MAX_RECORD = 2**64 - 1
SOURCES = {
    SYSMON: (1, SYSMON + "/Operational"),
    SECURITY: (2, "Security"),
    WINRM: (3, WINRM + "/Operational"),
    TASK: (4, TASK + "/Operational"),
    KERNEL: (5, "System"),
}


def stamp(tick):
    return f"2026-04-07T01:02:03.{tick:07d}Z" if tick is not None else None


class PidHistoryTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('PID review', 1)")
        for sid, channel in SOURCES.values():
            path = channel.replace("/", "%4") + ".evtx"
            self.db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES(?,?,?,?)",
                            (sid, case.EVENTS, path, str(sid) * 64))

    def add(self, provider, code, tick, host=HOST, *, record=None, changes=None, **data):
        source, channel = SOURCES[provider]
        item = evtx.compact(dict(provider=provider, channel=channel, computer=host, event_id=code,
                                 record_id=record or 500 + (tick or 0), time=stamp(tick), data=data))
        self.assertIsNotNone(item)
        if changes:
            item["meta"].update(changes)
        return self.db.execute("""INSERT INTO events(source_id,time,action,path,locator,details)
                                 VALUES(?,?,?,?,?,?)""",
                               (source, item["time"], item["action"], item["path"], item["locator"],
                                json.dumps(item["meta"]))).lastrowid

    def page(self, **args):
        return pids.page(self.db, args)

    def export(self, fmt, **args):
        data = b"".join(pids.export(self.db, args, fmt))
        if fmt == "json":
            return json.loads(data)
        return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline="")))

    def test_role_specific_pid_fields_and_exact_source_citations(self):
        anchor = self.add(SECURITY, 4688, 3, NewProcessId="0x012C", ProcessId="0x44",
                          NewProcessName=IMAGE, SubjectUserName="Creator", TargetUserName="Worker",
                          SubjectLogonId="0x10", TargetLogonId="0x20", record=MAX_RECORD)
        self.add(WINRM, 91, 5, Execution_ProcessID=300, ProcessId=68)
        self.add(SYSMON, 3, 4, HOST.upper(), ProcessId="300", Image=IMAGE, ProcessGuid=GUID)
        self.add(SECURITY, 4689, 7, ProcessId="0x12c", ProcessName=IMAGE)
        self.add(SYSMON, 1, 2, HOST.lower(), ProcessId=300, ProcessGuid=GUID, ParentProcessId=68,
                 Image=IMAGE, LogonId="0x20", User=r"LAB\Worker", UtcTime="2026-04-07 01:00:00.000")
        self.add(SYSMON, 5, 6, ProcessId=300, Image=IMAGE, ProcessGuid=GUID)
        self.add(TASK, 129, 1, ProcessID="00300", Path=IMAGE, Execution_ProcessID=68)
        # The same numeric value as a creator, parent, log writer or unrelated
        # payload field must never substitute for the event's supported role.
        self.add(SECURITY, 4688, 1, NewProcessId="0x44", ProcessId="0x12C")
        self.add(SYSMON, 1, 2, ParentProcessId=300, ProcessId=68)
        self.add(TASK, 129, 3, Execution_ProcessID=300, ProcessID=68)
        self.add(WINRM, 91, 4, ProcessId=300, Execution_ProcessID=68)
        self.add(SYSMON, 1, 5, "Desk", ProcessId=300)
        self.add(SYSMON, 1, 6, "Desk.Other", ProcessId=300)
        self.db.execute("PRAGMA query_only=ON")
        page = self.page(anchor=anchor)
        self.assertEqual((page["computer"], page["pid"], page["anchor"]), (HOST, 300, anchor))
        self.assertEqual(page["total"], 7)
        self.assertEqual(page["counts"], dict(start=2, exit=2, network=1, task=1, shell=1))
        self.assertEqual(page["start_guids"], 1)
        records = page["records"]
        self.assertEqual([r["time"] for r in records], [stamp(i) for i in range(1, 8)])
        self.assertEqual([(r["event_id"], r["field"], r["kind"]) for r in records], [
            (129, "ProcessID", "task"), (1, "ProcessId", "start"), (4688, "NewProcessId", "start"),
            (3, "ProcessId", "network"), (91, "Execution_ProcessID", "shell"),
            (5, "ProcessId", "exit"), (4689, "ProcessId", "exit")])
        self.assertEqual([r["id"] for r in records if r["selected"]], [anchor])
        self.assertTrue(all(r["pid"] == 300 and r["role"] for r in records))
        self.assertEqual(records[0]["pid_raw"], "00300")
        selected = records[2]
        self.assertEqual((selected["pid_raw"], selected["record_id"]), ("0x012C", str(MAX_RECORD)))
        self.assertEqual((selected["image"], selected["provider"], selected["channel"]),
                         (IMAGE, SECURITY, "Security"))
        self.assertEqual((selected["source"], selected["source_id"], selected["sha256"]),
                         ("Security.evtx", 2, "2" * 64))
        self.assertEqual((selected["account"], selected["logon_id"]), ("Worker", "0x20"))
        self.assertEqual(records[1]["computer"], HOST.lower())
        self.assertEqual(records[1]["account"], r"LAB\Worker")
        self.assertEqual((records[1]["event_time"], records[1]["delta_seconds"]),
                         ("2026-04-07T01:00:00.0000000Z", "-0.0000001"))
        self.assertEqual(records[3]["delta_seconds"], "+0.0000001")
        direct = self.page(computer=HOST.upper(), pid="0X0000012C")
        self.assertIsNone(direct["anchor"])
        self.assertEqual([r["id"] for r in direct["records"]], [r["id"] for r in records])
        self.assertFalse(any(r["selected"] for r in direct["records"]))

    def test_startup_and_distinct_process_guids_expose_reuse_without_dropping_rows(self):
        later_boot = self.add(KERNEL, 12, 11, HOST.lower(), StartTime=stamp(1))
        earlier_boot = self.add(SECURITY, 4608, 6)
        self.add(KERNEL, 12, 9, "Desk")
        before = self.add(SYSMON, 3, 5, ProcessId=44)
        first = self.add(SYSMON, 1, 7, ProcessId=44, ProcessGuid=GUID)
        copy = self.add(SYSMON, 1, 7, ProcessId=44, ProcessGuid=GUID.lower())
        self.add(SYSMON, 1, 7, "Desk", ProcessId=44, ProcessGuid=SECOND)
        last = self.add(SYSMON, 5, 10, ProcessId=44, ProcessGuid=GUID)
        unknown = self.add(SECURITY, 4689, None, ProcessId="0x2c")
        tied = self.add(TASK, 129, 11, ProcessID=44)
        second = self.add(SYSMON, 1, 12, ProcessId=44, ProcessGuid=SECOND)
        shell = self.add(WINRM, 91, 13, Execution_ProcessID=44)
        page = self.page(anchor=first)
        self.assertEqual(page["start_guids"], 2)
        self.assertEqual([r["id"] for r in page["records"]],
                         [before, first, copy, last, tied, second, shell, unknown])
        self.assertEqual([r["boot_id"] for r in page["records"]],
                         [None, earlier_boot, earlier_boot, earlier_boot, None, later_boot, later_boot, None])
        self.assertIsNone(page["records"][-1]["time"])
        self.assertEqual(page["counts"]["start"], 3)
        self.assertIsInstance(page["notices"], list)
        self.assertTrue(page["limitation"])
        self.assertEqual(self.page(anchor=shell)["total"], page["total"])
        undated = self.page(anchor=unknown)
        self.assertTrue(undated["records"][-1]["selected"])
        self.assertTrue(all(r["delta_seconds"] is None for r in undated["records"]))

    def test_security_reuse_warning_is_scoped_and_preserves_pid_only_rows(self):
        self.add(SECURITY, 4608, 1)
        second = self.add(SECURITY, 4688, 5, NewProcessId="0x2c", NewProcessName=IMAGE)
        first = self.add(SECURITY, 4688, 2, NewProcessId="0x2c", NewProcessName=IMAGE)
        middle = self.add(SECURITY, 4689, 3, ProcessId="0x2c", ProcessName=IMAGE)
        task = self.add(TASK, 129, 4, ProcessID=44)
        page = self.page(anchor=second)
        notice, = [n for n in page["notices"] if "4689" in n]
        self.assertIn("Possible PID reuse", notice)
        for rid in (first, middle, second):
            self.assertIn(f"row #{rid}", notice)
        self.assertEqual(next(r for r in page["records"] if r["id"] == task)["relation"], "PID only")
        self.assertEqual(page["start_guids"], 0)
        self.assertIn(notice, self.export("json", computer=HOST, pid=44)["notices"])
        self.assertTrue(all(notice in r["notices"] for r in self.export("csv", anchor=first)))

    def test_security_reuse_requires_one_source_and_unambiguous_order(self):
        for pid, (host, when, record, other_source) in enumerate((
                ("Elsewhere", 2, 502, False), (HOST, None, 502, False),
                (HOST, 1, 502, False), (HOST, 3, 502, False),
                (HOST, 2, 501, False), (HOST, 2, 506, False), (HOST, 2, 502, True)), 10):
            with self.subTest(pid=pid):
                first = self.add(SECURITY, 4688, 1, NewProcessId=hex(pid))
                middle = self.add(SECURITY, 4689, when, host, record=record, ProcessId=hex(pid))
                if other_source:
                    self.db.execute("UPDATE events SET source_id=1 WHERE id=?", (middle,))
                self.add(SECURITY, 4688, 3, NewProcessId=hex(pid))
                self.assertFalse(any("4689" in n for n in self.page(anchor=first)["notices"]))

    def test_undated_startup_notices_preserve_observed_intervals_and_exports(self):
        start = self.add(KERNEL, 12, 1)
        anchor = self.add(SYSMON, 1, 2, ProcessId=44, ProcessGuid=GUID)
        self.add(SYSMON, 3, 3, ProcessId=44, ProcessGuid=GUID)
        self.add(SECURITY, 4608, None, HOST + ".other")
        before = self.page(anchor=anchor)
        self.assertNotIn("undated startup", " ".join(before["notices"]))
        self.add(SECURITY, 4608, None, HOST.lower())
        page = self.page(anchor=anchor)
        self.assertEqual(page["records"], before["records"])
        self.assertEqual([r["boot_id"] for r in page["records"]], [start, start])
        self.assertIn("undated startup", " ".join(page["notices"]))
        self.assertEqual(self.export("json", anchor=anchor)["notices"], page["notices"])
        for record in self.export("csv", anchor=anchor):
            self.assertIn("undated startup", record["notices"])

    def test_incomplete_inputs_keep_context_uncertain_and_report_coverage_issues(self):
        self.add(KERNEL, 12, 1)
        bad_marker = self.add(SECURITY, 4608, 2)
        self.db.execute("UPDATE events SET details='broken' WHERE id=?", (bad_marker,))
        self.db.execute("UPDATE sources SET sha256=NULL, issues=2 WHERE id=1")
        key = self.add(SYSMON, 1, 3, ProcessId=15)
        duplicate = self.add(SYSMON, 1, 4, ProcessId=15)
        self.db.execute("""UPDATE events SET details=substr(details,1,length(details)-1)||',"ProcessId":15}'
                           WHERE id=?""", (duplicate,))
        self.add(SYSMON, 3, 5, ProcessId=15, changes={"Record ID": 2**64})
        with self.assertRaises(ValueError):
            self.page(anchor=duplicate)
        page = self.page(anchor=key)
        record, = page["records"]
        self.assertIsNone(record["boot_id"])
        self.assertIsNone(record["sha256"])
        notices = " ".join(page["notices"]).lower()
        for warning in ("startup", "hash", "import", "skipped"):
            self.assertIn(warning, notices)
        self.assertEqual(self.export("json", anchor=key)["notices"], page["notices"])
        self.assertEqual(self.export("csv", anchor=key)[0]["notices"].lower(), notices)

    def test_unsupported_anchors_and_mismatched_context_cannot_broaden_selection(self):
        good = self.add(SYSMON, 1, 1, ProcessId=17)
        invalid = [
            self.add(SYSMON, 1, 2, changes={"Channel": "Security"}, ProcessId=17),
            self.add(SYSMON, 1, 3, changes={"Provider": "Example"}, ProcessId=17),
            self.add(SYSMON, 1, 4, changes={"Category": "Audit"}, ProcessId=17),
            self.add(SYSMON, 1, 5, changes={"Event ID": 5}, ProcessId=17),
            self.add(SECURITY, 4688, 6, ProcessId=17),
            self.add(SECURITY, 4624, 7, ProcessId=17),
            self.add(SYSMON, 1, 8, "", ProcessId=17),
            self.add(WINRM, 91, 9, ProcessId=17),
            self.add(TASK, 129, 10, Execution_ProcessID=17),
            self.add(SYSMON, 11, 11, ProcessId=17),
            self.add(SECURITY, 4689, 12, ProcessId=17),
            self.add(TASK, 129, 13, ProcessID=17),
        ]
        self.db.execute("UPDATE events SET action='Other action' WHERE id=?", (invalid[-2],))
        self.db.execute("UPDATE sources SET kind='Other' WHERE id=4")
        self.assertEqual([r["id"] for r in self.page(anchor=good)["records"]], [good])
        for key in invalid:
            with self.subTest(anchor=key), self.assertRaises(ValueError):
                self.page(anchor=key)

    def test_numeric_pid_bounds_and_nonmatching_search(self):
        key = self.add(SECURITY, 4688, 1, NewProcessId="0xffffffff")
        for value in (2**32-1, "4294967295", "0XFFFFFFFF"):
            with self.subTest(pid=value):
                page = self.page(computer=HOST, pid=value)
                self.assertEqual(page["pid"], 2**32-1)
                self.assertEqual([r["id"] for r in page["records"]], [key])
        self.add(SYSMON, 1, 2, ProcessId=1)
        self.assertEqual(self.page(computer=HOST, pid="0000000001")["total"], 1)
        self.assertEqual(self.page(computer=HOST, pid="0x00000001")["total"], 1)
        for value in (0, "0", -1, True, 2**32, "0x100000000", "00000000001", "0x000000001"):
            invalid = self.add(SYSMON, 1, 3, changes={"ProcessId": value})
            with self.subTest(raw_pid=value), self.assertRaises(ValueError):
                self.page(anchor=invalid)
        empty = self.page(computer=HOST, pid=18)
        self.assertEqual((empty["total"], empty["records"]), (0, []))
        self.assertEqual(sum(empty["counts"].values()), 0)
        self.assertEqual(self.export("csv", computer=HOST, pid=18), [])

    def test_unusable_computer_allows_literal_search_but_no_pid_link(self):
        for host in ("UNKNOWN", "name..example", "@node"):
            with self.subTest(host=host):
                self.add(SECURITY, 4608, 1, host)
                key = self.add(SYSMON, 1, 2, host, ProcessId=42, ProcessGuid=GUID)
                self.add(SYSMON, 1, 3, host.lower(), ProcessId=42, ProcessGuid=SECOND)
                single = self.page(anchor=key)
                self.assertEqual([r["id"] for r in single["records"]], [key])
                self.assertIn("selected event", " ".join(single["notices"]))
                args = dict(computer=host, pid=42)
                direct = self.page(**args)
                self.assertEqual(direct["total"], 2)
                self.assertNotIn("Possible PID reuse", " ".join(direct["notices"]))
                self.assertTrue(all(not r["boot_id"] and not r["relation"] for r in direct["records"]))
                self.assertEqual(self.export("json", **args)["records"], direct["records"])
                self.assertIn("different computers", self.export("csv", **args)[0]["notices"])

    def test_invalid_filters_fail_in_views_and_exports(self):
        active = self.add(SYSMON, 1, 1, ProcessId=42)
        query = dict(computer=HOST, pid=42)
        bad = [{}, {"pid": 42}, {"computer": HOST}, {"anchor": active, **query},
               {"anchor": active, "pid": 42}, {"anchor": active, "computer": HOST},
               dict(query, extra=True), dict(query, offset=-1), dict(query, offset=True),
               dict(query, offset="1.0"), dict(query, computer=""), dict(query, computer=" ")]
        bad += [dict(anchor=a) for a in (0, -1, True, 1.0, "", "x", 99, 2**64)]
        bad += [dict(query, pid=v) for v in (0, "0x0", -1, True, None, 42.0, "٤٢", " 42", "42 ",
                                            "00000000042", "0x00000002a", "0x", "2A", "4e2", 2**32)]
        for args in bad:
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    self.page(**args)
                for fmt in ("csv", "json"):
                    with self.assertRaises(ValueError):
                        self.export(fmt, **args)

    def test_paginated_views_and_complete_exports_keep_the_same_scope(self):
        anchor = self.add(SYSMON, 3, 10000, ProcessId=15, record=MAX_RECORD,
                          ProcessGuid=GUID, CommandLine="excluded argument")
        limit = self.page(anchor=anchor)["limit"]
        self.assertTrue(1 <= limit <= 1000)
        keys = [self.add(SYSMON, 3, i, ProcessId=15, ProcessGuid=GUID) for i in range(limit + 1)]
        self.add(SYSMON, 1, 2, "Other", ProcessId=15)
        self.add(SYSMON, 1, 2, ProcessId=16)
        self.db.execute("UPDATE sources SET path='=example.evtx' WHERE id=1")
        args = dict(anchor=anchor, offset=limit)
        tail = self.page(**args)
        self.assertEqual((tail["offset"], tail["total"]), (limit, limit + 2))
        self.assertEqual([r["id"] for r in tail["records"]], [keys[-1], anchor])
        self.assertEqual(tail["counts"]["network"], limit + 2)
        self.assertEqual(tail["start_guids"], 0)
        self.assertEqual([r["id"] for r in self.page(anchor=anchor)["records"]], keys[:limit])
        report = self.export("json", **args)
        table = self.export("csv", **args)
        self.assertNotIn("excluded argument", json.dumps(report))
        self.assertEqual([r["id"] for r in report["records"]], keys + [anchor])
        self.assertEqual([int(r["id"]) for r in table], keys + [anchor])
        self.assertEqual(report["records"][-2:], tail["records"])
        for row in (report["records"][-1], table[-1]):
            self.assertEqual((row["record_id"], row["sha256"]), (str(MAX_RECORD), "1" * 64))
        self.assertEqual(report["records"][-1]["source"], "=example.evtx")
        self.assertEqual(table[-1]["source"], "'=example.evtx")

    def test_size_limits_do_not_publish_partial_histories(self):
        anchor = self.add(SYSMON, 1, 1, ProcessId=8)
        self.add(SYSMON, 5, 2, ProcessId=8)
        for limit in ("MAX_SCAN", "MAX_BYTES", "MAX_MATCHES", "MAX_RESULT_BYTES"):
            with self.subTest(limit=limit), patch.object(pids, limit, 1):
                with self.assertRaises(ValueError):
                    self.page(anchor=anchor)
                for fmt in ("csv", "json"):
                    with self.assertRaises(ValueError):
                        pids.export(self.db, {"anchor": anchor}, fmt)
