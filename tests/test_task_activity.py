"""Synthetic Scheduler lifecycles across host, instance and action roles."""
import csv
import io
import json
import sqlite3
import unittest

from strata import case, evtx, tasks


NAME = r"\Northwind\Daily"
OTHER = r"\Northwind\Weekly"
GUID = "{84CE5CBD-8DC7-46C3-BF5C-066CC0BCDC00}"
QUEUED = "{91897696-2A82-45E6-99B6-FAB7871CE417}"
IMAGE = r"C:\Report tools\Print.exe"
HOST = "PC-01"


class TaskActivityTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('Synthetic task events', 1)")
        self.db.execute("INSERT INTO sources(kind,path,sha256) VALUES (?,?,?)",
                        (case.EVENTS, "Scheduler.evtx", "a" * 64))

    def event(self, code, name=NAME, host=HOST, *, extra=None, **fields):
        event = evtx.compact(dict(provider="Microsoft-Windows-TaskScheduler", event_id=code,
                                  channel="Operational", record_id=code + 10, computer=host,
                                  time="2026-02-12T05:07:40.0000000Z",
                                  data={"TaskName": name, **fields}))
        # An older case may retain additional fields beyond the event schema.
        event["meta"].update(extra or {})
        return self.db.execute(
            "INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details) "
            "VALUES (1,'fixture','label','label',?,?,?,?,?)",
            (name, event["action"], event["time"], event["locator"], json.dumps(event["meta"]))
        ).lastrowid

    def page(self, **filters):
        return tasks.page(self.db, filters)

    def exported(self, **filters):
        return json.loads(b"".join(tasks.export(self.db, filters, "json")))

    def test_process_pid_path_and_no_instance_inference(self):
        proc = self.event(129, Path=IMAGE, ProcessID=61234, extra={
            "InstanceId": GUID, "TaskInstanceId": QUEUED, "Correlation_ActivityID": GUID,
            "EnginePID": 80001, "UserContext": "Wrong", "ActionName": "wrong.exe"})
        start = self.event(100, InstanceId=GUID)
        self.event(200, OTHER, EnginePID=61234, TaskInstanceId=QUEUED)
        tasks.build_index(self.db)
        for filters in ({"scope": "processes"}, {"q": "61234"}, {"q": "report tools/PRINT.exe"}):
            page = self.page(**filters)
            item, = page["items"]
            self.assertEqual((item["n"], item["processes"], item["starts"]), (2, 1, 1))
            self.assertEqual(page["coverage"]["processes"], 1)
            self.assertEqual({r["id"] for r in self.exported(**filters)["records"]}, {proc, start})
        self.assertEqual(self.page(q="80001")["total"], 0)
        records = self.page(task=NAME)["records"]
        record, = [r for r in records if r["id"] == proc]
        self.assertEqual((record["pid"], record["executable"]), ("61234", IMAGE))
        self.assertIsNone(record["identity"])
        self.assertIsNone(record["instance"])
        self.assertIsNone(record["instance_role"])
        row, = self.page(task=NAME, host=HOST, instance=GUID)["records"]
        self.assertEqual(row["id"], start)

    def test_invalid_process_ids_never_fall_back_to_other_pids(self):
        for invalid in (None, -5, 0, 2**32, True, "0x4", "91919x"):
            self.event(129, extra={"ProcessID": invalid, "Execution_ProcessID": 33333,
                                   "ProcessId": 22222, "EnginePID": 44444})
        tasks.build_index(self.db)
        self.assertTrue(all(r["pid"] is None for r in self.page(task=NAME)["records"]))
        for q in ("33333", "44444", "22222", "91919"):
            self.assertEqual(self.page(q=q)["total"], 0)

    def test_failures_filter_counts_records_not_results(self):
        self.event(101, ResultCode="0x80070002")
        self.event(103, InstanceId=GUID, ResultCode=3)
        self.event(202, TaskInstanceId=GUID, ActionName=IMAGE, ResultCode=5)
        self.event(203, TaskInstanceId=GUID, ActionName=IMAGE, ResultCode=-1)
        self.event(100, InstanceId=GUID)
        self.event(201, OTHER, ResultCode=5)
        self.event(153, OTHER)
        tasks.build_index(self.db)
        page = self.page(scope="failures")
        group, = page["items"]
        self.assertEqual((group["failures"], group["starts"], page["observations"]), (4, 1, 5))
        self.assertEqual(self.page(task=OTHER)["group"]["failures"], 0)
        self.assertEqual(self.page(task=OTHER)["coverage"]["failures"], 4)
        self.assertEqual(self.page(scope="failures", q="Weekly")["total"], 0)
        rows = self.exported(scope="failures", q="0x80070002")["records"]
        self.assertEqual({r["details"]["Event ID"]: r["result"] for r in rows},
                         {100: None, 101: "0x80070002", 103: "3", 202: "5", 203: "-1"})

    def test_queue_and_running_instance_are_distinct_citations_of_one_event(self):
        first = self.event(100, InstanceId=GUID)
        shared = self.event(324, QueuedTaskInstanceId=QUEUED, RunningTaskInstanceId=GUID.lower())
        later = self.event(325, QueuedTaskInstanceId=QUEUED.strip("{}"),
                           extra={"RunningTaskInstanceId": GUID})
        self.event(324, host="PC-02", QueuedTaskInstanceId=QUEUED, RunningTaskInstanceId=GUID)
        self.event(324, name=OTHER, QueuedTaskInstanceId=QUEUED, RunningTaskInstanceId=GUID)
        tasks.build_index(self.db)
        self.assertEqual(self.page(task=NAME)["observations"], 4)
        for instance, ids in ((GUID, {first, shared}), (QUEUED, {shared, later})):
            filters = dict(task=NAME, host=HOST.lower(), instance=instance.lower())
            results = self.page(**filters)
            self.assertEqual(results["total"], 2)
            self.assertEqual({r["id"] for r in results["records"]}, ids)
            self.assertEqual(self.exported(**filters)["records"], results["records"])
            csv_data = b"".join(tasks.export(self.db, filters, "csv")).decode("utf-8-sig")
            rows = list(csv.DictReader(io.StringIO(csv_data)))
            row, = [r for r in rows if int(r["id"]) == shared]
            self.assertEqual((row["instance"], row["instance_role"], row["running_instance"]),
                             (QUEUED, "Queued", GUID))
            self.assertEqual(row["sha256"], "a" * 64)
            self.assertEqual(row["locator"], "EVTX record 334 · event 324")

    def test_queue_search_and_running_only_event(self):
        queued = self.event(324, QueuedTaskInstanceId=QUEUED, RunningTaskInstanceId=GUID)
        missing = self.event(324, RunningTaskInstanceId=GUID, extra={"InstanceId": GUID})
        tasks.build_index(self.db)
        for value in (GUID, QUEUED.lower(), GUID.strip("{}")):
            self.assertEqual(self.page(q=value)["total"], 1)
        rows = self.page(task=NAME, instance=GUID, host=HOST)["records"]
        self.assertEqual({r["id"] for r in rows}, {queued, missing})
        row, = [r for r in rows if r["id"] == missing]
        self.assertEqual((row["instance"], row["instance_role"], row["running_instance"]),
                         (None, None, GUID))

    def test_trigger_identity_and_start_count_are_independent(self):
        trigger = self.event(119, InstanceId=GUID, UserName=r"NW\One", extra={"UserContext": "Wrong"})
        manual = self.event(110, InstanceId=QUEUED, UserContext="Two", extra={"UserName": "Wrong"})
        self.event(107, InstanceId=GUID)
        self.event(141, UserName="Three")
        tasks.build_index(self.db)
        rows = self.page(task=NAME)["records"]
        self.assertEqual({r["id"]: r["identity"] for r in rows if r["id"] in (trigger, manual)},
                         {trigger: r"NW\One", manual: "Two"})
        for q in (r"nw\one", "Two", "Three"):
            self.assertEqual(self.page(q=q)["total"], 1)
        self.assertEqual(self.page(q="Wrong")["total"], 0)
        self.assertEqual(self.page(scope="started")["total"], 0)

    def test_read_only_legacy_index_uses_retained_fields_without_migration(self):
        self.event(140, UserName="Casey")
        self.event(100, InstanceId=GUID)
        tasks.build_index(self.db)
        # Simulate the previous on-disk schema and its missing UserName index.
        self.db.executescript("""DROP TABLE task_running;
            DROP INDEX task_scheduler;
            UPDATE task_index SET identity=NULL, needle='' WHERE action='Task updated';
            PRAGMA query_only=ON;""")
        before = list(self.db.iterdump())
        self.assertEqual(self.page(q="Casey")["observations"], 2)
        self.assertEqual(self.page(scope="processes")["total"], 0)
        self.assertEqual(self.exported(scope="failures")["records"], [])
        row, = self.page(task=NAME, host=HOST, instance=GUID)["records"]
        self.assertEqual(row["instance_role"], "Instance")
        self.assertEqual(before, list(self.db.iterdump()))
