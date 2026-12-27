"""Synthetic Scheduler lifecycles across host, instance and action roles."""
import csv
import io
import json
import sqlite3
import unittest
from unittest.mock import patch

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
                                  channel="Microsoft-Windows-TaskScheduler/Operational",
                                  record_id=code + 10, computer=host,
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

    def test_task_citations_keep_the_pid_and_result_in_their_own_roles(self):
        details = {"Event ID": 201, "Provider": "Microsoft-Windows-TaskScheduler", "TaskInstanceId": GUID,
                   "ResultCode": "0X00000001", "EnginePID": "12", "ProcessID": "34", "CommandLine": "private"}
        action = tasks.scheduler_citation(details)
        for key in ("TaskInstanceId", "ResultCode", "EnginePID"):
            self.assertEqual(action[key], details[key])
        self.assertNotIn("ProcessID", action)
        self.assertNotIn("CommandLine", action)
        self.assertFalse(tasks.scheduler_citation(dict(details, Channel="System")))
        self.assertFalse(tasks.scheduler_citation(dict(details, Provider="Other")))
        proc = tasks.scheduler_citation({**details, "Event ID": 129})
        self.assertEqual(proc["ProcessID"], "34")
        self.assertFalse({"EnginePID", "TaskInstanceId", "ResultCode"}.intersection(proc))
        self.assertIn("without a task instance ID", proc["Task interpretation"])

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
            self.assertEqual(row["selected_instance"], instance)
            self.assertEqual(int(row["instance_starts"]), int(instance == GUID))
            for field, count in (("queued_requests", 2 if instance == QUEUED else 0),
                                 ("running_references", int(instance == GUID))):
                self.assertEqual(int(row["instance_" + field]), count)
                self.assertEqual(results["instance_review"][field], count)
            if instance == GUID:
                self.assertFalse(results["instance_review"]["notices"])
            self.assertEqual(results["instance_review"], self.exported(**filters)["instance_review"])
            self.assertEqual(results["instance_review"]["starts"], int(instance == GUID))

    def test_same_id_in_both_queue_roles_is_one_observation_with_a_warning(self):
        self.event(324, QueuedTaskInstanceId=GUID.lower(), RunningTaskInstanceId=GUID.strip("{}"))
        tasks.build_index(self.db)
        filters = dict(task=NAME, host=HOST, instance=GUID)
        result = self.exported(**filters)
        row, = result["records"]
        review = result["instance_review"]
        self.assertEqual((review["total"], review["starts"]), (1, 0))
        self.assertEqual((review["queued_requests"], review["running_references"]), (1, 1))
        self.assertIn("same ID", row["meaning"])
        self.assertIn(row["meaning"], review["notices"])
        saved, = csv.DictReader(io.StringIO(b"".join(tasks.export(self.db, filters, "csv")).decode("utf-8-sig")))
        self.assertIn(row["meaning"], saved["instance_notices"])

    def test_actions_outside_task_bounds_are_flagged_across_pages_at_full_precision(self):
        for code in (100, 102):
            self.event(code, InstanceId=GUID)
        for code, fraction in ((200, "0000001"), (201, "0000005")):
            key = self.event(code, TaskInstanceId=GUID)
            self.db.execute("UPDATE events SET time=? WHERE id=?", ("2026-02-12T05:07:40." + fraction + "Z", key))
        self.db.execute("UPDATE events SET time='2026-02-12T05:07:40.0000002Z' WHERE id=1")
        self.db.execute("UPDATE events SET time='2026-02-12T05:07:40.0000004Z' WHERE id=2")
        tasks.build_index(self.db)
        filters = dict(task=NAME, host=HOST, instance=GUID)
        with patch.object(tasks, "PAGE_SIZE", 1):
            review = self.page(**filters, offset=2)["instance_review"]
            self.assertEqual(review, self.exported(**filters)["instance_review"])
            self.assertIn("precedes the task start", " ".join(review["notices"]))
            self.assertIn("follows the task completion", " ".join(review["notices"]))
            self.assertEqual((review["starts"], review["action_starts"]), (1, 1))

    def test_selected_counts_cover_all_pages_without_promoting_requests_to_starts(self):
        for code in (107, 100, 102):
            self.event(code, InstanceId=GUID)
        for code in (200, 201, 322):
            self.event(code, TaskInstanceId=GUID)
        self.event(100, host=HOST + ".other", InstanceId=GUID)
        self.event(100, name=OTHER, InstanceId=GUID)
        tasks.build_index(self.db)
        filters = dict(task=NAME, host=HOST, instance=GUID)
        with patch.object(tasks, "PAGE_SIZE", 1):
            page = self.page(**filters, offset=3)
            self.assertEqual(len(page["records"]), 1)
            summary = page["instance_review"]
            self.assertEqual(summary["total"], 6)
            for field in ("starts", "completions", "action_starts", "action_completions", "ignored", "schedule_requests"):
                self.assertEqual(summary[field], 1)
            self.assertIn("equal logged times", " ".join(summary["notices"]))
            self.assertEqual(self.exported(**filters)["instance_review"], summary)
            self.assertEqual(self.page(**filters, origin="Security")["instance_review"]["total"], 0)
            self.assertNotIn("instance_review", self.page(task=NAME))

    def test_instance_keeps_records_on_both_sides_of_startup_and_discloses_clock_gaps(self):
        from tests.test_connections import event

        first = self.event(100, InstanceId=GUID)
        last = self.event(102, InstanceId=GUID)
        missing = self.event(107, InstanceId=GUID)
        self.db.execute("UPDATE events SET time=NULL WHERE id=?", (missing,))
        self.db.execute("UPDATE events SET time='2026-02-12T05:07:40.0000002Z' WHERE id=?", (last,))
        raw = event("Security-Auditing", 4608, 0)
        marker = evtx.compact(dict(raw, computer=HOST.lower(), record_id=1))
        key = self.db.execute("INSERT INTO events(source_id,time,action,details) VALUES(1,?,?,?)",
                              ("2026-02-12T05:07:40.0000001Z", marker["action"], json.dumps(marker["meta"]))).lastrowid
        tasks.build_index(self.db)
        filters = dict(task=NAME, host=HOST, instance=GUID)
        page = self.page(**filters)
        self.assertEqual([r["id"] for r in page["records"]], [last, first, missing])
        notes = " ".join(page["instance_review"]["notices"])
        self.assertIn(f"startup (case row #{key})", notes)
        self.assertIn("undated record", notes)
        output = b"".join(tasks.export(self.db, filters, "csv")).decode("utf-8-sig")
        self.assertEqual([r["instance_notices"] for r in csv.DictReader(io.StringIO(output))], [notes]*3)
        self.db.execute("UPDATE events SET time=NULL WHERE id=?", (key,))
        self.assertIn("undated startup", " ".join(self.page(**filters)["instance_review"]["notices"]))

    def test_disputed_fields_do_not_supply_a_task_start_or_an_instance(self):
        self.event(100, TaskName_1=OTHER, InstanceId=GUID)
        self.event(107, InstanceId=GUID, InstanceId_1=QUEUED)
        self.event(201, TaskInstanceId=GUID, ResultCode=0, ResultCode_1=1)
        self.event(324, QueuedTaskInstanceId=QUEUED, RunningTaskInstanceId=GUID, runningtaskinstanceid=QUEUED)
        tasks.build_index(self.db)
        self.assertEqual(self.page(scope="started")["total"], 0)
        self.assertEqual(self.page()["coverage"]["omitted"], 1)
        row, = self.page(task=NAME, instance=GUID, host=HOST)["records"]
        self.assertIsNone(row["result"])
        self.assertEqual(row["details"]["Task fields omitted"], "ResultCode")
        queued, = self.exported(task=NAME, instance=QUEUED, host=HOST)["records"]
        self.assertIsNone(queued["running_instance"])
        self.assertEqual(queued["instance_role"], "Queued")

    def test_ignored_request_refers_to_the_running_instance(self):
        self.event(322, TaskInstanceId=GUID)
        tasks.build_index(self.db)
        self.assertEqual(self.page(scope="started")["total"], 0)
        row, = self.page(task=NAME, instance=GUID, host=HOST)["records"]
        self.assertEqual(row["instance_role"], "Running")
        self.assertIn("ignored", row["meaning"])
        self.assertEqual([row], self.exported()["records"])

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
