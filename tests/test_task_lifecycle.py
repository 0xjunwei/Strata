"""Synthetic TaskScheduler events with the field names from the provider manifest."""
import json
import unittest

from strata import evtx
from tests.test_evtx import compact
from tests.test_evtx_visibility import GUID_A, GUID_B, SECURITY, TASK, log


NAME = r"\Examples\Daily report"
ACCOUNT = r"EXAMPLE\Ada"
IMAGE = r"C:\Program Files\Reports\viewer.exe"


class TaskLifecycleTests(unittest.TestCase):
    def task(self, code, **fields):
        values = dict(TaskName=NAME, Arguments="private", CommandLine="private",
                      TaskContent="<private/>", Message="private", Credentials="private", **fields)
        event, = evtx.events(log(TASK, code, **values), self.fail)
        self.assertNotIn("private", json.dumps(event))
        item = evtx.compact(event)
        self.assertIsNotNone(item)
        self.assertEqual(item["meta"]["Category"], "Task")
        self.assertEqual(item["meta"]["TaskName"], NAME)
        self.assertEqual(item["meta"]["Event ID"], code)
        self.assertNotIn("private", json.dumps(item))
        # Direct callers must apply the same filtering as the BinXML reader.
        direct = compact(TASK, code, **values)
        self.assertNotIn("private", json.dumps(direct))
        self.assertIsNone(compact(SECURITY, code, **values))
        return item

    def test_process_created_preserves_only_the_recorded_process_and_image(self):
        item = self.task(129, Path=f'"{IMAGE}" --private', ProcessID="912", Priority="4",
                         Execution_ProcessID="408", EnginePID="612", Correlation_ActivityID=GUID_A,
                         InstanceId=GUID_A, TaskInstanceId=GUID_B, ActionName="private.exe")
        self.assertIn("process created", item["action"].lower())
        meta = item["meta"]
        self.assertEqual((meta["Path"], meta["ProcessID"], meta["Priority"]), (IMAGE, "912", "4"))
        self.assertEqual(meta["Execution_ProcessID"], "408")
        self.assertEqual(meta["Correlation_ActivityID"], GUID_A)
        self.assertFalse(set(meta) & {"EnginePID", "TaskInstanceId", "InstanceId", "ActionName"})

    def test_ambiguous_path_is_not_a_match_for_a_shorter_program(self):
        nested = r"C:\Reports\viewer.exe old\report.exe"
        for path in (nested, f'"{nested}" --private', f"{IMAGE} private.exe",
                     f'"{IMAGE}', f'"{IMAGE}"private', r"C:\Tools\report --private value.exe"):
            with self.subTest(path=path):
                self.assertIsNone(evtx._image_name(path))
                process = self.task(129, ProcessID="912", Path=path)["meta"]
                self.assertEqual(process["ProcessID"], "912")
                self.assertNotIn("Path", process)
                self.assertNotIn("ActionName", self.task(200, ActionName=path)["meta"])
        # A directory ending in an extension followed by a separator is safe.
        clean = r"C:\Reports\viewer.exe\report.exe"
        self.assertEqual(self.task(129, Path=f'"{clean}" private')["meta"]["Path"], clean)
        self.assertEqual(self.task(200, ActionName=IMAGE)["meta"]["ActionName"], IMAGE)

    def test_missing_or_invalid_process_id_never_falls_back_to_another_pid(self):
        item = self.task(129, ProcessID="private", Path="private --argument", Execution_ProcessID="408")
        self.assertNotIn("ProcessID", item["meta"])
        for value in (None, 0, "0", -1, 2**32, "0x20", "34.1", "17 extra", True):
            with self.subTest(value=value):
                meta = compact(TASK, 129, TaskName=NAME, Execution_ProcessID=408, EnginePID=612,
                               Correlation_ActivityID=GUID_A, ProcessID=value, Priority="-1",
                               Path="https://private/unknown.exe")["meta"]
                self.assertEqual(meta["Execution_ProcessID"], 408)
                self.assertFalse(set(meta) & {"ProcessID", "EnginePID", "Priority", "Path",
                                              "InstanceId", "TaskInstanceId"})
        for pid in (1, 2**32 - 1):
            meta = compact(TASK, 129, ProcessID=pid, Priority=0)["meta"]
            self.assertEqual((meta["ProcessID"], meta["Priority"]), (pid, 0))

    def test_trigger_termination_and_disable_keep_their_own_identity_fields(self):
        for code, meaning, expected in (
            (107, "schedule", {"InstanceId": GUID_A}),
            (108, "event", {"InstanceId": GUID_A}),
            (109, "registration", {"InstanceId": GUID_A}),
            (110, "user", {"InstanceId": GUID_A, "UserContext": ACCOUNT}),
            (111, "terminat", {"InstanceId": GUID_A}),
            (114, "missed", {"InstanceId": GUID_A}),
            (118, "startup", {"InstanceId": GUID_A}),
            (119, "logon", {"InstanceId": GUID_A, "UserName": ACCOUNT}),
            (142, "disabl", {"UserName": ACCOUNT}),
            (153, "reject", {}),
            (328, "idle", {"TaskInstanceId": GUID_A}),
            (329, "timeout", {"TaskInstanceId": GUID_A}),
            (332, "not logged", {"UserName": ACCOUNT}),
        ):
            with self.subTest(code=code):
                item = self.task(code, **expected, Path="private.exe", ActionName="private.exe",
                                 ProcessID="231", EnginePID="431", ResultCode="0")
                self.assertIn(meaning, item["action"].lower())
                self.assertLessEqual(expected.items(), item["meta"].items())
                self.assertFalse(set(item["meta"]) & {"ProcessID", "EnginePID", "ResultCode"})

    def test_start_failures_have_different_instance_fields(self):
        for code in (101, 103):
            with self.subTest(code=code):
                item = self.task(code, UserContext=ACCOUNT, ResultCode="2147942402",
                                 InstanceId=GUID_A, TaskInstanceId=GUID_B, ActionName="private.exe")
                self.assertIn("fail", item["action"].lower())
                meta = item["meta"]
                self.assertEqual((meta["UserContext"], meta["ResultCode"]), (ACCOUNT, "2147942402"))
                self.assertEqual(meta.get("InstanceId"), GUID_A if code == 103 else None)
                self.assertNotIn("TaskInstanceId", meta)

    def test_action_engine_pid_is_never_the_program_pid(self):
        for code in (200, 201, 202):
            with self.subTest(code=code):
                item = self.task(code, ActionName=IMAGE, TaskInstanceId=GUID_A, EnginePID="612",
                                 Execution_ProcessID="408", ProcessID="912")
                meta = item["meta"]
                self.assertEqual((meta["EnginePID"], meta["Execution_ProcessID"]), ("612", "408"))
                self.assertNotIn("ProcessID", meta)
                malformed = compact(TASK, code, EnginePID="0x264", Execution_ProcessID=408)
                self.assertNotIn("EnginePID", malformed["meta"])

    def test_action_failure_and_failed_launch_are_distinct(self):
        for code in (202, 203):
            with self.subTest(code=code):
                item = self.task(code, ActionName=f'"{IMAGE}" --private', TaskInstanceId=GUID_B,
                                 EnginePID="431", ResultCode="0x80070002", ProcessID="321")
                self.assertIn("fail", item["action"].lower())
                self.assertEqual("launch" in item["action"].lower(), code == 203)
                meta = item["meta"]
                self.assertEqual(meta["ActionName"], IMAGE)
                self.assertEqual(meta["TaskInstanceId"], GUID_B)
                self.assertEqual(meta["ResultCode"], "0x80070002")
                self.assertEqual(meta.get("EnginePID"), "431" if code == 202 else None)
                self.assertNotIn("ProcessID", meta)

    def test_ignored_and_queued_requests_keep_running_and_waiting_instances_separate(self):
        for code, meaning, expected in (
            (322, "ignor", {"TaskInstanceId": GUID_A}),
            (324, "queue", {"QueuedTaskInstanceId": GUID_B, "RunningTaskInstanceId": GUID_A}),
            (325, "queue", {"QueuedTaskInstanceId": GUID_B}),
        ):
            with self.subTest(code=code):
                item = self.task(code, TaskInstanceId=GUID_A, QueuedTaskInstanceId=GUID_B,
                                 RunningTaskInstanceId=GUID_A, Correlation_ActivityID=GUID_A)
                self.assertIn(meaning, item["action"].lower())
                ids = {k: v for k, v in item["meta"].items() if k.endswith("InstanceId")}
                self.assertEqual(ids, expected)
