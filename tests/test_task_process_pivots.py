"""Keep task processes distinct from actions and scheduler engine metadata."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import case, indicators, notebook, observables, programs, sample_evtx
from strata.manager import readonly
from strata.relationship_keys import extract


NAME = r"\Tools\Daily.exe"
IMAGE = r"C:\Program Files\Review\Charts.exe"
FAILED = r"%SystemRoot%\Review\Preview.exe"
INSTANCE = "{2939877C-FD53-49DA-B281-4555C2C4A95D}"
WHEN = "2026-04-12T12:11:30.1234567Z"
SCHEDULER = "Microsoft-Windows-TaskScheduler"
SOURCE = "Scheduler 129"


class TaskProcessPivotTests(unittest.TestCase):
    def fixture(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        inputs = root / "inputs"
        inputs.mkdir()
        log = inputs / (SCHEDULER + "%4Operational.evtx")
        journal = sample_evtx.generate([
            (10, 129, [("TaskName", NAME), ("Path", IMAGE), ("ProcessID", "428"),
                       ("EnginePID", "333"), ("Execution_ProcessID", "222"),
                       ("TaskInstanceId", INSTANCE), ("CommandLine", "omit-this")], WHEN),
            (11, 200, [("TaskName", NAME), ("TaskInstanceId", INSTANCE),
                       ("ActionName", IMAGE), ("EnginePID", "428")], WHEN),
            (12, 203, [("TaskName", NAME), ("TaskInstanceId", INSTANCE),
                       ("ActionName", FAILED), ("ResultCode", "2")], WHEN),
            (13, 202, [("TaskName", NAME), ("TaskInstanceId", INSTANCE),
                       ("ActionName", INSTANCE), ("ResultCode", "2")], WHEN),
        ], scheduler=True)
        log.write_bytes(journal)
        (inputs / "Security.evtx").write_bytes(sample_evtx.generate([
            (10, 4688, [("NewProcessName", IMAGE), ("NewProcessId", "0x1ac"),
                        ("ProcessId", "0x1bc"), ("SubjectUserName", "Casey")], WHEN),
        ]))
        path = root / "review.sqlite"
        case.build(inputs, path)
        return path, log.name, sha256(journal).hexdigest()

    def test_event_129_is_one_cited_observation_distinct_from_4688(self):
        path, artifact, digest = self.fixture()
        with closing(readonly(path)) as db:
            group, = programs.page(db, {})["items"]
            self.assertEqual(group["sources"], {"Security": 1, SOURCE: 1})
            self.assertEqual(programs.page(db, {"q": "428"})["observations"], 1)
            self.assertEqual(programs.page(db, {"q": "333"})["observations"], 0)
            report = json.loads(b"".join(programs.export(db, {"source": SOURCE}, "json")))
            record, = report["records"]
            self.assertEqual((record["source"], record["category"], record["action"]),
                             (SOURCE, "Process creation", "Task process created"))
            self.assertEqual((record["time"], record["host"], record["pid"], record["program"]),
                             (WHEN, "demo.invalid", "428", IMAGE))
            self.assertIsNone(record["identity"])
            self.assertIn("completion", record["meaning"])
            self.assertEqual((record["artifact_path"], record["sha256"]), (artifact, digest))
            self.assertIn("event 129", record["locator"])
            self.assertNotIn("omit-this", json.dumps(report))
            self.assertNotIn("TaskInstanceId", record["details"])
            event, = notebook.records(db, [record["id"]])
            self.assertFalse(extract(event, {"process", "task_guid", "session"}))
            self.assertEqual(extract(event, "task")[0].value, NAME)
            self.assertEqual(extract(event, "path")[0].value, IMAGE)

    def test_failed_action_is_searchable_without_creating_a_program_observation(self):
        path, _, _ = self.fixture()
        wanted = observables.parse("\n".join([IMAGE, FAILED, "filename,Preview.exe", "filename,Daily.exe",
                                              "filename," + INSTANCE, "task," + NAME]))
        result, = indicators.scan([path], wanted)["cases"]
        self.assertEqual([item["count"] for item in result["results"]], [3, 1, 1, 0, 0, 4])
        self.assertEqual(result["results"][0]["by_field"], {"Path": 1, "NewProcessName": 1, "ActionName": 1})
        self.assertEqual(result["results"][1]["by_field"], {"ActionName": 1})
        with closing(readonly(path)) as db:
            self.assertEqual(programs.page(db, {"program": "Preview.exe"})["observations"], 0)

    def test_raw_index_fallback_keeps_image_and_omits_invalid_pid(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript(case.SCHEMA)
            db.execute("INSERT INTO sources(kind,path) VALUES (?,?)", (case.EVENTS, "log.evtx"))
            base = {"Category": "Task", "Provider": SCHEDULER, "Event ID": 129, "Path": IMAGE,
                    "EnginePID": 101, "Execution_ProcessID": 202, "ProcessId": 303, "UserContext": "Alex"}
            invalid = (None, 0, "0x2A", -1, True, 2**32, 1.5, "12\n", "４２")
            for pid in (*invalid, 2**32 - 1):
                db.execute("INSERT INTO events(source_id,action,time,details) VALUES (1,?,?,?)",
                           ("Task process created", WHEN, json.dumps({**base, "ProcessID": pid})))
            rows = programs.page(db, {"program": "Charts.exe"})["records"]
            self.assertEqual([row["pid"] for row in rows], [None] * len(invalid) + [str(2**32 - 1)])
            self.assertTrue(all(row["identity"] is None for row in rows))
            self.assertFalse(db.execute("PRAGMA table_info(program_index)").fetchall())

    def test_ignore_wrong_roles_and_unsafe_or_missing_image(self):
        base = {"Category": "Task", "Provider": SCHEDULER, "Event ID": 129, "TaskName": NAME,
                "ActionName": IMAGE, "Image": IMAGE, "ProcessID": 428, "NewProcessName": IMAGE}
        for details in (base, {**base, "Path": IMAGE + " -argument"}, {**base, "Path": INSTANCE},
                        {**base, "Path": IMAGE, "Category": "Process"},
                        {**base, "Path": IMAGE, "Provider": "Other"}):
            self.assertIsNone(programs._classify((1, case.EVENTS, "Task process created", NAME, WHEN, details)))
            self.assertFalse(extract(dict(kind=case.EVENTS, details=details), {"path", "filename"}))
        for code in (200, 201, 202, 203):
            details = {**base, "Event ID": code, "Path": IMAGE}
            self.assertIsNone(programs._classify((1, case.EVENTS, "Task process created", NAME, WHEN, details)))
