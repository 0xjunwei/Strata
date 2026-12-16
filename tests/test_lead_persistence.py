"""Synthetic case rows for task lifetimes, service starts and Defender records."""
import json
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone

from strata import case, evtx
from strata.lead_persistence import AUDIT, DEFENDER, SCHEDULER, detect


SCM = "service control manager"
SYSMON = "microsoft-windows-sysmon"
REPORT = r"\Studio\Evening reports"
ENGINE = r"C:\Users\Public\Render.exe"
PARENT = r"C:\Windows\System32\services.exe"


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.executemany("INSERT INTO sources(kind,path) VALUES (?,?)",
                            [(case.EVENTS, "One.evtx"), (case.EVENTS, "Two.evtx"), ("MFT", "$MFT")])

    def event(self, provider, code, seconds, computer="ART-03", source=1, **values):
        category, action = evtx.PROVIDERS[provider][code]
        stamp = None
        if seconds is not None:
            moment = datetime(2026, 1, 5, tzinfo=timezone.utc) + timedelta(seconds=seconds)
            stamp = moment.strftime("%Y-%m-%dT%H:%M:%S.%f0Z")
        details = {"Category": category, "Provider": provider, "Event ID": code,
                   "Computer": computer, **values}
        return self.db.execute("INSERT INTO events(source_id,time,action,details) VALUES(?,?,?,?)",
                               (source, stamp, action, json.dumps(details))).lastrowid

    def run_detector(self):
        self.db.execute("PRAGMA query_only=ON")
        rows = []

        def emit(rule, title, summary, limit, ids):
            self.assertTrue(title and summary and limit)
            self.assertEqual(len(ids), len(set(ids)))
            self.assertTrue(1 <= len(ids) <= 12)
            self.assertTrue(all(type(i) is int and i > 0 for i in ids))
            rows.append((rule, summary, ids))

        detect(self.db, emit, lambda: None)
        return rows

    def test_task_changes_bound_action_start_counts_even_across_logs(self):
        # The rows deliberately arrive in a different order from their timestamps.
        updated = self.event(SCHEDULER, 140, 6, TaskName=REPORT, UserName="Studio\\Elle")
        self.event(SCHEDULER, 200, 2, TaskName=REPORT)
        created = self.event(AUDIT, 4698, 3, TaskName=REPORT, SubjectUserName="Dana")
        start = self.event(SCHEDULER, 100, 4, TaskName=REPORT, InstanceId="run-a")
        action = self.event(SCHEDULER, 200, 5, computer="art-03", source=2, TaskName=REPORT.lower(),
                            TaskInstanceId="run-a")
        self.event(SCHEDULER, 200, 7, TaskName=REPORT, TaskInstanceId="run-a")
        self.event(SCHEDULER, 200, 7, computer="ART-04", TaskName=REPORT)
        self.event(SCHEDULER, 200, 7, TaskName=REPORT + " copy")
        first = self.event(SCHEDULER, 200, 8, TaskName=REPORT, TaskInstanceId="run-b")
        last = self.event(SCHEDULER, 200, 9, TaskName=REPORT, TaskInstanceId="run-c")
        deleted = self.event(AUDIT, 4699, 10, TaskName=REPORT)
        self.event(SCHEDULER, 200, 10, TaskName=REPORT)
        self.event(SCHEDULER, 200, 12, TaskName=REPORT)
        old, new = self.run_detector()
        self.assertEqual(old[0], "task-change")
        self.assertEqual(old[2], [created, start, action])
        self.assertIn("1 action start", old[1])
        self.assertNotIn("action names", old[1])
        self.assertIn("Dana", old[1])
        self.assertEqual(new[2], [updated, first, last, deleted])
        self.assertIn("2 action starts", new[1])
        self.assertIn(REPORT, new[1])
        self.assertIn("Studio\\Elle", new[1])

    def test_tied_changes_and_undated_boundaries_prevent_association(self):
        self.event(SCHEDULER, 106, 1, TaskName=REPORT)
        self.event(SCHEDULER, 140, 1, TaskName=REPORT)
        self.event(SCHEDULER, 200, 2, TaskName=REPORT)
        self.event(SCHEDULER, 106, 3, TaskName=r"\Other")
        self.event(SCHEDULER, 141, None, TaskName=r"\Other")
        self.event(SCHEDULER, 200, 4, TaskName=r"\Other")
        rows = self.run_detector()
        self.assertTrue(rows)
        for _, summary, ids in rows:
            self.assertEqual(len(ids), 1)
            self.assertIn("0 action starts", summary)

    def test_repeated_actions_counted_with_bounded_evidence(self):
        change = self.event(AUDIT, 4702, 0, TaskName=REPORT)
        starts = [self.event(SCHEDULER, 200, i + 1, TaskName=REPORT) for i in range(150)]
        self.event(SCHEDULER, 201, 155, TaskName=REPORT)
        (_, summary, ids), = self.run_detector()
        self.assertIn("150 action starts", summary)
        self.assertEqual(ids[0], change)
        self.assertIn(starts[0], ids)
        self.assertIn(starts[-1], ids)

    def test_action_names_are_from_starts_within_the_registration_only(self):
        app = r"C:\Studio tools\Noise filter.exe"
        script = r"\\studio-server\Processing\Denoise.ps1"
        self.event(SCHEDULER, 106, 1, TaskName=REPORT)
        first = self.event(SCHEDULER, 200, 2, TaskName=REPORT, ActionName=app)
        middle = self.event(SCHEDULER, 200, 3, TaskName=REPORT, ActionName=script)
        self.event(SCHEDULER, 200, 4, TaskName=REPORT, ActionName=app.upper())
        self.event(SCHEDULER, 201, 5, TaskName=REPORT, ActionName="Other.exe")
        self.event(SCHEDULER, 140, 6, TaskName=REPORT)
        self.event(SCHEDULER, 200, 7, TaskName=REPORT, ActionName=r'"D:\Batch\Editor.exe" private')
        prior, current = self.run_detector()
        self.assertIn(first, prior[2])
        self.assertIn(middle, prior[2])
        self.assertIn(app, prior[1])
        self.assertIn(script, prior[1])
        self.assertNotIn(app.upper(), prior[1])
        self.assertNotIn("Other.exe", prior[1])
        self.assertNotIn(app, current[1])
        self.assertIn(r"D:\Batch\Editor.exe", current[1])
        self.assertNotIn("private", current[1])

    def test_service_process_requires_unique_full_image_parent_host_and_time(self):
        install = self.event(SCM, 7045, 10, ServiceName="Ink", AccountName="LocalSystem",
                             **{"Service executable": ENGINE})
        for seconds, host, parent, image in [
            (9, "ART-03", PARENT, ENGINE), (11, "ART-04", PARENT, ENGINE),
            (11, "ART-03", r"D:\Other\services.exe", ENGINE),
            (12, "ART-03", PARENT, r"C:\Unrelated\Render.exe"), (41, "ART-03", PARENT, ENGINE)
        ]:
            self.event(SYSMON, 1, seconds, host, ParentImage=parent, Image=image)
        process = self.event(AUDIT, 4688, 11, ParentProcessName=PARENT, NewProcessName=ENGINE.lower())
        (rule, summary, ids), = self.run_detector()
        self.assertEqual(rule, "service-install")
        self.assertEqual(ids, [install, process])
        for text in ("Ink", "LocalSystem", ENGINE, "services.exe"):
            self.assertIn(text, summary)

    def test_ambiguous_service_processes_stay_unlinked(self):
        installs = [self.event(AUDIT, 4697, i, ServiceName=f"Ink {i}", ServiceAccount="Studio\\Agent",
                               **{"Service executable": ENGINE}) for i in (1, 2, 70)]
        for seconds in (3, 71, 72):
            self.event(SYSMON, 1, seconds, ParentImage=PARENT, Image=ENGINE)
        rows = self.run_detector()
        self.assertEqual([row[2] for row in rows], [[i] for i in installs])
        self.assertTrue(all("Studio\\Agent" in row[1] for row in rows))

    def test_scm_faults_require_one_nearby_install_on_the_same_host_and_name(self):
        install = self.event(SCM, 7045, 10, ServiceName="Ink", **{"Service executable": ENGINE})
        connection = self.event(SCM, 7009, 10, ServiceName="ink", ServiceTimeoutMs=30000)
        failure = self.event(SCM, 7000, 11, ServiceName="Ink", ServiceErrorCode="%%42")
        transaction = self.event(SCM, 7011, 12, ServiceName="Ink", ServiceTimeoutMs="25000")
        self.event(SCM, 7000, 12, ServiceName="Inker", ServiceErrorCode=32)
        self.event(SCM, 7011, 12, computer="ART-02", ServiceName="Ink", ServiceTimeoutMs=50)
        self.event(SCM, 7000, 60, ServiceName="Ink")
        (_, summary, ids), = self.run_detector()
        self.assertEqual(ids, [install, connection, failure, transaction])
        self.assertIn("connection timeout (30000 ms)", summary)
        self.assertIn("transaction timeout (25000 ms)", summary)
        self.assertIn("start failure (code %%42)", summary)
        self.assertNotIn("services.exe child", summary)

    def test_system_interpreter_without_command_arguments(self):
        install = self.event(SCM, 7045, 5, ServiceName="Ink", **{"Service executable": "%COMSPEC% private cmd.exe"})
        start = self.event(SYSMON, 1, 6, ParentImage=PARENT, Image=r"C:\Windows\System32\cmd.exe")
        (_, summary, ids), = self.run_detector()
        self.assertEqual(ids, [install, start])
        self.assertNotIn("private", summary)

    def test_defender_groups_only_compatible_ids_on_same_host(self):
        info = {"Threat Name": "Example.Signature", "Threat ID": "77", "Path": ENGINE,
                "Detection ID": "alert-123", "Severity Name": "Moderate", "Detection User": "Studio\\Dana"}
        detection = self.event(DEFENDER, 1116, 2, **info)
        duplicate = self.event(DEFENDER, 1116, 3, **info)
        action = self.event(DEFENDER, 1117, 5, **info, **{"Action Name": "Quarantine", "Error Code": "0x0"})
        other_host = self.event(DEFENDER, 1117, 6, computer="ART-12", **info)
        other_id = self.event(DEFENDER, 1117, 6, **dict(info, **{"Detection ID": "alert-124"}))
        conflict = self.event(DEFENDER, 1118, 7, **dict(info, Path=r"D:\Another.exe"))
        rows = self.run_detector()
        (_, summary, ids), = [row for row in rows if row[0] == "defender-detection"]
        self.assertEqual(ids, [detection, duplicate, action])
        for item in (ENGINE, "Example.Signature", "alert-123", "Studio\\Dana", "Quarantine", "0x0"):
            self.assertIn(item, summary)
        loose = [row[2] for row in rows if row[0] == "defender-action"]
        self.assertEqual(loose, [[other_host], [other_id], [conflict]])

    def test_missing_detection_id_never_joins_by_filename(self):
        alert = self.event(DEFENDER, 1006, 1, Path=ENGINE)
        action = self.event(DEFENDER, 1007, 2, Path=ENGINE)
        self.assertEqual([row[2] for row in self.run_detector()], [[alert], [action]])

    def test_rejects_unsupported_or_incomplete_events_and_routine_entries(self):
        self.event(SCHEDULER, 106, 1, TaskName=r"\Microsoft\Windows\Scheduled Maintenance")
        self.event(SCHEDULER, 106, 2, TaskName=REPORT, computer="")
        self.event(SCHEDULER, 106, 3, TaskName=REPORT, source=3)
        self.event(SCHEDULER, 106, 4, TaskName=REPORT, Provider="Other")
        self.event(SCHEDULER, 106, 5, TaskName=REPORT, Category="Unknown")
        self.event(SCHEDULER, 106, 6)
        self.event(SCM, 7045, 7, ServiceName="Editor", **{"Service executable": r"C:\Program Files\Editor\Editor.exe"})
        self.event(DEFENDER, 5007, 8, Path=ENGINE)
        self.event(DEFENDER, 1116, 9)
        self.assertEqual(self.run_detector(), [])

    def test_cancellation_during_a_long_group(self):
        for i in range(130):
            self.event(SCHEDULER, 200, i, TaskName=REPORT)
        calls = []

        def stop():
            calls.append(True)
            if len(calls) == 3:
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            detect(self.db, self.fail, stop)

    def test_dense_install_window_and_task_table_fail_explicitly(self):
        from unittest.mock import patch
        from strata.leads import CoverageLimit
        for index in range(2):
            self.event(SCM, 7045, index, ServiceName="svc"+str(index), **{"Service executable": ENGINE})
        with patch("strata.lead_persistence.MAX_GROUPS", 1), self.assertRaisesRegex(CoverageLimit,"service"):
            self.run_detector()
        self.db.execute("PRAGMA query_only=OFF")
        self.event(SCHEDULER, 106, 0, TaskName=REPORT)
        self.event(SCHEDULER, 106, 2, TaskName=REPORT+" extra")
        with patch("strata.lead_persistence.MAX_GROUPS", 1), self.assertRaisesRegex(CoverageLimit,"task"):
            self.run_detector()

    def test_distinct_instance_limit_does_not_pair_across_a_missing_start(self):
        from unittest.mock import patch
        from strata.leads import CoverageLimit
        self.event(SCHEDULER, 106, 0, TaskName=REPORT)
        self.event(SCHEDULER, 100, 2, TaskName=REPORT, InstanceId="a")
        self.event(SCHEDULER, 100, 3, TaskName=REPORT, InstanceId="b")
        with patch("strata.lead_persistence.MAX_INSTANCES", 1), self.assertRaisesRegex(CoverageLimit,"instance"):
            self.run_detector()
