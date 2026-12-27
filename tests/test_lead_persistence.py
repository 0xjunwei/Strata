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

    def test_task_lead_rejects_conflicting_registration_and_start_channels(self):
        self.event(AUDIT, 4698, 1, TaskName=REPORT, Channel="System")
        reg = self.event(SCHEDULER, 106, 2, TaskName=REPORT, Channel=SCHEDULER + "/Operational")
        self.event(SCHEDULER, 100, 3, TaskName=REPORT, Channel="Security")
        action = self.event(SCHEDULER, 200, 4, TaskName=REPORT)
        lead, = self.run_detector()
        self.assertEqual(lead[2], [reg, action])
        self.assertIn("0 task starts", lead[1])

    def test_equivalent_instance_spellings_cannot_move_an_action_to_an_update(self):
        from uuid import UUID

        guid = str(UUID(int=255))
        self.event(SCHEDULER, 100, 1, TaskName=REPORT, InstanceId="{" + guid.upper() + "}")
        changed = self.event(SCHEDULER, 140, 2, TaskName=REPORT)
        self.event(SCHEDULER, 200, 3, TaskName=REPORT, TaskInstanceId=guid)
        lead, = self.run_detector()
        self.assertEqual(lead[2], [changed])
        self.assertIn("0 action starts", lead[1])

    def test_actions_cannot_move_an_instance_across_updates_or_trim_task_names(self):
        from uuid import UUID

        guid = str(UUID(int=255))
        self.event(SCHEDULER, 200, 1, TaskName=REPORT, TaskInstanceId=guid)
        change = self.event(SCHEDULER, 140, 2, TaskName=REPORT)
        self.event(SCHEDULER, 200, 3, TaskName=REPORT, TaskInstanceId=guid)
        start = self.event(SCHEDULER, 100, 4, TaskName=REPORT, InstanceId="{" + guid.upper() + "}")
        self.event(SCHEDULER, 200, 5, TaskName=REPORT, TaskInstanceId=guid)
        self.event(SCHEDULER, 200, 6, TaskName=REPORT + " ")
        other = self.event(SCHEDULER, 200, 7, TaskName=REPORT, TaskInstanceId=str(UUID(int=256)))
        lead, = self.run_detector()
        self.assertEqual(lead[2], [change, start, other])
        self.assertIn("1 task start and 1 action start", lead[1])

    def test_prior_instance_roles_limit_actions_without_counting_requests_as_starts(self):
        from uuid import UUID

        running, queued, ignored, trigger, finished, other = [str(UUID(int=n)) for n in range(1, 7)]
        self.event(SCHEDULER, 324, 1, TaskName=REPORT, RunningTaskInstanceId=running, QueuedTaskInstanceId=queued)
        self.event(SCHEDULER, 322, None, TaskName=REPORT, TaskInstanceId=ignored)
        self.event(SCHEDULER, 107, 2, TaskName=REPORT, InstanceId=trigger)
        self.event(SCHEDULER, 201, 1, TaskName=REPORT, TaskInstanceId=finished)
        self.event(SCHEDULER, 107, 1, TaskName=REPORT, TaskInstanceId=other)  # Wrong role.
        self.event(SCHEDULER, 102, 1, TaskName=REPORT, InstanceId=other, InstanceId_1=ignored)
        change = self.event(SCHEDULER, 140, 2, TaskName=REPORT)
        self.event(SCHEDULER, 325, 3, TaskName=REPORT, QueuedTaskInstanceId=other)
        for instance in (running, queued, ignored, trigger, finished):
            self.event(SCHEDULER, 200, 4, TaskName=REPORT, TaskInstanceId=instance, ActionName=ENGINE)
        action = self.event(SCHEDULER, 200, 5, TaskName=REPORT, TaskInstanceId=other)
        lead, = self.run_detector()
        self.assertEqual(lead[2], [change, action])
        self.assertIn("0 task starts and 1 action start", lead[1])
        self.assertNotIn(ENGINE, lead[1])

    def test_placeholder_instance_does_not_suppress_later_activity(self):
        from uuid import UUID

        empty = str(UUID(int=0))
        self.event(SCHEDULER, 100, 1, TaskName=REPORT, InstanceId=empty)
        change = self.event(SCHEDULER, 140, 2, TaskName=REPORT)
        action = self.event(SCHEDULER, 200, 3, TaskName=REPORT, TaskInstanceId=empty)
        lead, = self.run_detector()
        self.assertEqual(lead[2], [change, action])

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

    def test_padded_service_identifiers_do_not_create_fault_or_account_claims(self):
        install = self.event(SCM, 7045, 10, ServiceName="Ink", AccountName="LocalSystem ",
                             **{"Service executable": ENGINE})
        self.event(SCM, 7000, 11, ServiceName=" Ink", ServiceErrorCode="32")
        (_, summary, ids), = self.run_detector()
        self.assertEqual(ids, [install])
        self.assertNotIn("LocalSystem", summary)

    def test_trimming_a_legacy_service_path_cannot_create_a_process_link(self):
        self.event(SCM, 7045, 10, ServiceName="Ink", **{"Service executable": " " + ENGINE})
        self.event(AUDIT, 4688, 11, ParentProcessName=PARENT, NewProcessName=ENGINE)
        self.assertFalse(self.run_detector())

    def test_ambiguous_service_processes_stay_unlinked(self):
        installs = [self.event(AUDIT, 4697, i, ServiceName=f"Ink {i}", ServiceAccount="Studio\\Agent",
                               **{"Service executable": ENGINE}) for i in (1, 2, 70)]
        for seconds in (3, 71, 72):
            self.event(SYSMON, 1, seconds, ParentImage=PARENT, Image=ENGINE)
        rows = self.run_detector()
        self.assertEqual([row[2] for row in rows], [[i] for i in installs])
        self.assertTrue(all("Studio\\Agent" in row[1] for row in rows))

    def test_an_unnamed_installation_can_compete_for_a_child_but_not_a_fault(self):
        install = self.event(SCM, 7045, 1, ServiceName="Ink", **{"Service executable": ENGINE})
        unknown = self.event(AUDIT, 4697, 2, **{"Service executable": ENGINE})
        self.event(SYSMON, 1, 3, ParentImage=PARENT, Image=ENGINE)
        self.event(SCM, 7000, 4, ServiceName="Ink ")
        fault = self.event(SCM, 7000, 5, ServiceName="Ink")
        named, unnamed = self.run_detector()
        self.assertEqual(named[2], [install, fault])
        self.assertEqual(unnamed[2], [unknown])
        self.assertIn("name is unavailable", unnamed[1])

    def test_undated_image_competes_across_names_and_preserves_startup_caution(self):
        self.event(AUDIT, 4697, None, ServiceName="Ink", **{"Service executable": ENGINE})
        install = self.event(SCM, 7045, 5, ServiceName="Ink 2", **{"Service executable": ENGINE})
        self.event(SYSMON, 1, 6, ParentImage=PARENT, Image=ENGINE)
        self.event("microsoft-windows-kernel-general", 12, None, Channel="System", **{"Record ID": 1})
        output = []
        detect(self.db, lambda *row: output.append(row), lambda: None)
        dated, = [row for row in output if row[4][0] == install]
        self.assertEqual(dated[4], [install])
        self.assertIn("undated startup", dated[3])
        self.assertIn("undated installation", dated[3])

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

    def test_service_faults_retain_distinct_reasons_and_bound_the_sample(self):
        install = self.event(SCM, 7045, 0, ServiceName="Ink", **{"Service executable": ENGINE})
        first = self.event(SCM, 7000, 0, ServiceName="Ink", ServiceErrorCode="%%42")
        changed = self.event(SCM, 7000, 1, ServiceName="Ink", ServiceErrorCode="0x5")
        tied = self.event(SCM, 7000, 1, ServiceName="Ink", ServiceErrorCode="%%42")
        for n in range(12):
            self.event(SCM, 7000, n + 2, ServiceName="Ink", ServiceErrorCode="%%42")
        earlier = self.event(SCM, 7009, 12, ServiceName="Ink", ServiceTimeoutMs=25000)
        later = self.event(SCM, 7009, 12, ServiceName="Ink", ServiceTimeoutMs=30000)
        last = self.event(SCM, 7000, 29, ServiceName="Ink", ServiceErrorCode="%%3")
        child = self.event(SYSMON, 1, 30, ParentImage=PARENT, Image=ENGINE)
        self.event(SCM, 7000, 31, ServiceName="Ink", ServiceErrorCode="%%1")
        output = []
        detect(self.db, lambda *row: output.append(row), lambda: None)
        (_, _, summary, limit, ids), = output
        self.assertEqual(len(ids), 12)
        self.assertTrue({install, child, first, changed, tied, earlier, later, last}.issubset(ids))
        self.assertIn("10 of 18 matching fault records", limit)
        for value in ("%%42", "0x5", "25000 ms", "30000 ms", "%%3", "same logged time"):
            self.assertIn(value, summary)
        self.assertNotIn("%%1", summary)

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

    def test_invalid_detection_clocks_cannot_be_treated_as_missing(self):
        stamp = "2026-01-05T00:00:00.0000001Z"
        expected = []
        for i, (extra, compatible) in enumerate((
            ({"Detection Time": stamp[:-1]+"00Z"}, True),
            ({"Detection Time": stamp[:-2]+"200Z"}, False),
            ({"Detection Time": "2026-02-30T00:00:00Z"}, False),
            ({"Detection Time status": "Invalid"}, False),
            ({"Defender fields omitted": "Detection Time"}, False),
            ({}, True),
        )):
            fields = {"Detection ID": f"alert-{i}"}
            start = self.event(DEFENDER, 1116, 1, **fields, **{"Detection Time": stamp})
            action = self.event(DEFENDER, 1117, 2, **fields, **extra)
            expected.extend([[start, action]] if compatible else [[start], [action]])
        self.assertCountEqual([ids for _, _, ids in self.run_detector()], expected)

    def test_resource_start_can_veto_an_otherwise_matching_alert(self):
        fields = {"Detection ID": "alert-123", "Resource process ID": 1, "Path": ENGINE}
        detection = self.event(DEFENDER, 1116, 1, **fields, **{"Resource process start (raw)": "1"})
        action = self.event(DEFENDER, 1117, 2, **fields, **{"Resource process start (raw)": "2"})
        self.assertEqual([row[2] for row in self.run_detector()], [[detection], [action]])

    def test_repeated_action_records_cannot_hide_late_errors(self):
        fields = {"Detection ID": "alert-123"}
        detection = self.event(DEFENDER, 1116, 1, **fields)
        for i in range(2, 16):
            self.event(DEFENDER, 1117, i, **fields, **{"Error Code": "0"})
        nonzero = self.event(DEFENDER, 1117, 16, **fields, **{"Error Code": "0x1"})
        failure = self.event(DEFENDER, 1119, 17, **fields)
        lead, = self.run_detector()
        self.assertEqual(len(lead[2]), 12)
        self.assertEqual(lead[2][0], detection)
        self.assertEqual(lead[2][-2:], [nonzero, failure])
        self.assertIn("error", lead[1])
        self.assertIn("0x1", lead[1])

    def test_missing_detection_id_never_joins_by_filename(self):
        alert = self.event(DEFENDER, 1006, 1, Path=ENGINE)
        action = self.event(DEFENDER, 1007, 2, Path=ENGINE)
        self.assertEqual([row[2] for row in self.run_detector()], [[alert], [action]])

    def test_unusable_computers_keep_direct_citations_without_related_records(self):
        registration = self.event(SCHEDULER, 106, 1, computer="?", TaskName=REPORT)
        self.event(SCHEDULER, 100, 2, computer="?", TaskName=REPORT)
        self.event(SCHEDULER, 200, 3, computer="?", TaskName=REPORT)
        self.event(SCHEDULER, 141, 4, computer="?", TaskName=REPORT)
        install = self.event(SCM, 7045, 5, computer="unknown", ServiceName="Ink", **{"Service executable": ENGINE})
        self.event(SYSMON, 1, 6, computer="UNKNOWN", ParentImage=PARENT, Image=ENGINE)
        self.event(SCM, 7000, 7, computer="unknown", ServiceName="Ink")
        fields = {"Computer": "pc..lan", "Detection ID": "shared"}
        detection = self.event(DEFENDER, 1116, 8, **fields)
        action = self.event(DEFENDER, 1117, 9, **fields)
        rows = []
        detect(self.db, lambda rule, title, summary, limit, ids: rows.append((summary, limit, ids)), lambda: None)
        self.assertEqual([ids for _, _, ids in rows], [[registration], [install], [detection], [action]])
        self.assertNotIn("Later records", rows[0][0])
        for _, limit, _ in rows:
            self.assertIn("computer name", limit)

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
