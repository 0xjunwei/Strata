"""Synthetic records for linked-token and Sysmon parent/child correlations."""
from datetime import datetime, timedelta
import json
import sqlite3
import unittest
from unittest.mock import patch

from strata import case, evtx, lead_privilege as privilege
from strata.connections import SECURITY, SYSMON
from strata.leads import CoverageLimit


HOST = "library.example.test"
USER = r"EXAMPLE\Robin"
SID = "S-1-5-21-8-9-10-1004"


def process(number, parent, logon):
    def identity(n):
        return dict(Image=fr"C:\Apps\Sample{n}.exe", ProcessId=n + 500,
                    ProcessGuid=f"{{{n:08x}-abcc-4123-84a0-000000000001}}", User=USER)

    data = dict(identity(number), LogonId=logon)
    data.update({"Parent" + k: v for k, v in identity(parent).items()})
    return data


class LinkedElevationTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO sources(id,kind) VALUES (1,?), (2,'MFT')", (case.EVENTS,))
        logon = dict(TargetDomainName="example.test", TargetUserName="Robin", TargetUserSid=SID,
                     LogonType=2)
        self.records = {
            10: (0, 4624, dict(logon, TargetLogonId="0xa", TargetLinkedLogonId=11, ElevatedToken="%%1843")),
            11: (0, 4624, dict(logon, TargetLogonId="0xb", TargetLinkedLogonId=10, ElevatedToken="%%1842")),
            12: (1, 4672, dict(SubjectUserSid=SID, SubjectLogonId=11, SubjectDomainName="EXAMPLE",
                               SubjectUserName="Robin")),
            37: (10, 1, process(1, 0, 10)),
            36: (29, 13, dict(process(1, 0, 10), TargetObject="private-test-marker")),
            35: (30, 1, process(2, 1, 10)),
            34: (31, 1, process(3, 2, 11)),
            33: (33, 1, process(4, 3, 11)),
        }

    def leads(self, skip=(), times=None, change=None, extra=None, source=None, undated=()):
        self.db.execute("DELETE FROM events")
        for row, (seconds, code, fields) in {**self.records, **(extra or {})}.items():
            if row in skip:
                continue
            provider = SECURITY if code >= 4000 else SYSMON
            data = {"Provider": provider.upper(), "Event ID": code, "Computer": HOST,
                    **fields, **(change or {}).get(row, {})}
            when = datetime(2025, 3, 12) + timedelta(seconds=(times or {}).get(row, seconds))
            self.db.execute("INSERT INTO events(id,time,source_id,action,details) VALUES(?,?,?,?,?)",
                            (row, None if row in undated else when.isoformat() + "Z", (source or {}).get(row, 1),
                             evtx.PROVIDERS[provider][code][1], json.dumps(data)))
        rows = []
        before = self.db.total_changes
        privilege.detect(self.db, lambda *args: rows.append(args), lambda: None)
        self.assertEqual(self.db.total_changes, before)
        return rows

    def test_linked_elevation_with_prior_write_and_verified_continuation(self):
        ((rule, _, summary, limit, ids),) = self.leads(change={34: {"Computer": HOST.upper() + "."}})
        self.assertEqual(rule, "linked-elevation")
        self.assertIn(USER, summary)
        self.assertIn("registry activity", summary)
        self.assertIn("Sample4.exe", summary)
        self.assertNotIn("private-test-marker", summary)
        self.assertIn("consent", limit)
        self.assertEqual(ids, [34, 35, 10, 11, 12, 37, 36, 33])

    def test_elevation_stands_without_optional_activity(self):
        ((_, _, summary, _, ids),) = self.leads(skip=(33, 36, 37))
        self.assertEqual(ids, [34, 35, 10, 11, 12])
        self.assertNotIn("registry", summary)

    def test_conflicting_retained_roles_cannot_support_linked_elevation(self):
        for row, field, value in (
                (10, "ElevatedToken_1", "%%1842"), (11, "elevatedtoken", "No"),
                (11, "TargetLinkedLogonId_2", 20), (12, "SubjectDomainName_1", "OTHER"),
                (12, "SubjectUserSid_1", SID), (12, "Logon fields omitted", "SubjectDomainName")):
            with self.subTest(row=row, field=field):
                self.assertFalse(self.leads(change={row: {field: value}}))

    def test_no_join_across_accounts_hosts_or_providers(self):
        for row, fields in [
            (10, {"Computer": "library.other.test"}), (11, {"TargetDomainName": "OTHER"}),
            (11, {"TargetUserSid": SID + "1"}), (12, {"SubjectUserName": "Pat"}),
            (12, {"SubjectUserSid": ""}), (34, {"ParentUser": r"EXAMPLE\Pat"}),
            (34, {"User": r"OTHER\Robin"}), (34, {"Provider": SECURITY}),
            (35, {"Computer": ""}), (35, {"Computer": "another.example.test"}),
        ]:
            with self.subTest(row=row, fields=fields):
                self.assertFalse(self.leads(change={row: fields}))
        self.assertFalse(self.leads(source={12: 2}))

    def test_requires_reciprocal_link_flags_and_privilege(self):
        for row in (10, 11, 12, 35, 34):
            with self.subTest(missing=row):
                self.assertFalse(self.leads(skip=(row,)))
        for row, fields in [
            (10, {"ElevatedToken": "%%1842"}), (11, {"ElevatedToken": "unknown"}),
            (11, {"TargetLinkedLogonId": 99}), (10, {"TargetLinkedLogonId": 0}),
            (11, {"LogonType": 3}), (12, {"SubjectLogonId": 10}), (34, {"LogonId": 99}),
            (34, {"ParentProcessGuid": "0" * 32}), (34, {"ParentProcessId": 888}),
            (34, {"ParentImage": r"C:\Apps\Other.exe"}), (35, {"ProcessGuid": ""}),
        ]:
            with self.subTest(row=row, fields=fields):
                self.assertFalse(self.leads(change={row: fields}))

    def test_same_logon_parent_moves_the_transition_to_the_next_child(self):
        change = {34: {"LogonId": 10}}
        self.assertFalse(self.leads(skip=(33,), change=change))
        self.assertEqual(self.leads(change=change)[0][-1], [33, 34, 10, 11, 12])

    def test_reused_ids_ended_sessions_and_terminated_parents(self):
        for event in [
            self.records[11], self.records[12], self.records[35], self.records[34],
            (25, 4634, {"TargetLogonId": 10}), (30, 4647, {"SubjectLogonId": 11}),
            (30, 4647, {"TargetLogonId": 11}), (30.5, 5, process(2, 1, 10))
        ]:
            with self.subTest(code=event[1]):
                self.assertFalse(self.leads(extra={77: event}))

    def test_conflicting_pid_boundaries_break_only_the_affected_links(self):
        for code in (1, 5):
            for when in (30, 30.5, 31):
                with self.subTest(code=code, when=when):
                    boundary = (when, code, {"ProcessId": hex(502)})
                    self.assertFalse(self.leads(extra={77: boundary}))
            for when, pid, excluded in ((20, 501, {36, 37}), (32, 503, {33})):
                ids = self.leads(extra={77: (when, code, {"ProcessId": pid})})[0][-1]
                self.assertEqual(set(ids), set(self.records) - excluded)
        self.assertFalse(self.leads(change={35: {"Channel": "Security"}}))
        for extra in ({"Channel": "Security"}, {"Computer": "another.example.test"}):
            boundary = (30.5, 1, dict(extra, ProcessId=502))
            self.assertTrue(self.leads(extra={77: boundary}))

    def test_independent_sysmon_clock_can_contradict_a_transition(self):
        def stamp(second):
            return {"UtcTime": f"2025-03-12 00:01:{second:02}.000"}
        change = {35: stamp(20), 34: stamp(22)}
        self.assertTrue(self.leads(change=change))
        self.assertFalse(self.leads(change={**change, 34: stamp(19)}))
        self.assertFalse(self.leads(change=change, extra={77: (40, 5, dict(stamp(21), ProcessId=502))}))
        self.assertNotIn(36, self.leads(change={**change, 36: stamp(23)})[0][-1])

    def test_undated_boundaries_can_veto_but_never_support_a_link(self):
        def stamp(second):
            return {"UtcTime": f"2025-03-12 00:01:{second:02}.000"}
        change = {35: stamp(20), 34: stamp(22)}
        for row in (10, 11, 12, 34, 35):
            self.assertFalse(self.leads(change=change, undated=(row,)))
        for code in (1, 5):
            def with_boundary(**fields):
                return self.leads(change=change, extra={77: (40, code, fields)}, undated=(77,))

            parent = self.records[35][2]
            self.assertFalse(with_boundary(ProcessGuid=parent["ProcessGuid"]))
            self.assertTrue(with_boundary(ProcessGuid=parent["ProcessGuid"], Computer="another.example.test"))
            for second in (19, 20, 21, 22, 23):
                with self.subTest(code=code, second=second):
                    result = with_boundary(ProcessId=parent["ProcessId"], **stamp(second))
                    self.assertEqual(bool(result), second not in (20, 21, 22))
            self.assertTrue(with_boundary(ProcessId=parent["ProcessId"]))
            self.assertTrue(with_boundary(ProcessId=parent["ProcessId"], Channel="Security", **stamp(21)))

    def test_linked_logon_citations_keep_roles_without_registry_or_command_data(self):
        from strata import lead_access
        ids = self.leads(change={34: {"CommandLine": "excluded-argument",
                                      "ParentCommandLine": "excluded-parent"}})[0][-1]
        citations = {}
        for row, raw in self.db.execute("SELECT id, details FROM events"):
            fields = json.loads(raw)
            if row in ids:
                citations[row] = {**lead_access.logon_citation(fields), **evtx.process_citation(fields)}
        self.assertEqual(citations[10]["TargetLinkedLogonId"], 11)
        self.assertEqual(citations[11]["ElevatedToken"], "%%1842")
        self.assertEqual(citations[12]["SubjectUserSid"], SID)
        self.assertEqual(citations[34]["ParentProcessGuid"], citations[35]["ProcessGuid"])
        self.assertEqual(citations[36]["ProcessId"], 501)
        self.assertNotIn("TargetObject", citations[36])
        self.assertNotIn("excluded-", json.dumps(citations))

    def test_repeated_malformed_identity_cannot_support_elevation(self):
        invalid = SID + "-" + str(2**32)
        self.assertFalse(self.leads(change={10: {"TargetUserSid": invalid}, 11: {"TargetUserSid": invalid},
                                            12: {"SubjectUserSid": invalid}}))
        self.assertFalse(self.leads(change={35: {"ProcessId": 2**32}, 34: {"ParentProcessId": 2**32}}))

    def test_time_and_attachment_boundaries(self):
        for times in ({11: 6}, {12: 6}, {34: 61}, {34: 29}, {35: 700000, 34: 700001}):
            with self.subTest(times=times):
                self.assertFalse(self.leads(times=times))
        for params in (dict(times={36: 24.99}), dict(times={36: 30.01}),
                       dict(change={36: {"ProcessId": 111}}), dict(change={36: {"User": r"OTHER\Robin"}})):
            with self.subTest(params=params):
                self.assertNotIn(36, self.leads(**params)[0][-1])
        self.assertNotIn(33, self.leads(extra={82: (32, 1, process(5, 3, 11))})[0][-1])

    def test_limits_and_cancellation(self):
        with patch.object(privilege, "MAX_RECORDS", 2), self.assertRaises(CoverageLimit):
            self.leads()
        with self.assertRaisesRegex(RuntimeError, "cancel"):
            privilege.detect(self.db, self.fail, self.fail_cancel)

    @staticmethod
    def fail_cancel():
        raise RuntimeError("cancel")
