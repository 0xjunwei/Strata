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

    def leads(self, skip=(), times=None, change=None, extra=None, source=None):
        self.db.execute("DELETE FROM events")
        for row, (seconds, code, fields) in {**self.records, **(extra or {})}.items():
            if row in skip:
                continue
            provider = SECURITY if code >= 4000 else SYSMON
            data = {"Provider": provider.upper(), "Event ID": code, "Computer": HOST,
                    **fields, **(change or {}).get(row, {})}
            when = datetime(2025, 3, 12) + timedelta(seconds=(times or {}).get(row, seconds))
            self.db.execute("INSERT INTO events(id,time,source_id,action,details) VALUES(?,?,?,?,?)",
                            (row, when.isoformat() + "Z", (source or {}).get(row, 1),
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
