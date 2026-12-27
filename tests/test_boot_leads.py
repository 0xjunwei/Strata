"""A repeated LUID can belong to unrelated Windows sessions across starts."""
from contextlib import closing
import json
import sqlite3
import unittest
from unittest.mock import patch

from strata import boots, case, evtx, lead_access, lead_privilege
from strata.connections import SECURITY, SYSMON
from strata.jobs import Cancelled
from strata.leads import CoverageLimit
from tests.test_lead_access import CHILD, HOST, LOGON, PROVIDER, WMI
from tests.test_lead_privilege import SID, process


KERNEL = "microsoft-windows-kernel-general"


class BootLeadTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES('Boot review',0)")
        for source, name in enumerate(("System", "Security", "Sysmon"), start=1):
            self.db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (?,?,?,?)",
                            (source, case.EVENTS, name + ".evtx", str(source) * 64))

    def add(self, second, provider, code, fields=None, host=HOST, fraction=0):
        channel, source = {SECURITY: ("Security", 2),
                           SYSMON: ("Microsoft-Windows-Sysmon/Operational", 3)}.get(provider, ("System", 1))
        record = self.db.total_changes + 1
        stamp = f"2025-03-12T01:00:{second:02d}.{fraction:07d}Z"
        event = evtx.compact(dict(provider=provider, event_id=code, channel=channel, computer=host,
                                  data=fields or {}, time=stamp, record_id=record))
        return self.db.execute("INSERT INTO events(source_id,time,locator,action,details) VALUES(?,?,?,?,?)",
                               (source, stamp, event["locator"], event["action"], json.dumps(event["meta"]))).lastrowid

    def leads(self, detector=lead_access):
        rows = []
        before = self.db.total_changes
        detector.detect(self.db, lambda rule, title, summary, limit, ids: rows.append((rule, ids)), lambda: None)
        self.assertEqual(before, self.db.total_changes)
        return rows

    def test_separate_logons_survive_reused_id_after_startup(self):
        first = self.add(0, SECURITY, 4624, LOGON)
        before = self.add(1, SYSMON, 1, WMI)
        self.add(3, SYSMON, 1, WMI)  # No corresponding logon after the recorded start.
        second = self.add(4, SECURITY, 4624, LOGON)
        after = self.add(5, SYSMON, 1, WMI)
        self.add(2, KERNEL, 12, host=HOST.upper())  # Imported out of order.
        self.assertEqual(self.leads(), [("wmi-logon", [first, before]), ("wmi-logon", [second, after])])

    def test_matching_process_guid_cannot_extend_winrm_past_startup(self):
        first = self.add(0, SECURITY, 4624, LOGON)
        provider = self.add(1, SYSMON, 1, PROVIDER)
        self.add(3, SECURITY, 4608)
        self.add(4, SYSMON, 1, CHILD)
        self.assertEqual(self.leads(), [("winrm-logon", [first, provider])])

    def test_startup_ties_and_one_tick_separation(self):
        first = self.add(1, SECURITY, 4624, LOGON, fraction=1)
        pid = self.add(1, SYSMON, 1, WMI, fraction=2)
        self.add(1, KERNEL, 12, fraction=3)
        self.add(1, SYSMON, 1, WMI, fraction=3)
        self.add(1, SYSMON, 1, WMI, fraction=4)
        self.assertEqual(self.leads(), [("wmi-logon", [first, pid])])

    def test_coincident_events_do_not_create_a_shared_unknown_segment(self):
        self.add(1, SECURITY, 4608)
        self.add(1, SECURITY, 4624, LOGON)
        self.add(1, SYSMON, 1, WMI)
        self.add(2, SYSMON, 1, WMI)
        self.assertFalse(self.leads())

    def test_independent_network_retry_observations_survive_startup_tie(self):
        retries = [self.add(i, SECURITY, 4625, LOGON) for i in range(3)]
        self.add(3, KERNEL, 12)
        success = self.add(3, SECURITY, 4624, LOGON)
        self.add(4, SYSMON, 1, WMI)
        self.assertEqual(self.leads(), [("network-retries", [success, *retries])])

    def test_other_hosts_service_state_or_retrospective_reports_do_not_split(self):
        first = self.add(0, SECURITY, 4624, LOGON)
        self.add(1, KERNEL, 12, host=HOST.partition(".")[0])
        self.add(2, SECURITY, 4608, host="elsewhere.lab.test")
        self.add(3, "eventlog", 6006)
        self.add(4, "eventlog", 6005)
        self.add(5, "eventlog", 6008)
        self.add(6, "microsoft-windows-kernel-power", 41)
        pid = self.add(7, SYSMON, 1, WMI)
        self.assertEqual(self.leads(), [("wmi-logon", [first, pid])])

    def pair(self, second):
        data = dict(TargetDomainName="EXAMPLE", TargetUserName="Robin", TargetUserSid=SID, LogonType=2)
        low = self.add(second, SECURITY, 4624, dict(data, TargetLogonId=10, TargetLinkedLogonId=11,
                                                     ElevatedToken="%%1843"))
        high = self.add(second, SECURITY, 4624, dict(data, TargetLogonId=11, TargetLinkedLogonId=10,
                                                      ElevatedToken="%%1842"))
        privilege = self.add(second + 1, SECURITY, 4672, dict(SubjectDomainName="EXAMPLE", SubjectUserName="Robin",
                                                            SubjectUserSid=SID, SubjectLogonId=11))
        parent = self.add(second + 3, SYSMON, 1, process(2, 1, 10))
        child = self.add(second + 5, SYSMON, 1, process(3, 2, 11))
        return [child, parent, low, high, privilege]

    def test_undated_startup_warns_on_identifier_links_but_keeps_independent_outcomes(self):
        self.pair(0)
        for i in range(3):
            self.add(7 + i, SECURITY, 4625, LOGON)
        self.add(10, SECURITY, 4624, LOGON)
        self.add(11, SYSMON, 1, WMI)
        marker = self.add(12, SECURITY, 4608, host=HOST.upper())
        self.db.execute("UPDATE events SET time=NULL WHERE id=?", (marker,))
        result = {}
        for detector in (lead_access, lead_privilege):
            detector.detect(self.db, lambda rule, title, summary, limit, ids: result.update({rule: limit}),
                            lambda: None)
        self.assertIn(boots.UNDATED_STARTUP, result["wmi-logon"])
        self.assertIn(boots.UNDATED_STARTUP, result["linked-elevation"])
        self.assertNotIn(boots.UNDATED_STARTUP, result["network-retries"])

    def test_elevation_requires_all_proof_in_one_segment(self):
        for second in (0, 1, 2, 3, 4, 5):
            with self.subTest(second=second):
                self.db.execute("DELETE FROM events")
                self.pair(0)
                self.add(second, KERNEL, 12)
                self.assertFalse(self.leads(lead_privilege))

    def test_elevation_preserved_without_child_after_startup(self):
        ids = self.pair(0)
        self.add(6, SECURITY, 4608)
        self.add(7, SYSMON, 1, process(4, 3, 11))
        self.assertEqual(self.leads(lead_privilege), [("linked-elevation", ids)])

    def test_reuse_does_not_hide_two_independent_elevations(self):
        first = self.pair(0)
        self.add(6, SECURITY, 4634, dict(TargetLogonId=11))
        self.add(7, KERNEL, 12)
        second = self.pair(8)
        self.assertEqual(self.leads(lead_privilege),
                         [("linked-elevation", first), ("linked-elevation", second)])

    def test_limits_and_malformed_records_prevent_partial_joins(self):
        self.add(0, SECURITY, 4624, LOGON)
        self.add(1, SYSMON, 1, WMI)
        marker = self.add(2, KERNEL, 12)
        self.add(3, SECURITY, 4608)
        with patch.object(boots, "MAX_ROWS", 1):
            for detector in (lead_access, lead_privilege):
                with self.assertRaises(CoverageLimit):
                    self.leads(detector)
        self.db.execute("UPDATE events SET details='{' WHERE id=?", (marker,))
        for detector in (lead_access, lead_privilege):
            with self.assertRaises(CoverageLimit):
                self.leads(detector)

    def test_cancellation_propagates(self):
        for detector in (lead_access, lead_privilege):
            with patch.object(boots, "boundaries", side_effect=Cancelled) as load:
                with self.assertRaises(Cancelled):
                    self.leads(detector)
                load.assert_called_once()
