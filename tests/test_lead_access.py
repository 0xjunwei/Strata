"""Single-case lead checks with synthetic event records and ordinary sqlite3 tuples."""
from datetime import datetime, timedelta
import json
import sqlite3
import unittest
from unittest.mock import patch

from strata import case, evtx, lead_access


HOST = "archive.lab.test"
IP = "192.0.2.40"
USER = r"LAB\Robin"
GUID = "{AE90566C-4710-4E61-8649-8EE8E688B303}"
OTHER = "{6DB643E3-C385-4702-B79B-B053DD6334D5}"
LOGON = dict(TargetUserName="Robin", TargetDomainName="LAB.TEST", LogonType=3,
             TargetLogonId="0x123", IpAddress=IP)
PROC = dict(User=USER, Image=r"C:\Windows\System32\cmd.exe", LogonId=291)
WMI = dict(PROC, ParentImage=r"C:\Windows\System32\wbem\WmiPrvSE.exe")
PROVIDER = dict(PROC, Image=r"C:\Windows\System32\wsmprovhost.exe", ProcessGuid=GUID, ProcessId=88)
CHILD = dict(PROC, ParentImage=PROVIDER["Image"], ParentProcessGuid=GUID, ParentProcessId=88)


class AccessTests(unittest.TestCase):
    def setUp(self):
        db = self.db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(case.SCHEMA)
        db.execute("INSERT INTO sources(id,kind) VALUES (1,?), (2,'MFT')", (case.EVENTS,))

    def add(self, row, seconds, code, fields, host=HOST, source=1):
        provider = next(p for p, ids in lead_access.EVENTS.items() if code in ids)
        data = {"Provider": provider.upper(), "Computer": host, "Event ID": code,
                "Record ID": 5000 + row, **fields}
        time = datetime(2025, 2, 1) + timedelta(seconds=seconds)
        self.db.execute("INSERT INTO events(id,time,source_id,action,details) VALUES(?,?,?,?,?)",
                        (row, time.isoformat(timespec="microseconds") + "0Z", source,
                         evtx.PROVIDERS[provider][code][1], json.dumps(data)))

    def leads(self):
        rows = []
        lead_access.detect(self.db, lambda *args: rows.append(args), lambda: None)
        for rule, title, summary, limit, ids in rows:
            self.assertRegex(rule, r"^[a-z][a-z-]*$")
            self.assertTrue(title and summary and limit)
            self.assertLessEqual(len(ids), 12)
            self.assertEqual(len(ids), len(set(ids)))
        return rows

    def test_wmi_login_is_primary_despite_file_and_row_order(self):
        self.add(1, 0.1, 1, WMI, host=HOST.upper() + ".")
        self.add(8, 0, 4624, dict(LOGON, IpAddress="::ffff:" + IP))
        (rule, _, summary, _, ids), = self.leads()
        self.assertEqual((rule, ids), ("wmi-logon", [8, 1]))
        for text in (USER, IP, "cmd.exe", "0x123"):
            self.assertIn(text, summary)

    def test_provider_images_require_complete_unpadded_paths(self):
        self.add(1, 0, 4624, LOGON)
        for i, (fields, field) in enumerate(((WMI, "ParentImage"), (PROVIDER, "Image"), (CHILD, "ParentImage"))):
            path = fields[field]
            for j, bad in enumerate((" " + path, path + " ", path.replace("System32", "System32."))):
                self.add(10 + 3*i + j, 1, 1, dict(fields, **{field: bad}))
        self.assertEqual(self.leads(), [])
        self.add(30, 2, 1, dict(WMI, ParentImage=r"\\archive.lab.test\Share\Tools  2\WmiPrvSE.exe"))
        self.assertEqual([row[4] for row in self.leads()], [[1, 30]])

    def test_mixed_fractional_precision_and_simultaneous_records(self):
        self.add(1, 0, 1, WMI)
        self.add(2, 0, 4624, LOGON)
        self.add(3, 0.2, 1, WMI)
        self.db.execute("UPDATE events SET time='2025-02-01T00:00:00Z' WHERE id=2")
        self.assertEqual(self.leads()[0][4], [2, 1, 3])

    def test_no_correlation_across_accounts_hosts_or_sources(self):
        self.add(11, 0, 4624, LOGON)
        self.add(12, 1, 1, WMI, host="elsewhere.lab.test")
        self.add(13, 1, 1, WMI, source=2)
        self.add(14, 1, 1, dict(WMI, User=r"OTHER\Robin"))
        self.add(15, 1, 1, dict(WMI, User=r"LAB\Alex"))
        self.add(16, 1, 1, dict(WMI, LogonId="0x124"))
        self.add(17, 1, 1, dict(WMI, Provider="Unrelated"))
        self.add(18, 1, 1, dict(WMI, ParentImage="wmiprvse.exe.bak"))
        self.add(19, -1, 1, WMI)
        self.add(20, 31, 1, WMI)
        self.assertEqual(self.leads(), [])

    def test_zero_local_interactive_reused_and_ended_logons(self):
        for n, patch in enumerate([{"TargetLogonId": 0}, {"LogonType": 10},
                                   {"IpAddress": "::1"}, {"IpAddress": "LOCAL"}]):
            host = f"node{n}.lab.test"
            self.add(10+n, 0, 4624, dict(LOGON, **patch), host)
            self.add(20+n, 2, 1, dict(WMI, LogonId=patch.get("TargetLogonId", 291)), host)
        self.add(40, 0, 4624, LOGON)
        self.add(41, 1, 4624, dict(LOGON, IpAddress="192.0.2.44"))
        self.add(42, 2, 1, WMI)
        self.add(43, 600, 4624, LOGON)
        self.add(44, 601, 4634, {"TargetLogonId": 291})
        self.add(45, 602, 1, WMI)
        self.assertEqual(self.leads(), [])

    def test_winrm_children_require_live_matching_parent_and_luid(self):
        self.add(11, 0, 4624, LOGON)
        self.add(12, 1, 1, PROVIDER)
        self.add(13, 61, 1, CHILD)
        self.add(14, 62, 1, dict(CHILD, ParentProcessGuid=OTHER))
        self.add(15, 63, 1, dict(CHILD, LogonId=292))
        self.add(16, 64, 1, dict(CHILD, ParentProcessId=89))
        self.add(17, 65, 1, dict(PROC, ProcessId=88, ProcessGuid=OTHER, LogonId=999))
        self.add(18, 66, 1, CHILD)
        (rule, _, _, _, ids), = self.leads()
        self.assertEqual((rule, ids), ("winrm-logon", [11, 12, 13]))

    def test_concurrent_winrm_parents_retire_independently(self):
        self.add(1, 0, 4624, LOGON)
        self.add(2, 1, 1, PROVIDER)
        self.add(3, 2, 1, dict(PROVIDER, ProcessId=89, ProcessGuid=OTHER))
        other = dict(CHILD, ParentProcessId=89, ParentProcessGuid=OTHER)
        self.add(4, 62, 1, CHILD)
        self.add(5, 63, 1, other)
        self.add(6, 64, 1, dict(CHILD, ParentProcessGuid=OTHER))
        self.add(7, 65, 5, {"ProcessId": 89})
        self.add(8, 66, 1, other)
        self.add(9, 67, 1, CHILD)
        self.assertEqual(self.leads()[0][4], [1, 2, 3, 4, 5, 9])

    def test_tied_pid_reuse_cannot_extend_a_winrm_parent_by_row_order(self):
        for order in (0, 1):
            with self.subTest(order=order):
                self.db.execute("DELETE FROM events")
                self.add(1, 0, 4624, LOGON)
                self.add(2, 1, 1, PROVIDER)
                self.add(3 + order, 60, 1, CHILD)
                self.add(4 - order, 60, 1, dict(PROC, ProcessId=88, LogonId=292))
                self.assertEqual(self.leads()[0][4], [1, 2])
                self.db.execute("UPDATE events SET time=(SELECT time FROM events WHERE id=2) WHERE id=?",
                                (4 - order,))
                self.assertEqual(self.leads()[0][4], [1, 2])

    def test_short_window_parent_image_remains_qualified(self):
        self.add(1, 0, 4624, LOGON)
        self.add(2, 1, 1, CHILD)
        self.add(3, 31, 1, CHILD)
        (rule, _, _, limit, ids), = self.leads()
        self.assertEqual((rule, ids), ("winrm-logon", [1, 2]))
        self.assertIn("without a matching provider start", limit)

    def test_terminated_or_expired_provider_does_not_link(self):
        self.add(1, 0, 4624, LOGON)
        self.add(2, 1, 1, PROVIDER)
        self.add(3, 2, 5, {"ProcessId": 88})
        self.add(4, 3, 1, CHILD)
        self.add(5, 1000, 4624, LOGON)
        self.add(6, 1001, 1, PROVIDER)
        self.add(7, 1700, 1, CHILD)
        self.assertEqual([x[4] for x in self.leads()], [[1, 2], [5, 6]])

    def test_whitespace_cannot_supply_missing_network_or_activity_support(self):
        for bad in (1, 4):
            with self.subTest(row=bad):
                self.db.execute("DELETE FROM events")
                for row in range(1, 5):
                    fields = dict(LOGON, IpAddress=" " + IP) if row == bad else LOGON
                    self.add(row, row, 4624 if row == 4 else 4625, fields)
                self.assertEqual(self.leads(), [])
        session = dict(User=USER, Address=IP, Correlation_ActivityID=GUID)
        self.add(5, 5, 1149, dict(session, Correlation_ActivityID=GUID + " "))
        self.add(6, 6, 25, session)
        self.assertEqual([lead[4] for lead in self.leads()], [[6]])

    def test_discarded_domain_cannot_supply_rdp_authentication(self):
        session = dict(User=USER, Address=IP, Correlation_ActivityID=GUID)
        self.add(1, 0, 1149, {**session, "RDP fields omitted": "DomainName"})
        self.add(2, 1, 25, session)
        lead, = self.leads()
        self.assertEqual(lead[4], [2])
        self.assertIn("No supporting event 1149", lead[3])

    def test_rdp_grouping_and_evidence_order(self):
        session = dict(User=USER, Address=IP, SessionID=2, Correlation_ActivityID=GUID)
        self.add(10, 3, 25, dict(session, Correlation_ActivityID=OTHER))
        self.add(11, 2, 21, session)
        self.add(12, 1, 1149, dict(session, User="Robin"))
        self.add(13, 1, 1149, session, host="unrelated.lab.test")
        self.add(14, 2, 25, dict(session, Address="127.0.0.1"))
        self.add(15, 4, 25, dict(session, User=r"LAB\Other"))
        self.add(16, 5, 21, dict(session, Address="192.0.2.66"))
        leads = self.leads()
        self.assertEqual([row[4] for row in leads], [[11, 12, 10], [15], [16]])
        self.assertIn("1 session logon and 1 reconnection", leads[0][2])

    def test_conflicting_channels_cannot_add_session_or_authentication_support(self):
        session = dict(User=USER, Address=IP, Correlation_ActivityID=GUID)
        self.add(1, 0, 1149, dict(session, Channel="Security"))
        self.add(2, 1, 21, dict(session, Channel="System"))
        self.add(3, 2, 25, dict(session, Channel=lead_access.LSM + "/Operational"))
        self.add(4, 3, 6, dict(Channel="System"))
        lead, = self.leads()
        self.assertEqual(lead[4], [3])
        self.assertIn("0 session logons and 1 reconnection", lead[2])

    def test_authentication_payload_cannot_supply_a_session_number(self):
        def project(provider, code):
            return evtx.compact(dict(provider=provider, channel=provider + "/Operational", event_id=code,
                                     time=None, record_id=1, computer=HOST,
                                     data={"EventXML_SessionID": "7", "User": USER}))["meta"]

        self.assertNotIn("SessionID", project(lead_access.RCM, 1149))
        for code in (21, 25):
            self.assertEqual(project(lead_access.LSM, code)["SessionID"], "7")

    def test_rdp_citations_keep_separate_log_roles(self):
        details = {"Provider": lead_access.LSM, "Event ID": 25, "Correlation_ActivityID": GUID,
                   "User": USER, "Address": IP, "SessionID": 2, "Value": "private",
                   "RDP fields omitted": "DomainName, private"}
        fields = evtx.rdp_citation(details)
        self.assertEqual(fields["Correlation_ActivityID"], GUID)
        self.assertEqual(fields["SessionID"], 2)
        self.assertNotIn("private", json.dumps(fields))
        details.update(Provider=lead_access.RCM, **{"Event ID": 1149})
        self.assertNotIn("SessionID", evtx.rdp_citation(details))
        details.update(Provider=next(iter(evtx.RDP_CLIENT_PROVIDERS)), **{"Event ID": 1025})
        self.assertEqual(evtx.rdp_citation(details), {"Correlation_ActivityID": GUID})

    def test_authentication_with_tied_sessions_cannot_be_assigned_by_row_order(self):
        session = dict(User=USER, Address=IP, Correlation_ActivityID=GUID)
        self.add(3, 1, 1149, session)
        self.add(2, 1, 21, session)
        self.add(1, 1, 25, session)
        lead, = self.leads()
        self.assertEqual(set(lead[4]), {1, 2})
        self.assertIn("ambiguous", lead[3])
        self.assertIn("1 session logon and 1 reconnection", lead[2])

    def test_authentication_reuse_after_another_authentication(self):
        session = dict(User=USER, Address=IP, Correlation_ActivityID=GUID)
        self.add(1, 0, 1149, session)
        self.add(2, 1, 21, session)
        self.add(3, 2, 1149, session)
        self.add(4, 3, 25, session)
        self.add(5, 12, 25, session)
        self.add(6, 13, 1149, session)
        self.add(7, 14, 25, session)
        lead, = self.leads()
        self.assertEqual(lead[4], [2, 4, 5, 7, 6])
        self.assertIn("ambiguous", lead[3])

    def test_expired_duplicate_does_not_suppress_a_later_unique_authentication(self):
        session = dict(User=USER, Address=IP, Correlation_ActivityID=GUID)
        self.add(1, 0, 1149, session)
        self.add(2, 1, 1149, session)
        self.add(3, 11, 25, session)
        lead, = self.leads()
        self.assertEqual(lead[4], [3, 2])
        self.assertNotIn("ambiguous", lead[3])

    def test_undated_startup_caution_depends_on_an_actual_rdp_link(self):
        session = dict(User=USER, Address=IP, Correlation_ActivityID=GUID)
        self.add(1, 0, 1149, session)
        self.add(2, 1, 25, session)
        self.add(3, 2, 25, dict(session, Correlation_ActivityID=OTHER), host="unrelated.lab.test")
        self.add(4, 3, 1024, dict(TargetServerName=IP, Correlation_ActivityID=GUID, Execution_ProcessID=88))
        self.add(5, 4, 1025, dict(Correlation_ActivityID=GUID, Execution_ProcessID=88))
        self.add(6, 5, 1025, dict(Correlation_ActivityID=OTHER, Execution_ProcessID=88))
        with patch("strata.boots._Starts.has_undated", return_value=True):
            limits = {tuple(row[4]): row[3] for row in self.leads()}
        self.assertIn("undated startup", limits[2, 1])
        self.assertIn("undated startup", limits[5, 4])
        self.assertNotIn("undated startup", limits[3,])
        self.assertNotIn("undated startup", limits[6,])

    def test_rdp_duplicate_auth_stale_auth_and_citation_limit(self):
        session = dict(User=USER, Address=IP, Correlation_ActivityID=GUID)
        self.add(1, 0, 1149, session)
        self.add(2, 1, 1149, session)
        self.add(3, 2, 21, session)
        self.add(4, 3, 1149, session)
        for i in range(20, 36):
            self.add(i, i, 25, session)
        (lead,) = self.leads()
        self.assertEqual(lead[4], [3, *range(20, 31)])
        self.assertIn("16 reconnections", lead[2])

    def test_failed_then_successful_network_logon(self):
        self.add(1, 0, 4625, LOGON)
        self.add(2, 1, 4625, LOGON)
        self.add(3, 2, 4625, dict(LOGON, IpAddress="192.0.2.101"))
        self.add(4, 3, 4625, LOGON, host="different.lab.test")
        self.add(5, 4, 4625, dict(LOGON, **{"Record ID": 5001}))
        self.add(6, 5, 4624, LOGON)
        self.assertEqual(self.leads(), [])
        for i in range(7, 10):
            self.add(i, i, 4625, LOGON)
        self.add(10, 10, 4624, dict(LOGON, TargetLogonId=292))
        (rule, _, _, _, ids), = self.leads()
        self.assertEqual((rule, ids), ("network-retries", [10, 7, 8, 9]))

    def test_success_without_a_usable_luid_consumes_only_earlier_failures(self):
        for value in (None, 0, "invalid"):
            with self.subTest(luid=value):
                self.db.execute("DELETE FROM events")
                for n in range(3):
                    self.add(n + 1, n, 4625, LOGON)
                self.add(4, 300, 4624, dict(LOGON, TargetLogonId=value))
                self.add(5, 300, 4625, LOGON)
                self.add(6, 301, 1, WMI)
                self.add(7, 302, 4624, LOGON)
                (rule, _, _, limit, ids), = self.leads()
                self.assertEqual((rule, ids), ("network-retries", [4, 1, 2, 3]))
                self.assertIn("lacks a usable logon ID", limit)

    def test_tied_successes_share_a_bounded_retry_sample(self):
        for n in range(3):
            self.add(n + 1, n, 4625, LOGON)
        for n in range(4, 16):
            self.add(n, 300, 4624, dict(LOGON, TargetLogonId=n))
        (rule, _, _, limit, ids), = self.leads()
        self.assertEqual(rule, "network-retries")
        self.assertEqual(ids[-3:], [1, 2, 3])
        self.assertEqual(len(ids), 12)
        self.assertIn("12 success records share the same time", limit)

    def test_expired_failure_cannot_mask_a_later_reused_record_id(self):
        self.add(1, 0, 4625, LOGON)
        self.add(2, 299, 4625, LOGON)
        self.add(3, 301, 4625, dict(LOGON, **{"Record ID": 5001}))
        self.add(4, 302, 4625, LOGON)
        self.add(5, 303, 4624, LOGON)
        self.assertEqual(self.leads()[0][4], [5, 2, 3, 4])

    def test_check_interrupts_a_large_scan(self):
        for i in range(1, 400):
            self.add(i, i, 1, WMI)
        calls = 0

        def check():
            nonlocal calls
            calls += 1
            if calls == 3:
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            lead_access.detect(self.db, self.fail, check)

    def test_dense_window_reports_coverage_limit(self):
        for i in range(1, 5):
            self.add(i, i, 4624, dict(LOGON, TargetLogonId=i))
        with patch.object(lead_access, "MAX_KEYS", 3):
            with self.assertRaises(lead_access.CoverageLimit):
                self.leads()

    def test_client_connections_require_unique_scoped_target(self):
        identity = dict(Execution_ProcessID=814, Correlation_ActivityID=GUID)
        self.add(1, 0, 1024, dict(identity, TargetServerName="review.invalid"))
        self.add(2, 1, 1025, identity)
        self.add(3, 2, 6, identity)
        self.add(4, 3, 1024, dict(identity, TargetServerName="unrelated.invalid"))
        self.add(5, 4, 1025, identity, host="alternate")
        self.add(6, 5, 1025, dict(identity, Execution_ProcessID=9))
        self.add(7, 124, 1025, identity)
        results = self.leads()
        matches = [r for r in results if "review.invalid" in r[2]]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0][-1], [2, 1])
        self.assertTrue(any(r[0] == "winrm-client" and r[-1] == [3] for r in results))
        self.assertFalse(any("unrelated.invalid" in r[2] for r in results))

    def test_simultaneous_connections_leave_the_target_unassigned(self):
        identity = dict(Execution_ProcessID=81, Correlation_ActivityID=OTHER)
        self.add(1, 0, 1024, dict(identity, TargetServerName="one.invalid"))
        self.add(3, 1, 1025, identity)
        self.add(2, 1, 1025, identity)
        row, = self.leads()
        self.assertEqual(set(row[-1]), {2, 3})
        self.assertIn("No unique target", row[2])

    def test_expired_destination_conflict_and_default_port(self):
        identity = dict(Execution_ProcessID=81, Correlation_ActivityID=OTHER)
        self.add(1, 0, 1024, dict(identity, TargetServerName="one.invalid"))
        self.add(2, 1, 1102, dict(identity, TargetServerName="two.invalid"))
        self.add(3, 2, 1102, dict(identity, TargetServerName="two.invalid:3389"))
        self.add(4, 121, 1025, identity)
        row, = self.leads()
        self.assertEqual(row[-1], [4, 3])
        self.assertIn("two.invalid", row[2])

    def test_competing_rdp_destinations_remain_unresolved(self):
        identity = dict(Execution_ProcessID=81, Correlation_ActivityID=OTHER)
        self.add(1, 0, 1024, dict(identity, TargetServerName="one.invalid"))
        self.add(2, 2, 1102, dict(identity, TargetServerName="two.invalid"))
        self.add(3, 3, 1025, identity)
        row, = self.leads()
        self.assertEqual(row[-1], [3])
        self.assertIn("No unique target", row[2])
