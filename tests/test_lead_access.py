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

    def test_terminated_or_expired_provider_does_not_link(self):
        self.add(1, 0, 4624, LOGON)
        self.add(2, 1, 1, PROVIDER)
        self.add(3, 2, 5, {"ProcessId": 88})
        self.add(4, 3, 1, CHILD)
        self.add(5, 1000, 4624, LOGON)
        self.add(6, 1001, 1, PROVIDER)
        self.add(7, 1700, 1, CHILD)
        self.assertEqual([x[4] for x in self.leads()], [[1, 2], [5, 6]])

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

    def test_competing_rdp_destinations_remain_unresolved(self):
        identity = dict(Execution_ProcessID=81, Correlation_ActivityID=OTHER)
        self.add(1, 0, 1024, dict(identity, TargetServerName="one.invalid"))
        self.add(2, 2, 1102, dict(identity, TargetServerName="two.invalid"))
        self.add(3, 3, 1025, identity)
        row, = self.leads()
        self.assertEqual(row[-1], [3])
        self.assertIn("No unique target", row[2])
