"""Local startup constraints on otherwise valid two-case comparisons."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import boots, connection_report, connections
from tests.test_connections import ACTIVITY, CLIENT, LOCAL, SERVER, event, rdp, winrm, write_case


def startup(seconds):
    return dict(event("Kernel-General", 12, seconds), channel="System")


def with_ticket():
    left, right = winrm()
    left[33] = event("Security-Auditing", 4648, 0.1, ProcessId="0x3db", TargetLogonGuid=ACTIVITY,
                     TargetServerName="FILES", TargetUserName="River")
    right[44] = event("Security-Auditing", 4769, 0.2, LogonGuid=ACTIVITY, IpAddress=LOCAL,
                      TargetUserName="River@LAB.TEST", ServiceName="FILES$", Status="0x0")
    return left, right


class BootConnectionsTests(unittest.TestCase):
    def compare(self, left, right):
        with TemporaryDirectory() as temp:
            client = write_case(Path(temp) / "client.sqlite", CLIENT, left)
            server = write_case(Path(temp) / "server.sqlite", SERVER, right)
            before = client.read_bytes(), server.read_bytes()
            results = connections.compare(client, server)
            self.assertEqual(before, (client.read_bytes(), server.read_bytes()))
            return results

    def test_winrm_disallows_local_logon_or_pid_across_start(self):
        for marker in (startup(0.6), event("Security-Auditing", 4608, 1.1)):
            with self.subTest(marker=marker["provider"]):
                left, right = winrm()
                right[50] = marker
                data = self.compare(left, right)
                self.assertFalse(data["matches"])
                self.assertEqual(data["unmatched"][0]["anchor"]["id"], 32)
                self.assertEqual(data["server"]["counts"]["91"], 1)

    def test_pre_start_reuse_does_not_hide_a_separate_winrm_chain(self):
        left, right = winrm()
        right[50] = startup(0.3)
        right[51] = dict(right[41], time=event("Security-Auditing", 4624, 0)["time"])
        right[52] = dict(right[42], time=event("Sysmon", 1, 0.2)["time"])
        match, = self.compare(left, right)["matches"]
        self.assertEqual([r["id"] for r in match["server"]], [41, 42, 43])

    def test_one_tick_and_exact_ties_on_each_server_observation(self):
        for tick in range(7):
            with self.subTest(tick=tick):
                left, right = winrm()
                right[50] = startup(1)
                for row, digit in ((41, 1), (42, 3), (43, 5), (50, tick)):
                    right[row]["time"] = f"2025-03-04T12:00:01.000000{digit}Z"
                self.assertEqual(bool(self.compare(left, right)["matches"]), tick in (0, 6))

    def test_service_and_retrospective_events_do_not_split_local_identifiers(self):
        left, right = winrm()
        for code in (6005, 6006, 6008):
            right[code] = dict(startup(0.6), provider="EventLog", event_id=code)
        right[51] = dict(event("Kernel-Power", 41, 1.1), channel="System")
        self.assertEqual(len(self.compare(left, right)["matches"]), 1)

    def test_optional_ticket_links_are_checked_independently_on_each_host(self):
        for side in ("client", "server"):
            with self.subTest(side=side):
                left, right = with_ticket()
                if side == "client":
                    left[50] = startup(0.05)  # Between WinRM 6 and the same-PID 4648.
                else:
                    right[50] = startup(0.3)  # Between 4769 and the independent logon.
                match, = self.compare(left, right)["matches"]
                self.assertEqual([e["id"] for e in match["client"]], [31, 32])
                self.assertEqual([e["id"] for e in match["server"]], [41, 42, 43])

    def test_same_pid_dns_does_not_cross_client_restart(self):
        left, right = winrm()
        left[33] = event("Sysmon", 22, 0.2, ProcessId=987, QueryName=SERVER, QueryStatus="0")
        self.assertIn(33, [e["id"] for e in self.compare(left, right)["matches"][0]["client"]])
        left[50] = startup(0.1)
        match, = self.compare(left, right)["matches"]
        self.assertNotIn(33, [e["id"] for e in match["client"]])

    def test_ip_evidence_is_independent_of_boot_partitions_and_activity_links(self):
        for seconds in (-600, -1, 0, 0.6):
            with self.subTest(client_marker=seconds):
                left, right = winrm()
                left[50] = startup(seconds)
                data = self.compare(left, right)
                match, = data["matches"]
                self.assertEqual([r["id"] for r in match["client"]], [31, 32])
                self.assertIn("startup", data["limits"])
                self.assertIn("IP assignment", connection_report.render(data).decode())

    def test_rdp_client_attempt_and_tcp_pid_must_be_in_the_same_partition(self):
        for seconds in (-1, 0, 0.4):
            with self.subTest(client_marker=seconds):
                left, right = rdp()
                left[50] = startup(seconds)
                self.assertFalse(self.compare(left, right)["matches"])

    def test_rdp_session_survives_without_optional_auth_from_earlier_boot(self):
        left, right = rdp()
        right[50] = startup(-0.6)
        match, = self.compare(left, right)["matches"]
        self.assertEqual([r["id"] for r in match["server"]], [21, 22])

    def test_exact_tolerance_and_reported_delta_keep_seventh_digit(self):
        left, right = winrm()
        right[43]["time"] = "2025-03-04T12:00:03.0000001Z"
        self.assertFalse(self.compare(left, right)["matches"])
        right[43]["time"] = "2025-03-04T12:00:02.9999999Z"
        data = self.compare(left, right)
        self.assertEqual(data["matches"][0]["delta_ms"], 2999.9999)
        self.assertIn("+2999.9999 ms", connection_report.render(data).decode())

    def test_explicit_utc_offset_retains_original_time_and_precision(self):
        left, right = winrm()
        right[43]["time"] = "2025-03-04T12:00:01.2500001+00:00"
        match, = self.compare(left, right)["matches"]
        self.assertEqual(match["server_time"], right[43]["time"])
        self.assertEqual(match["delta_ms"], 1250.0001)
        right[50] = startup(1.25)
        self.assertFalse(self.compare(left, right)["matches"])

    def test_out_of_range_context_window_fails_closed(self):
        left, right = winrm()
        right[43]["time"] = "9999-12-31T23:59:59.9999999Z"
        with self.assertRaisesRegex(ValueError, "timestamp"):
            self.compare(left, right)

    def test_limit_on_markers_stops_partial_comparison(self):
        left, right = winrm()
        right[50] = startup(0.3)
        with patch.object(boots, "MAX_ROWS", 0), self.assertRaises(ValueError):
            self.compare(left, right)
