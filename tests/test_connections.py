"""Cross-host comparisons of synthetic, independently imported event timelines."""
import json
import ntpath
import sqlite3
import unittest
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, connections, evtx


CLIENT = "DESK.lab.test"
SERVER = "FILES.lab.test"
LOCAL = "192.0.2.10"
REMOTE = "192.0.2.20"
ACCOUNT = r"LAB\River"
SID = "S-1-5-21-123-456-789-1105"
CLIENT_SID = "S-1-5-21-123-456-789-1123"
ACTIVITY = "{5334AEB1-2CC4-455F-AAB8-43E534B44F1A}"
REMOTE_ACTIVITY = "{782E3EBE-3944-4D58-B357-98AAFF149361}"
RDP = "TerminalServices-ClientActiveXCore"
LSM = "TerminalServices-LocalSessionManager"
RCM = "TerminalServices-RemoteConnectionManager"


def event(provider, number, seconds, **data):
    channel = "TerminalServices-RDPClient" if provider == RDP else provider
    channel = "Security" if provider == "Security-Auditing" else f"Microsoft-Windows-{channel}/Operational"
    moment = datetime(2025, 3, 4, 12) + timedelta(seconds=seconds)
    return {"provider": "Microsoft-Windows-" + provider, "event_id": number, "channel": channel,
            "time": moment.isoformat(timespec="microseconds") + "0Z", "data": data}


def outbound(host, ip, seconds):
    return event("Sysmon", 3, seconds, ProcessId=734, Image=r"C:\Windows\System32\svchost.exe",
                 Protocol="tcp", Initiated=1, SourceIp=ip, SourceHostname=host,
                 DestinationIp="198.51.100.8", DestinationPort=443)


def rdp():
    client = {
        11: event(RDP, 1024, -14, Value=REMOTE, Correlation_ActivityID=ACTIVITY, Execution_ProcessID=812),
        12: event(RDP, 1025, 0, Correlation_ActivityID=ACTIVITY, Execution_ProcessID=812),
        13: event("Sysmon", 3, 0.6, SourceIp=LOCAL, SourceHostname=CLIENT, DestinationIp=REMOTE,
                  DestinationHostname="FILES", DestinationPort=3389, Protocol="tcp", Initiated=1,
                  ProcessId=812, Image=r"C:\Windows\System32\mstsc.exe", User=r"LAB\Sky"),
    }
    server = {
        21: outbound(SERVER, REMOTE, -7200),
        22: event(LSM, 25, -0.5, EventXML_Address=LOCAL, EventXML_User=ACCOUNT, EventXML_SessionID=2,
                  Correlation_ActivityID=REMOTE_ACTIVITY),
        23: event(RCM, 1149, -0.8, EventXML_Param1="River", EventXML_Param2="DESK", EventXML_Param3=LOCAL,
                  Correlation_ActivityID=REMOTE_ACTIVITY),
    }
    return client, server


def winrm():
    client = {
        31: outbound(CLIENT, LOCAL, -600),
        32: event("WinRM", 6, 0, Execution_ProcessID=987, Security_UserID=CLIENT_SID),
    }
    server = {
        41: event("Security-Auditing", 4624, 0.4, LogonType=3, TargetLogonId="0x801",
                  TargetUserName="River", TargetDomainName="LAB", TargetUserSid=SID, IpAddress=LOCAL),
        42: event("Sysmon", 1, 1, User=ACCOUNT, ProcessId=1052, LogonId="0x801",
                  Image=r"C:\Windows\System32\wsmprovhost.exe"),
        43: event("WinRM", 91, 1.25, Execution_ProcessID=1052, Security_UserID=SID),
    }
    return client, server


def write_case(path, host, rows):
    """Use EVTX projection and real indexes. EventRecordID differs from the case row ID."""
    channels = {}
    with closing(sqlite3.connect(path)) as db:
        db.executescript(case.SCHEMA)
        db.execute("INSERT INTO info VALUES(?, 0)", (host,))
        for row_id, raw in rows.items():
            channel = raw["channel"]
            if channel not in channels:
                filename = channel.replace("/", "%4") + ".evtx"
                channels[channel] = db.execute(
                    "INSERT INTO sources(kind, path) VALUES(?, ?)", (case.EVENTS, filename)).lastrowid
            observation = evtx.compact(dict(raw, computer=host, record_id=row_id + 5000))
            meta = observation["meta"]
            target = observation["path"]
            name = ntpath.basename(target)
            entity = "event:" + meta["Category"] + ":" + target.casefold()
            db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (row_id, channels[channel], entity, name, name.casefold(), target,
                        observation["action"], observation["time"], observation["locator"], json.dumps(meta)))
        case.build_paths(db)
        db.create_function("fold", 1, str.casefold, deterministic=True)
        db.executescript(case.INDEXES)
    return path


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.sequence = 0

    def cases(self, client, server):
        self.sequence += 1
        return (write_case(self.root / f"client-{self.sequence}.sqlite", CLIENT, client),
                write_case(self.root / f"server-{self.sequence}.sqlite", SERVER, server))

    def check_match(self, rows, protocol, source_id, target_id, milliseconds):
        paths = self.cases(*rows)
        before = [path.read_bytes() for path in paths]
        match, = connections.compare(*paths)["matches"]
        self.assertEqual((match["protocol"], match["account"]), (protocol, ACCOUNT))
        self.assertEqual((match["client_id"], match["server_id"]), (source_id, target_id))
        self.assertIn(source_id, [r["id"] for r in match["client"]])
        self.assertIn(target_id, [r["id"] for r in match["server"]])
        self.assertEqual(match["delta_ms"], milliseconds)
        self.assertEqual(before, [path.read_bytes() for path in paths])
        return match

    def test_rdp_groups_transport_events_and_allows_small_negative_skew(self):
        client, server = rdp()
        client[14] = event(RDP, 1102, -0.1, Value=REMOTE, Correlation_ActivityID=ACTIVITY, Execution_ProcessID=812)
        client[15] = event(RDP, 1026, -0.2, Value="263", Correlation_ActivityID=ACTIVITY, Execution_ProcessID=812)
        match = self.check_match((client, server), "RDP", 12, 22, -500)
        self.assertIn(23, [r["id"] for r in match["server"]])
        del client[11], server[23]
        server[22]["event_id"] = 21
        self.check_match((client, server), "RDP", 12, 22, -500)

    def test_winrm_client_identity_can_differ_from_remote_account(self):
        client, server = winrm()
        # A nearer logon for the same account is unrelated to the remoting process.
        server[44] = event("Security-Auditing", 4624, 1.2, LogonType=3, TargetLogonId="0x999",
                           TargetUserName="River", TargetDomainName="LAB", TargetUserSid=SID, IpAddress=LOCAL)
        match = self.check_match((client, server), "WinRM", 32, 43, 1250)
        evidence = [r["id"] for r in match["server"]]
        self.assertIn(41, evidence)
        self.assertNotIn(44, evidence)

    def test_ticket_is_supporting_context_only_with_matching_nonzero_guid(self):
        client, server = winrm()
        client[33] = event("Security-Auditing", 4648, 0.1, ProcessId="0x3db", TargetLogonGuid=ACTIVITY,
                           TargetServerName="FILES", TargetUserName="River")
        server[44] = event("Security-Auditing", 4769, 0.2, LogonGuid=ACTIVITY, IpAddress="::ffff:" + LOCAL,
                           TargetUserName="River@LAB.TEST", ServiceName="FILES$", Status="0x0")
        match = self.check_match((client, server), "WinRM", 32, 43, 1250)
        self.assertIn(33, [r["id"] for r in match["client"]])
        self.assertIn(44, [r["id"] for r in match["server"]])
        empty = "{00000000-0000-0000-0000-000000000000}"
        client[33]["data"]["TargetLogonGuid"] = server[44]["data"]["LogonGuid"] = empty
        match = self.check_match((client, server), "WinRM", 32, 43, 1250)
        self.assertNotIn(44, [r["id"] for r in match["server"]])

    def test_missing_required_observations(self):
        for fixture, required in ((rdp, (11, 12, 13, 21, 22)), (winrm, (31, 32, 41, 42, 43))):
            for row_id in required:
                with self.subTest(missing=row_id):
                    client, server = fixture()
                    del (client if row_id in client else server)[row_id]
                    self.assertEqual(connections.compare(*self.cases(client, server))["matches"], [])

    def test_conflicting_observations(self):
        for row_id, changes in (
            (11, {"Correlation_ActivityID": "{F9FC3975-7FAC-4ECD-A571-3541DAEF901B}"}),
            (11, {"Execution_ProcessID": 999}), (11, {"Value": "192.0.2.50"}),
            (13, {"ProcessId": 999}), (13, {"DestinationIp": "192.0.2.50"}),
            (13, {"DestinationPort": 443}), (13, {"Protocol": "udp"}), (13, {"Initiated": 0}),
            (21, {"SourceIp": "192.0.2.50"}), (22, {"EventXML_Address": "192.0.2.50"}),
            (41, {"IpAddress": "192.0.2.50"}), (41, {"TargetUserSid": CLIENT_SID}),
            (41, {"LogonType": 4}), (41, {"TargetLogonId": "0x999"}),
            (42, {"ProcessId": 999}), (42, {"Image": r"C:\Windows\System32\other.exe"}),
        ):
            with self.subTest(row_id=row_id, changes=changes):
                client, server = rdp() if row_id < 30 else winrm()
                (client if row_id in client else server)[row_id]["data"].update(changes)
                self.assertEqual(connections.compare(*self.cases(client, server))["matches"], [])

    def test_unrelated_provider_with_same_event_number(self):
        client, server = rdp()
        client[11] = event("Eventlog", 1102, -0.1, TargetServerName=REMOTE,
                           Correlation_ActivityID=ACTIVITY, Execution_ProcessID=812)
        self.assertEqual(connections.compare(*self.cases(client, server))["matches"], [])

    def test_ambiguous_targets_are_not_resolved_by_nearest_timestamp(self):
        for fixture, anchor in ((rdp, 22), (winrm, 43)):
            with self.subTest(anchor=anchor):
                client, server = fixture()
                server[88] = dict(server[anchor], time="2025-03-04T12:00:00.1000000Z")
                result = connections.compare(*self.cases(client, server))
                self.assertEqual(result["matches"], [])
                self.assertCountEqual(result["unmatched"][0]["candidate_ids"], [anchor, 88])

    def test_server_anchor_cannot_be_reused_by_two_client_sessions(self):
        client, server = winrm()
        client[33] = event("WinRM", 6, 0.5, Execution_ProcessID=991, Security_UserID=CLIENT_SID)
        result = connections.compare(*self.cases(client, server))
        self.assertEqual(result["matches"], [])
        self.assertEqual(len(result["unmatched"]), 2)

    def test_separate_databases_for_the_same_host_do_not_prove_remote_access(self):
        client, server = winrm()
        a = write_case(self.root / "a.sqlite", CLIENT, client)
        b = write_case(self.root / "b.sqlite", CLIENT, server)
        self.assertEqual(connections.compare(a, b)["matches"], [])

    def test_stale_addresses_and_reused_pid(self):
        for row_id, seconds in ((21, -90000), (31, -4000), (42, -15)):
            with self.subTest(stale=row_id):
                client, server = rdp() if row_id == 21 else winrm()
                (client if row_id in client else server)[row_id]["time"] = event("Sysmon", 1, seconds)["time"]
                self.assertEqual(connections.compare(*self.cases(client, server))["matches"], [])

    def test_bounds_and_same_case(self):
        client, server = self.cases(*winrm())
        self.assertEqual(connections.compare(client, server, window=1)["matches"], [])
        with self.assertRaises(ValueError):
            connections.compare(client, server, window=61)
        with self.assertRaises(ValueError):
            connections.compare(client, client)
