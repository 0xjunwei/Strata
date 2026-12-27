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

    def test_match_explanation_identifies_undated_startup_side(self):
        for build, side in ((rdp, 0), (winrm, 1)):
            rows = build()
            rows[side][88] = dict(event("Security-Auditing", 4608, 0), time=None)
            rows[1-side][89] = dict(event("Kernel-General", 13, 0), channel="System", time=None)
            match, = connections.compare(*self.cases(*rows))["matches"]
            self.assertIn("undated startup on the " + ("server" if side else "client"), match["basis"])
            self.assertEqual(match["basis"].count("undated startup"), 1)

    def test_rdp_groups_transport_events_and_allows_small_negative_skew(self):
        client, server = rdp()
        client[14] = event(RDP, 1102, -0.1, Value=REMOTE, Correlation_ActivityID=ACTIVITY, Execution_ProcessID=812)
        client[15] = event(RDP, 1026, -0.2, Value="263", Correlation_ActivityID=ACTIVITY, Execution_ProcessID=812)
        match = self.check_match((client, server), "RDP", 12, 22, -500)
        self.assertIn(23, [r["id"] for r in match["server"]])
        flow = next(r for r in match["client"] if r["id"] == 13)
        for field in ("Initiated", "Protocol", "SourceIp", "DestinationIp", "DestinationPort"):
            self.assertEqual(flow["fields"][field], client[13]["data"][field])
        del client[11], server[23]
        server[22]["event_id"] = 21
        self.check_match((client, server), "RDP", 12, 22, -500)

    def test_unusable_event_computers_cannot_support_address_or_activity_links(self):
        for n, value in enumerate(("unknown", "bad..host", "bad:host", "bad/host", "bad host")):
            for side in (0, 1):
                with self.subTest(value=value, side=side):
                    hosts = [CLIENT, SERVER]
                    hosts[side] = value
                    paths = [write_case(self.root / f"host-{n}-{side}-{i}.sqlite", hosts[i], rows)
                             for i, rows in enumerate(rdp())]
                    result = connections.compare(*paths)
                    self.assertEqual(result["matches"], [])
                    self.assertGreater(result[("client", "server")[side]]["invalid"], 0)
                    self.assertIn("computer names", result["limits"])

    def test_conflicting_remote_channels_cannot_support_pairs(self):
        for fixture, side, key in ((rdp, 0, 11), (rdp, 0, 12), (rdp, 1, 22),
                                   (winrm, 0, 32), (winrm, 1, 43)):
            with self.subTest(key=key):
                rows = fixture()
                rows[side][key]["channel"] = "System"
                report = connections.compare(*self.cases(*rows))
                self.assertFalse(report["matches"])
                self.assertGreater(report[("client", "server")[side]]["invalid"], 0)

    def test_conflicting_auth_channel_does_not_hide_a_supported_reconnection(self):
        rows = rdp()
        rows[1][23]["channel"] = "Security"
        match = self.check_match(rows, "RDP", 12, 22, -500)
        self.assertNotIn(23, [r["id"] for r in match["server"]])

    def test_rejected_qualifier_cannot_become_an_exact_rdp_account_match(self):
        for side in ("authentication", "session"):
            for invalid in ("private\n", "x" * 4097, "private://text"):
                with self.subTest(side=side, length=len(invalid)):
                    client, server = rdp()
                    auth = server[23]["data"]
                    auth.update(EventXML_Param1=ACCOUNT, EventXML_Param2="-")
                    if side == "authentication":
                        auth["EventXML_Param2"] = invalid
                    else:
                        server[22]["data"]["DomainName"] = invalid
                    match = self.check_match((client, server), "RDP", 12, 22, -500)
                    self.assertFalse(any(row["event"] == 1149 for row in match["server"]))
                    self.assertNotIn("private", json.dumps(match))
                    if side == "session":
                        self.assertEqual(match["server"][-1]["fields"]["RDP fields omitted"], "DomainName")
                        self.assertEqual(match["account_context"], "Session account unresolved")
                    else:
                        self.assertEqual(match["account_context"], "No supporting record")

    def test_rdp_summary_never_borrows_a_domain_from_authentication(self):
        client, server = rdp()
        session = server[22]["data"]
        domain, user = ACCOUNT.split("\\")
        session["EventXML_User"] = user
        match, = connections.compare(*self.cases(client, server))["matches"]
        self.assertEqual((match["account"], match["account_context"]), (user, "Incomplete account"))
        session["EventXML_DomainName"] = domain
        match = self.check_match((client, server), "RDP", 12, 22, -500)
        self.assertEqual(match["account_context"], "Domain conflict")
        self.assertEqual(match["server"][-1]["fields"]["User"], user)
        self.assertEqual(match["server"][-1]["fields"]["DomainName"], domain)
        server[23]["data"]["EventXML_Param2"] = domain
        match = self.check_match((client, server), "RDP", 12, 22, -500)
        self.assertEqual(match["account_context"], "Name and domain agree")

    def test_competing_logon_outside_client_tolerance_contests_authentication_only(self):
        client, server = rdp()
        # Match the account so that authentication would otherwise corroborate it.
        server[23]["data"]["EventXML_Param2"] = ACCOUNT.split("\\")[0]
        for elapsed, expected in ((10, False), (10.000001, True)):
            with self.subTest(elapsed=elapsed):
                server[24] = event(LSM, 21, elapsed - 0.8, **server[22]["data"])
                match, = connections.compare(*self.cases(client, server), window=1)["matches"]
                self.assertEqual(match["outcome"], "Session reconnected")
                self.assertEqual(any(r["event"] == 1149 for r in match["server"]), expected)
                self.assertEqual("ambiguous" in match["basis"], not expected)

    def test_winrm_never_repairs_a_provider_image_to_support_a_shell(self):
        client, server = winrm()
        fields = server[42]["data"]
        image = fields["Image"]
        for invalid in (" " + image, image + " ", image.replace("System32", "System32."), image + " -tail"):
            with self.subTest(image=invalid):
                fields["Image"] = invalid
                self.assertFalse(connections.compare(*self.cases(client, server))["matches"])
        fields["Image"] = r"\\archive.lab.test\Share\Tools  2\WsmProvHost.exe"
        self.check_match((client, server), "WinRM", 32, 43, 1250)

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
        for rows, key in ((client, 33), (server, 44)):
            with self.subTest(duplicate=key):
                rows[key + 1] = dict(rows[key])
                ambiguous = self.check_match((client, server), "WinRM", 32, 43, 1250)
                self.assertIn("Multiple credential and ticket pairs", ambiguous["basis"])
                for side in ("client", "server"):
                    self.assertFalse(any(r["event"] in (4648, 4769) for r in ambiguous[side]))
                del rows[key + 1]
        for row, role in ((client[33], "TargetDomainName"), (server[44], "Status")):
            with self.subTest(ambiguous=role):
                row["data"][role + "_1"] = row["data"].get(role, ACCOUNT)
                unsupported = self.check_match((client, server), "WinRM", 32, 43, 1250)
                self.assertNotIn(44, [r["id"] for r in unsupported["server"]])
                del row["data"][role + "_1"]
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

    def test_duplicate_supporting_fields_cannot_supply_an_rdp_match(self):
        for record, role in ((11, "Value"), (11, "Execution_ProcessID"), (12, "Correlation_ActivityID"),
                             (13, "SourceIp"), (13, "DestinationIp"), (13, "Initiated"),
                             (13, "Protocol"), (13, "DestinationPort"), (21, "SourceIp")):
            with self.subTest(record=record, role=role):
                client, server = rdp()
                row = (client if record in client else server)[record]
                row["data"][role + "_1"] = row["data"][role]
                meta = evtx.compact(dict(row, computer=CLIENT, record_id=record))["meta"]
                field = "TargetServerName" if role == "Value" else role
                self.assertNotIn(field, meta)
                warning = "Network fields omitted" if row["event_id"] == 3 else "RDP fields omitted"
                self.assertEqual(meta[warning], field)
                self.assertFalse(connections.compare(*self.cases(client, server))["matches"])

    def test_competing_network_guids_cannot_be_resolved_by_proximity(self):
        client, server = rdp()
        flow = client[13]
        flow["data"]["ProcessGuid"] = ACTIVITY
        client[14] = dict(flow, data=dict(flow["data"], ProcessGuid=REMOTE_ACTIVITY))
        comparison = connections.compare(*self.cases(client, server))
        self.assertFalse(comparison["matches"])
        item, = comparison["unmatched"]
        self.assertEqual(item["conflict_side"], "client")
        self.assertCountEqual([row["id"] for row in item["conflict_evidence"]], [13, 14])

    def test_sysmon_payload_clock_can_veto_but_never_retime_rdp_traffic(self):
        for code, before in ((1, True), (5, False)):
            with self.subTest(code=code):
                client, server = rdp()
                flow = client[13]
                flow["data"].update(ProcessGuid=ACTIVITY, UtcTime=flow["time"])
                boundary = event("Sysmon", code, -20 if before else 2, ProcessId=flow["data"]["ProcessId"],
                                 ProcessGuid=ACTIVITY, UtcTime=flow["time"])
                client[14] = boundary
                self.check_match((client, server), "RDP", 12, 22, -500)
                boundary["data"]["UtcTime"] = event("Sysmon", code, 1 if before else 0)["time"]
                comparison = connections.compare(*self.cases(client, server))
                self.assertFalse(comparison["matches"])
                item, = comparison["unmatched"]
                self.assertIn("Sysmon UtcTime", item["reason"])
                self.assertEqual(item["conflict_side"], "client")
                process, traffic = item["conflict_evidence"]
                self.assertEqual(process["event_time_raw"], boundary["data"]["UtcTime"])
                self.assertEqual(traffic["time"], flow["time"])

    def test_undated_boundaries_need_a_matching_owner_and_comparable_sysmon_clocks(self):
        from strata import connection_report
        for code, second in ((1, 1), (5, 0)):
            with self.subTest(code=code):
                client, server = rdp()
                flow = client[13]
                pid = flow["data"]["ProcessId"]
                flow["data"].update(ProcessGuid=ACTIVITY, UtcTime=flow["time"])
                boundary = event("Sysmon", code, second, ProcessId=pid, ProcessGuid=ACTIVITY)
                recorded = boundary["time"]
                boundary["time"] = None
                for fields in ({"UtcTime": recorded, "ProcessGuid": REMOTE_ACTIVITY},
                               {"UtcTime": recorded, "ProcessId": pid + 1}, {}, {"UtcTime": flow["time"]}):
                    client[14] = dict(boundary, data={**boundary["data"], **fields})
                    self.check_match((client, server), "RDP", 12, 22, -500)
                client[15] = dict(boundary, data=dict(boundary["data"], UtcTime=recorded))
                result = connections.compare(*self.cases(client, server))
                self.assertFalse(result["matches"])
                item, = result["unmatched"]
                process, traffic = item["conflict_evidence"]
                self.assertIsNone(process["time"])
                self.assertEqual(process["event_time_raw"], recorded)
                self.assertEqual(traffic["time"], flow["time"])
                self.assertIn(b"Logged UTC unavailable", connection_report.render(result))
                del flow["data"]["UtcTime"]
                self.check_match((client, server), "RDP", 12, 22, -500)

    def test_unresolved_latest_attempt_blocks_an_older_destination(self):
        for conflict in (False, True):
            with self.subTest(conflict=conflict):
                client, server = rdp()
                newer = dict(client[11]["data"])
                if conflict:
                    newer["ServerAddress"] = newer["Value"]
                else:
                    del newer["Value"]
                client[14] = event(RDP, 1102, -1, **newer)
                self.assertFalse(connections.compare(*self.cases(client, server))["matches"])

    def test_conflicting_channel_cannot_support_an_address_or_process_link(self):
        for fixture, record in ((rdp, 13), (rdp, 21), (winrm, 31), (winrm, 42)):
            with self.subTest(record=record):
                client, server = fixture()
                (client if record in client else server)[record]["channel"] = "System"
                result = connections.compare(*self.cases(client, server))
                self.assertFalse(result["matches"])

    def test_unrelated_provider_with_same_event_number(self):
        client, server = rdp()
        client[11] = event("Eventlog", 1102, -0.1, TargetServerName=REMOTE,
                           Correlation_ActivityID=ACTIVITY, Execution_ProcessID=812)
        self.assertEqual(connections.compare(*self.cases(client, server))["matches"], [])

    def test_connection_consumes_target_even_outside_server_window(self):
        client, server = rdp()
        client[14] = event(RDP, 1025, -7, **client[12]["data"])
        result = connections.compare(*self.cases(client, server))
        self.assertFalse(result["matches"])
        later = next(item for item in result["unmatched"] if item["anchor"]["id"] == 12)
        self.assertIn("No unique client target", later["reason"])
        self.assertEqual(later["anchor"]["fields"], client[12]["data"])
        client[15] = event(RDP, 1102, -3, **client[11]["data"])
        self.check_match((client, server), "RDP", 12, 22, -500)

    def test_competing_client_targets_before_connection_must_agree(self):
        client, server = rdp()
        earlier = dict(client[11]["data"], Value=LOCAL)
        client[14] = event(RDP, 1024, -20, **earlier)
        self.assertFalse(connections.compare(*self.cases(client, server))["matches"])
        client[14]["data"]["Value"] = REMOTE + ":3389"
        self.check_match((client, server), "RDP", 12, 22, -500)

    def test_ambiguous_targets_are_not_resolved_by_nearest_timestamp(self):
        for fixture, anchor in ((rdp, 22), (winrm, 43)):
            with self.subTest(anchor=anchor):
                client, server = fixture()
                server[88] = dict(server[anchor], time="2025-03-04T12:00:00.1000000Z")
                result = connections.compare(*self.cases(client, server))
                self.assertEqual(result["matches"], [])
                item, = result["unmatched"]
                self.assertCountEqual(item["candidate_ids"], [anchor, 88])
                candidates = {c["anchor"]["id"]: c for c in item["candidates"]}
                self.assertEqual(list(candidates), item["candidate_ids"])
                for row_id, candidate in candidates.items():
                    self.assertEqual(candidate["client_count"], 1)
                    self.assertEqual(candidate["anchor"]["time"], server[row_id]["time"])
                    self.assertTrue(candidate["anchor"]["locator"])
                self.assertNotIn("conflict", candidates[anchor])
                if fixture is winrm:
                    early = candidates[88]
                    self.assertIn("after the shell", early["conflict"])
                    self.assertEqual(early["conflict_side"], "server")
                    self.assertEqual([r["id"] for r in early["conflict_evidence"]], [41, 42])

    def test_winrm_pid_lifetime_includes_both_endpoints_and_cites_conflicts(self):
        from strata import connection_report
        for code in (1, 5):
            for tick in (-1, 0, 1, 2, 3):
                with self.subTest(code=code, tick=tick):
                    client, server = winrm()
                    proc, shell = server[42], server[43]
                    proc["data"]["ProcessGuid"] = ACTIVITY
                    server[44] = event("Sysmon", code, 1, ProcessId=proc["data"]["ProcessId"],
                                       ProcessGuid=REMOTE_ACTIVITY)
                    for row, digit in ((proc, 1), (shell, 3), (server[44], 1 + tick)):
                        row["time"] = proc["time"][:-2] + str(digit) + "Z"
                    result = connections.compare(*self.cases(client, server))
                    if tick in (-1, 3):
                        self.assertEqual(len(result["matches"]), 1)
                        continue
                    self.assertFalse(result["matches"])
                    item, = result["unmatched"]
                    self.assertEqual(item["conflict_side"], "server")
                    self.assertIn("PID", item["reason"])
                    self.assertEqual([r["id"] for r in item["conflict_evidence"]], [41, 42, 43, 44])
                    candidate, = item["candidates"]
                    self.assertEqual(candidate["anchor"]["id"], 43)
                    refs = candidate["conflict_evidence"]
                    self.assertEqual([r["id"] for r in refs], [41, 42, 44])
                    self.assertTrue(all(r["locator"] for r in refs))
                    self.assertEqual(refs[1]["fields"]["ProcessGuid"], ACTIVITY)
                    self.assertEqual(refs[2]["fields"]["ProcessGuid"], REMOTE_ACTIVITY)
                    self.assertIn(REMOTE_ACTIVITY.encode(), connection_report.render(result))

    def test_server_anchor_cannot_be_reused_by_two_client_sessions(self):
        client, server = winrm()
        client[33] = event("WinRM", 6, 0.5, Execution_ProcessID=991, Security_UserID=CLIENT_SID)
        result = connections.compare(*self.cases(client, server))
        self.assertEqual(result["matches"], [])
        self.assertEqual(len(result["unmatched"]), 2)
        for item in result["unmatched"]:
            candidate, = item["candidates"]
            self.assertEqual(candidate["client_count"], 2)
            self.assertEqual(candidate["anchor"]["id"], 43)
            self.assertNotIn("conflict", candidate)

    def test_separate_databases_for_the_same_host_do_not_prove_remote_access(self):
        client, server = winrm()
        a = write_case(self.root / "a.sqlite", CLIENT, client)
        b = write_case(self.root / "b.sqlite", CLIENT, server)
        self.assertEqual(connections.compare(a, b)["matches"], [])

    def test_competing_local_address_within_each_support_window(self):
        for build, side, address, end in ((rdp, 1, REMOTE, 86400 - 0.5), (winrm, 0, LOCAL, 3600)):
            with self.subTest(build=build.__name__):
                rows = build()
                peer = "another.example"
                rows[side][98] = outbound(peer, "::ffff:" + address, end)
                paths = self.cases(*rows)
                with closing(sqlite3.connect(paths[side])) as db, db:
                    db.execute("UPDATE events SET details=json_replace(details, '$.Computer', ?) WHERE id=98",
                               (peer,))
                result = connections.compare(*paths)
                self.assertFalse(result["matches"])
                item, = result["unmatched"]
                self.assertEqual(item["conflict_side"], ("client", "server")[side])
                self.assertIn("Multiple computers", item["reason"])
                support = [r for r in item["conflict_evidence"] if r["event"] == 3]
                self.assertEqual({r["computer"] for r in support}, {peer, (CLIENT, SERVER)[side]})
                self.assertTrue(all(r["locator"] for r in support))
                candidate, = item["candidates"]
                self.assertEqual(candidate["conflict"], item["reason"])
                self.assertEqual(candidate["conflict_evidence"], support)
                self.assertEqual(candidate["anchor"]["computer"], SERVER)
                with closing(sqlite3.connect(paths[side])) as db, db:
                    db.execute("UPDATE events SET time=? WHERE id=98", (event("Sysmon", 3, end + 1)["time"],))
                self.assertEqual(len(connections.compare(*paths)["matches"]), 1)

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
