"""Generate small EVTX files and BinXML elements entirely in memory."""
import io
import json
import struct
import unittest

from strata import evtx, sample_evtx


def fixture():
    when = "2026-03-12T08:09:10.1234567Z"
    return bytearray(sample_evtx.generate([
        (40, 4624, [("TargetUserName", "Casey"), ("IpAddress", "192.0.2.30"),
                    ("TargetLogonId", "0x5a"), ("IpAddress", "192.0.2.70")], when),
        (41, 4688, [("NewProcessName", r"C:\Example\tool.exe"), ("CommandLine", "dummy omitted text")], when),
    ]))


def compact(provider, code, **data):
    return evtx.compact({"provider": provider, "channel": "Example", "event_id": code, "record_id": 123,
                         "time": "2026-03-12T08:09:10.0000000Z", "computer": "demo.invalid", "data": data})


class EventLogTests(unittest.TestCase):
    def test_log_range_includes_events_outside_the_timeline(self):
        a, b = "2026-03-12T08:00:00.0000000Z", "2026-03-12T09:00:00.0000000Z"
        stream = io.BytesIO(sample_evtx.generate([(1, 4624, [("TargetUserName", "Casey")], b),
                                                  (2, 63000, [("Other", "skip")], a)]))
        coverage, rows = {}, []
        evtx.read(stream, lambda **r: rows.append(r), self.fail, coverage=coverage)
        self.assertEqual(coverage, {"decoded": 2, "first": a, "last": b})
        self.assertEqual(len(rows), 1)

    def test_winrm_records_exclude_connection_contents(self):
        self.assertTrue(evtx.supported_log("Microsoft-Windows-WinRM%4Operational.evtx"))
        for code in (6, 91):
            item = compact("Microsoft-Windows-WinRM", code, Execution_ProcessID=917,
                           Security_UserID="S-1-5-18", resourceUri="private")
            self.assertEqual(item["meta"]["Category"], "WinRM")
            self.assertEqual(item["meta"]["Execution_ProcessID"], 917)
            self.assertNotIn("private", json.dumps(item))
            self.assertIsNone(compact("Unknown", code))

    def test_demo_network_logon(self):
        event, = evtx.events(io.BytesIO(sample_evtx.generate()), self.fail)
        self.assertEqual(event["time"], "2026-03-12T08:00:15.0000000Z")
        self.assertEqual(event["data"]["IpAddress"], "192.0.2.18")
        self.assertEqual(event["data"]["LogonType"], "3")
        self.assertEqual(evtx.compact(event)["path"], "Casey")

    def test_raw_records_and_case_reader(self):
        src = io.BytesIO(fixture())
        src.seek(25)
        first, second = evtx.events(src, self.fail)
        self.assertEqual(first["time"], "2026-03-12T08:09:10.1234567Z")
        self.assertEqual(first["data"]["IpAddress"], "192.0.2.30")
        self.assertEqual(first["data"]["IpAddress_1"], "192.0.2.70")
        self.assertEqual(second["event_id"], 4688)
        self.assertEqual(second["record_id"], 41)
        self.assertEqual(second["data"]["CommandLine"], "dummy omitted text")
        output = []
        evtx.read(src, lambda **observation: output.append(observation), self.fail)
        self.assertEqual(output[0]["path"], "Casey")
        self.assertEqual(output[0]["meta"]["TargetLogonId"], "0x5a")
        self.assertEqual(output[1]["path"], r"C:\Example\tool.exe")
        self.assertNotIn("dummy omitted text", json.dumps(output))

    def test_invalid_and_incomplete_data(self):
        with self.assertRaisesRegex(ValueError, "EVTX"):
            list(evtx.events(io.BytesIO(bytes(evtx.HEADER))))
        warnings = []
        log = fixture()
        log[evtx.HEADER + 512 + 24] = 0xff  # Damaged first BinXML fragment
        log += b"truncated"
        second, = evtx.events(io.BytesIO(log), warnings.append)
        self.assertEqual(second["record_id"], 41)
        self.assertTrue(any("checksum" in w for w in warnings))
        self.assertTrue(any("Unreadable" in w for w in warnings))
        self.assertTrue(any("Truncated" in w for w in warnings))

    def test_damaged_chunk_and_slack(self):
        log = fixture()
        unused = bytes(evtx.CHUNK)
        bad = b"bad" + bytes(evtx.CHUNK - 3)
        log += unused + bad + log[evtx.HEADER:]
        log[-1000:] = bytes([1]) * 1000  # Bytes outside the declared record area
        warnings = []
        events = list(evtx.events(io.BytesIO(log), warnings.append))
        self.assertEqual([r["event_id"] for r in events], [4624, 4688, 4624, 4688])
        self.assertEqual(len(warnings), 1)

    def test_cancel_and_filetime(self):
        def stop():
            raise RuntimeError("cancel")

        with self.assertRaisesRegex(RuntimeError, "cancel"):
            next(evtx.events(io.BytesIO(fixture()), check=stop))
        ticks = struct.pack("<Q", 116444736001234567)
        self.assertEqual(evtx._filetime(io.BytesIO(ticks)), "1970-01-01T00:00:00.1234567Z")

    def test_supported_names_and_provider_matching(self):
        for filename in (r"Logs\Security.evtx", "ARCHIVE-System-2026-06-07.evtx",
                         "Microsoft-Windows-Sysmon%4Operational.evtx", "Windows PowerShell.EVTX",
                         "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx"):
            self.assertTrue(evtx.supported_log(filename), filename)
        for filename in ("Security.evtx.bak", "Unrelated.evtx", "System.txt"):
            self.assertFalse(evtx.supported_log(filename), filename)
        self.assertIsNone(compact("Other", 4624))
        self.assertIsNone(compact("Microsoft-Windows-Sysmon", 4624))

    def test_operational_activity_is_metadata_only(self):
        for provider, code, fields, kept in (
            ("Microsoft-Windows-PowerShell", 4105, [("ScriptBlockId", "id"), ("RunspaceId", "run")], "RunspaceId"),
            ("PowerShellCore", 4106, [("ScriptBlockId", "id")], "ScriptBlockId"),
            ("Microsoft-Windows-Sysmon", 19, [("Name", "Watcher")], "Name"),
            ("Microsoft-Windows-Sysmon", 21, [("Filter", '__EventFilter.Name="Watcher"')], "Filter"),
            ("Microsoft-Windows-Bits-Client", 60, [("BytesTransferred", "400")], "BytesTransferred"),
        ):
            with self.subTest(code=code):
                blocked = [(k, "excluded") for k in ("ScriptBlockText", "Destination", "CommandLine",
                                                       "Query", "Payload", "RemoteName")]
                raw = sample_evtx.generate([(1, code, fields+blocked, "2026-03-12T08:09:10.1234567Z")],
                                           provider=provider, channel=provider+"/Operational")
                rows = []
                evtx.read(io.BytesIO(raw), lambda **r: rows.append(r), self.fail, command_lines=True)
                self.assertIn(kept, rows[0]["meta"])
                self.assertNotIn("excluded", str(rows))

    def test_targeted_security_records(self):
        for event_id, category in ((4625, "Logon"), (4648, "Logon"), (4697, "Service"),
                                   (4698, "Task"), (5140, "Share"), (5145, "Share")):
            with self.subTest(event_id=event_id):
                item = compact("Microsoft-Windows-Security-Auditing", event_id, SubjectUserName="Alice",
                               TargetUserName="Bob", SubjectLogonId="0x55", TaskName=r"\Report",
                               RelativeTargetName=r"projects\a.csv", TaskContent="<private/>")
                self.assertEqual(item["meta"]["Category"], category)
                self.assertEqual(item["meta"]["SubjectUserName"], "Alice")
                self.assertEqual(item["meta"]["SubjectLogonId"], "0x55")
                self.assertNotIn("private", json.dumps(item))

    def test_rdp_client_targets_and_disconnects(self):
        provider = "Microsoft-Windows-TerminalServices-ClientActiveXCore"
        channel = "Microsoft-Windows-TerminalServices-RDPClient"
        self.assertTrue(evtx.supported_log(channel + "%4Operational.evtx"))
        for name in (provider, channel):
            attempt = compact(name, 1024, Name="Server Name", Value="rdp.example.invalid:3390",
                              Correlation_ActivityID="example")
            self.assertEqual(attempt["path"], "rdp.example.invalid:3390")
            self.assertEqual(attempt["meta"]["Correlation_ActivityID"], "example")
            self.assertIn("attempted", attempt["action"])
            connected = compact(name, 1025, Value="unrelated")
            self.assertNotIn("TargetServerName", connected["meta"])
            self.assertIn("connected", connected["action"])
            disconnect = compact(name, 1026, Name="Disconnect Reason", Value="1")
            self.assertEqual(disconnect["meta"]["DisconnectReason"], "1")
            self.assertNotIn("TargetServerName", disconnect["meta"])
            self.assertEqual(compact(name, 1102, Value="192.0.2.30")["meta"]["TargetServerName"], "192.0.2.30")
            self.assertEqual(compact(name, 1105)["meta"]["Category"], "RDP")
            self.assertNotIn("private", json.dumps(compact(name, 1024, Value="private@host.invalid")))
        self.assertEqual(compact("Microsoft-Windows-Eventlog", 1102)["meta"]["Category"], "Audit")

    def test_windows_binary_guid_byte_order(self):
        provider_guid = bytes.fromhex("bb95aa28 44d4 1947 a36f 40462168127e")
        self.assertEqual(evtx._guid(io.BytesIO(provider_guid)), "{28AA95BB-D444-4719-A36F-40462168127E}")

    def test_rdp_client_identity_payload_is_excluded_at_both_levels(self):
        provider = "Microsoft-Windows-TerminalServices-ClientActiveXCore"
        fields = {"Value": "private", "User": "private", "TargetUserName": "private",
                  "Hashes": "private", "Execution_ProcessID": 1234}
        event = evtx._normalize({"Provider_Name": provider, "EventID": 1029, "EventRecordID": 31,
                                 "TimeCreated_SystemTime": "2026-03-12T08:09:10.1234567Z", **fields})
        self.assertEqual(event["data"], {"Execution_ProcessID": 1234})
        self.assertNotIn("private", json.dumps(event))
        self.assertNotIn("private", json.dumps(compact(provider, 1029, **fields)))
        self.assertEqual(evtx.compact(event)["meta"]["Record ID"], 31)

    def test_system_and_operational_logs(self):
        service = compact("Service Control Manager", 7045, ImagePath=r'"C:\My App\svc.exe" omitted')
        self.assertEqual(service["path"], r"C:\My App\svc.exe")
        self.assertNotIn("omitted", json.dumps(service))
        sysmon = compact("Microsoft-Windows-Sysmon", 3, Image=r"C:\My App\svc.exe", ParentImage="tool.exe",
                         DestinationIp="192.0.2.8", SourceIp="192.0.2.9", ProcessGuid="abc", Hashes="SHA256=123")
        self.assertEqual(sysmon["meta"]["DestinationIp"], "192.0.2.8")
        self.assertEqual(sysmon["meta"]["Hashes"], "SHA256=123")
        script = compact("Microsoft-Windows-PowerShell", 4104, ScriptBlockId="abc", ScriptBlockText="omitted")
        self.assertEqual(script["meta"]["ScriptBlockId"], "abc")
        self.assertNotIn("omitted", json.dumps(script))
        defender = compact("Microsoft-Windows-Windows Defender", 1116, Path=r"file:_C:\test.txt;url:omitted")
        self.assertEqual(defender["path"], r"C:\test.txt")
        login = compact("Microsoft-Windows-TerminalServices-RemoteConnectionManager", 1149,
                        EventXML_Param1="Casey", EventXML_Param3="192.0.2.19")
        self.assertEqual(login["meta"]["Address"], "192.0.2.19")
        wmi = compact("Microsoft-Windows-WMI-Activity", 5858, Operation_ClientProcessId=7,
                      Operation_Operation="omitted")
        self.assertEqual(wmi["meta"]["ClientProcessId"], 7)
        self.assertNotIn("omitted", json.dumps(wmi))
