"""Synthetic event schemas and privacy boundaries. All fixtures stay in memory."""
import io
import json
import struct
import unittest
from zlib import crc32

from strata import evtx, sample_evtx
from tests.test_evtx import compact


SYSMON = "Microsoft-Windows-Sysmon"
SCM = "Service Control Manager"
TASK = "Microsoft-Windows-TaskScheduler"
SECURITY = "Microsoft-Windows-Security-Auditing"
GUID_A = "{12345678-1234-5678-abcd-1234567890ab}"
GUID_B = "{12345678-1234-5678-abcd-1234567890cd}"


def log(provider, code, **values):
    source = sample_evtx.generate([(1, code, list(values.items()), "2026-02-03T10:11:12Z")])
    # Pad the shorter provider name so all offsets in the synthetic BinXML still fit.
    raw = bytearray(source.replace(SECURITY.encode("utf-16-le"),
                                   provider.ljust(len(SECURITY), "\0").encode("utf-16-le")))
    chunk = memoryview(raw)[evtx.HEADER:]
    used, = struct.unpack_from("<I", chunk, 48)
    struct.pack_into("<I", chunk, 52, crc32(chunk[512:used]))
    struct.pack_into("<I", chunk, 124, crc32(chunk[128:512], crc32(chunk[:120])))
    return io.BytesIO(raw)


class EventVisibilityTests(unittest.TestCase):
    def test_process_relationship_and_named_aliases(self):
        for code in (8, 10):
            stream = log(SYSMON, code, SourceProcessGUID=GUID_A, SourceProcessId=800,
                         SourceUser=r"EXAMPLE\Ada", SourceImage=r"C:\Program Files\viewer.exe",
                         TargetProcessGuid=GUID_B, TargetProcessID=901, TargetUser=r"EXAMPLE\Ben",
                         TargetImage=r"C:\Tools\editor.exe", GrantedAccess="0x1000",
                         CommandLine="private", StartAddress="private", StartModule="private",
                         StartFunction="private", TaskContent="private", CallTrace="private",
                         ScriptBlockText="private", Hashes="private", Message="private")
            event, = evtx.events(stream, self.fail)
            self.assertNotIn("private", json.dumps(event))
            item = evtx.compact(event)
            meta = item["meta"]
            self.assertEqual(meta["Category"], "Sysmon")
            self.assertEqual(item["path"], r"C:\Tools\editor.exe")
            self.assertEqual((meta["SourceProcessGuid"], meta["TargetProcessGuid"]), (GUID_A, GUID_B))
            self.assertEqual((meta["SourceProcessId"], meta["TargetProcessId"]), ("800", "901"))
            self.assertEqual((meta["SourceUser"], meta["TargetUser"]), (r"EXAMPLE\Ada", r"EXAMPLE\Ben"))
            self.assertEqual(meta.get("GrantedAccess"), "0x1000" if code == 10 else None)

    def test_sysmon_25_is_separate_from_terminal_reconnection(self):
        data = dict(Type="Image is replaced", ProcessGuid=GUID_A, ProcessId=83,
                    Image=r"C:\Windows\viewer.exe", User="Ada", CommandLine="private", CallTrace="private")
        item = compact(SYSMON, 25, **data)
        self.assertEqual(item["meta"]["Type"], data["Type"])
        self.assertEqual(item["meta"]["ProcessGuid"], GUID_A)
        self.assertEqual(item["path"], data["Image"])
        self.assertNotIn("private", json.dumps(item))
        rdp = compact("Microsoft-Windows-TerminalServices-LocalSessionManager", 25, **data)
        self.assertEqual(rdp["meta"]["Category"], "RDP")
        self.assertNotIn("Type", rdp["meta"])
        self.assertIsNone(compact("Unrelated", 25, **data))

    def test_service_parameters_have_event_specific_positions(self):
        for event_id, params, expected in [
            (7000, ("Print Example", "%%2"), {"ServiceErrorCode": "%%2"}),
            (7009, ("30000", "Print Example"), {"ServiceTimeoutMs": "30000"}),
            (7011, ("40000", "Print Example"), {"ServiceTimeoutMs": "40000"}),
        ]:
            events = []
            stream = log(SCM, event_id, param1=params[0], param2=params[1],
                         param3="private", ImagePath="private.exe", Message="private")
            evtx.read(stream, lambda **item: events.append(item), self.fail)
            event, = events
            self.assertEqual(event["path"], "Print Example")
            self.assertEqual(event["meta"]["Category"], "Service")
            self.assertLessEqual(expected.items(), event["meta"].items())
            self.assertNotIn("private", json.dumps(event))
            self.assertIsNone(compact("Unrelated", event_id))
        item = compact(SCM, 7000, param1="Test", param2="private message")
        self.assertNotIn("private", json.dumps(item))

    def test_task_result_and_action_drop_arguments(self):
        for code in (200, 201):
            stream = log(TASK, code, TaskName=r"\Examples\Morning", TaskInstanceId=GUID_B,
                         ActionName=r'"C:\Program Files\viewer.exe" --private', ResultCode="0",
                         Arguments="private", Credentials="private", TaskContent="private")
            event, = evtx.events(stream, self.fail)
            self.assertNotIn("private", json.dumps(event))
            meta = evtx.compact(event)["meta"]
            self.assertEqual(meta["ActionName"], r"C:\Program Files\viewer.exe")
            self.assertEqual(meta["ResultCode"], "0")
            self.assertEqual(meta["TaskInstanceId"], GUID_B)
        for value in ["private", "tool --private", "http://private/test.exe", "private\nscript.exe"]:
            self.assertNotIn("ActionName", compact(TASK, 201, ActionName=value)["meta"])
        self.assertNotIn("ActionName", compact(TASK, 102, ActionName="viewer.exe")["meta"])

    def test_token_context_is_scoped(self):
        self.assertEqual(compact(SYSMON, 1, IntegrityLevel="High")["meta"]["IntegrityLevel"], "High")
        extra = {"ElevatedToken": "%%1842", "VirtualAccount": "%%1843",
                 "RestrictedAdminMode": "No", "ImpersonationLevel": "%%1833"}
        login = compact(SECURITY, 4624, **extra)
        self.assertLessEqual(extra.items(), login["meta"].items())
        data = {"MandatoryLabel": "S-1-16-12288", "TokenElevationType": "%%1937"}
        self.assertLessEqual(data.items(), compact(SECURITY, 4688, **data)["meta"].items())
        other = compact(SYSMON, 3, IntegrityLevel="High", **data, **extra)
        self.assertFalse(set(other["meta"]) & {"IntegrityLevel", *data, *extra})
        omitted = compact(SECURITY, 4624, ElevatedToken="private", VirtualAccount="private")
        self.assertNotIn("private", json.dumps(omitted))
