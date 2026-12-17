"""Check process roles before the generic EVTX projection loses duplicate names."""
import io
import json
import struct
import unittest
from uuid import UUID

from strata import evtx, sample_evtx


SECURITY = "Microsoft-Windows-Security-Auditing"
SYSMON = "Microsoft-Windows-Sysmon"
SCHEDULER = "Microsoft-Windows-TaskScheduler"
WINRM = "Microsoft-Windows-WinRM"
LOGGED = "2026-04-27T11:12:13.0123456Z"
OCCURRED = "2026-04-27 11:12:12.6543219"
GUID = "{019A2B3C-2468-1357-BACD-0123456789AB}"
PARENT = "{ACBD0000-1234-5000-9000-00000000FFF0}"
IMAGE = r"C:\Program Files\Example\Viewer.exe"
ROLES = ((SYSMON, 1, "ProcessId"), (SYSMON, 3, "ProcessId"), (SYSMON, 5, "ProcessId"),
         (SECURITY, 4688, "NewProcessId"), (SECURITY, 4689, "ProcessId"),
         (SCHEDULER, 129, "ProcessID"), (WINRM, 91, "Execution_ProcessID"))


def record(provider, code, fields):
    channel = "Security" if provider == SECURITY else provider + "/Operational"
    source = sample_evtx.generate([(41, code, fields, LOGGED)], provider=provider, channel=channel)
    warnings = []
    event, = evtx.events(io.BytesIO(source), warnings.append)
    if warnings:
        raise AssertionError(warnings)
    return event


def compact(provider, code, **data):
    channel = "Security" if provider == SECURITY else provider + "/Operational"
    return evtx.compact(dict(provider=provider, channel=channel, record_id=41, event_id=code,
                             time=LOGGED, computer="demo.invalid", data=data))


class ProcessIdEvtxTests(unittest.TestCase):
    def test_sysmon_pid_guid_and_payload_time_stay_with_the_record(self):
        for code in (1, 3, 5):
            fields = [("ProcessId", sample_evtx.uint32(812)), ("Execution_ProcessID", sample_evtx.uint32(71)),
                      ("ProcessGuid", sample_evtx._Substitution(0x0f, UUID(GUID).bytes_le)),
                      ("UtcTime", OCCURRED), ("Image", IMAGE), ("User", r"LAB\Casey"),
                      ("CommandLine", "private"), ("ParentCommandLine", "private")]
            expected = dict(ProcessId=812, ProcessGuid=GUID, Execution_ProcessID=71, UtcTime=OCCURRED,
                            Image=IMAGE, User=r"LAB\Casey")
            if code == 1:
                fields.extend([("ParentProcessId", "20"), ("ParentProcessGuid", PARENT), ("LogonId", "0x3b")])
                expected.update(ParentProcessId="20", ParentProcessGuid=PARENT, LogonId="0x3b")
            if code == 3:
                fields.append(("DestinationIp", "192.0.2.73"))
                expected.update(DestinationIp="192.0.2.73")
            row = evtx.compact(record(SYSMON, code, fields))
            self.assertLessEqual(expected.items(), row["meta"].items())
            self.assertEqual(row["time"], LOGGED)
            self.assertNotIn("private", json.dumps(row))
        for value in (GUID.lower(), GUID[1:-1], GUID.replace("-", ""), UUID(GUID).hex):
            self.assertEqual(compact(SYSMON, 1, ProcessGuid=value)["meta"]["ProcessGuid"], value)

    def test_security_creation_and_exit_distinguish_writer_creator_and_child(self):
        child = sample_evtx._Substitution(0x15, struct.pack("<Q", 0x112))
        creator = sample_evtx._Substitution(0x15, struct.pack("<Q", 0x20))
        fields = [("SubjectLogonId", "0x12"), ("SubjectUserName", "Casey"),
                  ("Execution_ProcessID", sample_evtx.uint32(4)), ("CommandLine", "private")]
        start = evtx.compact(record(SECURITY, 4688, fields + [
            ("ProcessId", creator), ("NewProcessId", child), ("NewProcessName", IMAGE),
            ("TargetLogonId", "0x11"), ("TargetUserName", "Morgan")]))
        stop = evtx.compact(record(SECURITY, 4689, fields + [("ProcessId", child), ("ProcessName", IMAGE)]))
        self.assertLessEqual(dict(ProcessId="0x20", NewProcessId="0x112", TargetUserName="Morgan",
                                  TargetLogonId="0x11").items(), start["meta"].items())
        self.assertEqual(stop["meta"]["ProcessId"], "0x112")
        for row in (start, stop):
            self.assertEqual(row["path"], IMAGE)
            self.assertEqual(row["meta"]["Execution_ProcessID"], 4)
            self.assertEqual(row["meta"]["SubjectLogonId"], "0x12")
            self.assertNotIn("private", json.dumps(row))
        padded = "0x00000000fFffFFfF"
        self.assertEqual(compact(SECURITY, 4688, NewProcessId=padded)["meta"]["NewProcessId"], padded)
        self.assertEqual(compact(SECURITY, 4689, ProcessId=padded)["meta"]["ProcessId"], padded)

    def test_winrm_retains_only_writer_context_and_scheduler_keeps_separate_task_pid(self):
        sid = "S-1-5-21-1-2-3-1000"
        common = [("Execution_ProcessID", sample_evtx.uint32(403)), ("Security_UserID", sid),
                  ("ProcessID", sample_evtx.uint32(619)), ("Path", IMAGE), ("resourceUri", "private"),
                  ("Arguments", "private"), ("EnginePID", "121"), ("User", "private")]
        winrm = record(WINRM, 91, common)
        self.assertEqual(winrm["data"], {"Execution_ProcessID": 403, "Security_UserID": sid})
        task = record(SCHEDULER, 129, common)
        self.assertEqual(task["data"], dict(winrm["data"], ProcessID=619, Path=IMAGE))
        for event in (task, winrm):
            row = evtx.compact(event)
            self.assertLessEqual(event["data"].items(), row["meta"].items())
            self.assertNotIn("private", json.dumps(row))

    def test_duplicates_and_case_variants_cannot_choose_a_pid(self):
        for provider, code, role in ROLES:
            for alias in (role, role.swapcase(), role + "_2"):
                with self.subTest(code=code, alias=alias):
                    raw = record(provider, code, [(role, "321"), (alias, "123")])
                    self.assertNotIn(role, evtx.compact(raw)["meta"])
                    if provider in (SCHEDULER, WINRM):
                        self.assertNotIn(role, raw["data"])
            for invalid in ("+2", "-1", "12 ", "0x100000000", "123 text", 2**32, True, 12.0, "１２"):
                self.assertNotIn(role, compact(provider, code, **{role: invalid})["meta"])

    def test_ambiguous_context_never_erases_an_unrelated_unambiguous_role(self):
        fields = [("NewProcessId", "0x21"), ("ProcessId", "0x22"), ("ProcessId", "0x23"),
                  ("Execution_ProcessID", "4"), ("Execution_ProcessID", "7")]
        meta = evtx.compact(record(SECURITY, 4688, fields))["meta"]
        self.assertEqual(meta["NewProcessId"], "0x21")
        self.assertNotIn("ProcessId", meta)
        self.assertNotIn("Execution_ProcessID", meta)
        fields = [("ProcessId", "33"), ("ParentProcessId", "32"), ("ProcessGuid", GUID),
                  ("ProcessGUID", PARENT), ("ParentProcessGuid", PARENT), ("UtcTime", OCCURRED),
                  ("UtcTime", LOGGED), ("Image", IMAGE), ("Image", "other.exe")]
        meta = evtx.compact(record(SYSMON, 1, fields))["meta"]
        self.assertEqual((meta["ProcessId"], meta["ParentProcessGuid"]), ("33", PARENT))
        self.assertFalse({"ProcessGuid", "UtcTime", "Image"} & meta.keys())

    def test_no_role_is_inferred_from_another_field(self):
        for provider, code, role in ROLES:
            values = dict(NewProcessId=2, ProcessId=3, ProcessID=4, Execution_ProcessID=5,
                          EnginePID=6, ParentProcessId=7, EventXML_ProcessID=8)
            del values[role]
            meta = compact(provider, code, **values)["meta"]
            self.assertNotIn(role, meta)
            if code == 4688:
                self.assertNotIn("ProcessId", meta)
        creator_only = compact(SECURITY, 4688, ProcessId="0x43", Execution_ProcessID=4)["meta"]
        self.assertEqual(creator_only["ProcessId"], "0x43")
        self.assertNotIn("NewProcessId", creator_only)

    def test_duplicate_principal_fields_cannot_identify_the_recorded_process(self):
        for provider, code, role in ROLES:
            if provider == SCHEDULER:
                continue
            if provider == WINRM:
                names = ("Security_UserID",)
            elif provider == SYSMON:
                names = ("User", "LogonId")
            else:
                names = ("SubjectUserName", "SubjectDomainName", "SubjectUserSid", "SubjectLogonId",
                         "TargetUserName", "TargetDomainName", "TargetUserSid", "TargetLogonId")
            for name in names:
                with self.subTest(provider=provider, code=code, name=name):
                    raw = record(provider, code, [(role, "46"), (name, "101"), (name, "102")])
                    meta = evtx.compact(raw)["meta"]
                    self.assertEqual(meta[role], "46")
                    self.assertNotIn(name, meta)
        row = compact(SECURITY, 4689, ProcessId=123, SubjectLogonId="0x2", EventXML_SubjectLogonId="0x3")
        self.assertNotIn("SubjectLogonId", row["meta"])
