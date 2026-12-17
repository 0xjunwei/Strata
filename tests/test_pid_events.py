"""Synthetic PID evidence keeps process, parent, scheduler and event writer roles distinct."""
import unittest

from strata import evtx, pid_events


SYSMON = "Microsoft-Windows-Sysmon"
SECURITY = "Microsoft-Windows-Security-Auditing"
WINRM = "Microsoft-Windows-WinRM"
TASK = "Microsoft-Windows-TaskScheduler"
SID = "S-1-5-21-8-9-10-1004"
GUID = "{00112233-4455-6677-8899-AABBCCDDEEFF}"
IMAGE = r"C:\Program Files\Example\worker.exe"
KEYS = set("pid pid_raw field kind role image guid account account_role event_time logon_id".split())
SPECS = (
    (SYSMON, 1, "ProcessId", "start"), (SYSMON, 3, "ProcessId", "network"),
    (SYSMON, 5, "ProcessId", "exit"), (SECURITY, 4688, "NewProcessId", "start"),
    (SECURITY, 4689, "ProcessId", "exit"), (WINRM, 91, "Execution_ProcessID", "shell"),
    (TASK, 129, "ProcessID", "task"),
)


def event(provider, code, **data):
    return dict(provider=provider, channel="Security" if provider == SECURITY else provider + "/Operational",
                event_id=code, record_id=8, time="2026-01-01T03:04:05.1234567Z", computer="a.invalid", data=data)


def project(provider, code, **data):
    category, action = evtx.PROVIDERS[provider.lower()][code]
    raw = event(provider, code)
    return pid_events.project(action, {"Provider": provider, "Channel": raw["channel"], "Event ID": code,
                                       "Category": category, **data})


class PidProjectionTests(unittest.TestCase):
    def test_compacted_fields_and_action_index(self):
        labels = []
        for provider, code, field, kind in SPECS:
            with self.subTest(provider=provider, code=code):
                item = evtx.compact(event(provider, code, **{field: "00123"}))
                labels.append(item["action"])
                row = pid_events.project(item["action"], item["meta"])
                self.assertEqual((row["pid"], row["pid_raw"], row["field"], row["kind"]), (123, "00123", field, kind))
                self.assertTrue(row["role"])
                self.assertEqual(set(row), KEYS)
                self.assertTrue(all(type(row[key]) is str for key in KEYS - {"pid"}))
        self.assertEqual(pid_events.ACTIONS, tuple(dict.fromkeys(labels)))

    def test_pid_grammar_and_security_hex_padding(self):
        for raw, expected in [(1, 1), ("0000000042", 42), ("0X0000002A", 42), ("4294967295", 2**32-1)]:
            self.assertEqual(pid_events.pid_number(raw), expected)
        for raw in (True, False, None, [], {}, b"3", "４２", "+5", -3, 1.2, 0, "000", "0x0", " 8", "8\n",
                    "0x000000001", "0x100000000", "00000000001", "4294967296", 2**32, "0x7f.2"):
            with self.subTest(raw=raw):
                self.assertIsNone(pid_events.pid_number(raw))
                self.assertIsNone(project(SYSMON, 1, ProcessId=raw))
        for code, field in ((4688, "NewProcessId"), (4689, "ProcessId")):
            row = project(SECURITY, code, **{field: "0x00000000ffffffff"})
            self.assertEqual((row["pid"], row["pid_raw"]), (2**32 - 1, "0x00000000ffffffff"))
            for invalid in ("0x100000000", "0x00000000000000001", "0x0000000000000000", "0xffffffff "):
                self.assertIsNone(project(SECURITY, code, **{field: invalid}))
        self.assertIsNone(project(TASK, 129, ProcessID="0x10"))
        self.assertIsNone(project(WINRM, 91, Execution_ProcessID="0x10"))

    def test_strict_headers_and_no_ambiguous_fields(self):
        action = evtx.SYSMON[1][1]
        data = evtx.compact(event(SYSMON, 1, ProcessId=22, Image=IMAGE))["meta"]
        for key, bad in [("Provider", "Microsoft-Windows-ſysmon"), ("Channel", "System"),
                         ("Provider", SYSMON + " "), ("Channel", SYSMON), ("Channel", None),
                         ("Event ID", True), ("Event ID", 1.0), ("Event ID", "1"), ("Category", "Sysmon"),
                         ("ProcessID", 22), ("processid", 23), ("ProcessId_1", 22), ("pROCESSiD_3", 55),
                         ("Provider_1", "other"), ("image", "other.exe"), ("Image_7", "other.exe")]:
            with self.subTest(key=key, bad=bad):
                self.assertIsNone(pid_events.project(action, {**data, key: bad}))
        self.assertIsNone(pid_events.project("Process terminated", data))
        self.assertIsNone(pid_events.project(action, []))
        changed_case = dict(data, Provider=SYSMON.upper(), Channel=data["Channel"].lower())
        self.assertTrue(pid_events.project(action, changed_case))
        for provider, code in ((SYSMON, 11), (SECURITY, 4624), (WINRM, 6), (TASK, 200)):
            self.assertIsNone(project(provider, code, ProcessId=20, Execution_ProcessID=22))

    def test_no_pid_substitution_even_when_all_other_roles_match(self):
        common = dict(ParentProcessId=31, Execution_ProcessID=31, EnginePID=31, ProcessID=31)
        self.assertIsNone(project(SYSMON, 1, **common))
        self.assertIsNone(project(SECURITY, 4688, **common, ProcessId=31))
        self.assertIsNone(project(SECURITY, 4689, **common, NewProcessId=31))
        self.assertIsNone(project(TASK, 129, ProcessId=31, EnginePID=31, Execution_ProcessID=31))
        self.assertIsNone(project(WINRM, 91, ProcessID=31, Execution_ProcessId=31))

    def test_sysmon_projection_preserves_ticks_and_uses_only_process_context(self):
        for code in (1, 3, 5):
            row = project(SYSMON, code, ProcessId=71, Image=IMAGE, User=r"LAB\Dana", LogonId="00042",
                          ProcessGuid=GUID, ParentProcessGuid="different", Security_UserID="S-1-5-18",
                          UtcTime="2026-02-08 12:13:14.1234567", Execution_ProcessID=6, ParentProcessId=33)
            self.assertEqual((row["pid"], row["image"]), (71, IMAGE))
            self.assertEqual(row["event_time"], "2026-02-08T12:13:14.1234567Z")
            self.assertEqual(row["guid"], GUID.strip("{}").lower())
            self.assertEqual((row["account"], row["account_role"]), (r"LAB\Dana", "Process account"))
            self.assertEqual(row["logon_id"], "0x2a" if code == 1 else "")
        row = project(SYSMON, 1, ProcessId=8, Security_UserID=SID, LogonId=42, ParentImage=IMAGE,
                      ParentProcessGuid=GUID, UtcTime="2026-02-08 12:13:14.123")
        self.assertEqual(row["event_time"], "2026-02-08T12:13:14.1230000Z")
        self.assertFalse(any(row[k] for k in ("account", "account_role", "logon_id", "guid", "image")))

    def test_security_4688_names_target_or_creator_without_mixing_roles(self):
        creator = dict(NewProcessId="0X2B", ProcessId=478, NewProcessName=IMAGE, ParentProcessName="parent.exe",
                       SubjectUserName="SYSTEM", SubjectDomainName="NT AUTHORITY", SubjectLogonId=999,
                       ProcessGuid=GUID, UtcTime="2026-02-08 12:13:14.123")
        row = project(SECURITY, 4688, **creator, TargetUserName="Dana", TargetDomainName="LAB")
        self.assertEqual((row["pid"], row["pid_raw"], row["image"]), (43, "0X2B", IMAGE))
        self.assertEqual((row["account"], row["account_role"], row["logon_id"]), (r"LAB\Dana", "Target", ""))
        self.assertEqual((row["guid"], row["event_time"]), ("", ""))
        row = project(SECURITY, 4688, **creator, TargetUserSid="S-1-0-0", TargetLogonId=0)
        self.assertEqual((row["account"], row["account_role"], row["logon_id"]),
                         (r"NT AUTHORITY\SYSTEM", "Creator", "0x3e7"))
        row = project(SECURITY, 4688, **creator, TargetUserSid=SID, TargetLogonId="0xffffffffffffffff")
        self.assertEqual((row["account"], row["account_role"], row["logon_id"]), (SID, "Target", "0xffffffffffffffff"))

    def test_termination_subject_is_identified_as_requester_only(self):
        row = project(SECURITY, 4689, ProcessId="0x20", ProcessName=IMAGE, Execution_ProcessID=333,
                      SubjectUserSid=SID, SubjectLogonId=42, TargetUserName="Other", TargetLogonId=777)
        self.assertEqual((row["pid"], row["image"], row["account"]), (32, IMAGE, SID))
        self.assertEqual((row["account_role"], row["logon_id"]), ("Termination requester", "0x2a"))

    def test_winrm_writer_and_scheduler_process_are_separate(self):
        data = dict(Execution_ProcessID="42", ProcessID=101, Security_UserID=SID, Image="other.exe", Path=IMAGE,
                    UserContext="Private", AccountName="Private", LogonId="3")
        writer = project(WINRM, 91, **data)
        self.assertEqual((writer["pid"], writer["account"], writer["account_role"]), (42, SID, "Event security SID"))
        self.assertEqual((writer["image"], writer["logon_id"]), ("", ""))
        task = project(TASK, 129, **data)
        self.assertEqual((task["pid"], task["image"]), (101, IMAGE))
        self.assertFalse(any(task[k] for k in ("account", "account_role", "logon_id")))

    def test_unsafe_optional_fields_are_omitted(self):
        for guid in ("00000000-0000-0000-0000-000000000000", GUID + "\n", 1, "invalid"):
            row = project(SYSMON, 1, ProcessId=22, Image=IMAGE + " --secret", ProcessGuid=guid, User="secret\n",
                          CommandLine="secret", UtcTime="2026-02-08 12:13:14+08:00", Hashes="secret", LogonId=31)
            self.assertFalse(any(row[k] for k in ("guid", "image", "account", "event_time", "logon_id")))
            self.assertNotIn("secret", str(row))
        self.assertEqual(project(WINRM, 91, Execution_ProcessID=12, Security_UserID="not-a-sid")["account"], "")

    def test_only_the_payload_supplies_sysmon_time(self):
        for time in ("2025-02-29 03:04:05.000", "2026-01-01T03:04:05.12345678Z", "2026-01-01 03:04:05+08:00",
                     "2026-01-01 24:04:05.123", "not a timestamp", 0, None):
            row = project(SYSMON, 5, ProcessId=55, UtcTime=time,
                          TimeCreated_SystemTime="2026-01-01T03:04:05.1234567Z")
            self.assertEqual(row["event_time"], "")
        row = project(SYSMON, 3, ProcessId=11, UtcTime="2026-01-01T03:04:05Z")
        self.assertEqual(row["event_time"], "2026-01-01T03:04:05.0000000Z")

    def test_compaction_preserves_zero_extended_security_id_and_exact_role(self):
        raw = event(SECURITY, 4688, NewProcessId="0x00000000ffffffff", NewProcessName=IMAGE,
                    ProcessId="0x42", SubjectLogonId="0x54", TargetLogonId="0x20", TargetUserSid=SID,
                    CommandLine="private")
        item = evtx.compact(raw)
        row = pid_events.project(item["action"], item["meta"])
        self.assertEqual((row["pid"], row["pid_raw"]), (2**32 - 1, "0x00000000ffffffff"))
        self.assertEqual((row["account"], row["logon_id"]), (SID, "0x20"))
        self.assertNotIn("private", str(row))
