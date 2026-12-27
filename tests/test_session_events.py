"""Role-aware session observations from synthetic Windows event fields."""
import unittest

from strata import evtx, session_events as sessions


SID = "S-1-5-21-8-9-10-1004"
NEW = dict(TargetUserName="Jay", TargetDomainName="LAB", TargetLogonId="0x002a", TargetUserSid=SID)
SUBJECT = dict(SubjectUserName="SYSTEM", SubjectDomainName="NT AUTHORITY", SubjectLogonId=999,
               SubjectUserSid="S-1-5-18")
KEYS = set(("kind role field luid account sid logon_type address image station privileges auth "
            "process_id conflict account_name account_domain").split())


def record(code, **fields):
    provider, channel = (("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational")
                         if code == 1 else ("Microsoft-Windows-Security-Auditing", "Security"))
    category, action = evtx.PROVIDERS[provider.lower()][code]
    details = {"Provider": provider, "Channel": channel, "Event ID": code, "Category": category, **fields}
    return action, details


def project(code, **fields):
    return sessions.project(*record(code, **fields))


class SessionEventTests(unittest.TestCase):
    def test_real_compaction_and_distinct_action_filter(self):
        labels = []
        for code, data, kind in [
            (4624, NEW, "logon"), (4634, NEW, "end"), (4647, NEW, "logoff"),
            (4672, SUBJECT, "privilege"), (4688, SUBJECT, "process"),
            (1, {"LogonId": 1}, "process"),
            (4778, {"LogonID": 2}, "reconnect"), (4779, {"LogonID": 2}, "disconnect"),
        ]:
            action, details = record(code)
            labels.append(action)
            observed = evtx.compact(dict(event_id=code, record_id=3, provider=details["Provider"],
                                         channel=details["Channel"], data=data, computer="demo.invalid",
                                         time="2025-01-01T03:04:05Z"))
            row, = sessions.project(observed["action"], observed["meta"])
            self.assertEqual(row["kind"], kind)
            self.assertEqual(set(row), KEYS)
            self.assertEqual(row["conflict"], 0)
            self.assertTrue(all(type(row[k]) is str for k in KEYS - {"conflict"}))
        self.assertEqual(sessions.ACTIONS, tuple(dict.fromkeys(labels)))

    def test_inconsistent_headers_aliases_and_event_numbers_are_rejected(self):
        action, valid = record(4624, **NEW)
        for key, bad in [("Provider", "Security"), ("Provider", "Microſoft-Windows-Security-Auditing"),
                         ("Channel", "System"), ("Channel", "Security "), ("Channel", None),
                         ("Category", "Process"), ("Event ID", True), ("Event ID", 4624.0),
                         ("Event ID", "4624"), ("Event ID", [4624]), ("Event ID_1", 4624),
                         ("TargetLogonId_2", 1), ("TargetLogonID", 2), ("TargetUserName_1", "Other")]:
            with self.subTest(key=key, value=bad):
                self.assertEqual(sessions.project(action, {**valid, key: bad}), [])
        self.assertFalse(sessions.project("Logon failed", valid))
        self.assertFalse(sessions.project(action, None))
        self.assertFalse(project(4625, **NEW))
        self.assertFalse(project(4648, **SUBJECT))
        self.assertFalse(project(1, LogonId=3, Channel="Security"))
        self.assertTrue(project(4624, **NEW, Channel="SECURITY", Provider=sessions.SECURITY))

    def test_luids_are_strict_and_never_round_or_wrap(self):
        for value in (True, None, 0, -1, "00", "0x0", 1.2, 2**64, str(2**64),
                      "0x10000000000000000", "0x-12", "१२", "+55", "55 ", "0x1\n", SID, [], {}):
            with self.subTest(value=value):
                self.assertFalse(project(4624, TargetLogonId=value))
        for value in (2**64 - 1, str(2**64 - 1), "0XFFFFFFFFFFFFFFFF"):
            row, = project(4624, TargetLogonId=value)
            self.assertEqual(row["luid"], "0xffffffffffffffff")

    def test_4624_selects_only_target_and_4634_omits_source_context(self):
        data = dict(**NEW, **SUBJECT, LogonType=10, IpAddress="::ffff:192.0.2.8",
                    AuthenticationPackageName="Negotiate", TargetLinkedLogonId="0x20")
        logon, = project(4624, **data)
        end, = project(4634, **data)
        for row in (logon, end):
            self.assertEqual((row["luid"], row["account"], row["sid"]), ("0x2a", r"LAB\Jay", SID))
            self.assertEqual((row["field"], row["logon_type"]), ("TargetLogonId", "10"))
        self.assertEqual((logon["address"], logon["auth"]), ("::ffff:192.0.2.8", "Negotiate"))
        self.assertEqual((end["address"], end["auth"]), ("", ""))
        for code in (4624, 4634):
            self.assertFalse(project(code, **SUBJECT, TargetLinkedLogonId=88, LogonId=7))

    def test_4647_falls_back_only_for_an_absent_target(self):
        row, = project(4647, **NEW, **SUBJECT)
        self.assertEqual((row["account"], row["field"]), (r"LAB\Jay", "TargetLogonId"))
        row, = project(4647, **SUBJECT)
        self.assertEqual((row["account"], row["field"]), (r"NT AUTHORITY\SYSTEM", "SubjectLogonId"))
        self.assertFalse(project(4647, TargetLogonId="", **SUBJECT))
        self.assertFalse(project(4647, TargetLogonID=1, **SUBJECT))

    def test_4672_keeps_validated_privileges_and_their_recipient_only(self):
        fields = dict(**NEW, **SUBJECT)
        row, = project(4672, **fields, PrivilegeList="SeBackupPrivilege\r\n\tSeRestorePrivilege")
        self.assertEqual((row["luid"], row["sid"]), ("0x3e7", "S-1-5-18"))
        self.assertEqual(row["privileges"], "SeBackupPrivilege SeRestorePrivilege")
        self.assertFalse(project(4672, **NEW))
        row, = project(4672, **fields, PrivilegeList="SeBackupPrivilege PrivateText")
        self.assertEqual(row["privileges"], "")

    def test_creation_has_distinct_roles_and_only_the_new_process_pid(self):
        image = r"C:\Program Files\Demo\helper.exe"
        creator, target = project(4688, **SUBJECT, **NEW, NewProcessName=image, NewProcessId="0xe",
                                  ProcessId=999, CommandLine="private", ParentProcessName="unrelated.exe")
        self.assertEqual((creator["role"], creator["luid"], creator["sid"]), ("Creator", "0x3e7", "S-1-5-18"))
        self.assertEqual((target["role"], target["luid"], target["sid"]), ("Target", "0x2a", SID))
        for row in (creator, target):
            self.assertEqual((row["image"], row["process_id"]), (image, "0xe"))
            self.assertNotIn("private", str(row))
        row, = project(4688, **NEW, SubjectLogonId=0, ProcessId=3)
        self.assertEqual((row["role"], row["process_id"]), ("Target", ""))
        row, = project(4688, **SUBJECT, TargetLogonId=0)
        self.assertEqual(row["role"], "Creator")

    def test_same_luid_process_has_one_row_and_flags_incompatible_identities(self):
        data = dict(**NEW, SubjectLogonId=42, SubjectUserName="JAY", SubjectDomainName="lab", SubjectUserSid=SID)
        row, = project(4688, **data)
        self.assertEqual((row["role"], row["field"]), ("Creator and target", "SubjectLogonId + TargetLogonId"))
        self.assertEqual((row["conflict"], row["sid"]), (0, SID))
        row, = project(4688, **dict(data, SubjectDomainName="-"))
        self.assertEqual((row["conflict"], row["account"]), (0, r"LAB\Jay"))
        for key, value in [("SubjectDomainName", "OTHER"), ("TargetUserSid", "S-1-5-18")]:
            row, = project(4688, **{**data, key: value})
            self.assertEqual((row["conflict"], row["account"], row["sid"]), (1, "", ""))

    def test_connection_state_never_uses_a_session_number_or_logon_subject(self):
        for code in (4778, 4779):
            for field in ("LogonID", "LogonId"):
                row, = project(code, **{field: "0x0A"}, AccountDomain="LAB", AccountName="Jay",
                               ClientAddress="192.0.2.1", SessionName="RDP-Tcp#3", **SUBJECT)
                self.assertEqual((row["luid"], row["field"], row["account"]), ("0xa", field, r"LAB\Jay"))
                self.assertEqual((row["address"], row["station"], row["sid"]), ("192.0.2.1", "RDP-Tcp#3", ""))
            self.assertFalse(project(code, SessionID=17, **NEW, **SUBJECT))
            self.assertFalse(project(code, LogonID=1, LogonId=1))
            local, = project(code, LogonID=1, ClientAddress="LOCAL", SessionName="Console")
            self.assertEqual((local["address"], local["station"]), ("LOCAL", "Console"))

    def test_sysmon_process_only_uses_recorded_user_image_and_id(self):
        row, = project(1, LogonId="00042", User=r"LAB\Jay", Image="sample.exe", ProcessId=87, **NEW, **SUBJECT)
        self.assertEqual((row["luid"], row["account"], row["sid"]), ("0x2a", r"LAB\Jay", ""))
        self.assertEqual((row["image"], row["process_id"]), ("sample.exe", "87"))
        self.assertFalse(project(1, **SUBJECT, **NEW, TerminalSessionId=12))
        self.assertFalse(project(1, LogonID="0x20"))

    def test_bad_optional_fields_do_not_leak_as_usernames_commands_or_addresses(self):
        row, = project(1, LogonId=9, Image="sample.exe --private", ProcessId=True, User="private\ntext")
        self.assertEqual((row["image"], row["process_id"], row["account"]), ("", "", ""))
        row, = project(4624, TargetLogonId=3, TargetUserSid="S-1-0-0", IpAddress="https://private.invalid",
                       AuthenticationPackageName="private\ntext", LogonType=[3])
        self.assertEqual((row["sid"], row["auth"], row["address"], row["logon_type"]), ("", "", "", ""))
