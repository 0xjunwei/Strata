"""Only explicitly selected process creation templates may retain command text."""
import io
import json
import unittest

from strata import evtx, sample_evtx


SYSMON = "Microsoft-Windows-Sysmon"
SECURITY = "Microsoft-Windows-Security-Auditing"
CHANNEL = SYSMON + "/Operational"
STAMP = "2026-04-19T09:07:01.0123456Z"
GUID = "{A1728E4B-00FF-46BA-8D11-FEDCBA000344}"
IMAGE = r"C:\Program Files\Lab\viewer.exe"
CHILD = r'"C:\Program Files\Lab\viewer.exe" /preview "D:\Files\Résumé 资料.txt"'
PARENT = 'editor.exe "https://example.invalid/資料"'
PRIVATE = [("ScriptBlockText", "excluded"), ("Message", "excluded"), ("TaskContent", "excluded"),
           ("UserData_CommandLine", "excluded"), ("Arguments", "excluded")]


def source(fields, code=1, provider=SYSMON, channel=CHANNEL):
    return io.BytesIO(sample_evtx.generate([(17, code, fields, STAMP)], provider=provider, channel=channel))


def read(stream, **kwargs):
    rows, issues = [], []
    evtx.read(stream, lambda **row: rows.append(row), issues.append, **kwargs)
    return rows, issues


def compact(data, **kwargs):
    event = dict(provider=SYSMON, channel=CHANNEL, event_id=1, record_id=17, computer="lab.invalid",
                 data=data, time=STAMP)
    return evtx.compact(event, **kwargs)["meta"]


class ProcessContextTests(unittest.TestCase):
    def test_binary_sysmon_roles_require_explicit_selection(self):
        fields = [("CommandLine", CHILD), ("ParentCommandLine", PARENT), ("ProcessGuid", GUID),
                  ("Image", IMAGE), ("IntegrityLevel", "Medium"), ("User", r"LAB\Casey"),
                  ("Hashes", "SHA256=" + "a"*64)]
        stream = source(fields + PRIVATE)
        for options in ({}, {"command_lines": False}, {"command_lines": "yes"}, {"command_lines": 1}):
            (row,), issues = read(stream, **options)
            self.assertEqual(issues, [])
            self.assertNotIn("CommandLine", json.dumps(row))
            self.assertNotIn("excluded", json.dumps(row))
            self.assertEqual(row["path"], IMAGE)
        (row,), issues = read(stream, command_lines=True)
        self.assertEqual(issues, [])
        self.assertLessEqual(dict(fields).items(), row["meta"].items())
        self.assertEqual((row["time"], row["path"]), (STAMP, IMAGE))
        self.assertNotIn("excluded", json.dumps(row))

    def test_security_4688_child_command_only(self):
        stream = source([("NewProcessName", IMAGE), ("CommandLine", CHILD),
                         ("ProcessId", "0x20"), ("NewProcessId", "0x30"),
                         ("ParentCommandLine", "excluded"), *PRIVATE], 4688, SECURITY, "Security")
        (row,), issues = read(stream, command_lines=True)
        self.assertEqual(issues, [])
        self.assertEqual(row["meta"]["CommandLine"], CHILD)
        self.assertEqual(row["meta"]["NewProcessId"], "0x30")
        self.assertEqual(row["meta"]["ProcessId"], "0x20")
        self.assertNotIn("excluded", json.dumps(row))

    def test_unverified_template_or_channel_omits_commands(self):
        cases = [(1, SYSMON, "Security"), (1, SYSMON, "Application"), (1, SYSMON, CHANNEL+" "),
                 (1, SYSMON.replace("S", "ſ"), CHANNEL), (1, SYSMON, CHANNEL.replace("S", "ſ")),
                 (3, SYSMON, CHANNEL), (11, SYSMON, CHANNEL), (13, SYSMON, CHANNEL),
                 (4688, SECURITY, "Application"), (4689, SECURITY, "Security"),
                 (4104, "Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational")]
        for code, provider, channel in cases:
            with self.subTest(code=code, channel=channel, provider=provider):
                fields = [("CommandLine", "excluded"), ("ParentCommandLine", "excluded"), *PRIVATE]
                rows, warnings = read(source(fields, code, provider, channel), command_lines=True)
                self.assertNotIn("excluded", json.dumps([rows, warnings]))

    def test_coerced_event_identifier_never_authorizes_private_data(self):
        for raw in ("+1", "１", 1.5, True):
            event = evtx._normalize(dict(EventID=raw, EventRecordID=17, Computer="lab.invalid",
                                         Provider_Name=SYSMON, Channel=CHANNEL, TimeCreated_SystemTime=STAMP,
                                         CommandLine=CHILD, ParentCommandLine=PARENT))
            self.assertNotIn("CommandLine", json.dumps(evtx.compact(event, command_lines=True)))

    def test_bad_or_duplicate_role_is_independently_withheld(self):
        for extra in ("CommandLine", "commandline", "CommandLine_2"):
            stream = source([("CommandLine", "excluded"), (extra, "excluded"), ("ParentCommandLine", PARENT)])
            (row,), issues = read(stream, command_lines=True)
            self.assertTrue(issues)
            self.assertNotIn("CommandLine", row["meta"])
            self.assertEqual(row["meta"]["ParentCommandLine"], PARENT)
            self.assertNotIn("excluded", json.dumps([row, issues]))
        for value in ("excluded\0more", "excluded\udfff", "excluded\ufffd", ["excluded"], 456, " \t"):
            issues = []
            meta = compact({"CommandLine": value}, command_lines=True, warn=issues.append)
            self.assertTrue(issues)
            self.assertNotIn("CommandLine", meta)
            self.assertNotIn("excluded", json.dumps(issues))
        for duplicate in ("EventID_2", "Provider_Name_2", "Channel_2"):
            meta = compact({"CommandLine": CHILD, duplicate: "ambiguous"}, command_lines=True)
            self.assertNotIn("CommandLine", meta)

    def test_truncation_is_auditable_and_never_echoes_private_data(self):
        full = "資"*evtx.COMMAND_LIMIT
        stream = source([("CommandLine", full), ("ParentCommandLine", full+"excluded")])
        (row,), issues = read(stream, command_lines=True)
        meta = row["meta"]
        self.assertEqual(len(issues), 1)
        self.assertIn("EVTX record 17", issues[0])
        self.assertIn("ParentCommandLine truncated", issues[0])
        self.assertIs(meta["ParentCommandLine truncated"], True)
        self.assertEqual(meta["ParentCommandLine original characters"], len(full)+8)
        self.assertEqual(meta["ParentCommandLine"], full)
        self.assertEqual(meta["CommandLine"], full)
        self.assertNotIn("CommandLine truncated", meta)
        self.assertNotIn("excluded", json.dumps([issues, row]))
        (row,), issues = read(stream)
        self.assertEqual(issues, [])
        self.assertNotIn("CommandLine", json.dumps(row))

    def test_sysmon_file_and_registry_actor_fields_and_duplicates(self):
        for code in (11, 12, 13, 14):
            target = "TargetFilename" if code == 11 else "TargetObject"
            fields = [("ProcessId", "123"), ("ProcessGuid", GUID), ("Image", IMAGE),
                      ("User", r"LAB\Casey"), (target, r"C:\Logs\sample.txt" if code == 11 else r"HKU\Example")]
            extra = [("ParentProcessGuid", GUID), ("ParentProcessId", "888"),
                     ("CommandLine", "excluded"), ("Details", "excluded")]
            (row,), issues = read(source(fields + extra, code), command_lines=True)
            self.assertEqual(issues, [])
            self.assertLessEqual(dict(fields).items(), row["meta"].items())
            self.assertFalse({"ParentProcessGuid", "ParentProcessId"} & row["meta"].keys())
            self.assertNotIn("excluded", json.dumps(row))
            (row,), _ = read(source(fields + fields, code))
            self.assertFalse(dict(fields).keys() & row["meta"].keys())
            (row,), _ = read(source([("ProcessGuid", "xyz"), ("ProcessId", "1.2")], code))
            self.assertFalse({"ProcessGuid", "ProcessId"} & row["meta"].keys())

    def test_ambiguous_creation_metadata_cannot_select_the_first_value(self):
        data = [("IntegrityLevel", "Medium"), ("Hashes", "SHA256=" + "b"*64), ("ParentUser", r"LAB\Casey")]
        (row,), _ = read(source(data+data))
        self.assertFalse(dict(data).keys() & row["meta"].keys())
