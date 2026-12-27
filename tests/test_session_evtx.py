"""Security logon roles in synthetic EVTX records, including HexInt64 fields."""
import io
import json
import struct
import unittest

from strata import evtx, sample_evtx


SECURITY = "Microsoft-Windows-Security-Auditing"
LOGGED = "2026-03-12T11:23:00.1234567Z"
ROLES = ((4647, "TargetLogonId"), (4672, "SubjectLogonId"), (4778, "LogonID"), (4779, "LogonID"))
IDENTIFIERS = {"TargetLogonId", "SubjectLogonId", "LogonId", "LogonID", "TargetLinkedLogonId"}


def binary(code, fields, channel="Security"):
    return io.BytesIO(sample_evtx.generate([(81, code, fields, LOGGED)], provider=SECURITY, channel=channel))


def compact(code, fields, provider=SECURITY, channel="Security"):
    return evtx.compact(dict(provider=provider, channel=channel, computer="demo.invalid",
                             time=LOGGED, event_id=code, record_id=81, data=fields))


def hex64(value):
    return sample_evtx._Substitution(0x15, struct.pack("<Q", value))


class SessionEvtxTests(unittest.TestCase):
    def check_raw(self, code, fields, expected):
        source = binary(code, [*fields, ("CommandLine", "private"), ("ScriptBlockText", "private"),
                               ("Message", "private"), ("Arguments", "private")])
        event, = evtx.events(source, self.fail)
        self.assertEqual(event["data"], expected)
        self.assertNotIn("private", json.dumps(event))
        rows = []
        evtx.read(source, lambda **item: rows.append(item), self.fail)
        row, = rows
        self.assertEqual(row, evtx.compact(event))
        self.assertEqual(row, compact(code, expected))
        self.assertEqual(row["time"], LOGGED)
        self.assertEqual(row["locator"], f"EVTX record 81 · event {code}")
        self.assertEqual(row["meta"], {"Provider": SECURITY, "Computer": "demo.invalid",
                                       "Channel": "Security", "Event ID": code, "Record ID": 81,
                                       "Category": "RDP" if code in (4778, 4779) else "Logon", **expected})

    def test_window_station_logon_id_keeps_all_64_bits_and_session_context(self):
        fields = dict(AccountName="Zoë", AccountDomain="LAB", SessionName="RDP-Tcp#6",
                      ClientAddress="::ffff:192.0.2.3", ClientName="CLIENT01",
                      Execution_ProcessID="59", Security_UserID="S-1-5-18")
        for code in (4778, 4779):
            self.check_raw(code, [*fields.items(), ("LogonID", hex64(2**64 - 1)),
                                  ("SubjectLogonId", "0x1"), ("TargetLogonId", "0x2"),
                                  ("PrivilegeList", "SeBackupPrivilege")],
                           dict(fields, LogonId="0xffffffffffffffff"))
            self.check_raw(code, [("LogonId", "000501"), ("SessionName", "Console")],
                           {"LogonId": "000501", "SessionName": "Console"})
            self.assertEqual(compact(code, {"LogonID": "0X0AbC"})["meta"]["LogonId"], "0X0AbC")

    def test_ambiguous_station_accounts_keep_only_the_omission_label(self):
        for code in (4778, 4779):
            for field in ("AccountName", "AccountDomain"):
                for alias in (field, field.lower(), field + "_1"):
                    with self.subTest(code=code, field=field, alias=alias):
                        source = binary(code, [("LogonID", "3"), (field, "private"), (alias, "other")])
                        event, = evtx.events(source, self.fail)
                        self.assertEqual(event["data"], {"LogonId": "3"})
                        self.assertEqual(event["omitted_fields"], [field])
                        event["omitted_fields"].append("arbitrary")
                        meta = evtx.compact(event, warn=self.fail)["meta"]
                        self.assertEqual(meta["Logon fields omitted"], field)
                        self.assertEqual(evtx.omitted_logon_fields(meta), [field])
                        self.assertNotIn(field, meta)
                        for rejected in ("private", "other", "arbitrary"):
                            self.assertNotIn(rejected, json.dumps(meta))

    def test_duplicate_elevation_flags_cannot_select_a_token(self):
        for alias in ("ElevatedToken", "elevatedtoken", "ElevatedToken_1"):
            with self.subTest(alias=alias):
                source = binary(4624, [("TargetLogonId", "3"), ("ElevatedToken", "Yes"), (alias, "No")])
                event, = evtx.events(source, self.fail)
                meta = evtx.compact(event, warn=self.fail)["meta"]
                self.assertNotIn("ElevatedToken", meta)
                self.assertEqual(meta["TargetLogonId"], "3")
                self.assertEqual(evtx.omitted_logon_fields(meta), ["ElevatedToken"])

    def test_ambiguous_privilege_and_logoff_accounts_keep_role_without_competing_values(self):
        for code, role in ((4672, "Subject"), (4647, "Target"), (4647, "Subject")):
            for suffix in ("UserName", "DomainName", "UserSid"):
                field = role + suffix
                key = role + "LogonId"
                with self.subTest(code=code, field=field):
                    event, = evtx.events(binary(code, [(key, "3"), (field, "private"), (field, "other")]), self.fail)
                    self.assertEqual(event["data"], {key: "3"})
                    self.assertEqual(event["omitted_fields"], [field])
                    meta = evtx.compact(event, warn=self.fail)["meta"]
                    self.assertEqual(evtx.omitted_logon_fields(meta), [field])
                    self.assertNotIn("private", json.dumps([event, meta]))

    def test_duplicate_logon_ids_and_aliases_cannot_select_a_value(self):
        for code in (4778, 4779):
            for keys in (("LogonId", "LogonID"), ("LogonID", "LogonID"), ("LogonId", "LogonId"),
                         ("LogonID", "logonid"), ("logonid_1", "LogonId"),
                         ("LogonID", "LogonId_2"), ("LogonID_1", "LogonId")):
                self.check_raw(code, [(keys[0], "1"), (keys[1], "2"), ("ClientName", "CLIENT")],
                               {"ClientName": "CLIENT"})
            self.check_raw(code, [("LogonId", "0x1"), ("LogonID", "0x1")], {})
            self.check_raw(code, [("LogonID", "0x1"), ("LogonId", "malformed")], {})

    def test_nonzero_unsigned_decimal_or_hex_only(self):
        for value in (1, 2**64 - 1, "00012", str(2**64 - 1), "0x0001", "0XfF"):
            self.assertEqual(evtx.session_id(value), value)
        for value in (0, 0.0, 1.0, True, False, None, [], {}, -1, 2**64, str(2**64), "0x10000000000000000",
                      "0", "0000", "0x0", "0X0000", "0x", "0x12\n", "0x2\0", "0x-1", " 1", "+1", "A",
                      "1_2", "\u0661", "1;2", ["0x1"], b"1"):
            with self.subTest(value=value):
                self.assertIsNone(evtx.session_id(value))
                for code, field in ROLES:
                    self.assertFalse(IDENTIFIERS & compact(code, {field: value})["meta"].keys())

    def test_privileges_preserve_subject_and_normalize_multiline_binxml(self):
        identity = dict(SubjectUserName="Casey", SubjectDomainName="NORTHWIND",
                        SubjectUserSid="S-1-5-21-1-2-3-1012", Level="0", Execution_ThreadID="12")
        raw = "SeTcbPrivilege\r\n\t\tSeBackupPrivilege  SeRestorePrivilege\r\nSeNetworkLogonRight\0"
        payload = sample_evtx._Substitution(1, raw.encode("utf-16-le"))
        self.check_raw(4672, [*identity.items(), ("SubjectLogonId", hex64(89)),
                              ("PrivilegeList", payload), ("TargetLogonId", "0x4")],
                       dict(identity, SubjectLogonId="0x59",
                            PrivilegeList="SeTcbPrivilege SeBackupPrivilege SeRestorePrivilege SeNetworkLogonRight"))
        self.assertEqual(evtx.privilege_list(" SeDenyServiceLogonRight\tSeImpersonatePrivilege\n"),
                         "SeDenyServiceLogonRight SeImpersonatePrivilege")

    def test_ambiguous_or_free_text_list_retains_only_separate_valid_fields(self):
        for value in ("private", "SePrivatePrivilege", "SePrivateLogonRight", "SeAuditPrivilege private",
                      "SeAuditPrivilege,SeDebugPrivilege", "SeAuditPrivilege\x00", "SeDebugPrivilege\u200b",
                      "SeBackupPrivilege " * 65, " " * 4096 + "SeTcbPrivilege", " \r\t\n", [], None, True, 2):
            with self.subTest(value=value):
                self.assertIsNone(evtx.privilege_list(value))
                self.assertNotIn("PrivilegeList", compact(4672, {"PrivilegeList": value})["meta"])
        for fields in ([("PrivilegeList", "SeTcbPrivilege"), ("PrivilegeList", "SeRestorePrivilege")],
                       [("privilegelist", "SeTcbPrivilege"), ("PrivilegeList", "SeRestorePrivilege")],
                       [("PrivilegeList", "SeBackupPrivilege\r\nprivate")]):
            self.check_raw(4672, [*fields, ("SubjectLogonId", "15")], {"SubjectLogonId": "15"})

    def test_failed_logon_has_no_target_session(self):
        fields = dict(SubjectLogonId="0x59", TargetLogonId="12", TargetLinkedLogonId="13",
                      LogonId="14", Status="0xc000006d", SubStatus="0X00000000", FailureReason="private")
        row = compact(4625, fields)
        self.assertEqual(row["path"], "Logon event 4625")
        self.assertEqual(IDENTIFIERS.intersection(row["meta"]), {"SubjectLogonId"})
        for key in ("SubjectLogonId", "Status", "SubStatus"):
            self.assertEqual(row["meta"][key], fields[key])
        self.assertNotIn("private", json.dumps(row))
        malformed = compact(4625, dict(fields, SubjectLogonId_1="13", Status="4294967296", SubStatus="bad"))
        self.assertFalse(IDENTIFIERS.intersection(malformed["meta"]))
        self.assertEqual(malformed["meta"]["Logon fields omitted"], "SubjectLogonId")
        self.assertFalse({"Status", "SubStatus"}.intersection(malformed["meta"]))

    def test_timeline_label_follows_the_selected_logon_role(self):
        fields = dict(SubjectUserName="Casey", TargetUserName="Other", SubjectLogonId="13")
        self.assertEqual(compact(4647, fields)["path"], fields["SubjectUserName"])
        fields["TargetLogonId"] = "12"
        self.assertEqual(compact(4647, fields)["path"], fields["TargetUserName"])
        for code in (4624, 4625, 4634, 4647):
            with self.subTest(code=code):
                row = compact(code, dict(fields, TargetUserName_1="private"))
                self.assertEqual(row["path"], f"Logon event {code}")
                self.assertEqual(row["meta"]["SubjectUserName"], fields["SubjectUserName"])
                self.assertNotIn("TargetUserName", row["meta"])

    def test_ambiguous_header_cannot_supply_a_host_or_clock_for_correlation(self):
        for provider, channel, code in ((SECURITY, "Security", 4672), (SECURITY, "Security", 4778),
                                        ("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", 1)):
            for key in sorted(evtx.SYSTEM):
                with self.subTest(code=code, field=key):
                    rows = [(81, code, [(key, "private")], LOGGED),
                            (82, code, [(key.lower(), "private")], LOGGED),
                            (83, code, [], LOGGED)]
                    stream = io.BytesIO(sample_evtx.generate(rows, provider=provider, channel=channel))
                    warnings = []
                    event, = evtx.events(stream, warnings.append)
                    self.assertEqual(event["record_id"], 83)
                    self.assertEqual(len(warnings), 2)
                    for warning in warnings:
                        self.assertIn("ambiguous system fields", warning)
                        self.assertIn("offset", warning)
                        self.assertNotIn("private", warning)

    def test_logoff_target_and_subject_variant_preserve_role(self):
        for role in ("Target", "Subject"):
            name, luid = role + "UserName", role + "LogonId"
            self.check_raw(4647, [(name, "Casey"), (luid, hex64(42))], {name: "Casey", luid: "0x2a"})
        self.check_raw(4647, [("TargetLogonId", "12"), ("SubjectLogonId", "13")], {"TargetLogonId": "12"})
        self.check_raw(4647, [("TargetLogonId", "-"), ("SubjectLogonId", "13")], {})
        self.check_raw(4647, [("TargetLogonID", "1"), ("SubjectLogonId", "13")], {})
        self.check_raw(4647, [("TargetLogonId", "12"), ("TargetLogonId", "12"), ("SubjectLogonId", "9")], {})

    def test_security_event_channel_and_provider_are_required(self):
        for code, field in ROLES:
            fields = {field: "0x1", "PrivilegeList": "SeTcbPrivilege"}
            self.assertIsNone(compact(code, fields, channel="System"))
            self.assertIsNone(compact(code, fields, provider="Microsoft-Windows-Sysmon"))
            self.assertIsNone(compact(code, fields, provider=SECURITY.replace("S", "\u017f")))
            self.assertIsNone(compact(code, fields, channel="\u017fecurity"))
            self.assertIsNotNone(compact(code, fields, provider=SECURITY.upper(), channel="security"))
            stream = binary(code, fields.items(), channel="System")
            event, = evtx.events(stream, self.fail)
            self.assertEqual(event["data"], {})
            rows, coverage = [], {}
            evtx.read(stream, lambda **row: rows.append(row), self.fail, coverage=coverage)
            self.assertFalse(rows)
            self.assertEqual(coverage["decoded"], 1)

    def test_generic_security_and_sysmon_roles_remain_separate(self):
        fields = {"TargetLogonId": "11", "SubjectLogonId": "22", "TargetLinkedLogonId": "33"}
        for code in (4624, 4634, 4688):
            row = compact(code, dict(fields, LogonID="55", PrivilegeList="SeDebugPrivilege", CommandLine="private"))
            self.assertLessEqual(fields.items(), row["meta"].items())
            self.assertNotIn("LogonId", row["meta"])
            self.assertNotIn("PrivilegeList", row["meta"])
            self.assertNotIn("private", json.dumps(row))
        sysmon = compact(1, {"LogonId": "0x22", "PrivilegeList": "SeDebugPrivilege"},
                         "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational")
        self.assertEqual(sysmon["meta"]["LogonId"], "0x22")
        self.assertNotIn("PrivilegeList", sysmon["meta"])

    def test_generic_duplicate_ids_are_removed_before_projection(self):
        for code in (4624, 4634, 4688):
            for field in ("SubjectLogonId", "TargetLogonId", "TargetLinkedLogonId"):
                stream = binary(code, [(field, "0x9"), (field, "0x1"), ("TargetUserName", "Casey")])
                raw, = evtx.events(stream, self.fail)
                self.assertIn(field + "_1", raw["data"])
                meta = evtx.compact(raw)["meta"]
                self.assertNotIn(field, meta)
                self.assertEqual(meta["TargetUserName"], "Casey")
        data = {"SubjectLogonId": 3, "EventXML_SubjectLogonId": 2, "TargetLogonId": 4}
        row = compact(4688, data)["meta"]
        self.assertNotIn("SubjectLogonId", row)
        self.assertEqual(row["TargetLogonId"], 4)
        provider = "Microsoft-Windows-Sysmon"
        for alias in ("LogonID", "LogonId"):
            source = sample_evtx.generate([(91, 1, [("LogonId", hex64(3)), (alias, hex64(2))], LOGGED)],
                                          provider=provider, channel=provider + "/Operational")
            raw, = evtx.events(io.BytesIO(source), self.fail)
            self.assertNotIn("LogonId", evtx.compact(raw)["meta"])
