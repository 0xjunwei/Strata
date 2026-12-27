"""Synthetic Defender Operational projections. Fixtures never come from a real log."""
import io
import json
import unittest

from strata import defender, evtx, sample_evtx


PROVIDER = "Microsoft-Windows-Windows Defender"
CHANNEL = PROVIDER + "/Operational"
STAMP = "2026-02-12T17:02:03.1002003Z"
ROOT = r"HKLM\SOFTWARE\Microsoft\Windows Defender"
SET = ROOT + r"\Scan\ScheduleDay"
FILE = r"D:\Updates\April (x64)\example.exe"
TOKEN = "{ae95429b-b134-49a4-b91a-4311e7117baa}"


def event(code, data, *, provider=PROVIDER, channel=CHANNEL):
    return evtx.compact(dict(provider=provider, event_id=code, channel=channel, time=STAMP,
                             computer="demo.invalid", record_id=97, data=data))


def binary(code, fields):
    raw = sample_evtx.generate([(97, code, fields, STAMP)], provider=PROVIDER, channel=CHANNEL)
    rows, issues = [], []
    evtx.read(io.BytesIO(raw), lambda **row: rows.append(row), issues.append, command_lines=True)
    if issues:
        raise AssertionError(issues)
    row, = rows
    return row


def exclusion(kind, target, value="0x0"):
    return ROOT + "\\Exclusions\\" + kind + "\\" + target + " = " + value


class DefenderProjection(unittest.TestCase):
    def test_both_settings_and_values_preserve_roles_and_spelling(self):
        before = r"Default\Scan\ScheduleDay"
        row = binary(5007, [("Old Value", before+" = 0x2"), ("New Value", SET+" = 3"),
                            ("CommandLine", "omit-this"), ("User", "omit-this")])
        meta = row["meta"]
        self.assertEqual((row["path"], row["time"]), ("Defender event 5007", STAMP))
        self.assertEqual(meta["Old setting"], before)
        self.assertEqual(meta["New setting"], SET)
        self.assertEqual((meta["Old value"], meta["New value"]), ("0x2", "3"))
        self.assertEqual((meta["Old field"], meta["New field"]), ("Parsed", "Parsed"))
        self.assertNotIn("omit-this", json.dumps(row))

    def test_empty_missing_ambiguous_and_hidden_are_different(self):
        row = binary(5007, [("Old Value", ""), ("New Value", SET+" = 0x0"), ("New Value", SET+" = 0x1")])
        self.assertEqual(row["meta"]["Old field"], "Empty")
        self.assertEqual(row["meta"]["New field"], "Ambiguous")
        self.assertNotIn("New value", row["meta"])
        meta = event(5007, {"New Value": r"N/A\Feature = "})["meta"]
        self.assertEqual((meta["Old field"], meta["New value"]), ("Missing", "Empty"))
        for value in ("0x100000000", "4294967296", "0xG", "0xA;other", "untrusted",
                      "0x42 = 0x0", "0x1\n", "https://example.invalid", "0x1\0"):
            with self.subTest(value=value):
                meta = event(5007, {"Old Value": exclusion("Paths", FILE, value)})["meta"]
                self.assertEqual(meta["Old field"], "Withheld")
                self.assertFalse({"Old setting", "Old exclusion", "Old value"} & meta.keys())

    def test_exclusions_never_assert_an_event_for_the_target_itself(self):
        for kind, target in (("TemporaryPaths", "\\\\?\\" + FILE), ("Paths", r"Z:\Lab"),
                             ("Paths", r"\\server\shared\資料"), ("Processes", FILE)):
            for side in ("Old", "New"):
                with self.subTest(kind=kind, side=side):
                    row = binary(5007, [(side+" Value", exclusion(kind, target))])
                    meta = row["meta"]
                    self.assertEqual(meta[side+" exclusion type"], kind)
                    self.assertEqual(meta[side+" exclusion"], target)
                    self.assertEqual(defender.exclusion_path(meta, side), target)
                    self.assertNotIn("Path", meta)
                    self.assertEqual(row["path"], "Defender event 5007")
                    for key, altered in (("setting", SET), ("exclusion type", "Extensions"),
                                         ("field", "Ambiguous"), ("value", "bad"), ("exclusion", "../file")):
                        self.assertIsNone(defender.exclusion_path({**meta, side+" "+key: altered}, side))
        for kind, value in (("Extensions", ".tmp"), ("Processes", "test.exe")):
            meta = event(5007, {"New Value": exclusion(kind, value)})["meta"]
            self.assertEqual(meta["New exclusion"], value)
            self.assertIsNone(defender.exclusion_path(meta, "New"))

    def test_hidden_settings_and_unsafe_commands_cannot_become_file_references(self):
        for raw in (exclusion("Unknown", FILE), exclusion("Processes", "test.exe -flag"),
                    exclusion("Paths", FILE+" arg"), exclusion("Paths", "https://example.invalid/a"),
                    exclusion("Paths", r"Z:\one\..\two"), exclusion("Paths", FILE+":stream"),
                    exclusion("Paths", r"Z:\one\name"+"\u202e"), exclusion("Paths", r"D:\a\password.txt"),
                    SET+" = key=omit-this", r"HKCU\Software\Vendor\Option = 0",
                    ROOT+r"\ApiKey = 0", ROOT+r"\Settings\..\Option = 0", "x"*2561,
                    ["invalid"], 7, None):
            with self.subTest(raw=repr(raw)[:45]):
                meta = event(5007, {"New Value": raw})["meta"]
                self.assertEqual(meta["New field"], "Withheld")
                self.assertEqual([key for key in meta if key.startswith("New ")], ["New field"])

    def test_blocked_changes_are_distinct_from_actual_state_changes(self):
        key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan\ScheduleDay"
        row = binary(5013, [("Value", key+" = 0x3(Not Applicable)"), ("Changed Type", "ignored"),
                            ("New Value", SET+" = 1")])
        self.assertIn("blocked", row["action"])
        self.assertEqual((row["meta"]["Blocked setting"], row["meta"]["Blocked value"]), (key, "0x3"))
        self.assertNotIn("New setting", row["meta"])
        for code, state in ((5000, "enabled"), (5001, "disabled"), (5009, "enabled"),
                            (5010, "disabled"), (5011, "enabled"), (5012, "disabled")):
            item = event(code, {"Path": FILE, "Detection User": "omit-this", "New Value": "omit-this"})
            self.assertTrue(item["action"].endswith(state))
            self.assertFalse({"Path", "Detection User", "New Value"} & item["meta"].keys())

    def test_restore_and_delete_are_separate_from_detection_and_action(self):
        fields = [("Path", "file:_"+FILE), ("User", "Casey"), ("Domain", "LAB"),
                  ("Threat Name", "Example:Win32/Sample.Z!x"), ("Threat ID", "708"),
                  ("Action Name", "omit-this"), ("Detection ID", TOKEN),
                  ("Error Description", "omit-this"), ("FWLink", "https://example.invalid/omit-this")]
        for code, label in ((1009, "Item restored from quarantine"), (1010, "Quarantine restore failed"),
                            (1011, "Item deleted from quarantine"), (1012, "Quarantine deletion failed")):
            row = binary(code, fields)
            self.assertEqual((row["action"], row["path"]), (label, FILE))
            self.assertEqual((row["meta"]["User"], row["meta"]["Domain"]), ("Casey", "LAB"))
            self.assertNotIn("omit-this", json.dumps(row))
            self.assertNotIn("Detection ID", row["meta"])
        for code in (1007, 1117):
            row = event(code, {"Action Name": "Quarantine", "Error Code": "0x0", "Detection ID": TOKEN,
                               "Detection Time": STAMP, "Process Name": FILE+" -flag", "User": "omit-this"})
            self.assertEqual(row["action"], "Threat action recorded")
            self.assertEqual(row["meta"]["Action Name"], "Quarantine")
            self.assertEqual(row["meta"]["Detection ID"], TOKEN)
            self.assertNotIn("Process Name", row["meta"])
            self.assertNotIn("User", row["meta"])
        self.assertNotIn("User", event(1009, {"Security_UserID": "S-1-5-18"})["meta"])

    def test_multi_resource_path_separates_unique_file_from_nonfile_data(self):
        url = "url:_https://example.invalid/omit-this"
        proc = "process:_pid:57,ProcessStart:130000000000000022"
        for raw in ("file:_"+FILE+";"+url, url+"; containerfile:_"+FILE, "file:_"+FILE+"; "+proc):
            row = binary(1116, [("Path", raw)])
            self.assertEqual(row["path"], FILE)
            self.assertNotIn("omit-this", json.dumps(row))
            if proc in raw:
                self.assertEqual(row["meta"]["Resource process ID"], 57)
                self.assertEqual(row["meta"]["Resource process start (raw)"], "130000000000000022")
                self.assertNotIn("ProcessId", row["meta"])
        for raw in (url+";file:_"+FILE, "file:_"+FILE+";other.txt", "file:_"+FILE+";file:_D:\\x.exe",
                    "file:_"+FILE+"; containerfile:_"+FILE, "file:_"+FILE+"; unknown:other", "url:_file:_"+FILE):
            self.assertNotIn("Path", event(1116, {"Path": raw})["meta"])
        for raw in (proc+"; "+proc, proc+"!", proc.replace("57", "4294967296")):
            self.assertNotIn("Resource process ID", event(1116, {"Path": raw})["meta"])

    def test_detection_clock_is_distinct_from_the_logged_instant(self):
        from strata import case, report

        for value in (STAMP, STAMP[:-1]+"00Z", STAMP[:-1]+"+00:00"):
            item = binary(1116, [("Detection Time", value)])
            self.assertEqual(item["meta"]["Detection Time"], value)
            self.assertEqual(item["time"], STAMP)
        for value in ("2026-02-30T17:02:03Z", STAMP[:-1]+"01Z", STAMP[:-1], "omit-this"):
            item = binary(1117, [("Detection Time", value), ("Detection ID", TOKEN)])
            self.assertEqual(item["time"], STAMP)
            meta = item["meta"]
            self.assertNotIn("Detection Time", meta)
            self.assertIn("Unusable", meta["Detection Time status"])
            self.assertEqual(meta.get("Detection Time (raw)"), None if value == "omit-this" else value)
            record = report.event_citation(case.EVENTS, meta)
            self.assertEqual(record["Detection Time status"], meta["Detection Time status"])
            self.assertNotIn("omit-this", json.dumps([item, record]))
        self.assertNotIn("Detection Time status", binary(1116, [("Detection ID", TOKEN)])["meta"])

    def test_quarantine_and_settings_citations_recheck_the_event_schema(self):
        from strata import case, report

        row = binary(1010, [("User", "Casey"), ("Domain", "LAB"), ("SID", "S-1-5-19"),
                            ("Error Code", "0x1"), ("Path", "file:_" + FILE)])
        meta = dict(row["meta"], Security_UserID="S-1-5-18", **{"Remediation User": "omit-this"})
        fields = report.event_citation(case.EVENTS, meta)
        self.assertIn("failed", fields["Defender interpretation"])
        self.assertEqual((fields["SID"], fields["Security_UserID"]), ("S-1-5-19", "S-1-5-18"))
        self.assertEqual(fields["Domain"], "LAB")
        self.assertEqual(fields["Resource type"], "file")
        self.assertNotIn("Remediation User", fields)
        self.assertNotIn("User", report.event_citation(case.EVENTS, dict(meta, Channel="Other")))
        change = binary(5007, [("New Value", exclusion("Paths", FILE)), ("Old Value", "omit-this")])
        meta = change["meta"]
        fields = report.event_citation(case.EVENTS, meta)
        self.assertEqual((fields["Old field"], fields["New exclusion"]), ("Withheld", FILE))
        meta["New exclusion type"] = "Processes"
        fields = report.event_citation(case.EVENTS, meta)
        self.assertEqual(fields["New field"], "Withheld")
        self.assertNotIn("New exclusion", fields)
        blocked = binary(5013, [("Value", exclusion("Processes", FILE))])
        fields = report.event_citation(case.EVENTS, blocked["meta"])
        self.assertEqual(fields["Blocked exclusion"], FILE)
        self.assertNotIn("New exclusion", fields)

    def test_disputed_alert_fields_are_named_without_retaining_rejected_values(self):
        fields = [("Detection ID", TOKEN), ("Path", FILE), ("Path", FILE),
                  ("Action Name", "omit-this"), ("action name", "omit-this")]
        row = binary(1117, fields)
        meta = row["meta"]
        self.assertEqual(meta["Defender fields omitted"], "Action Name, Path")
        self.assertEqual(meta["Detection ID"], TOKEN)
        self.assertNotIn("Path", meta)
        self.assertNotIn("omit-this", json.dumps(row))

    def test_provider_channel_and_collisions_are_checked(self):
        for code in defender.STRICT:
            for channel in ("System", CHANNEL+" ", CHANNEL.replace("s", "ſ")):
                self.assertIsNone(event(code, {}, channel=channel))
            self.assertIsNone(event(code, {}, provider=PROVIDER.replace("s", "ſ")))
            for name in ("Channel_2", "Provider_Name_1", "EventID_2"):
                self.assertIsNone(event(code, {name: "ambiguous"}))
        row = binary(1009, [("Path", FILE), ("Path", FILE), ("User", "A"), ("user", "B")])
        self.assertFalse({"Path", "User"} & row["meta"].keys())
