"""Boot evidence from synthetic EVTX records, including typed FILETIME payloads."""
import io
import json
import unittest

from strata import evtx, sample_evtx


KERNEL = "Microsoft-Windows-Kernel-General"
SECURITY = "Microsoft-Windows-Security-Auditing"
POWER = "Microsoft-Windows-Kernel-Power"
LOGGED = "2026-03-12T11:00:00.1000001Z"
REPORTED = "2026-03-12T10:59:57.7654321Z"
CASES = (
    (KERNEL, 12, "System", "start"),
    (KERNEL, 13, "System", "stop"),
    (SECURITY, 4608, "Security", "start"),
    (SECURITY, 4609, "Security", "stop"),
    ("EventLog", 6005, "System", "service_start"),
    ("EventLog", 6006, "System", "service_stop"),
    ("EventLog", 6008, "System", "unexpected"),
    (POWER, 41, "System", "unexpected"),
    ("User32", 1074, "System", "request"),
)
CONTEXT = {"Channel", "Computer", "Provider", "Category", "Event ID", "Record ID"}


def binary(provider, code, channel, fields):
    return io.BytesIO(sample_evtx.generate([(87, code, fields, LOGGED)], provider=provider, channel=channel))


def compact(provider, code, channel, data=None):
    return evtx.compact(dict(provider=provider, channel=channel, computer="demo.invalid",
                             time=LOGGED, event_id=code, record_id=87, data=data))


class BootEvtxTests(unittest.TestCase):
    def test_each_provider_has_its_own_payload_and_event_time(self):
        fields = [("StartTime", sample_evtx.filetime(REPORTED)), ("StopTime", sample_evtx.filetime(REPORTED)),
                  ("BootMode", sample_evtx.uint32(0)), ("BugcheckCode", sample_evtx.uint32(159)),
                  ("Data", ["private", "localized date"]), ("param1", "private"), ("param6", "private"),
                  ("CommandLine", "private"), ("ProcessName", "private"), ("UserName", "private"),
                  ("BootId", "99"), ("BugcheckParameter1", "private"), ("ShutdownTime", "private")]
        allowed = {12: {"StartTime": REPORTED, "BootMode": 0}, 13: {"StopTime": REPORTED},
                   41: {"BugcheckCode": 159}}
        for provider, code, channel, kind in CASES:
            with self.subTest(code=code):
                source = binary(provider, code, channel, fields)
                event, = evtx.events(source, self.fail)
                self.assertNotIn("private", json.dumps(event))
                self.assertEqual(event["data"], allowed.get(code, {}))
                rows, coverage = [], {}
                evtx.read(source, lambda **row: rows.append(row), self.fail, coverage=coverage)
                row, = rows
                self.assertEqual(row, evtx.compact(event))
                self.assertEqual(row["meta"], {"Provider": provider, "Computer": "demo.invalid",
                                                "Event ID": code, "Record ID": 87, "Channel": channel,
                                                "Category": "Boot", **allowed.get(code, {})})
                self.assertEqual(row["time"], LOGGED)
                self.assertEqual(row["locator"], f"EVTX record 87 · event {code}")
                self.assertEqual(coverage, {"decoded": 1, "first": LOGGED, "last": LOGGED})
                self.assertEqual(evtx.BOOT_EVENTS[provider.lower(), code], (channel.lower(), kind, row["action"]))

    def test_strict_provider_id_and_channel_while_preserving_decoded_counts(self):
        for provider, code, channel, _ in CASES:
            with self.subTest(code=code):
                self.assertEqual(compact(provider.lower(), code, channel.upper())["meta"]["Category"], "Boot")
                self.assertIsNone(compact("Other", code, channel))
                self.assertIsNone(compact(provider, float(code), channel))
                self.assertIsNone(compact(provider, str(code), channel))
                self.assertIsNone(compact(provider, code, None))
                self.assertIsNone(compact(provider, code, "\u017f" + channel[1:]))
                records, coverage = [], {}
                source = binary(provider, code, "Application", [("Message", "private")])
                evtx.read(source, lambda **item: records.append(item), self.fail, coverage=coverage)
                self.assertEqual(records, [])
                self.assertEqual(coverage["decoded"], 1)
        self.assertIsNone(compact(KERNEL.replace("K", "\u212a"), 12, "System"))
        self.assertIsNone(compact("Microsoft-Windows-Eventlog", 6008, "System"))
        self.assertIsNone(compact(POWER, 12, "System"))
        self.assertIsNone(compact(KERNEL, 41, "System"))
        self.assertIsNone(compact(None, 12, "System"))
        self.assertIsNone(compact(KERNEL, [12], "System"))

    def test_malformed_binxml_event_id_cannot_create_a_false_start(self):
        for code in ("+12", "1_2", "\u0661\u0662", " 12"):
            warnings = []
            source = binary(KERNEL, code, "System", [("StartTime", REPORTED)])
            self.assertFalse(list(evtx.events(source, warnings.append)))
            self.assertEqual(len(warnings), 1)
            self.assertIn("Unreadable EVTX record", warnings[0])

    def test_service_and_request_records_do_not_supply_boot_times_or_accounts(self):
        for provider, code, channel, _ in CASES:
            if code not in (12, 13, 41):
                data = {"Data": ["23:55:12", "30/04/2026"], "StartTime": REPORTED, "BootMode": 1,
                        "param7": "private", "SubjectUserName": "private", "TargetUserName": "private"}
                self.assertEqual(set(compact(provider, code, channel, data)["meta"]), CONTEXT)

    def test_ambiguous_or_invalid_times_leave_record_visible(self):
        for code, key in ((12, "StartTime"), (13, "StopTime")):
            for invalid in (None, False, 123, [], {}, {"unexpected": True}, REPORTED[:-1],
                            REPORTED[:-1] + "+00:00", REPORTED[:-1] + "8Z", "2026-02-29T00:00:00Z"):
                self.assertEqual(set(compact(KERNEL, code, "System", {key: invalid})["meta"]), CONTEXT)
            for data in (None, [], {}, {key: REPORTED, key + "_2": REPORTED}):
                self.assertEqual(set(compact(KERNEL, code, "System", data)["meta"]), CONTEXT)
            source = binary(KERNEL, code, "System", [(key, REPORTED), (key, LOGGED)])
            event, = evtx.events(source, self.fail)
            self.assertEqual(event["data"], {})
            self.assertEqual(evtx.compact(event)["time"], LOGGED)

    def test_boot_mode_and_bugcheck_code_are_unsigned_decimal_uint32s(self):
        for provider, code, key in ((KERNEL, 12, "BootMode"), (POWER, 41, "BugcheckCode")):
            for valid in (0, 1, "00001", 4294967295, "4294967295"):
                meta = compact(provider, code, "System", {key: valid})["meta"]
                self.assertEqual(meta[key], valid)
            for invalid in (False, 1.0, None, -1, 4294967296, "4294967296", "-1", "0x10", "1.0",
                            " 1", "1\n", "1\0", "1 private", "\u0661", [], {}):
                self.assertNotIn(key, compact(provider, code, "System", {key: invalid})["meta"])
            source = binary(provider, code, "System", [(key, "1"), (key, "2")])
            event, = evtx.events(source, self.fail)
            self.assertEqual(event["data"], {})

    def test_image_selection_still_uses_security_and_system_logs(self):
        for channel in ("System", "Security"):
            self.assertTrue(evtx.supported_log(channel + ".evtx"))
            self.assertTrue(evtx.supported_log("Archive-" + channel + "-2026-03-12.evtx"))
        for provider in (KERNEL, POWER, "User32", "EventLog"):
            self.assertFalse(evtx.supported_log(provider + "%4Operational.evtx"))
