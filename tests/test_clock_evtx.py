"""Synthetic Security and Kernel-General clock-change records."""
import io
import json
import struct
import unittest

from strata import evtx, sample_evtx


SECURITY = "Microsoft-Windows-Security-Auditing"
KERNEL = "Microsoft-Windows-Kernel-General"
CREATED = "2026-03-12T10:01:02.7654321Z"
PREVIOUS = "2026-03-12T10:00:00.0000008Z"
CURRENT = "2026-03-12T10:00:00.0000007Z"
IMAGE = r"C:\Windows\System32\svchost.exe"


def observation(provider, channel, code, **data):
    return evtx.compact(dict(provider=provider, channel=channel, event_id=code, record_id=79,
                             computer="demo.invalid", time=CREATED, data=data))


def stream(provider, channel, code, fields):
    return io.BytesIO(sample_evtx.generate([(79, code, fields, CREATED)], provider=provider, channel=channel))


class ClockEventTests(unittest.TestCase):
    def test_whole_seconds_padding_and_exact_filetime_precision(self):
        for stamp, expected in (("", "0000000"), (".8", "8000000"), (".000941900", "0009419"),
                                (".12345670", "1234567"), (".0000001", "0000001")):
            self.assertEqual(evtx.clock_time(f"2024-02-29T23:59:59{stamp}Z"),
                             f"2024-02-29T23:59:59.{expected}Z")
        for ticks in (0, 1, 9, 10, 9999999):
            time = evtx._filetime(io.BytesIO(struct.pack("<Q", ticks)))
            self.assertEqual(evtx.clock_time(time), f"1601-01-01T00:00:00.{ticks:07d}Z")

    def test_reject_non_utc_invalid_calendar_dates_and_subtick_precision(self):
        for stamp in (True, 3, {}, [], None, b"2026-02-10T00:00:00Z", "1500-01-01T00:00:00Z",
                      "2023-02-29T00:00:00Z", "2025-02-10T24:00:00Z", "2025-02-10T12:00:60Z",
                      "2025-02-10T00:00:00.00000001Z", "2025-02-10T00:00:00.123456701Z",
                      "2025-02-10T00:00:00.1234567000Z", "2025-02-10T00:00:00.Z",
                      "2025-02-10T00:00:00+00:00", "2025-02-10T00:00:00z", "2025-02-10T00:00:00",
                      "2025-02-10 00:00:00Z", "2025-02-10T00:00:0\u0661Z", CURRENT + "\n",
                      CURRENT + "\0", " " + CURRENT):
            with self.subTest(stamp=stamp):
                self.assertIsNone(evtx.clock_time(stamp))

    def check_record(self, provider, channel, code, expected, **fields):
        fields.update(Message="private", CommandLine="private", Arguments="private",
                      TaskContent="<private/>", Execution_ProcessID="45", Security_UserID="S-1-5-18")
        binary = stream(provider, channel, code, list(fields.items()))
        raw, = evtx.events(binary, self.fail)
        self.assertEqual(raw["data"], expected)
        self.assertNotIn("private", json.dumps(raw))
        row = evtx.compact(raw)
        self.assertEqual(row["meta"]["Category"], "Clock")
        self.assertEqual(row["action"], "System time change recorded")
        self.assertEqual(row["time"], CREATED)
        self.assertEqual(row["locator"], f"EVTX record 79 · event {code}")
        self.assertEqual(row, observation(provider, channel, code, **fields))
        self.assertNotIn("private", json.dumps(row))
        self.assertLessEqual(expected.items(), row["meta"].items())
        records, bounds = [], {}
        evtx.read(binary, lambda **item: records.append(item), self.fail, coverage=bounds)
        self.assertEqual(records, [row])
        self.assertEqual(bounds, {"decoded": 1, "first": CREATED, "last": CREATED})

    def test_security_pair_and_subject_are_distinct_from_writer_and_event_time(self):
        fields = dict(PreviousTime=PREVIOUS, NewTime=CURRENT, SubjectUserName="Zoë",
                      SubjectDomainName="NORTHWIND", SubjectLogonId="0x00FE", SubjectUserSid="S-1-5-21-9-10-11-12",
                      ProcessId="0x07a4", ProcessName=IMAGE)
        self.check_record(SECURITY, "Security", 4616, fields, **fields, OldTime=CURRENT,
                          TargetUserName="private", ProcessID="212", Reason="3")

    def test_provider_clock_literals_survive_projection_without_free_text(self):
        padded = CURRENT[:-1] + "00Z"
        whole = PREVIOUS[:19] + "Z"
        fields = {"PreviousTime": evtx.clock_time(whole), "NewTime": CURRENT,
                  "Recorded PreviousTime": whole, "Recorded NewTime": padded}
        self.check_record(SECURITY, "Security", 4616, fields, PreviousTime=whole, NewTime=padded,
                          **{"Recorded NewTime": "private"})
        record, = evtx.events(stream(KERNEL, "System", 1, [("NewTime", CURRENT),
                                ("Recorded NewTime", padded)]), self.fail)
        self.assertEqual(record["data"], {"NewTime": CURRENT})

    def test_kernel_pairs_with_and_without_optional_fields(self):
        fields = dict(OldTime=PREVIOUS, NewTime=CURRENT)
        self.check_record(KERNEL, "System", 1, fields, **fields)
        fields.update(ProcessID="1234", ProcessName=IMAGE, Reason="5")
        self.check_record(KERNEL, "System", 1, fields, **fields, PreviousTime=CURRENT,
                          SubjectUserName="private", ProcessId="0xf03", SubjectLogonId="0x123")

    def test_malformed_or_duplicate_clock_fields_leave_the_record_incomplete(self):
        fields = [("PreviousTime", PREVIOUS), ("PreviousTime", CURRENT), ("NewTime", CURRENT)]
        record, = evtx.events(stream(SECURITY, "Security", 4616, fields), self.fail)
        self.assertEqual(record["data"], {"NewTime": CURRENT})
        row = observation(KERNEL, "System", 1, OldTime="malformed", PreviousTime=PREVIOUS, NewTime=CURRENT)
        self.assertEqual(row["time"], CREATED)
        self.assertEqual(row["meta"]["NewTime"], CURRENT)
        self.assertNotIn("OldTime", row["meta"])
        self.assertNotIn("PreviousTime", row["meta"])

    def test_provider_channel_and_event_id_are_all_required(self):
        for provider, channel, code in ((KERNEL, "Security", 1), (SECURITY, "System", 4616),
                                        (SECURITY, "Security", 1), (KERNEL, "System", 4616),
                                        (KERNEL, None, 1), (KERNEL, "System", True),
                                        (KERNEL, "\u017fystem", 1), (SECURITY.replace("s", "\u017f"), "Security", 4616),
                                        ("Unrelated", "System", 1)):
            self.assertIsNone(observation(provider, channel, code, OldTime=PREVIOUS, NewTime=CURRENT))
        self.assertEqual(observation(KERNEL.upper(), "sYsTeM", 1)["meta"]["Category"], "Clock")
        other = observation("Microsoft-Windows-Sysmon", "System", 1, OldTime=PREVIOUS, NewTime=CURRENT)
        self.assertEqual(other["action"], "Process created")
        self.assertFalse({"OldTime", "NewTime"} & other["meta"].keys())

    def test_reject_other_context_and_malformed_values(self):
        for value in (True, -1, 2**32, "0x1", "5.1", " 1", ["1"], "private"):
            meta = observation(KERNEL, "System", 1, Reason=value, ProcessID=value,
                               ProcessName=IMAGE + " --private", SubjectUserName="private")["meta"]
            self.assertFalse({"Reason", "ProcessID", "ProcessName", "SubjectUserName"} & meta.keys())
        meta = observation(SECURITY, "Security", 4616, SubjectUserName="private\nname",
                           SubjectDomainName="https://private", SubjectUserSid="S-1-5-4294967296",
                           SubjectLogonId=2**64, ProcessId="0x100000000", ProcessName="https://private/a.exe")["meta"]
        self.assertFalse({"SubjectUserName", "SubjectDomainName", "SubjectUserSid", "SubjectLogonId",
                          "ProcessId", "ProcessName"} & meta.keys())

    def test_recorded_ids_and_quoted_images_are_kept_without_arguments(self):
        meta = observation(SECURITY, "Security", 4616, ProcessId=2**32-1,
                           SubjectLogonId="0xffffffffffffffff", ProcessName=f'"{IMAGE}" --private')["meta"]
        self.assertEqual(meta["SubjectLogonId"], "0xffffffffffffffff")
        self.assertEqual(meta["ProcessId"], 2**32-1)
        self.assertEqual(meta["ProcessName"], IMAGE)
        meta = observation(KERNEL, "System", 1, ProcessID=0, Reason=0)["meta"]
        self.assertEqual((meta["ProcessID"], meta["Reason"]), (0, 0))
