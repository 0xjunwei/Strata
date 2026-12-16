"""EventLog 6011 has two positional names and a separate reporting computer."""
import io
import json
import unittest

from strata import evtx, sample_evtx


WHEN = "2026-03-12T07:05:01.9876543Z"
NAMES = ["Old-Capture", "Workstation-2"]
KEYS = {"PreviousName", "NewName"}


def compact(data, provider="EventLog", channel="System", code=6011, computer="Other.Example.invalid."):
    return evtx.compact(dict(provider=provider, channel=channel, computer=computer, time=WHEN,
                             event_id=code, record_id=187, data=data))


def binary(fields, *, channel="System"):
    return io.BytesIO(sample_evtx.generate([(187, 6011, fields, WHEN, "EventLog")], channel=channel))


class HostEventTests(unittest.TestCase):
    def test_two_positions_in_real_binxml_array(self):
        raw = binary([(None, NAMES), ("Arguments", "private"), ("Message", "private"),
                      ("UserName", "private"), ("SubjectUserSid", "private"), ("ProcessID", "99")])
        event, = evtx.events(raw, self.fail)
        self.assertEqual(event["data"], {"Data": NAMES})
        self.assertNotIn("private", json.dumps(event))
        row = evtx.compact(event)
        self.assertEqual(row, compact({"Data": NAMES}, computer="demo.invalid"))
        self.assertEqual(row["action"], "Computer name change recorded")
        self.assertEqual(row["time"], WHEN)
        self.assertEqual(row["locator"], "EVTX record 187 · event 6011")
        self.assertEqual(row["meta"], {
            "Provider": "EventLog", "Channel": "System", "Computer": "demo.invalid", "Category": "Host",
            "Record ID": 187, "Event ID": 6011, "PreviousName": NAMES[0], "NewName": NAMES[1]})

    def test_host_label_is_literal_and_bounded(self):
        for name in ("A", "PC-Output", "5-test-6", "Ab" * 31 + "9"):
            self.assertEqual(evtx.host_label(name), name)
        for name in (None, False, [], {}, 8, b"PC", "", " ", "7", "123", "a" * 64, "PC.", "PC.Example",
                     "-PC", "PC-", "PC_1", "PC/1", "PC\\1", " PC", "PC ", "PC,Test", "PC\x00", "PC\n",
                     "PC\t1", "A\u202eB", "Wörk", "P\u212a", "127.0.0.1", "P+Q"):
            with self.subTest(name=name):
                self.assertIsNone(evtx.host_label(name))
                for pair in ([name, "New"], ["Old", name]):
                    self.assertFalse(KEYS & compact({"Data": pair})["meta"].keys())

    def test_no_scalar_splitting_fallbacks_or_partial_names(self):
        for data in (None, [], {}, {"Data": "Old, New"}, {"Data": "Old\0New"}, {"Data": NAMES[:1]},
                     {"Data": tuple(NAMES)}, {"Data": [*NAMES, "extra"]}, {"Data": [NAMES, "New"]},
                     {"Data": NAMES, "Data_1": NAMES}, {"Data": NAMES, "Data_2": "extra"},
                     {"Data": "Old", "Data_1": "New"}, {"PreviousName": "Old", "NewName": "New"},
                     {"Message": "Changed from Old to New"}, {"param1": "Old", "param2": "New"}):
            with self.subTest(data=data):
                row = compact(data)
                self.assertEqual(row["action"], "Computer name change recorded")
                self.assertEqual(row["meta"]["Computer"], "Other.Example.invalid.")
                self.assertFalse((KEYS | {"Data"}) & row["meta"].keys())
        event = dict(provider="EventLog", channel="System", computer="Lab", time=WHEN,
                     event_id=6011, record_id=187)
        self.assertFalse(KEYS & evtx.compact(event)["meta"].keys())

    def test_duplicates_and_invalid_pairs_preserve_coverage_and_citation(self):
        for fields in ([(None, NAMES), (None, ["private", "extra"])], [(None, "private"), (None, "New")],
                       [(None, ["Old", "private@example.invalid"])], [(None, "Old, private")]):
            with self.subTest(fields=fields):
                raw = binary(fields)
                event, = evtx.events(raw, self.fail)
                self.assertEqual(event["data"], {})
                records, coverage = [], {}
                evtx.read(raw, lambda **item: records.append(item), self.fail, coverage=coverage)
                self.assertEqual(coverage, {"decoded": 1, "first": WHEN, "last": WHEN})
                row, = records
                self.assertEqual(row["locator"], "EVTX record 187 · event 6011")
                self.assertFalse(KEYS & row["meta"].keys())
                self.assertNotIn("private", json.dumps(row))

    def test_provider_channel_and_id_are_all_required(self):
        for provider, channel, code in (("Microsoft-Windows-Eventlog", "System", 6011),
                                        ("Other", "System", 6011), ("EventLog", "Security", 6011),
                                        ("EventLog", None, 6011), ("EventLog", "\u017fystem", 6011),
                                        ("EventLog", "System", 6011.0), ("EventLog", "System", 111)):
            with self.subTest(provider=provider, channel=channel, code=code):
                self.assertIsNone(compact({"Data": NAMES}, provider, channel, code))
        records, coverage = [], {}
        evtx.read(binary([(None, NAMES)], channel="Application"), lambda **row: records.append(row),
                  self.fail, coverage=coverage)
        self.assertFalse(records)
        self.assertEqual(coverage["decoded"], 1)

    def test_computer_is_never_derived_from_the_payload(self):
        for computer in ("", "Reporting.Subnet.invalid.", "OTHER", "Example"):
            meta = compact({"Data": ["Example", "example"]}, "EVENTLOG", "system", computer=computer)["meta"]
            self.assertEqual((meta["Computer"], meta["PreviousName"], meta["NewName"]),
                             (computer, "Example", "example"))
