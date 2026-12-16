"""Exercise the demonstration clock evidence from raw BinXML through case import."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import case, evtx, sample, timeline
from strata.manager import readonly


class ClockDemoTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.inputs = self.root / "inputs"
        sample.generate(self.inputs)

    def test_two_logs_describe_one_rollback_and_a_separate_adjustment(self):
        with (self.inputs / "Security.evtx").open("rb") as stream:
            security = list(evtx.events(stream, self.fail))
        with (self.inputs / "System.evtx").open("rb") as stream:
            system = list(evtx.events(stream, self.fail))
        audit, = [e for e in security if e["event_id"] == 4616]
        paired, single = [e for e in system if e["event_id"] == 1]
        rows = (audit, paired, single)
        self.assertEqual({e["computer"] for e in rows}, {"demo.invalid"})
        self.assertEqual((audit["channel"], audit["provider"]), ("Security", "Microsoft-Windows-Security-Auditing"))
        for e in (paired, single):
            self.assertEqual((e["channel"], e["provider"]), ("System", "Microsoft-Windows-Kernel-General"))
        self.assertEqual([e["record_id"] for e in rows], [52, 210, 211])
        previous = next(e for e in security if e["record_id"] == 51)
        self.assertEqual(previous["event_id"], 4688)
        self.assertLess(security.index(previous), security.index(audit))
        self.assertLess(audit["time"], previous["time"])
        self.assertEqual(audit["data"]["PreviousTime"], paired["data"]["OldTime"])
        self.assertEqual(audit["data"]["NewTime"], paired["data"]["NewTime"])
        self.assertEqual(audit["data"]["ProcessName"], paired["data"]["ProcessName"])
        self.assertEqual(int(audit["data"]["ProcessId"], 16), int(paired["data"]["ProcessID"]))
        self.assertNotEqual(audit["time"], paired["time"])
        self.assertLess(audit["data"]["NewTime"], audit["data"]["PreviousTime"])
        self.assertGreater(single["data"]["NewTime"], single["data"]["OldTime"])
        self.assertFalse(any(e["data"]["NewTime"] == single["data"]["NewTime"] for e in security
                             if e["event_id"] == 4616))

    def test_import_keeps_source_record_ids_and_unadjusted_utc_timestamps(self):
        out = self.root / "demo.sqlite"
        case.build(self.inputs, out, demo=True)
        with closing(readonly(out)) as db:
            rows = timeline.page(db, {"family": "Clock"})["records"]
        expected = [
            ("System.evtx", 210, 1, "09:09:00.1240000", "09:14:00.1234567", "09:09:00.1234567"),
            ("Security.evtx", 52, 4616, "09:09:00.1250000", "09:14:00.1234567", "09:09:00.1234567"),
            ("System.evtx", 211, 1, "10:14:20.1260000", "10:14:20.0000001", "10:14:20.1250001"),
        ]
        self.assertEqual(len(rows), len(expected))
        for row, (source, record, code, created, old, new) in zip(rows, expected, strict=True):
            with self.subTest(source=source, record=record):
                fields = json.loads(row["details"])
                self.assertEqual((row["source"], fields["Record ID"], fields["Event ID"]), (source, record, code))
                self.assertEqual(row["sha256"], sha256((self.inputs / source).read_bytes()).hexdigest())
                self.assertEqual(row["locator"], f"EVTX record {record} · event {code}")
                self.assertEqual((fields["Category"], row["action"]), ("Clock", "System time change recorded"))
                self.assertEqual(row["time"], f"2026-03-12T{created}Z")
                self.assertEqual(fields["PreviousTime" if code == 4616 else "OldTime"], f"2026-03-12T{old}Z")
                self.assertEqual(fields["NewTime"], f"2026-03-12T{new}Z")
