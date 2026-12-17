"""Check the demo's typed BinXML startup records and their timeline citations."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import case, evtx, sample, timeline
from strata.manager import readonly


KERNEL = "Microsoft-Windows-Kernel-General"
MARKERS = (
    (212, KERNEL, 12, "10:32:00.2000000", {"StartTime": "2026-03-12T10:32:00.1234567Z", "BootMode": 0}),
    (213, KERNEL, 13, "11:30:00.8000000", {"StopTime": "2026-03-12T11:30:00.7654321Z"}),
    (214, KERNEL, 12, "11:50:00.2000000", {"StartTime": "2026-03-12T11:50:00.1234567Z", "BootMode": 0}),
    (215, "EventLog", 6005, "11:50:05.0000000", {}),
    (216, "EventLog", 6008, "11:50:06.0000000", {}),
)


class BootDemoTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.inputs = self.root / "inputs"
        sample.generate(self.inputs)
        self.system = self.inputs / "System.evtx"

    def test_provider_filetimes_and_retrospective_shutdown(self):
        with self.system.open("rb") as stream:
            events = list(evtx.events(stream, self.fail))
        self.assertEqual([e["record_id"] for e in events], list(range(209, 217)))
        # EventLog 6008 carries localized text about a previous shutdown.
        # Keep its report time without interpreting that text as UTC.
        self.assertIn("11:30:03 AM".encode("utf-16-le"), self.system.read_bytes())
        for event, (record, provider, code, logged, fields) in zip(events[3:], MARKERS, strict=True):
            with self.subTest(record=record):
                self.assertEqual((event["provider"], event["event_id"]), (provider, code))
                self.assertEqual(event["time"], f"2026-03-12T{logged}Z")
                self.assertEqual(event["data"], fields)
                compact = evtx.compact(event)
                self.assertEqual(compact["time"], event["time"])
                self.assertEqual(compact["meta"], {
                    "Category": "Boot", "Computer": "demo.invalid", "Channel": "System",
                    "Provider": provider, "Event ID": code, "Record ID": record, **fields,
                })

    def test_timeline_cites_the_source_for_every_marker(self):
        database = self.root / "case.sqlite"
        case.build(self.inputs, database, demo=True)
        with closing(readonly(database)) as db:
            query = {"family": "Boot", "computer": "demo.invalid"}
            rows = timeline.page(db, query)["records"]
            starts = timeline.page(db, {**query, "event_id": "12"})["records"]
        self.assertEqual([json.loads(r["details"])["Record ID"] for r in starts], [212, 214])
        digest = sha256(self.system.read_bytes()).hexdigest()
        for row, (record, provider, code, logged, fields) in zip(rows, MARKERS, strict=True):
            with self.subTest(record=record):
                self.assertEqual((row["source"], row["sha256"]), (self.system.name, digest))
                self.assertEqual(row["locator"], f"EVTX record {record} · event {code}")
                self.assertEqual(row["time"], f"2026-03-12T{logged}Z")
                details = json.loads(row["details"])
                self.assertEqual((details["Provider"], details["Event ID"]), (provider, code))
                for key, value in fields.items():
                    self.assertEqual(details[key], value)
                self.assertNotIn("11:30:03 AM", row["details"])
