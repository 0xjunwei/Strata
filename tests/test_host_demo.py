"""Exercise the demo's computer name change from BinXML through timeline filters."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import case, evtx, sample, timeline
from strata.manager import readonly


class HostDemoTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.inputs = self.root / "inputs"
        sample.generate(self.inputs)
        self.system = self.inputs / "System.evtx"

    def test_unnamed_string_array_precedes_both_clock_records(self):
        with self.system.open("rb") as stream:
            rename, rollback, adjustment = [e for e in evtx.events(stream, self.fail)
                                            if e["event_id"] in (6011, 1)]
        self.assertEqual((rename["provider"], rename["channel"], rename["event_id"]),
                         ("EventLog", "System", 6011))
        self.assertEqual(rename["data"], {"Data": ["DEMO-OLD", "DEMO"]})
        self.assertEqual(rename["computer"], "demo.invalid")
        self.assertEqual([event["record_id"] for event in (rename, rollback, adjustment)], [209, 210, 211])
        for event in (rollback, adjustment):
            self.assertEqual((event["provider"], event["event_id"]), ("Microsoft-Windows-Kernel-General", 1))
            self.assertLess(rename["time"], event["time"])

    def test_recorded_computer_remains_distinct_from_both_names(self):
        out = self.root / "demo.sqlite"
        case.build(self.inputs, out, demo=True)
        with closing(readonly(out)) as db:
            source, = (s for s in case.summary(db)["sources"] if s["path"] == "System.evtx")
            self.assertEqual((source["log_range"]["decoded"], source["n"]), (8, 8))
            scope = {"family": "Host", "provider": "EventLog", "event_id": "6011"}
            row, = timeline.page(db, {**scope, "computer": "demo.invalid"})["records"]
            for name in ("DEMO-OLD", "DEMO"):
                self.assertEqual(timeline.page(db, {**scope, "computer": name})["total"], 0)
        self.assertEqual(row["source"], self.system.name)
        self.assertEqual(row["sha256"], sha256(self.system.read_bytes()).hexdigest())
        self.assertEqual(row["locator"], "EVTX record 209 · event 6011")
        self.assertEqual(row["time"], "2026-03-12T08:50:00.0000000Z")
        self.assertEqual(row["action"], "Computer name change recorded")
        fields = json.loads(row["details"])
        self.assertEqual((fields["Computer"], fields["PreviousName"], fields["NewName"]),
                         ("demo.invalid", "DEMO-OLD", "DEMO"))
        self.assertEqual((fields["Channel"], fields["Record ID"]), ("System", 209))
