"""Offline synthetic Windows profile events and scoped Registry leads."""
from contextlib import closing
from csv import DictReader
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import (assistant, case, combined, evtx, investigation, network_profiles as profiles,
                    notebook, report, sample_evtx as sample, sample_registry as reg, timeline)
from strata.manager import readonly

GUID = reg.NETWORK_KEY.rsplit("\\", 1)[1]
LOG = "Microsoft-Windows-NetworkProfile%4Operational.evtx"
MODE = "network-profiles"
ARGS = {"activity": "profile-events", "family": profiles.FAMILY}


class ProfileEvents(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "input"
        self.folder.mkdir()
        self.db = self.root / "profile.sqlite"
        self.raw = sample.network_profile_events()
        (self.folder / LOG).write_bytes(self.raw)

    def test_typed_fields_clock_and_log_selection(self):
        self.assertTrue(evtx.supported_log(LOG))
        self.assertTrue(evtx.supported_log("Archive-"+LOG[:-5]+"-2025.evtx"))
        self.assertFalse(evtx.supported_log(LOG+".evtx"))
        rows, coverage = [], {}
        evtx.read(BytesIO(self.raw), lambda **row: rows.append(row), self.fail, coverage=coverage, command_lines=True)
        first, last = rows
        self.assertEqual(coverage, {"decoded": 2, "first": "2025-11-02T05:30:00.1234567Z",
                                    "last": "2025-11-02T06:30:00.1234567Z"})
        self.assertEqual([r["action"] for r in rows], list(profiles.EVENTS.values()))
        self.assertEqual(first["meta"]["Profile GUID"], GUID)
        self.assertEqual(last["meta"]["Profile GUID"], GUID[1:-1])
        self.assertEqual(first["meta"]["Category code"], 0)
        self.assertEqual(first["meta"]["Type code"], 6)
        self.assertEqual(first["meta"]["State code"], 1)
        self.assertNotIn("OMIT_TOKEN", str(rows))
        self.assertNotIn("OMIT_TOKEN", str(list(evtx.events(BytesIO(self.raw)))))

    def test_reject_wrong_channel_and_spoofed_headers(self):
        event = next(evtx.events(BytesIO(self.raw)))
        for change in ({"provider": "other"}, {"channel": ""}, {"channel": "System"},
                       {"event_id": 10002}, {"event_id": 10000.0}, {"record_id": True},
                       {"record_id": 2**64}, {"record_id": 0}, {"data": {"Computer_1": "bad"}}):
            self.assertIsNone(evtx.compact({**event, **change}))
        row = dict(Provider_Name=profiles.PROVIDER, Channel=profiles.CHANNEL, EventID=10000,
                   EventRecordID=1, Name="Example", Guid=GUID)
        for bad in ({"EventID": "+10000"}, {"EventID_1": "10001"}, {"EventRecordID": 1.4},
                    {"Channel_1": "Security"}, {"Computer_1": "host"}):
            with self.assertRaises(ValueError):
                evtx._normalize({**row, **bad})
        self.assertEqual(evtx._normalize(dict(row, Channel="wrong"))["data"], {})
        undated = evtx.compact(evtx._normalize(row))
        self.assertIsNone(undated["time"])
        self.assertIn("Invalid", undated["meta"]["Event creation status"])

    def test_bad_roles_never_become_guid_leads(self):
        event = next(evtx.events(BytesIO(self.raw)))
        for guid in ("{00000000-0000-0000-0000-000000000000}", "ffffffff-ffff-ffff-ffff-ffffffffffff",
                     " "+GUID, GUID+"x", GUID[:-1], [GUID], None):
            self.assertIsNone(profiles.guid_key(guid))
        for data in ({"Guid": GUID, "Guid_1": GUID}, {"GUID": GUID, "Guid": GUID}, {"Guid": GUID+"x"}):
            warnings = []
            row = evtx.compact(dict(event, data=dict(data, Name="OMIT_TOKEN\n", Type=True, State=-1,
                                                      Category="0x100000000")), warn=warnings.append)
            self.assertEqual(row["path"], "Network profile event 10000")
            self.assertEqual(row["meta"]["Profile fields omitted"], "Category, Guid, Name, State, Type")
            self.assertTrue(warnings)
            self.assertNotIn("OMIT_TOKEN", str((warnings, row)))
        raw = sample.generate([(8, 10001, [("Guid", GUID), ("Guid", GUID), ("Name", "Example / Guest")],
                                "2025-11-02T02:00:00.0000000Z")], provider=profiles.PROVIDER, channel=profiles.CHANNEL)
        (self.folder / LOG).write_bytes(raw)
        (self.folder / "SOFTWARE").write_bytes(reg.network_profiles())
        case.build(self.folder, self.db)
        event, _ = investigation.scan([self.db], MODE, "Example / Guest")["records"]
        self.assertEqual(event["details"]["Registry lead"], "No usable profile GUID")
        self.assertEqual(event["details"]["Profile fields omitted"], "Guid")

    def test_guid_matches_are_scoped_and_revalidated(self):
        (self.folder / "SOFTWARE").write_bytes(reg.network_profiles())
        case.build(self.folder, self.db)
        review = investigation.scan([self.db], MODE, GUID[1:-1])
        first, last, snapshot = review["records"]
        csv_rows = list(DictReader(StringIO(investigation.export_csv(review).decode("utf-8-sig"))))
        for expected, saved in zip(review["records"], csv_rows, strict=True):
            self.assertEqual(json.loads(saved["details"]), expected["details"])
            self.assertEqual(saved["locator"], expected["locator"])
            self.assertEqual(saved["sha256"], expected["sha256"])
        self.assertIsNone(snapshot["time"])
        self.assertEqual(first["details"]["Label comparison"], "Recorded names differ")
        self.assertNotIn("Label comparison", last["details"])
        for row in (first, last):
            self.assertEqual(row["details"]["Registry lead"], f"Same GUID in this case · R{snapshot['id']}")
            self.assertEqual(row["host"], "demo.invalid")
            self.assertFalse(row["stages"])
        only, = investigation.scan([self.db], MODE, "Example / <Guest>")["records"]
        self.assertEqual(only["matches"], {"Network name": "Example / <Guest>"})
        self.assertIn("No matching", only["details"]["Registry lead"])
        dated = investigation.scan([self.db], MODE, GUID, start="2025-11-02T05:00")["records"]
        self.assertEqual(len(dated), 2)
        self.assertTrue(all("No matching" in r["details"]["Registry lead"] for r in dated))
        profile = evtx.compact(next(evtx.events(BytesIO(self.raw))))
        fields = profile["meta"]
        for bad in ({"Profile fields omitted": "Guid"}, {"Channel": "other"}, {"Record ID": 99},
                    {"Profile GUID": "bad"}, {"Event ID": 10001}, {"Network name": "mismatch"}):
            self.assertFalse(profiles.event_match(profile["action"], profile["locator"], profile["path"],
                                                  {**fields, **bad}, GUID))
        self.assertNotIn("Profile GUID", report.event_citation(case.EVENTS, dict(fields, Channel="other")))
        (self.folder / "SOFTWARE").unlink()
        other = self.root / "other.sqlite"
        case.build(self.folder, other)
        rows = investigation.scan([self.db, other], MODE, GUID)["records"]
        self.assertEqual(sum("No matching" in r["details"].get("Registry lead", "") for r in rows), 2)
        for sub in ("first", "second"):
            (self.folder / sub).mkdir()
            (self.folder / sub / "SOFTWARE").write_bytes(reg.network_profiles())
        multi = self.root / "multi.sqlite"
        case.build(self.folder, multi)
        rows = investigation.scan([multi], MODE, GUID)["records"]
        self.assertEqual(sum("Multiple Registry" in r["details"].get("Registry lead", "") for r in rows), 2)

    def test_timeline_findings_reports_and_masked_assistant(self):
        (self.folder / "SOFTWARE").write_bytes(reg.network_profiles())
        case.build(self.folder, self.db)
        before = self.db.read_bytes()
        self.assertNotIn(b"OMIT_TOKEN", before)
        notes = notebook.Notebook(self.root / "library")
        filters = dict(ARGS, computer="demo.invalid", event_id="10000", record_id="301", time_scope="dated")
        with closing(readonly(self.db)) as db:
            self.assertEqual(len(timeline.page(db, ARGS)["records"]), 2)
            self.assertEqual(timeline.histogram(db, ARGS)["undated"], 0)
            for args in ({"activity": "network"}, {"time_scope": "undated"}, {"record_id": "302"},
                         {"family": "Service"}, {"start": "2025-11-02T06:00"}):
                self.assertFalse(timeline.page(db, {**filters, **args})["records"])
            saved, = json.loads(b"".join(timeline.export(db, filters, "json")))["records"]
            csv, = DictReader(StringIO(b"".join(timeline.export(db, filters, "csv")).decode("utf-8-sig")))
            self.assertEqual(saved["details"], json.loads(csv["details"]))
            self.assertEqual(saved["name"], "Example / <Guest>")
            self.assertTrue(saved["entity"].startswith("artifact:"))
            self.assertEqual(saved["sha256"], sha256(self.raw).hexdigest())
            self.assertEqual(saved["locator"], "EVTX record 301 · event 10000")
            self.assertEqual(saved["time"], "2025-11-02T05:30:00.1234567Z")
        notes.save(self.db, saved["id"], "Check source host")
        args = dict(filters, scope="findings")
        other = self.root / "second.sqlite"
        case.build(self.folder, other, title="Second host")
        paths = [self.db, other]
        selection = combined.page(paths, filters, lambda _: notes)
        self.assertEqual(len(selection["records"]), 2)
        preview = assistant.combined_preview(paths, lambda _: notes, {
            "peers": ["other"], "filters": dict(filters, reviewed=selection["fingerprint"], offset=0),
            "rows": [[r["case_index"], r["id"]] for r in selection["records"]]})
        for term in ("Guest", GUID[1:-1], "Check source host", "demo.invalid", LOG):
            self.assertNotIn(term, json.dumps(preview))
        page = combined.page(paths, args, lambda _: notes)
        self.assertEqual(len(page["records"]), 1)
        for fmt in ("csv", "json"):
            out = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            for term in ("Check source host", GUID, "EVTX record 301", "05:30:00.1234567Z", saved["sha256"]):
                self.assertIn(term.encode(), out)
            self.assertNotIn(b"OMIT_TOKEN", out)
        html = report.render(notes.report(self.db))
        self.assertIn(GUID.encode(), html)
        self.assertIn(b"Check source host", html)
        self.assertNotIn(b"<Guest>", html)
        for args in ({"scope": "findings"}, {"scope": "timeline", "filters": ARGS, "paths": True, "details": True}):
            masked = json.dumps(assistant.preview(self.db, notes, args))
            for term in ("Guest", GUID[1:-1], "Check source host", "OMIT_TOKEN"):
                self.assertNotIn(term, masked)
        self.assertEqual(self.db.read_bytes(), before)
        self.assertEqual((self.folder / LOG).read_bytes(), self.raw)
