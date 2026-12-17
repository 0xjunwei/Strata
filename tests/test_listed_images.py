"""Exercise named stream ownership through the complete case importer."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, indicator_report, indicators, observables, report, sample, timeline, zone
from tests.test_images import ewf_part
from tests.test_vmdk import descriptor
from tests.test_zone_list import listed_files
from tests.test_zone_ntfs import LONG_VALUE, VALUE, changed, zone_disk


def disk_with(records):
    disk = bytearray(zone_disk())
    for slot, raw in records.items():
        start = 4096 + 1024 * slot
        disk[start:start + 1024] = raw
    return bytes(disk)


class ListedImages(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "collection"
        self.folder.mkdir()

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def check_index(self, path, stream_content, physical):
        out = self.root / (path.name + ".sqlite")
        summary = case.build(path, out)
        source, = (s for s in summary["sources"] if s["kind"] == zone.KIND)
        self.assertEqual(source["issues"], 0, source)
        self.assertEqual(source["sha256"], sha256(stream_content).hexdigest())
        with closing(sqlite3.connect(out)) as db:
            row, = timeline.page(db, {"reference": "6:2", "activity": "zone"})["records"]
            data = json.loads(row["details"])
            self.assertIsNone(row["time"])
            self.assertIn("$ATTRIBUTE_LIST 6:2", row["locator"])
            self.assertEqual(data["Stream FILE reference"], physical)
            self.assertEqual(data["Attribute list base"], "6:2")
            self.assertEqual(data["Attribute list entries"], 4)
            self.assertEqual(data["Target path"], r"\notes.txt")
            self.assertEqual(len(data["Attribute list SHA-256"]), 64)
            file, = case.search(db, "notes.txt")
            self.assertEqual(file["entity"], "ntfs:6:2")
            self.assertEqual({e["kind"] for e in case.history(db, file["id"])}, {case.ZONE, "MFT"})
            self.assertFalse(db.execute("SELECT name FROM sqlite_master WHERE name IN ('queue','related')").fetchall())
        return data

    def test_nonresident_extension_on_all_disk_formats(self):
        disk = disk_with(listed_files(external_data=True))
        raw = self.write("image.dd", disk)
        e01 = self.write("image.E01", ewf_part(1, disk[:32768], len(disk), False))
        e02 = self.write("image.E02", ewf_part(2, disk[32768:], len(disk), True))
        flat = self.write("image-flat.vmdk", disk)
        vmdk = self.write("image.vmdk", descriptor(f'RW {len(disk)//512} FLAT "image-flat.vmdk" 0'))
        original = {f: f.read_bytes() for f in (raw, e01, e02, flat, vmdk)}
        results = [self.check_index(path, LONG_VALUE, "7:3") for path in (raw, e01, vmdk)]
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0], results[2])
        self.assertEqual({f: f.read_bytes() for f in original}, original)

    def test_extension_before_named_base(self):
        def move(entries):
            entries[-1] = changed(entries[-1], 16, "Q", 3 << 48 | 4)
        records = listed_files(change=move)
        records[4] = changed(records.pop(7), 44, "I", 4)
        records[7] = sample.file_record(7, "unrelated", "09:34")
        disk = disk_with(records)
        self.write("collection/$MFT", disk[4096:12288])
        data = self.check_index(self.folder, VALUE, "4:3")
        self.assertEqual(data["Attribute list FILEs"], ["6:2", "4:3"])

    def test_missing_extension_never_releases_resident_candidate(self):
        raw = disk_with(listed_files(on_extension=False))
        self.write("collection/$MFT", raw[4096:4096 + 7 * 1024])
        result = case.build(self.folder, self.root / "missing.sqlite")
        zone_source, = (s for s in result["sources"] if s["kind"] == zone.KIND)
        self.assertTrue(zone_source["issues"])
        self.assertEqual(zone_source["n"], 0)
        self.assertIsNone(zone_source["sha256"])

    def test_compact_citations_retain_list_ownership_without_urls(self):
        sample.generate(self.root / "demo")
        out = self.root / "demo.sqlite"
        case.build(self.root / "demo", out, demo=True)
        sweep = indicators.scan([out], observables.parse("domain,assets.northwind.invalid"))
        match, = sweep["cases"][0]["results"][0]["samples"]
        citation = match["zone"]
        self.assertEqual(citation["Attribute list base"], "6:3")
        self.assertEqual(citation["Stream FILE reference"], "10:2")
        self.assertEqual(len(citation["Attribute list SHA-256"]), 64)
        self.assertNotIn("ReferrerUrl", citation)
        self.assertNotIn("/policies/travel", json.dumps(sweep))
        self.assertIn(citation["Attribute list SHA-256"], indicator_report.render(sweep))
        bad = {**citation, "Stream FILE reference": "https://invalid", "Attribute list entry offset": True}
        redacted = report.zone_citation(case.ZONE, bad)
        self.assertNotIn("Stream FILE reference", redacted)
        self.assertNotIn("Attribute list entry offset", redacted)

    def test_shared_field_uses_the_base_identity_and_remains_opt_in(self):
        sample.generate(self.root / "demo")
        out = self.root / "demo.sqlite"
        case.build(self.root / "demo", out, demo=True)
        with closing(sqlite3.connect(out)) as db:
            eid, = db.execute("SELECT id FROM events WHERE entity='ntfs:6:3' AND action='Zone identifier'").fetchone()
        args = {"scope": "timeline", "filters": {"zone_anchor": eid, "zone_key": "referrer"}}
        preview = assistant.preview(out, None, args)
        self.assertEqual(preview["matched"], 2)
        self.assertEqual({r["entity"] for r in preview["records"]}, {"ntfs:6:3", "ntfs:2:3"})
        self.assertNotIn("https://", json.dumps(preview))
        self.assertNotIn("Attribute list", json.dumps(preview))
        scoped = assistant.preview(out, None, dict(args, details=True))
        self.assertIn("Attribute list SHA-256", json.dumps(scoped))
        self.assertIn("intranet.northwind.invalid", json.dumps(scoped))
        with self.assertRaises(ValueError):
            assistant.preview(out, None, dict(args, filters={"zone_key": "referrer"}))
