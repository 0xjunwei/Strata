"""Synthetic LiME headers, offline review and file-to-physical boundaries."""
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import capture_check, case, lime_file, memory_layout as layout, sample_tasks, web
from strata.manager import readonly
from tests.test_map_validation import legacy


def rows(raw):
    return list(csv.DictReader(StringIO(raw.decode("utf-8-sig"))))


class LiMEFile(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.src, self.path = root/"=example.mem", root/"case.sqlite"

    def build(self, raw):
        self.src.write_bytes(raw)
        case.build(self.src, self.path, fmt="memory", memory_os="linux")
        self.assertEqual(raw, self.src.read_bytes())

    def test_each_field_and_last_physical_byte_offline(self):
        raw = sample_tasks.lime([(0, b"x"), (2**64-2, b"yz")])
        self.build(raw)
        self.src.rename(self.src.with_suffix(".offline"))
        before = self.path.read_bytes()
        with closing(readonly(self.path)) as db:
            header, data, second, last = lime_file.review(db, {"scope": "all"})["intervals"]
            self.assertEqual(last["mapped_end"], "0xffffffffffffffff")
            self.assertEqual(data["mapped_start"], "0x0")
            for row in (header, second):
                start = int(row["header_offset"])
                for first, end, name in ((0, 3, "Magic"), (4, 7, "Version"), (8, 15, "First physical address"),
                                         (16, 23, "Last physical address"), (24, 31, "Reserved")):
                    for byte in range(first, end+1):
                        hit = layout.lookup(db, file_offset=str(start+byte))
                        self.assertIsNone(hit["segment"])
                        self.assertIsNone(hit["lookup"]["address"])
                        self.assertEqual(hit["file_region"], row)
                        self.assertEqual(hit["header_field"], {"name": name, "file_offset": str(start+first),
                                                               "file_end": str(start+end)})
            for offset, row in ((32, data), (65, last), (66, last)):
                hit = layout.lookup(db, file_offset=str(offset))
                self.assertEqual(hit["file_region"], row)
                self.assertNotIn("header_field", hit)
                self.assertEqual(layout.lookup(db, address=hit["lookup"]["address"])["lookup"]["file_offset"], str(offset))
            self.assertNotIn("file_region", layout.lookup(db, file_offset="67"))
            self.assertNotIn("region_kind", layout.lookup(db, address="1", length="2")["parts"][0])
        self.assertEqual(before, self.path.read_bytes())

    def test_filters_pages_and_all_export_rows(self):
        raw = sample_tasks.lime([(128*i, b"OMIT_SYNTHETIC_BYTES") for i in range(26)])
        self.build(raw)
        with closing(readonly(self.path)) as db:
            for scope, total in (("all", 52), ("headers", 26), ("data", 26)):
                args = {"scope": scope}
                result = web.query(db, "lime-file", args)
                self.assertEqual(result["total"], total)
                self.assertEqual(len(result["intervals"]), 25)
                self.assertEqual(result["bytes_by_kind"], {"LiME header": str(26*32),
                                                          "Range data": str(len(raw)-26*32)})
                export = json.loads(lime_file.export(db, args, "json"))
                table = rows(lime_file.export(db, args, "csv"))
                self.assertEqual(len(table), total)
                self.assertEqual(web.query(db, "lime-file", dict(args, offset="25"))["intervals"],
                                 export["intervals"][25:50])
                self.assertEqual(sum(int(row["bytes"]) for row in table), int(result["total_bytes"]))
                self.assertNotIn("OMIT_", str((result, export, table)))
                for entry, region in zip(table, export["intervals"], strict=True):
                    self.assertEqual(entry["source"], "'=example.mem")
                    self.assertEqual(entry["sha256"], sha256(raw).hexdigest())
                    self.assertEqual(entry["map_sha256"], result["coverage"]["Map SHA-256"])
                    for key in lime_file.COLUMNS:
                        self.assertEqual(entry[key], "" if region[key] is None else str(region[key]))
            for bad in ({}, {"scope": "loads"}, {"scope": "headers", "offset": "50"},
                        {"scope": "all", "offset": "1"}, {"scope": "data", "extra": "0"}):
                with self.assertRaises(ValueError):
                    lime_file.review(db, bad)
            with self.assertRaises(ValueError):
                lime_file.export(db, {"scope": "data", "offset": "0"}, "csv")

    def test_header_crossing_is_not_contiguous_ram(self):
        raw = sample_tasks.lime([(4, b"x"), (5, b"y")])
        self.build(raw)
        request = dict(file_offset="31", length="36")
        with closing(readonly(self.path)) as db:
            result = layout.lookup(db, **request)
            self.assertEqual(result["selection"]["file_backed_bytes"], "2")
            self.assertEqual(result["parts"], json.loads(layout.export_range(result, "json"))["parts"])
            table = rows(layout.export_range(result, "csv"))
            self.assertEqual([r["region_kind"] for r in table], ["LiME header", "Range data", "LiME header", "Range data", ""])
            self.assertEqual([r["region_segment"] for r in table], ["1", "1", "2", "2", ""])
            self.assertEqual([r["region_header_offset"] for r in table], ["0", "0", "33", "33", ""])
            self.assertEqual([r["address_start"] for r in table], ["", "0x4", "", "0x5", ""])
            self.assertEqual([r["segment"] for r in table], ["", "1", "", "2", ""])
        checked = capture_check.verify(self.path, self.src, dict(request, whole_range=True))["range"]
        self.assertIsNone(checked["range_sha256"])
        self.assertEqual([r["part_sha256"] for r in checked["parts"]],
                         [None, sha256(b"x").hexdigest(), None, sha256(b"y").hexdigest(), None])
        self.assertEqual(raw, self.src.read_bytes())

    def test_legacy_structure_only_and_invalid_metadata(self):
        self.build(sample_tasks.lime())
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("UPDATE memory_map_checks SET sha256=?", ("0"*64,))
            with self.assertRaises(ValueError):
                lime_file.review(db, {"scope": "headers"})
            db.rollback()
            legacy(db)
            db.commit()
        before = self.path.read_bytes()
        with closing(readonly(self.path)) as db:
            row = rows(lime_file.export(db, {"scope": "headers"}, "csv"))[0]
            self.assertEqual((row["map_check"], row["map_sha256"]), ("Structure only", ""))
        self.assertEqual(before, self.path.read_bytes())
        with closing(sqlite3.connect(self.path)) as db:
            record = json.loads(db.execute("SELECT fields FROM memory_segments WHERE id=2").fetchone()[0])
            record["header_offset"] = "32"
            db.execute("UPDATE memory_segments SET fields=? WHERE id=2", (json.dumps(record),))
            with self.assertRaises(ValueError):
                lime_file.export(db, {"scope": "data"}, "json")

    def test_other_layout_cannot_supply_a_lime_header(self):
        self.build(sample_tasks.elf())
        with closing(readonly(self.path)) as db, self.assertRaises(ValueError):
            lime_file.review(db, {"scope": "all"})
