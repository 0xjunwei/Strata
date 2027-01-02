"""Synthetic x64 dumps. Review the saved map with the capture offline."""
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from strata import capture_check, case, dump_file, memory_layout as layout, sample_tasks, web
from strata.manager import readonly


class DumpFile(unittest.TestCase):
    def build(self, raw, system="windows"):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.src, self.path = root/"sample.dmp", root/"case.sqlite"
        self.src.write_bytes(raw)
        case.build(self.src, self.path, fmt="memory", memory_os=system)
        self.assertEqual(raw, self.src.read_bytes())
        return self.enterContext(closing(readonly(self.path)))

    def test_complete_descriptor_pagination_and_filtered_exports_offline(self):
        raw = sample_tasks.complete_dump([(2*n, 1) for n in range(42)] + [(2**52-1, 1)])
        db = self.build(raw)
        self.src.rename(self.src.with_suffix(".offline"))
        before = self.path.read_bytes()
        for scope, count, size in (("all", 88, len(raw)), ("outside", 45, 8192),
                                   ("index", 43, 688), ("pages", 43, 43*4096)):
            args = {"scope": scope}
            data = json.loads(dump_file.export(db, args, "json"))
            self.assertEqual((data["total"], data["total_bytes"]), (count, str(size)))
            self.assertEqual(data["sha256"], sha256(raw).hexdigest())
            table = list(csv.DictReader(StringIO(dump_file.export(db, args, "csv").decode("utf-8-sig"))))
            self.assertEqual(len(table), count)
            for offset in range(0, count, 25):
                page = web.query(db, "dump-file", dict(args, offset=str(offset)))
                self.assertEqual(page["intervals"], data["intervals"][offset:offset+25])
            for row, item in zip(table, data["intervals"]):
                for key in dump_file.COLUMNS:
                    self.assertEqual(row[key], "" if item[key] is None else str(item[key]))
                self.assertEqual(row["map_sha256"], data["coverage"]["Map SHA-256"])
                self.assertEqual(row["sha256"], data["sha256"])
        self.assertEqual(table[-1]["mapped_end"], "0xffffffffffffffff")
        for pos, expected in ((151, None), (152, 1), (167, 1), (168, 2), (839, 43), (840, None), (8191, None)):
            item = layout.lookup(db, file_offset=str(pos))
            self.assertEqual(item["file_region"]["segment"], expected)
            self.assertIsNone(item["lookup"]["address"])
            self.assertIsNone(item["segment"])
        self.assertEqual(before, self.path.read_bytes())

    def test_one_bitmap_byte_can_describe_several_runs(self):
        for kind in (5, 6):
            raw = bytearray(sample_tasks.bitmap_dump(b"\x86\x03", kind=kind, bits=10))
            raw[8250:8260] = b"OMIT_TOKEN"
            db = self.build(raw)
            self.src.rename(self.src.with_suffix(".offline"))
            data = dump_file.review(db, {"scope": "all"})
            self.assertEqual([r["kind"] for r in data["intervals"]], [
                "Dump header", "Bitmap header", "Page bitmap", "Alignment area", "Page data", "Page data"])
            self.assertEqual(data["total_bytes"], str(len(raw)))
            self.assertEqual(data["bytes_by_kind"]["Page bitmap"], "2")
            self.assertEqual(data["intervals"][3]["file_offset"], "8250")
            self.assertNotIn(b"OMIT_TOKEN", dump_file.export(db, {"scope": "outside"}, "json"))
            bits = layout.lookup(db, file_offset="8248")["bitmap_pages"]
            self.assertEqual([p["file_offset"] for p in bits],
                             [None, "12288", "16384", None, None, None, None, "20480"])
            self.assertEqual([p["segment"] for p in bits], [1, 2, 2, 3, 3, 3, 3, 4])
            last = layout.lookup(db, file_offset="8249")["bitmap_pages"]
            self.assertEqual([(p["bit"], p["page"], p["file_offset"]) for p in last],
                             [(0, "8", "24576"), (1, "9", "28672")])
            for p in bits + last:
                self.assertEqual(layout.lookup(db, address=p["address_start"])["lookup"]["file_offset"],
                                 p["file_offset"])
            self.assertNotIn("bitmap_pages", layout.lookup(db, file_offset="8250"))
            self.assertNotIn("file_region", layout.lookup(db, file_offset=str(len(raw))))

    def test_exact_alignment_and_cli(self):
        db = self.build(sample_tasks.bitmap_dump(b"\0"*4039 + b"\x80"))
        data = dump_file.review(db, {"scope": "outside"})
        self.assertEqual(data["bytes_by_kind"]["Alignment area"], "0")
        self.assertEqual([r["bytes"] for r in data["intervals"]], ["8192", "56", "4040"])
        result = subprocess.run([sys.executable, "-m", "strata", "memory-map", str(self.path),
                                 "--dump-file", "index"], capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout), dump_file.review(db, {"scope": "index"}))

    def test_range_split_and_hash_only_mapped_parts(self):
        raw = sample_tasks.complete_dump()
        db = self.build(raw)
        args = {"file_offset": "151", "length": str(len(raw)-150)}
        data = layout.lookup(db, **args)
        self.assertEqual([p["region_kind"] for p in data["parts"]], [
            "Dump header", "Run descriptor", "Run descriptor", "Dump header", "Page data", "Page data", None])
        self.assertEqual(data["selection"]["file_backed_bytes"], str(len(raw)-8192))
        self.assertEqual(data["continuity"]["mapping"], "Partial")
        report = capture_check.verify(self.path, self.src, dict(args, whole_range=True))["range"]
        self.assertIsNone(report["range_sha256"])
        self.assertEqual([r["part_sha256"] for r in report["parts"]], [
            None, None, None, None, sha256(raw[8192:12288]).hexdigest(), sha256(raw[12288:]).hexdigest(), None])

    def test_wrong_scope_layout_or_checksum(self):
        db = self.build(sample_tasks.lime([(1, b"x")]), "linux")
        with self.assertRaises(ValueError):
            dump_file.review(db, {"scope": "all"})
        db = self.build(sample_tasks.bitmap_dump())
        for bad in ({}, {"scope": "headers"}, {"scope": "pages", "offset": "1"},
                    {"scope": "outside", "offset": "25"}, {"scope": "index", "q": "x"}):
            with self.assertRaises(ValueError):
                dump_file.review(db, bad)
        with self.assertRaises(ValueError):
            dump_file.export(db, {"scope": "all", "offset": "0"}, "json")
        with closing(sqlite3.connect(self.path)) as other, other:
            other.execute("UPDATE memory_map_checks SET sha256=?", ("0"*64,))
        with self.assertRaisesRegex(ValueError, "checksum"):
            dump_file.review(db, {"scope": "index"})
