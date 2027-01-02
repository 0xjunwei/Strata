"""Synthetic AMD64 page bitmaps. No acquired pages or kernel data."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sqlite3
from struct import pack_into
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from strata import capture_check, case, firewall, memory_layout as layout, raw_memory, sample_tasks
from strata import windows_bitmap as bitmap
from strata.manager import readonly
from tests.test_complete_dump import rows
from tests.test_firewall import TCP


class BitmapDump(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.src = self.root / "bitmap.dmp"
        self.dest = self.root / "case.sqlite"

    def build(self, data):
        self.src.write_bytes(data)
        source, = case.build(self.src, self.dest, fmt="memory")["sources"]
        self.assertEqual(self.src.read_bytes(), data)
        self.assertEqual(source["sha256"], sha256(data).hexdigest())
        self.assertEqual((source["issues"], source["n"]), (0, 0))
        return self.enterContext(closing(readonly(self.dest)))

    def test_all_byte_patterns_and_file_positions(self):
        from strata import dump_file

        # Compare compressed runs with a per-page oracle, including mixed partial bytes.
        for mask in range(256):
            raw = sample_tasks.bitmap_dump(bytes([mask, 3]), bits=11, kind=6)
            parsed = layout.inspect(BytesIO(raw))
            self.assertEqual(parsed.summary()["Bitmap signature"], "SDMPDUMP")
            offset = 12288
            bits = [c == "1" for c in f"{mask:08b}"[::-1]] + [True, True, False]
            seen = []
            for run in parsed.ranges:
                for i in range(run.size // 4096):
                    self.assertEqual(run.base + 4096*i, len(seen)*4096)
                    if run.length:
                        self.assertEqual(run.file + i*4096, offset)
                        self.assertEqual(raw[offset], 65 + sum(seen))
                        offset += 4096
                    seen.append(bool(run.length))
            self.assertEqual(seen, bits)
            self.assertEqual(offset, len(raw))
            runs = [r.row() for r in parsed.ranges]
            pages = dump_file.bitmap_pages(runs, 8248) + dump_file.bitmap_pages(runs, 8249)
            self.assertEqual([p["bit"] for p in pages], [*range(8), 0, 1, 2])
            self.assertEqual([p["file_offset"] for p in pages],
                             [str(12288 + sum(bits[:i])*4096) if b else None for i, b in enumerate(bits)])

    def test_cross_chunk_runs_and_metadata_reads_only(self):
        raw = sample_tasks.bitmap_dump(b"\0\x80\xff\x03\0")
        class Metadata(BytesIO):
            def read(stream, n=-1):
                self.assertIn((stream.tell(), n), {(0, 8), (48, 4), (56, 4), (4008, 8), (3992, 16), (4168, 4),
                                                    (8192, 8), (8224, 24), (8248, 2), (8250, 2), (8252, 1)})
                return super().read(n)

        with patch.object(bitmap, "BLOCK", 2):
            result = layout.inspect(Metadata(raw))
            self.assertEqual([r.row()["page_count"] for r in result.ranges], ["15", "11", "14"])
            self.assertEqual(result.ranges[1].row()["bitmap_bit"], "7")
            with self.assertRaises(case.ImportCancelled):
                layout.inspect(BytesIO(raw), Mock(side_effect=[None, None, case.ImportCancelled]))
        # The mask crosses a page boundary while the payload remains just one page.
        padded = sample_tasks.bitmap_dump(b"\0" * 4040 + b"\1")
        self.assertEqual(layout.inspect(BytesIO(padded)).ranges[1].file, 16384)

    def test_gap_inventory_header_and_exports(self):
        raw = bytearray(sample_tasks.bitmap_dump())
        # Neither a stale type 1 descriptor nor a firewall string should create a record.
        raw[136:168] = b"PAGE"*8
        raw[12288:12289+len(TCP)] = b"\0"+TCP
        with patch.object(raw_memory, "read") as banners, patch.object(firewall, "read") as logs:
            db = self.build(raw)
            banners.assert_not_called()
            logs.assert_not_called()
        before = self.dest.read_bytes()
        data = layout.page(db)
        coverage = data["coverage"]
        self.assertEqual((coverage["Stored pages"], coverage["Omitted pages"]), ("5", "11"))
        self.assertEqual(coverage["Address role"], "Physical address")
        self.assertEqual(coverage["Unbacked segment bytes"], str(11*4096))
        self.assertEqual(coverage["Map check"], "Checksum matched")
        self.assertEqual([r["bitmap_bit"] for r in data["segments"]], ["0", "1", "3", "7", "2"])
        self.assertEqual([r["file_offset"] for r in data["segments"]], [None, "12288", None, "20480", None])
        self.assertEqual(layout.lookup(db, address="0xffff")["lookup"]["status"], "Unbacked")
        self.assertEqual(layout.lookup(db, address="0x10000")["lookup"]["status"], "Outside declared ranges")
        self.assertIsNone(layout.lookup(db, file_offset="8248")["lookup"]["address"])
        self.assertEqual(layout.lookup(db, file_offset="20480")["lookup"]["address"], "0x7000")
        self.assertEqual(layout.gaps(db, {"scope": "between"})["total"], 0)
        gaps = layout.gaps(db, {"scope": "unbacked"})
        self.assertEqual((gaps["total"], gaps["total_bytes"], gaps["offset_kind"]), (3, "45056", "bitmap byte"))
        self.assertEqual([r["bitmap_bit"] for r in gaps["intervals"]], ["0", "3", "2"])
        for export, key in ((lambda fmt: layout.export(db, fmt), "segments"),
                            (lambda fmt: layout.export_gaps(db, {"scope": "all"}, fmt), "intervals")):
            report = json.loads(export("json"))
            records = rows(export("csv"))
            self.assertEqual([r["bitmap_bit"] for r in records], [r["bitmap_bit"] for r in report[key]])
            self.assertEqual(records[-1]["header_offset"], "8249")
            self.assertEqual(records[-1]["sha256"], sha256(raw).hexdigest())
        self.assertEqual(before, self.dest.read_bytes())

    def test_subset_and_hashing_across_omitted_pages(self):
        db = self.build(sample_tasks.bitmap_dump(kind=6))
        args = {"address": "0x2fff", "length": "16386"}
        subset = layout.lookup(db, **args)
        self.assertEqual(subset["continuity"]["unbacked_bytes"], "16384")
        self.assertEqual([r["bitmap_bit"] for r in rows(layout.export_range(subset, "csv"))], ["1", "3", "7"])
        result = capture_check.verify(self.dest, self.src, {**args, "whole_range": True})
        self.assertEqual(result["segment_check"], "Matched")
        self.assertEqual(result["range"]["offset_kind"], "Bitmap byte offset")
        self.assertIsNone(result["range"]["range_sha256"])
        self.assertEqual([p["part_sha256"] for p in result["range"]["parts"]],
                         [sha256(b"B").hexdigest(), None, sha256(b"C").hexdigest()])
        self.assertEqual(rows(capture_check.export(result, "csv"))[1]["bitmap_bit"], "3")
        self.assertEqual(layout.lookup(db, file_offset="20479", length="2")["continuity"]["mapping"], "Split")
        self.src.write_bytes(sample_tasks.bitmap_dump(b"\x85\x03", kind=6))
        result = capture_check.verify(self.dest, self.src, args)
        self.assertEqual(result["result"], "SHA-256 differs")
        self.assertIsNone(result["range"])

    def test_reject_bad_header_population_and_trailing_bits(self):
        raw = sample_tasks.bitmap_dump()
        for at, fmt, value in ((3992, "I", 6), (3992, "I", 8), (4000, "Q", 0), (4168, "I", 1),
                               (8192, "B", 1), (8196, "B", 0), (8224, "Q", 8192), (8224, "Q", 12289),
                               (8232, "Q", 4), (8232, "Q", 0), (8240, "Q", 0), (8240, "Q", 2**64-1),
                               (8240, "Q", 9), (8248, "B", 0x80)):
            data = bytearray(raw)
            pack_into("<"+fmt, data, at, value)
            with self.subTest(at=at, value=value), self.assertRaises(ValueError):
                layout.inspect(BytesIO(data))
        for data in (raw[:-1], raw+b"\0", sample_tasks.bitmap_dump(b"\0")):
            self.src.write_bytes(data)
            with self.assertRaises(ValueError):
                case.build(self.src, self.dest, fmt="memory")
            self.assertFalse(self.dest.exists())
        with patch.object(layout, "LIMIT", 5):
            self.assertEqual(len(layout.inspect(BytesIO(raw)).ranges), 5)
            with self.assertRaisesRegex(ValueError, "Too many"):
                layout.inspect(BytesIO(sample_tasks.bitmap_dump(b"\x55")))

    def test_saved_inventory_rechecked_beyond_current_page(self):
        self.build(sample_tasks.bitmap_dump(b"\x55"*4))
        with closing(sqlite3.connect(self.dest)) as db:
            self.assertEqual(layout.page(db, 25)["segments"][0]["bitmap_bit"], "1")
            row = json.loads(db.execute("SELECT fields FROM memory_segments WHERE id=31").fetchone()[0])
            for field, value in (("header_offset", "8248"), ("bitmap_bit", "0"), ("file_offset", "1234")):
                db.execute("UPDATE memory_segments SET fields=? WHERE id=31", (json.dumps({**row, field: value}),))
                with patch.object(layout, "_map_digest", side_effect=AssertionError), self.assertRaises(ValueError):
                    layout.page(db, limit=1)
                db.rollback()
            for key, value in (("Bitmap bits", "0"), ("Dump type", 6), ("Stored pages", "1"),
                               ("Bitmap signature", "SDMPDUMP"), ("Page bytes", 8192)):
                report = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
                db.execute("UPDATE memory_runs SET report=?", (json.dumps({**report, key: value}),))
                with patch.object(layout, "_map_digest", side_effect=AssertionError), self.assertRaises(ValueError):
                    layout.gaps(db, {"scope": "all"})
                db.rollback()
