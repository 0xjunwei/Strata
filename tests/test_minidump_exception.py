"""Exception metadata from synthetic minidumps only."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import capture_check, case, memory_layout as layout, minidump_file, sample_tasks, timeline
from strata.manager import readonly
from tests.test_memory_layout import changed

HIGH = 0xffff80000000200c


def sample(wide=True, address=HIGH):
    return sample_tasks.minidump(wide=wide, system_info=True, exception_address=address)


def summary(raw):
    return layout.inspect(BytesIO(raw)).summary()["ExceptionStream"]


def csv_row(data):
    return next(csv.DictReader(StringIO(data.decode("utf-8-sig"))))


class MinidumpException(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, raw, name="sample"):
        src = self.root / (name + ".dmp")
        path = src.with_suffix(".sqlite")
        src.write_bytes(raw)
        result = case.build(src, path, fmt="memory")
        self.assertEqual(src.read_bytes(), raw)
        self.assertEqual(result["sources"][0]["n"], 0)
        self.assertNotIn(b"OMIT_", path.read_bytes())
        return src, path

    def test_fixed_reads_do_not_follow_addresses_or_context(self):
        class NumericFields(BytesIO):
            def read(self, n=-1):
                pos = self.tell()
                if not (n >= 0 and (pos + n <= 144 or 288 <= pos and pos + n <= 312
                                    or (pos, n) in ((384, 16), (408, 12)))):
                    raise AssertionError((pos, n))
                return super().read(n)

        for wide in (True, False):
            raw = changed(sample(wide), 548, "I", 0xffffffff)
            info = layout.inspect(NumericFields(raw)).summary()["ExceptionStream"]
            self.assertEqual(info, dict(status="Recorded", count=1, directory_index=3, directory_offset="68",
                                        stream_offset="384", stream_bytes="168", parameter_count=2,
                                        code="0xc0000005", code_offset="392", flags="0x00000001", thread_id=1044,
                                        address=hex(HIGH), address_offset="408", status_name="STATUS_ACCESS_VIOLATION",
                                        mapping="File-backed", segment=1, file_offset="268",
                                        descriptor_offset="112" if wide else "100"))

    def test_addresses_are_exact_for_both_layouts_and_unknown_codes(self):
        for wide in (True, False):
            raw = sample(wide, 0x4000)
            self.assertEqual(summary(raw)["file_offset"], "269" if wide else "208")
            self.assertEqual(summary(raw)["segment"], 2)
            for address in (0, 0x3fff, 0x4006, HIGH + 1, 2**64 - 1):
                info = summary(changed(raw, 408, "Q", address))
                self.assertEqual(info["address"], hex(address))
                self.assertEqual(info["mapping"], "Outside declared ranges")
                self.assertFalse({"segment", "file_offset", "descriptor_offset"}.intersection(info))
        raw = changed(sample(address=2**64 - 1), 112, "Q", 2**64 - 13)
        raw = changed(changed(raw, 384, "I", 0), 392, "I", 0xffffffff)
        info = summary(changed(raw, 416, "I", 15))
        self.assertEqual(info["file_offset"], "268")
        self.assertEqual(info["thread_id"], 0)
        self.assertEqual(info["code"], "0xffffffff")
        self.assertNotIn("status_name", info)

    def test_bad_optional_streams_do_not_replace_a_valid_map(self):
        self.assertEqual(summary(sample_tasks.minidump()), dict(count=0, status="Absent"))
        raw = sample()
        for n in (0, 1, 36, 167):
            info = summary(changed(raw, 72, "I", n))
            self.assertEqual(info["status"], "Short stream")
            self.assertNotIn("address", info)
        info = summary(changed(raw, 416, "I", 16))
        self.assertEqual(info["status"], "Invalid parameter count")
        self.assertEqual(info["parameter_count"], 16)
        self.assertNotIn("address", info)
        double = changed(raw, 32, "I", 6)
        self.assertEqual(summary(double), dict(count=2, status="Multiple streams"))
        for pos in (0, 32, 96, 256, 288, 397):
            with self.assertRaises(ValueError):
                summary(changed(raw, 76, "I", pos))
        for label, data in (("double", double), ("invalid", changed(raw, 416, "I", 0xffffffff)),
                            ("short", changed(raw, 72, "I", 0))):
            _, path = self.build(data, label)
            with closing(readonly(path)) as db:
                self.assertEqual(layout.lookup(db, address="0x4000")["lookup"]["file_offset"], "269")
                self.assertEqual(layout.page(db)["coverage"]["ExceptionStream"], summary(data))

    def test_full_map_validation_includes_later_pages(self):
        # Thirty single-byte ranges. The exception points at the final one.
        header = struct.pack("<4s5IQ", b"MDMP", 0xa793, 2, 32, 0, 0, 0)
        directory = struct.pack("<6I", 6, 168, 64, 9, 496, 240)
        records = struct.pack("<QQ", 30, 736) + b"".join(struct.pack("<QQ", 0x8000 + i*2, 1) for i in range(30))
        exception = sample(address=0x803a)[384:552]
        data = ((header + directory).ljust(64, b"\0") + exception).ljust(240, b"\0") + records + bytes(30)
        _, path = self.build(data)
        with closing(readonly(path)) as db:
            report = layout.page(db, limit=1)["coverage"]["ExceptionStream"]
            self.assertEqual(report["directory_index"], 0)
            self.assertEqual(report["segment"], 30)
            self.assertEqual(report["descriptor_offset"], "720")
            self.assertEqual(report["file_offset"], "765")

    def test_offline_map_file_range_and_cli_exports(self):
        raw = sample()
        src, path = self.build(raw)
        matched = capture_check.verify(path, src, {"address": hex(HIGH), "length": "1", "whole_range": True})
        self.assertEqual(matched["range"]["range_sha256"], sha256(raw[268:269]).hexdigest())
        with patch.object(layout, "inspect", return_value=layout.inspect(BytesIO(sample(address=0x4001)))):
            self.assertEqual(capture_check.verify(path, src)["result"], "Map differs")
        src.rename(src.with_suffix(".offline"))
        before = path.read_bytes()
        info = summary(raw)
        with closing(readonly(path)) as db:
            self.assertFalse(timeline.page(db, {"pid": "1044"})["records"])
            self.assertEqual(json.loads(csv_row(layout.export(db, "csv"))["coverage_json"])["ExceptionStream"], info)
            result = layout.lookup(db, address=hex(HIGH), length="1")
            self.assertEqual(result["parts"][0]["file_offset"], info["file_offset"])
            self.assertEqual(json.loads(csv_row(layout.export_range(result, "csv"))["exception_json"]), info)
            row = layout.lookup(db, file_offset="408")
            self.assertEqual(row["file_region"]["kind"], "Exception stream")
            self.assertIsNone(row["lookup"]["address"])
            streams = minidump_file.export(db, {"scope": "streams"}, "csv")
            self.assertEqual(json.loads(csv_row(streams)["exception_json"]), info)
        for fmt in ("json", "csv"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "memory-map", path,
                                            "--address", hex(HIGH), "--length", "1", "--format", fmt],
                                           stderr=subprocess.DEVNULL, timeout=60)
            self.assertIn(sha256(raw).hexdigest().encode(), data)
            self.assertIn(b"STATUS_ACCESS_VIOLATION", data)
            self.assertNotIn(b"OMIT_", data)
        self.assertEqual(path.read_bytes(), before)

    def test_recomputed_checksum_cannot_hide_impossible_coordinates(self):
        raw = sample()
        src, path = self.build(raw)
        regions = layout.inspect(BytesIO(raw)).ranges
        with closing(sqlite3.connect(path)) as db:
            sid, name, digest, size = db.execute("SELECT id,path,sha256,bytes FROM sources").fetchone()
            report = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
            def save(value):
                db.execute("UPDATE memory_runs SET report=?", (json.dumps(value),))
                checksum = layout._map_digest(sid, name, digest, size, value, regions)
                db.execute("UPDATE memory_map_checks SET sha256=?", (checksum,))
            for key, bad in (("count", True), ("directory_offset", "56"), ("stream_offset", "383"),
                             ("stream_bytes", "167"), ("thread_id", True), ("code", "0x123456789"),
                             ("address", "0x4001"), ("address_offset", "409"), ("descriptor_offset", "128"),
                             ("segment", True), ("file_offset", "267"), ("mapping", "Outside declared ranges"),
                             ("status_name", "Unknown"), ("parameter_count", -1)):
                save(dict(report, ExceptionStream={**report["ExceptionStream"], key: bad}))
                with self.subTest(key=key), self.assertRaises(ValueError):
                    layout.page(db)
                self.assertTrue(case.summary(db)["sources"][0]["memory_map_error"])
            del report["ExceptionStream"]
            save(report)
            db.commit()
        # Old directory indexes contain the stream type but no extracted fields.
        before = path.read_bytes()
        with closing(readonly(path)) as db:
            self.assertNotIn("ExceptionStream", layout.page(db)["coverage"])
        self.assertEqual(capture_check.verify(path, src)["result"], "Matched")
        self.assertEqual(path.read_bytes(), before)
