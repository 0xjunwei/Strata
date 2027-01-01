"""Generated Windows type 1 page runs. No live kernel or acquired pages."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
from struct import pack_into
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from strata import capture_check, case, firewall, memory_layout as layout, raw_memory, sample_tasks
from strata.manager import Manager, readonly
from tests.test_firewall import TCP


def rows(data):
    return list(csv.DictReader(StringIO(data.decode("utf-8-sig"))))


class CompleteDump(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.src = self.root / "memory.bin"
        self.dest = self.root / "case.sqlite"
        self.raw = sample_tasks.complete_dump()

    def build(self, data):
        self.src.write_bytes(data)
        report = case.build(self.src, self.dest, fmt="memory")
        self.assertEqual(data, self.src.read_bytes())
        source, = report["sources"]
        self.assertEqual(source["sha256"], sha256(data).hexdigest())
        self.assertEqual((source["n"], source["issues"]), (0, 0))
        return self.enterContext(closing(readonly(self.dest)))

    def test_read_only_metadata_and_exclusions(self):
        raw = bytearray(self.raw)
        for at in (0x348, 0xfb0, 8192, 12288):
            marker = b"OMIT_TOKEN\0" + TCP
            raw[at:at+len(marker)] = marker

        class OnlyDirectory(BytesIO):
            def read(stream, count=-1):
                self.assertIn((stream.tell(), count), {(0, 8), (48, 4), (56, 4), (4008, 8), (3992, 16), (4168, 4),
                                                        (136, 16), (152, 16), (168, 16)})
                return super().read(count)

        summary = layout.inspect(OnlyDirectory(raw)).summary()
        self.assertEqual(summary["Address role"], "Physical address")
        self.assertEqual(summary["Address gaps between segments"], 1)
        self.assertEqual(summary["Physical pages"], "3")
        self.assertEqual(summary["Outside segments (bytes)"], "8192")
        with patch.object(raw_memory, "read") as banners, patch.object(firewall, "read") as logs:
            db = self.build(raw)
            logs.assert_not_called()
            banners.assert_not_called()
        self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 0)
        self.assertIsNone(layout.flat_input(db))
        self.assertNotIn(b"OMIT_TOKEN", self.dest.read_bytes())
        with closing(Manager(self.root / "manager", recent_limit=0)) as mgr:
            self.assertEqual(mgr.inspect(str(self.src), "memory")["layout"], dict(summary, system="windows"))

    def test_mapped_bytes_and_gap_citations(self):
        db = self.build(self.raw)
        before = self.dest.read_bytes()
        report = layout.page(db)
        self.assertEqual(report["coverage"]["Map check"], "Checksum matched")
        self.assertEqual(report["coverage"]["File-backed bytes"], "12288")
        self.assertEqual([r["header_offset"] for r in report["segments"]], ["152", "168"])
        for addr, file in (("0x1000", "8192"), ("0x1fff", "12287"), ("0x4000", "12288"), ("0x5fff", "20479")):
            for args in ({"address": addr}, {"file_offset": file}):
                result = layout.lookup(db, **args)["lookup"]
                self.assertEqual((result["address"], result["file_offset"]), (addr, file))
        self.assertIsNone(layout.lookup(db, file_offset="8191")["lookup"]["address"])
        self.assertIsNone(layout.lookup(db, address="0x2000")["lookup"]["file_offset"])
        gaps = layout.gaps(db, {"scope": "between"})
        self.assertEqual((gaps["total_bytes"], gaps["offset_kind"]), ("8192", "descriptor"))
        self.assertEqual(layout.gaps(db, {"scope": "unbacked"})["total"], 0)
        span = layout.lookup(db, address="0x1fff", length="8194")
        self.assertEqual(span["continuity"]["mapping"], "Partial")
        self.assertEqual(layout.lookup(db, file_offset="12287", length="2")["continuity"]["mapping"], "Split")
        self.assertEqual([p["base_page"] for p in span["parts"]], ["1", None, "4"])
        self.assertEqual(json.loads(layout.export_range(span, "json")), span)
        self.assertEqual([r["page_count"] for r in rows(layout.export_range(span, "csv"))], ["1", "", "2"])
        self.assertEqual([r["base_page"] for r in rows(layout.export(db, "csv"))], ["1", "4"])
        self.assertEqual(json.loads(layout.export(db, "json"))["segments"], report["segments"])
        gap, = rows(layout.export_gaps(db, {"scope": "between"}, "csv"))
        self.assertEqual((gap["previous_header_offset"], gap["next_header_offset"]), ("152", "168"))
        self.assertEqual(before, self.dest.read_bytes())

    def test_verify_no_substitution_for_missing_pages(self):
        self.build(self.raw)
        query = {"address": "0x1fff", "length": "8194", "whole_range": True}
        result = capture_check.verify(self.dest, self.src, query)
        self.assertEqual(result["segment_check"], "Matched")
        self.assertIsNone(result["range"]["range_sha256"])
        self.assertEqual(result["range"]["offset_kind"], "Descriptor offset")
        self.assertEqual([p["part_sha256"] for p in result["range"]["parts"]],
                         [sha256(b"A").hexdigest(), None, sha256(b"B").hexdigest()])
        self.assertEqual(rows(capture_check.export(result, "csv"))[-1]["page_count"], "2")
        query = {"file_offset": "12287", "length": "2", "whole_range": True}
        result = capture_check.verify(self.dest, self.src, query)
        self.assertEqual(result["range"]["range_sha256"], sha256(b"AB").hexdigest())
        self.src.write_bytes(self.raw[:-1] + b"C")
        result = capture_check.verify(self.dest, self.src, query)
        self.assertEqual(result["result"], "SHA-256 differs")
        self.assertIsNone(result["range"])

    def test_bounded_count_high_address_page_zero_and_pagination(self):
        runs = [(i, 1) for i in range(42)] + [(2**52-1, 1)]
        db = self.build(sample_tasks.complete_dump(runs))
        self.assertEqual(layout.lookup(db, address="0")["lookup"]["file_offset"], "8192")
        tail = layout.page(db, 25)
        self.assertEqual(len(tail["segments"]), 18)
        last = layout.lookup(db, address="0xffffffffffffffff")
        self.assertEqual(last["lookup"]["file_offset"], str(45*4096-1))
        self.assertEqual(last["segment"]["header_offset"], str(0x338))
        self.assertEqual(last["segment"]["base_page"], str(2**52-1))
        with self.assertRaises(case.ImportCancelled):
            layout.inspect(BytesIO(self.raw), Mock(side_effect=[None, None, case.ImportCancelled]))

    def test_reject_inconsistent_or_unsupported_dump_before_flat_scan(self):
        for offset, fmt, value in ((48, "I", 0xaa64), (3992, "I", 2), (3992, "I", 5), (4168, "I", 1),
                                   (4000, "Q", 0), (136, "I", 0), (136, "I", 44), (144, "Q", 2**64-1),
                                   (144, "Q", 0), (160, "Q", 0), (168, "Q", 1), (168, "Q", 0),
                                   (168, "Q", 2**52-1), (176, "Q", 1)):
            data = bytearray(self.raw)
            pack_into("<"+fmt, data, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                layout.inspect(BytesIO(data))
        for data in (self.raw[:8191], self.raw[:-1], self.raw+b"\0", b"PAGEDUMP"+self.raw[8:]):
            self.src.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "Windows crash dump"):
                case.build(self.src, self.dest, fmt="memory")
            self.assertFalse(self.dest.exists())
        self.src.write_bytes(self.raw)
        for options in ({"memory_os": "linux"}, {"memory_os": "macos"}, {"volatility": True},
                        {"firewall_offset": "+01:00"}):
            with self.assertRaises(ValueError):
                case.build(self.src, self.dest, fmt="memory", **options)
            self.assertFalse(self.dest.exists())

    def test_saved_map_rechecks_coordinates_before_checksum(self):
        self.build(self.raw)
        with closing(sqlite3.connect(self.dest)) as db:
            record = json.loads(db.execute("SELECT fields FROM memory_segments WHERE id=2").fetchone()[0])
            for key, value in (("header_offset", "176"), ("base_page", "0"), ("page_count", "1"),
                               ("file_offset", "12287"), ("address_start", "0x4001")):
                db.execute("UPDATE memory_segments SET fields=? WHERE id=2", (json.dumps({**record, key: value}),))
                with self.subTest(key=key), patch.object(layout, "_map_digest", side_effect=AssertionError):
                    with self.assertRaises(ValueError):
                        layout.page(db, limit=1)
                db.rollback()
            coverage = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
            for key, value in (("Physical pages", "0"), ("Dump type", True), ("Machine type", "0xaa64"),
                               ("Address role", "Virtual address"), ("Required dump space", "8192")):
                db.execute("UPDATE memory_runs SET report=?", (json.dumps({**coverage, key: value}),))
                with self.subTest(key=key), patch.object(layout, "_map_digest", side_effect=AssertionError):
                    with self.assertRaises(ValueError):
                        layout.export(db, "json")
                db.rollback()
            db.execute("DROP TABLE memory_map_checks")
            with self.assertRaises(ValueError):
                layout.page(db)

    def test_cli_import_and_range(self):
        self.src.write_bytes(self.raw)
        def run(*args):
            return subprocess.run([sys.executable, "-X", "utf8", "-m", "strata", *args],
                                  capture_output=True, check=True, timeout=60).stdout
        run("ingest", self.src, self.dest, "--format", "memory")
        span = json.loads(run("memory-map", self.dest, "--address", "0x1fff", "--length", "8194"))
        self.assertEqual(span["coverage"]["Physical pages"], "3")
        self.assertEqual([p["header_offset"] for p in span["parts"]], ["152", None, "168"])
