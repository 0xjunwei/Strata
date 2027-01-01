"""Synthetic Windows region declarations and independently stored bytes."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import capture_check, case, jobs, memory_layout, minidump_module, minidump_region
from strata.sample_tasks import dump_thread_list, minidump, module_dump, region_dump
from tests.test_map_validation import legacy
from tests.test_memory_layout import changed

HIGH = 0xffff800000002000
LOW = (0x4000, 4096, 0x1000, 0x20000)
IMAGE = (HIGH, 4096, 0x1000, 0x1000000)


def review(raw, target="0x4001", factory=BytesIO, check=lambda: None):
    return minidump_region.review(factory(raw), memory_layout.inspect(BytesIO(raw)), check, target)


class RegionReview(unittest.TestCase):
    def build(self, raw):
        src = Path(self.enterContext(TemporaryDirectory())) / "OMIT_NAME.dmp"
        db = src.with_suffix(".sqlite")
        src.write_bytes(raw)
        case.build(src, db, fmt="memory", memory_os="windows")
        return src, db

    def test_both_memory_lists_unsorted_regions_and_bounded_reads(self):
        class Limited(BytesIO):
            def read(self, n=-1):
                if (self.tell(), n) not in ((1024, 16), (1040, 48), (1088, 48)):
                    raise AssertionError((self.tell(), n))
                return super().read(n)

        for wide in (True, False):
            raw = region_dump(IMAGE, LOW, wide=wide, exception_address=HIGH+12)
            r = review(raw, factory=Limited)
            self.assertEqual((r["status"], r["state"], r["region_type"]), ("Recorded", "MEM_COMMIT", "MEM_PRIVATE"))
            self.assertEqual((r["region_index"], r["entry_offset"], r["state_offset"]), (1, "1088", "1120"))
            self.assertEqual((r["directory_index"], r["directory_offset"]), (1, "44"))
            self.assertEqual((r["captured_bytes"], r["omitted_bytes"]), ("6", "4090"))
            self.assertEqual((r["capture_offset"], r["descriptor_offset"]), ("270", "128") if wide else ("209", "116"))
            self.assertEqual((r["protect"], r["allocation_protect"]), ("0x2", "0x4"))
            missing = review(raw, "0x4006")
            self.assertFalse(missing["address_stored"])
            self.assertNotIn("capture_offset", missing)
            self.assertEqual(missing["state"], "MEM_COMMIT")
            self.assertEqual(review(raw, "0x5000")["status"], "No recorded region")
            r = review(raw, "exception")
            self.assertEqual((r["address"], r["capture_offset"]), (hex(HIGH+12), "268"))
            self.assertEqual((r["exception_address_offset"], r["exception_directory_offset"]), ("408", "68"))
            self.assertEqual((r["region_type"], r["captured_bytes"], r["region_index"]), ("MEM_IMAGE", "13", 0))

    def test_region_clips_both_ends_and_preserves_large_values(self):
        raw = region_dump((0x4002, HIGH+3-0x4002, 0x1000, 0x40000))
        r = review(raw, hex(HIGH))
        self.assertEqual(r["extent_bytes"], str(HIGH+3-0x4002))
        self.assertEqual(r["region_type"], "MEM_MAPPED")
        self.assertEqual((r["captured_bytes"], r["omitted_bytes"]), ("7", str(HIGH+3-0x4002-7)))
        last = review(region_dump((2**64-4096, 4096, 0x1000, 0)), str(2**64-1))
        self.assertEqual(last["end_inclusive"], "0xffffffffffffffff")
        self.assertEqual((last["captured_bytes"], last["region_type"]), ("0", "Unknown"))

    def test_undefined_fields_and_disagreement(self):
        for state, name in ((0x10000, "MEM_FREE"), (0x2000, "MEM_RESERVE"), (7, "Unknown")):
            r = review(region_dump((0x4000, 4096, state, 0x40000)))
            self.assertEqual((r["state"], r["state_code"]), (name, hex(state)))
            self.assertIn("review", r)
            self.assertNotIn("protect", r)
            for key in ("type_code", "allocation_base", "allocation_protect"):
                self.assertEqual(key in r, state == 0x2000)
        free = review(region_dump((0, 4096, 0x10000, 0)), "0")
        self.assertNotIn("review", free)
        self.assertFalse(free["address_stored"])

    def test_invalid_region_data_never_erases_the_memory_list(self):
        raw = region_dump(LOW, IMAGE)
        for data, reason in (
                (minidump(), "No region list"),
                (changed(raw, 32, "I", 16), "Multiple region lists"),
                (changed(raw, 48, "I", 12), "Short region list header"),
                (changed(raw, 1024, "I", 20), "Unsupported region layout"),
                (changed(raw, 1028, "I", 52), "Unsupported region layout"),
                (changed(raw, 1032, "Q", 2**63+1), "Region limit exceeded"),
                (changed(raw, 1032, "Q", 1), "Region list size mismatch"),
                (changed(raw, 1112, "Q", 0), "Invalid region extent"),
                (changed(raw, 1088, "Q", 2**64-1), "Invalid region extent"),
                (changed(raw, 1088, "Q", 0x4fff), "Overlapping regions"),
                (region_dump(), "No recorded region")):
            with self.subTest(reason=reason):
                r = review(data)
                self.assertEqual((r["status"], r["capture_offset"]), (reason, "270"))
                self.assertFalse({"state", "entry_offset", "extent_bytes"}.intersection(r))
        self.assertEqual(review(changed(raw, 1032, "Q", 2**63+1))["declared_regions"], str(2**63+1))
        self.assertEqual(review(raw, "exception")["status"], "No resolved exception location")
        with self.assertRaises(jobs.Cancelled):
            review(raw, check=lambda: (_ for _ in ()).throw(jobs.Cancelled()))

    def test_numeric_module_prefixes_and_boundaries(self):
        class Limited(BytesIO):
            def read(self, n=-1):
                if (self.tell(), n) not in ((1088, 4), (1092, 20), (1200, 20)):
                    raise AssertionError((self.tell(), n))
                return super().read(n)

        for wide in (True, False):
            raw = module_dump((HIGH, 8192), (0x4002, 4096), wide=wide, regions=[IMAGE], exception_address=HIGH+12)
            layout = memory_layout.inspect(BytesIO(raw))

            def module(target):
                return minidump_module.review(Limited(raw), layout, lambda: None, review(raw, target))

            result = module("exception")
            self.assertEqual(result["basis"], "ExceptionStream")
            self.assertEqual((result["start"], result["image_relative_offset"]), (hex(HIGH), "0xc"))
            self.assertEqual((result["captured_bytes"], result["omitted_bytes"]), ("13", "8179"))
            self.assertEqual((result["directory_offset"], result["stream_offset"]), ("32", "1088"))
            self.assertEqual((result["entry_offset"], result["size_offset"]), ("1092", "1100"))
            self.assertEqual((result["checksum_offset"], result["timestamp_offset"]), ("1104", "1108"))
            self.assertEqual((result["checksum_raw"], result["timestamp_raw"]), ("0xabcd0123", "4294967295"))
            self.assertNotIn("review", result)
            lower = module("0x4002")
            self.assertEqual((lower["module_index"], lower["entry_offset"], lower["captured_bytes"]), (1, "1200", "4"))
            self.assertEqual(lower["image_relative_offset"], "0x0")
            self.assertEqual(module("0x5001")["image_relative_offset"], "0xfff")
            self.assertEqual(module("0x5002")["status"], "No recorded module")
            self.assertNotIn("OMIT_", str(result))

    def test_bad_module_lists_do_not_discard_verified_region(self):
        raw = module_dump((0x4000, 4096), (HIGH, 32), regions=[LOW])
        for data, reason in (
                (region_dump(LOW), "No module list"),
                (changed(raw, 36, "I", 2), "Short module list header"),
                (changed(raw, 1088, "I", 4097), "Module limit exceeded"),
                (changed(raw, 1088, "I", 1), "Module list size mismatch"),
                (changed(raw, 1208, "I", 0), "Invalid module extent"),
                (changed(raw, 1200, "Q", 2**64-1), "Invalid module extent"),
                (changed(raw, 1200, "Q", 0x4fff), "Overlapping module ranges"),
                (module_dump(regions=[LOW]), "No recorded module")):
            with self.subTest(reason=reason):
                src, db = self.build(data)
                verified = capture_check.verify(db, src, region="0x4001")
                self.assertEqual(verified["minidump_region"]["state"], "MEM_COMMIT")
                self.assertEqual(verified["minidump_region"]["capture_offset"], "270")
                module = verified["minidump_module"]
                self.assertEqual(module["status"], reason)
                self.assertFalse({"module_index", "start", "checksum_raw", "timestamp_raw"}.intersection(module))
        duplicate = changed(raw, 44, "I", 4)
        src, db = self.build(duplicate)
        result = capture_check.verify(db, src, region="0x4001")
        self.assertEqual(result["minidump_module"]["status"], "Multiple module lists")
        self.assertEqual(result["minidump_region"]["capture_offset"], "270")
        with self.assertRaises(jobs.Cancelled):
            minidump_module.review(BytesIO(raw), memory_layout.inspect(BytesIO(raw)),
                                   lambda: (_ for _ in ()).throw(jobs.Cancelled()), review(raw))

    def test_module_and_region_are_independent(self):
        for region, reason in ((LOW, "MEM_IMAGE"), ((0x4000, 4096, 0x10000, 0), "free or reserved"),
                               ((0x4001, 32, 0x1000, 0x1000000), "allocation base")):
            raw = module_dump((0x4000, 4096), regions=[region])
            src, db = self.build(raw)
            report = capture_check.verify(db, src, region="0x4006")
            self.assertFalse(report["minidump_region"]["address_stored"])
            self.assertIn(reason, report["minidump_module"]["review"])
        raw = changed(module_dump((2**64-16, 16)), 44, "I", 14)
        src, db = self.build(raw)
        r = capture_check.verify(db, src, region=hex(2**64-1))
        self.assertEqual(r["minidump_region"]["status"], "No region list")
        self.assertEqual(r["minidump_module"]["end_inclusive"], hex(2**64-1))
        self.assertEqual(r["minidump_module"]["captured_bytes"], "0")
        missing = capture_check.verify(db, src, region="exception")["minidump_module"]
        self.assertEqual(missing["status"], "No resolved exception location")
        self.assertNotIn("start", missing)

    def test_verification_and_index_are_required(self):
        raw = region_dump(LOW)
        src, db = self.build(raw)
        with (patch.object(minidump_region, "review", side_effect=AssertionError),
              patch.object(minidump_module, "review", side_effect=AssertionError)):
            basic = capture_check.verify(db, src)
            self.assertNotIn("minidump_region", basic)
            self.assertNotIn("minidump_module", basic)
            for invalid in ("", "fault", "1.0", True, 0, hex(1 << 64)):
                with self.assertRaises(ValueError):
                    capture_check.verify(db, src, region=invalid)
            src.write_bytes(raw[:-1]+b"?")
            mismatch = capture_check.verify(db, src, region="0")
            self.assertEqual(mismatch["minidump_region"], {"status": "Withheld"})
            self.assertEqual(mismatch["minidump_module"], {"status": "Withheld"})
            src.write_bytes(raw)
            with patch.object(capture_check, "_same_map", return_value=False):
                self.assertEqual(capture_check.verify(db, src, region="0")["minidump_region"], {"status": "Withheld"})
            with closing(sqlite3.connect(db)) as conn, conn:
                legacy(conn)
            with self.assertRaises(ValueError):
                capture_check.verify(db, src, region="0")

    def test_cli_exports_keep_thread_and_range_rows_separate(self):
        raw = module_dump((0x4000, 4096), regions=[LOW], threads=dump_thread_list((88, HIGH, 13, 256)),
                          exception_address=0x4001)
        src, db = self.build(raw)
        before = db.read_bytes()
        for fmt in ("csv", "json"):
            blob = subprocess.check_output([sys.executable, "-m", "strata", "verify-memory", db, src,
                                            "--minidump-region", "exception", "--minidump-threads",
                                            "--address", "0x4000", "--length", "3", "--format", fmt],
                                           stderr=subprocess.DEVNULL, timeout=60)
            self.assertIn(sha256(raw).hexdigest().encode(), blob)
            self.assertNotIn(b"OMIT_", blob)
            self.assertNotIn(b"SKIP", blob)
            if fmt == "json":
                self.assertEqual(json.loads(blob)["minidump_module"]["image_relative_offset"], "0x1")
                r = json.loads(blob)["minidump_region"]
                self.assertEqual((r["capture_offset"], r["state"]), ("270", "MEM_COMMIT"))
            else:
                thread, part = csv.DictReader(StringIO(blob.decode("utf-8-sig")))
                self.assertEqual((thread["record_type"], part["record_type"]), ("Minidump thread", "Range part"))
                self.assertEqual(thread["minidump_module_captured_bytes"], "6")
                self.assertEqual(part["minidump_module_timestamp_raw"], "4294967295")
                self.assertEqual(thread["minidump_region_omitted_bytes"], "4090")
                self.assertEqual(part["minidump_region_entry_offset"], "1040")
                self.assertEqual((part["thread_tid"], thread["part_sha256"]), ("", ""))
        self.assertEqual((src.read_bytes(), db.read_bytes()), (raw, before))
