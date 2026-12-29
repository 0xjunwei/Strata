"""Synthetic Windows thread lists and stack descriptors. No live captures."""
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
from unittest.mock import Mock, patch

from strata import assistant, capture_check, case, jobs, memory_layout, minidump_threads, notebook, timeline
from strata.manager import readonly
from strata.sample_tasks import dump_thread_list, minidump
from tests.test_map_validation import legacy
from tests.test_memory_layout import changed

HIGH = 0xffff800000002000
FIRST = (1044, HIGH, 13, 256)


def review(raw, factory=BytesIO, check=lambda: None):
    return minidump_threads.review(factory(raw), memory_layout.inspect(BytesIO(raw)), check)


class ThreadLists(unittest.TestCase):
    def build(self, raw):
        root = Path(self.enterContext(TemporaryDirectory()))
        src, db = root / "OMIT_NAME.dmp", root / "case.sqlite"
        src.write_bytes(raw)
        case.build(src, db, fmt="memory", memory_os="windows")
        return src, db

    def test_offsets_and_read_boundaries_for_both_lists_and_both_memory_formats(self):
        for wide in (False, True):
            for extended in (False, True):
                width = 64 if extended else 48

                class Limited(BytesIO):
                    def read(self, n=-1):
                        if (self.tell(), n) not in ((576, 4), (580, 4), (604, 16),
                                                    (580+width, 4), (604+width, 16)):
                            raise AssertionError((self.tell(), n))
                        return super().read(n)

                second = (0xffffffff, 0x4001, 5, 270 if wide else 209)
                raw = minidump(wide=wide, extended=extended, exception_address=HIGH,
                               threads=dump_thread_list(FIRST, second, extended=extended))
                info = review(raw, Limited)
                self.assertEqual(info["status"], "Recorded")
                self.assertEqual((info["directory_index"], info["directory_offset"]), (4, "80"))
                self.assertEqual((info["stream_offset"], info["record_bytes"]), ("576", width))
                self.assertEqual((info["exception_tid_offset"], info["exception_matches"]), ("384", 1))
                first, other = info["records"]
                self.assertTrue(first["exception_tid_match"])
                self.assertFalse(other["exception_tid_match"])
                self.assertEqual((first["tid_offset"], first["stack_address"]), ("580", hex(HIGH)))
                self.assertEqual((other["tid"], other["stack_descriptor_offset"]), (0xffffffff, str(604+width)))
                self.assertEqual((other["stack_check"], other["start_segment"]), ("Aligned", 2))
                self.assertEqual(other["mapped_start_offset"], str(second[-1]))
                self.assertNotIn("OMIT_", str(info))

    def test_distinguish_unusable_ranges_and_conflicting_coordinates(self):
        entries = [(0, 0, 0, 0), (1, (1 << 64)-1, 2, 256), (2, 0x4000, 5, 0xffffffff),
                   (3, HIGH, 8, 31), (4, HIGH, 2, 575), (5, HIGH, 6, 268),
                   (6, HIGH, 14, 256), (7, HIGH-1, 2, 255), (8, HIGH-1, 1, 255),
                   (9, HIGH, 13, 256), (9, HIGH+12, 1, 268), (10, HIGH, 1, 160)]
        raw = minidump(threads=dump_thread_list(*entries))
        result = review(raw)
        self.assertEqual(result["status"], "Review required")
        self.assertIsNone(result["exception_matches"])
        self.assertEqual(result["distinct_tids"], 10)
        self.assertEqual(result["flagged_records"], 12)
        rows = result["records"]
        self.assertEqual([r["stack_check"] for r in rows],
                         ["Empty", "Address overflow", "Outside file", "Overlaps metadata", "Overlaps metadata",
                          "Different RVA", "Partial", "Partial", "Outside map", "Aligned", "Aligned", "Overlaps metadata"])
        self.assertTrue(all(r["exception_tid_match"] is None for r in rows))
        self.assertEqual(rows[5]["review"], "Stack RVA 268 · Mapped offset 256")
        self.assertIn("Zero TID", rows[0]["review"])
        self.assertEqual(rows[9]["review"], rows[10]["review"])
        self.assertEqual(rows[9]["review"], "Repeated TID")

    def test_adjacent_virtual_segments_file_discontinuity_and_last_byte(self):
        listing = dump_thread_list((22, HIGH+11, 8, 267))
        for wide in (True, False):
            raw = changed(minidump(wide=wide, threads=listing), 128 if wide else 116, "Q", HIGH+13)
            row, = review(raw)["records"]
            self.assertEqual(row["stack_check"], "Aligned" if wide else "Split file")
            if wide:
                self.assertEqual((row["start_descriptor_offset"], row["end_descriptor_offset"]), ("112", "128"))
                self.assertEqual(row["end_segment"], 2)
            raw = changed(raw, 128 if wide else 116, "Q", HIGH+14)
            self.assertEqual(review(raw)["records"][0]["stack_check"], "Partial")
        raw = minidump(threads=dump_thread_list((44, (1 << 64)-1, 1, 268)))
        self.assertEqual(review(changed(raw, 112, "Q", (1 << 64)-13))["records"][0]["stack_check"], "Aligned")

    def test_exception_match_is_numeric_and_ambiguity_stays_visible(self):
        raw = minidump(exception_address=HIGH, threads=dump_thread_list(FIRST, FIRST))
        duplicate = review(raw)
        self.assertEqual(duplicate["exception_matches"], 2)
        self.assertEqual(duplicate["flagged_records"], 2)
        missing = review(changed(minidump(exception_address=HIGH, threads=dump_thread_list(FIRST)), 384, "I", 21))
        self.assertEqual((missing["exception_matches"], missing["status"]), (0, "Review required"))
        for data in (changed(raw, 384, "I", 0), changed(raw, 416, "I", 16)):
            self.assertIsNone(review(data)["exception_matches"])

    def test_framing_failures_never_read_records_and_cancellation(self):
        class HeaderOnly(BytesIO):
            def read(self, n=-1):
                if (self.tell(), n) != (576, 4):
                    raise AssertionError((self.tell(), n))
                return super().read(n)

        valid = dump_thread_list(FIRST)
        for data, status in ((None, "No thread list"), (b"\x01", "Short list header"), (bytes(4), "Empty thread list"),
                             (valid[:-1], "List size differs"), (valid + bytes(4), "List size differs"),
                             (struct.pack("<I", 4097), "Thread limit exceeded")):
            result = review(minidump(threads=data), HeaderOnly)
            self.assertEqual(result["status"], status)
            self.assertNotIn("records", result)
        raw = minidump(threads=valid)
        self.assertEqual(review(changed(raw, 32, "I", 8), HeaderOnly)["status"], "Multiple thread lists")
        with self.assertRaises(jobs.Cancelled):
            review(raw, HeaderOnly, Mock(side_effect=[None, jobs.Cancelled]))
        full = review(minidump(threads=dump_thread_list(*([FIRST] * 4096))))
        self.assertEqual((len(full["records"]), full["flagged_records"]), (4096, 4096))

    def test_opt_in_verified_only_legacy_unchanged(self):
        raw = minidump(threads=dump_thread_list(FIRST))
        src, db = self.build(raw)
        with patch.object(minidump_threads, "review", side_effect=AssertionError):
            self.assertNotIn("minidump_threads", capture_check.verify(db, src))
            for data in (raw[:-1], raw[:-1]+b"!"):
                src.write_bytes(data)
                result = capture_check.verify(db, src, review_minidump_threads=True)
                self.assertEqual(result["minidump_threads"], {"status": "Withheld"})
                self.assertNotIn(b"thread_tid", capture_check.export(result, "csv"))
            src.write_bytes(raw)
            other = memory_layout.inspect(BytesIO(changed(raw, 68, "I", 8)))
            with patch.object(memory_layout, "inspect", return_value=other):
                self.assertEqual(capture_check.verify(db, src, review_minidump_threads=True)["result"], "Map differs")
            with closing(sqlite3.connect(db)) as conn, conn:
                legacy(conn)
            self.assertEqual(capture_check.verify(db, src)["result"], "Matched")
            with patch.object(capture_check, "_capture_path", side_effect=AssertionError):
                for value in (True, 1, None, "true"):
                    with self.assertRaises(ValueError):
                        capture_check.verify(db, src, review_minidump_threads=value)

    def test_reports_are_ephemeral_and_range_parts_independent(self):
        raw = minidump(threads=dump_thread_list(FIRST, (212, 0x4000, 5, 269)), exception_address=HIGH)
        src, db = self.build(raw)
        before = db.read_bytes()
        for fmt in ("json", "csv"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "verify-memory", db, src,
                                            "--minidump-threads", "--address", "0x4000", "--length", "6",
                                            "--whole-range", "--format", fmt], stderr=subprocess.DEVNULL, timeout=60)
            self.assertIn(sha256(raw).hexdigest().encode(), data)
            self.assertIn(sha256(b"ABC\r\nZ").hexdigest().encode(), data)
            self.assertNotIn(b"OMIT_", data)
            self.assertNotIn(str(src.parent).encode(), data)
            if fmt == "json":
                info = json.loads(data)["minidump_threads"]
                self.assertEqual(info["exception_matches"], 1)
            else:
                first, second, part = csv.DictReader(StringIO(data.decode("utf-8-sig")))
                self.assertEqual((first["record_type"], part["record_type"]), ("Minidump thread", "Range part"))
                self.assertEqual((first["part_sha256"], part["thread_tid"]), ("", ""))
                self.assertEqual((first["thread_exception_tid_match"], second["thread_exception_tid_match"]),
                                 ("true", "false"))
                self.assertEqual(part["minidump_threads_directory_sha256"], info["directory_sha256"])
        book = notebook.Notebook(src.parent / "book")
        with self.assertRaisesRegex(ValueError, "No records selected"):
            assistant.preview(db, book, {"scope": "timeline", "details": True})
        with closing(readonly(db)) as conn:
            self.assertNotIn("stack_rva", str(timeline.page(conn, {})))
        self.assertNotIn(b"OMIT_CTX", before)
        self.assertEqual(db.read_bytes(), before)
        self.assertEqual(src.read_bytes(), raw)
