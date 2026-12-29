"""CORE/NT_PRSTATUS review on synthetic process cores only."""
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

from strata import assistant, capture_check, case, elf_signal, elf_threads, jobs, memory_layout, notebook, timeline
from strata.manager import readonly
from strata.sample_tasks import elf, elf32, signal_note, thread_note
from tests.test_elf_signal import note
from tests.test_map_validation import legacy
from tests.test_memory_layout import changed


def review(raw, check=lambda: None, stream=BytesIO):
    return elf_threads.review(stream(raw), memory_layout.inspect(BytesIO(raw)), check)


class ThreadReview(unittest.TestCase):
    def build(self, raw):
        root = Path(self.enterContext(TemporaryDirectory()))
        src, db = root / "OMIT_NAME.core", root / "test.sqlite"
        src.write_bytes(raw)
        case.build(src, db, fmt="memory", memory_os="linux")
        return src, db

    def test_only_three_fields_and_exact_offsets_across_abis(self):
        for build, machine, size, offset in ((elf32, 3, 144, 300), (elf32, 40, 148, 300),
                                             (elf, 62, 336, 308), (elf, 183, 392, 308)):
            with self.subTest(machine=machine):
                class Limited(BytesIO):
                    def read(self, n=-1):
                        if (self.tell(), n) not in ((52, 32), (64, 56), (256, 12), (268, 5),
                                                    (276, 4), (288, 2), (offset, 4)):
                            raise AssertionError((self.tell(), n))
                        return super().read(n)

                raw = build(machine, notes=thread_note(machine, tid=72131, signo=64))
                result = review(raw, stream=Limited)
                row, = result["records"]
                self.assertEqual(result["status"], "Recorded")
                self.assertEqual(row["descriptor_bytes"], size)
                self.assertEqual((row["pr_cursig"], row["pr_info_signo"], row["tid"]), (64, 64, 72131))
                self.assertEqual((row["signo_offset"], row["cursig_offset"], row["tid_offset"]),
                                 ("276", "288", str(offset)))
                self.assertEqual(row["note_offset"], "256")
                self.assertNotIn("OMIT_", str(result))

    def test_repeated_ids_across_headers_unusable_values_and_width(self):
        data = bytearray(elf(notes=thread_note(signo=0) + thread_note(tid=-1, signo=65, cursig=-2)))
        other = thread_note(signo=11, cursig=6) + note() + thread_note(tid=218)
        data[1024:1024+len(other)] = other
        struct.pack_into("<II6Q", data, 120, 4, 0, 1024, 0, 0, len(other), 0, 4)
        report = review(data)
        self.assertEqual(report["status"], "Review required")
        self.assertEqual((report["distinct_tids"], report["duplicate_tids"], report["flagged_notes"]), (2, 1, 4))
        first, invalid, repeat, wrong, last = report["records"]
        self.assertEqual(first["pr_cursig"], 0)
        self.assertEqual(first["review"], "Repeated TID")
        self.assertEqual(repeat["review"], "Signal fields disagree · Repeated TID")
        self.assertEqual((repeat["program_header_index"], repeat["header_offset"], repeat["note_offset"]),
                         (1, "120", "1024"))
        self.assertEqual(invalid["review"], "Invalid TID · Invalid pr_cursig · Invalid pr_info.si_signo")
        self.assertFalse(any(invalid[k] for k in ("tid", "pr_cursig", "pr_info_signo")))
        self.assertEqual(wrong["review"], "Unsupported descriptor size")
        self.assertIsNone(wrong["tid_offset"])
        self.assertIsNone(last["review"])

    def test_fail_closed_for_incomplete_coverage_and_honor_cancellation(self):
        class Headers(BytesIO):
            def read(self, n=-1):
                if (self.tell(), n) not in ((64, 56), (256, 12), (268, 5), (612, 12)):
                    raise AssertionError((self.tell(), n))
                return super().read(n)

        for tail, reason in ((b"x", "Incomplete note header"),
                             (struct.pack("<III", 5, 0xffffffff, 1), "Invalid note extent")):
            result = review(elf(notes=thread_note() + tail), stream=Headers)
            self.assertEqual((result["status"], result["stopped_offset"]), (reason, "612"))
            self.assertNotIn("records", result)
        raw = elf(notes=thread_note() * 2)
        with patch.object(elf_signal, "MAX_NOTES", 1):
            self.assertEqual(review(raw, stream=Headers)["status"], "Note limit reached")
        check = Mock(side_effect=[None, None, None, jobs.Cancelled])
        with self.assertRaises(jobs.Cancelled):
            review(raw, check)
        self.assertEqual(review(elf(notes=note(owner=b"LINX\0") + signal_note()))["status"], "No matching note")

    def test_opt_in_and_matching_file_map_and_index_required(self):
        raw = elf(notes=thread_note())
        src, db = self.build(raw)
        with patch.object(elf_threads, "review", side_effect=AssertionError):
            self.assertNotIn("elf_threads", capture_check.verify(db, src))
            for data in (raw[:-1], raw[:-1]+b"!"):
                src.write_bytes(data)
                report = capture_check.verify(db, src, review_threads=True)
                self.assertEqual(report["elf_threads"], {"status": "Withheld"})
                row, = csv.DictReader(StringIO(capture_check.export(report, "csv").decode("utf-8-sig")))
                self.assertEqual(row["record_type"], "Capture")
                self.assertNotIn("thread_tid", row)
            src.write_bytes(raw)
            different = memory_layout.inspect(BytesIO(changed(raw, 180, "I", 6)))
            with patch.object(memory_layout, "inspect", return_value=different):
                self.assertEqual(capture_check.verify(db, src, review_threads=True)["result"], "Map differs")
            with closing(sqlite3.connect(db)) as conn, conn:
                legacy(conn)
            self.assertEqual(capture_check.verify(db, src)["result"], "Matched")
            with patch.object(capture_check, "_capture_path", side_effect=AssertionError):
                for invalid in (1, "true", True):
                    with self.assertRaises(ValueError):
                        capture_check.verify(db, src, review_threads=invalid)

    def test_independent_cli_exports_and_exclusions(self):
        raw = elf(notes=thread_note(tid=17281, signo=6) + signal_note() + thread_note(tid=17282))
        src, db = self.build(raw)
        before = db.read_bytes()
        result = capture_check.verify(db, src, review_threads=True)
        self.assertNotIn("elf_signal", result)
        self.assertEqual(result["elf_threads"]["flagged_notes"], 0)
        for fmt in ("json", "csv"):
            blob = subprocess.check_output([sys.executable, "-m", "strata", "verify-memory", db, src,
                                            "--elf-threads", "--elf-signal", "--address", "0xffff800000001003",
                                            "--length", "3", "--whole-range", "--format", fmt],
                                           timeout=60, stderr=subprocess.DEVNULL)
            self.assertNotIn(b"OMIT_", blob)
            self.assertNotIn(str(src.parent).encode(), blob)
            self.assertIn(sha256(raw).hexdigest().encode(), blob)
            self.assertIn(sha256(raw[4099:4102]).hexdigest().encode(), blob)
            if fmt == "json":
                report = json.loads(blob)
                self.assertEqual(report["elf_threads"]["flagged_notes"], 1)
                self.assertEqual(report["elf_signal"]["si_signo"], 11)
                self.assertEqual(report["elf_threads"]["records"][0]["review"], "Differs from NT_SIGINFO")
            else:
                first, second, part = csv.DictReader(StringIO(blob.decode("utf-8-sig")))
                self.assertEqual((first["thread_tid"], second["thread_tid"]), ("17281", "17282"))
                self.assertEqual((first["record_type"], part["record_type"]), ("Thread note", "Range part"))
                self.assertEqual((first["part_sha256"], part["thread_tid"]), ("", ""))
                self.assertEqual(part["elf_threads_note_index_sha256"], result["elf_threads"]["note_index_sha256"])
        book = notebook.Notebook(src.parent / "book")
        self.assertNotIn("pr_cursig", str(assistant.preview(db, book, {"scope": "timeline", "details": True})))
        with closing(readonly(db)) as conn:
            self.assertNotIn("pr_cursig", str(timeline.page(conn, {})))
        self.assertNotIn(b"OMIT_PRIVATE", before)
        self.assertEqual(before, db.read_bytes())
        self.assertEqual(raw, src.read_bytes())
