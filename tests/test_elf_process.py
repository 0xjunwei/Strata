"""Linux NT_PRPSINFO metadata on synthetic process cores only."""
import csv
import json
import sqlite3
import struct
import subprocess
import sys
import unittest
from contextlib import closing
from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import capture_check, case, elf_process, elf_signal, jobs, memory_layout
from strata.sample_tasks import elf, elf32, process_note, signal_note, thread_note
from tests.test_elf_signal import note
from tests.test_map_validation import legacy
from tests.test_memory_layout import changed


def inspect(raw, stream=BytesIO, check=lambda: None):
    return elf_process.review(stream(raw), memory_layout.inspect(BytesIO(raw)), check)


class ProcessReview(unittest.TestCase):
    def build(self, raw):
        root = Path(self.enterContext(TemporaryDirectory()))
        source, db = root / "OMIT_CAPTURE.core", root / "index.sqlite"
        source.write_bytes(raw)
        case.build(source, db, fmt="memory", memory_os="linux")
        return source, db

    def test_only_id_fields_read_after_framing_across_abis(self):
        for build, machine, size, start, uid in ((elf32, 3, 124, 284, 65534), (elf32, 40, 124, 284, 65534),
                                                 (elf, 62, 136, 292, 4000000123), (elf, 183, 136, 292, 4000000123)):
            with self.subTest(machine=machine):
                class Limited(BytesIO):
                    def read(self, n=-1):
                        if (self.tell(), n) not in ((52, 32), (64, 56), (256, 12), (268, 5),
                                                   (start, 20 if size == 124 else 24)):
                            raise AssertionError((self.tell(), n))
                        return super().read(n)

                raw = build(machine, notes=process_note(machine, uid=uid, gid=0, pid=123456, ppid=0))
                p = inspect(raw, Limited)
                self.assertEqual((p["status"], p["descriptor_bytes"], p["descriptor_offset"]),
                                 ("Recorded", size, "276"))
                self.assertEqual((p["pr_uid"], p["pr_gid"], p["pr_pid"], p["pr_ppid"], p["pr_pgrp"], p["pr_sid"]),
                                 (uid, 0, 123456, 0, 415, 409))
                width = 2 if size == 124 else 4
                self.assertEqual(p["account_id_bits"], width*8)
                pid = start + 2*width
                self.assertEqual([int(p[k+"_offset"]) for k in elf_process.FIELDS],
                                 [start, start+width, pid, pid+4, pid+8, pid+12])
                self.assertNotIn("OMIT_", str(p))
                self.assertNotIn("equal_tid_notes", p)

    def test_no_selection_from_ambiguous_damaged_or_foreign_notes(self):
        valid = process_note()
        for notes, status in ((note(b"LINUX\0", 3), "No matching note"),
                              (valid + note(kind=3), "Multiple matching notes"),
                              (valid + b"x", "Incomplete note header"),
                              (valid + note()[:-1], "Invalid note extent"),
                              (process_note(3), "Unsupported descriptor size"),
                              (note(kind=3, data=bytes(136)), "Invalid process identifiers"),
                              (process_note(pid=-1), "Invalid process identifiers"),
                              (process_note(ppid=-1), "Invalid process identifiers"),
                              (process_note(sid=-1), "Invalid process identifiers")):
            with self.subTest(status=status):
                p = inspect(elf(notes=notes))
                self.assertEqual(p["status"], status)
                self.assertTrue(set(elf_process.FIELDS).isdisjoint(p))
        with patch.object(elf_signal, "MAX_NOTES", 1):
            self.assertEqual(inspect(elf(notes=valid+thread_note()))["status"], "Note limit reached")
        with self.assertRaises(jobs.Cancelled):
            inspect(elf(notes=valid), check=self.cancel)

    def cancel(self):
        raise jobs.Cancelled

    def test_duplicate_across_segments_prevents_decoding_either_descriptor(self):
        other = process_note(pid=8)
        raw = bytearray(elf(notes=process_note()))
        raw[1024:1024+len(other)] = other
        struct.pack_into("<II6Q", raw, 120, 4, 0, 1024, 0, 0, len(other), 0, 4)
        p = inspect(raw)
        self.assertEqual((p["status"], p["matches_seen"]), ("Multiple matching notes", 2))
        self.assertNotIn("pr_pid", p)

    def test_no_implicit_review_or_decoding_on_failed_verification(self):
        raw = elf(notes=process_note())
        source, db = self.build(raw)
        with patch.object(elf_process, "review", side_effect=AssertionError):
            self.assertNotIn("elf_process", capture_check.verify(db, source, review_threads=True))
            for invalid in (1, "yes", None):
                with self.assertRaises(ValueError):
                    capture_check.verify(db, source, review_process=invalid)
            for different in (raw[:-1], raw[:-1]+b"!"):
                source.write_bytes(different)
                self.assertEqual(capture_check.verify(db, source, review_process=True)["elf_process"],
                                 {"status": "Withheld"})
            source.write_bytes(raw)
            other = memory_layout.inspect(BytesIO(changed(raw, 180, "I", 6)))
            with patch.object(memory_layout, "inspect", return_value=other):
                result = capture_check.verify(db, source, review_process=True)
                self.assertEqual(result["result"], "Map differs")
                self.assertEqual(result["elf_process"], {"status": "Withheld"})
            with closing(sqlite3.connect(db)) as conn, conn:
                legacy(conn)
            self.assertEqual(capture_check.verify(db, source)["result"], "Matched")
            with patch.object(capture_check, "_capture_path", side_effect=AssertionError):
                with self.assertRaisesRegex(ValueError, "note coverage"):
                    capture_check.verify(db, source, review_process=True)

    def test_pid_and_tid_counts_are_independent_of_signal_and_do_not_add_events(self):
        for ids, total, matches in (((417, 417, -1, 20), 3, 2), ((1,), 1, 0), ((-1,), 0, 0)):
            raw = elf(notes=process_note()+b"".join(thread_note(tid=i) for i in ids))
            source, db = self.build(raw)
            before = db.read_bytes()
            result = capture_check.verify(db, source, review_process=True, review_threads=True)
            p = result["elf_process"]
            self.assertEqual((p["tids_checked"], p["equal_tid_notes"]), (total, matches))
            self.assertNotIn("elf_signal", result)
            self.assertEqual(db.read_bytes(), before)
            self.assertEqual(source.read_bytes(), raw)

    def test_standalone_and_combined_exports_have_citations_without_names_or_arguments(self):
        raw = elf(notes=process_note() + signal_note() + thread_note())
        source, db = self.build(raw)
        result = capture_check.verify(db, source, review_process=True)
        self.assertNotIn("elf_threads", result)
        single, = csv.DictReader(StringIO(capture_check.export(result, "csv").decode("utf-8-sig")))
        self.assertEqual(single["elf_process_pr_pid"], "417")
        self.assertNotIn("elf_process_equal_tid_notes", single)
        for fmt in ("json", "csv"):
            blob = subprocess.check_output([sys.executable, "-m", "strata", "verify-memory", db, source,
                                            "--elf-process", "--elf-threads", "--elf-signal", "--format", fmt],
                                           timeout=60, stderr=subprocess.DEVNULL)
            for marker in (b"OMIT_", str(source.parent).encode(), b"pr_fname", b"pr_psargs"):
                self.assertNotIn(marker, blob)
            for digest in (sha256(raw).hexdigest(), result["elf_process"]["note_index_sha256"]):
                self.assertIn(digest.encode(), blob)
            if fmt == "json":
                output = json.loads(blob)
                self.assertEqual(output["elf_process"]["pr_pid_offset"], "300")
                self.assertEqual(output["elf_process"]["equal_tid_notes"], 1)
                self.assertIn("elf_signal", output)
            else:
                row, = csv.DictReader(StringIO(blob.decode("utf-8-sig")))
                self.assertEqual(row["elf_process_pr_pid_offset"], "300")
                self.assertEqual(row["elf_process_equal_tid_notes"], "1")
                self.assertEqual(row["thread_tid"], "417")
