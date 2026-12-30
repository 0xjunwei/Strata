"""Synthetic NT_FILE tables. All byte positions are relative to the generated core."""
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

from strata import capture_check, case, elf_mapping, elf_signal, jobs, memory_layout, sample_tasks
from tests.test_elf_signal import note
from tests.test_map_validation import legacy

BASE = 0xffff800000001000


def table(rows, names, bits=64, unit=4096):
    word = "I" if bits == 32 else "Q"
    values = [len(rows), unit, *(n for row in rows for n in row)]
    return note(kind=elf_mapping.NT_FILE, data=struct.pack("<" + word * len(values), *values) + names)


def review(notes, address=BASE+3, build=sample_tasks.elf, check=lambda: None):
    stream = BytesIO(build(notes=notes))
    return elf_mapping.review(stream, memory_layout.inspect(stream), check, address, "Analyst")


class FileMappings(unittest.TestCase):
    def build(self, notes):
        root = Path(self.enterContext(TemporaryDirectory()))
        src, db = root / "OMIT_SOURCE.core", root / "case.sqlite"
        src.write_bytes(sample_tasks.elf(notes=notes))
        case.build(src, db, fmt="memory", memory_os="linux")
        return src, db

    def test_original_order_name_bytes_and_exact_offsets_across_abis(self):
        name = b"OMIT_\xff\n=example"
        for bits, machine in ((32, 3), (32, 40), (64, 62), (64, 183)):
            with self.subTest(bits=bits, machine=machine):
                build = sample_tasks.elf32 if bits == 32 else sample_tasks.elf
                rows = [(0x9000, 0xa000, 1), (0x8000, 0x9000, 0xfffffffe)]
                notes = table(rows, b"first\0" + name + b"\0", bits)
                raw = build(machine, notes=notes)
                stream = BytesIO(raw)
                record = elf_mapping.review(stream, memory_layout.inspect(stream), lambda: None, 0x8fff, "Analyst")
                self.assertEqual(record["status"], "Recorded")
                self.assertEqual(record["mapping_index"], 1)
                self.assertEqual(record["mapped_file_offset"], str(0xfffffffe * 4096 + 4095))
                self.assertEqual(record["entry_offset"], str(276 + 5 * (bits // 8)))
                self.assertEqual(record["name_offset"], str(raw.index(name)))
                self.assertEqual(record["name_bytes"], len(name))
                self.assertEqual(record["name_sha256"], sha256(name).hexdigest())
                self.assertEqual(record["mapping"], "Unbacked" if bits == 32 else "Outside declared ranges")
                self.assertNotIn("capture_offset", record)
                self.assertNotIn("OMIT_", str(record))
                self.assertEqual(review(notes, 0x9000, build)["mapping_index"], 0)
                self.assertEqual(review(notes, 0xa000, build)["status"], "No recorded mapping")
        self.assertEqual(review(table([], b"", 32), 1 << 32, sample_tasks.elf32)["status"],
                         "Address exceeds core width")

    def test_exact_64_bit_numbers_zero_and_omitted_load_bytes(self):
        high = 1 << 62
        notes = table([(0, 1, high), (BASE, BASE+4096, 0)], b"one\0two\0", unit=1)
        self.assertEqual(review(notes, 0)["mapped_file_offset"], str(high))
        record = review(notes, BASE + 4095)
        self.assertEqual((record["mapping"], record["mapped_file_offset"]), ("Unbacked", "4095"))
        self.assertNotIn("capture_offset", record)
        self.assertEqual(review(notes, BASE)["mapped_file_offset"], "0")
        self.assertEqual(review(notes, BASE)["capture_offset"], "4096")
        self.assertEqual(review(table([], b""))["status"], "No recorded mapping")

    def test_address_and_extent_have_independent_coverage(self):
        # An unbacked load, a large undeclared gap and a partly stored load.
        start, end = 0x400800, BASE + 4096
        notes = table([(start, end, 0)], b"one\0", unit=1)
        stored = len(sample_tasks.elf(notes=notes)) - 4096
        for address, status in ((start, "Unbacked"), (start + 2048, "Outside declared ranges"),
                                (BASE + 3, "File-backed"), (end - 1, "Unbacked")):
            with self.subTest(address=address):
                record = review(notes, address)
                self.assertEqual(record["mapping"], status)
                self.assertEqual(record.get("capture_offset"), "4099" if address == BASE + 3 else None)
                self.assertEqual(record["extent_bytes"], str(end - start))
                self.assertEqual(record["captured_bytes"], str(stored))
                self.assertEqual(record["unbacked_bytes"], str(2048 + 4096 - stored))
                self.assertEqual(record["outside_declared_bytes"], str(BASE - 0x401000))
        # Trim each end of the interval inside the same load.
        for lo, hi, count in ((1, 3, 2), (stored - 1, stored + 1, 1), (stored, 4096, 0)):
            record = review(table([(BASE + lo, BASE + hi, 0)], b"one\0", unit=1), BASE + lo)
            self.assertEqual(record["captured_bytes"], str(count))
            self.assertEqual(record["unbacked_bytes"], str(hi - lo - count))
            self.assertEqual(record["outside_declared_bytes"], "0")

    def test_bad_note_framing_preserves_verified_load_only(self):
        result = review(sample_tasks.mapping_note() + b"x")
        self.assertEqual(result["status"], "Incomplete note header")
        self.assertEqual((result["capture_offset"], result["load_index"]), ("4099", 2))
        self.assertFalse({"extent_bytes", "mapped_file_offset", "name_sha256"}.intersection(result))

    def test_validate_the_entire_descriptor_even_after_a_hit(self):
        row = (BASE, BASE + 4096, 1)
        good = sample_tasks.mapping_note()
        kind = elf_mapping.NT_FILE
        for data, reason in (
                (note(owner=b"OTHER", kind=kind), "No matching note"),
                (good + good, "Multiple matching notes"),
                (good + b"x", "Incomplete note header"),
                (note(kind=kind, data=b"x"), "Incomplete mapping header"),
                (note(kind=kind, data=struct.pack("<QQ", 1, 4096)), "Incomplete mapping table"),
                (note(kind=kind, data=struct.pack("<QQ", 2**63, 1)), "Mapping limit exceeded"),
                (table([row], b"a\0", unit=0), "Unsupported page unit"),
                (table([row], b"a\0", unit=3), "Unsupported page unit"),
                (table([row, row], b"a\0b\0"), "Overlapping file mappings"),
                (table([row, (42, 42, 0)], b"a\0b\0"), "Invalid mapping extent"),
                (table([row, (1, 42, 2**63)], b"a\0b\0"), "Invalid mapping extent"),
                (table([row, (1, 42, 0)], b"a\0b"), "Invalid pathname table"),
                (table([row], b"\0"), "Invalid pathname table"),
                (table([row], b"a\0b\0"), "Extra pathname bytes")):
            with self.subTest(reason=reason):
                result = review(data)
                self.assertEqual(result["status"], reason)
                self.assertFalse({"mapped_file_offset", "name_sha256", "entry_offset"}.intersection(result))
        huge = 2**63 + 1
        invalid = review(note(kind=kind, data=struct.pack("<QQ", huge, huge + 2)))
        self.assertEqual(invalid["declared_mappings"], str(huge))
        self.assertEqual(invalid["page_bytes"], str(huge + 2))
        with patch.object(elf_mapping, "MAX_DESCRIPTOR", 12):
            self.assertEqual(review(good)["status"], "Descriptor limit exceeded")
        with patch.object(elf_signal, "MAX_NOTES", 1):
            self.assertEqual(review(good + note())["status"], "Note limit reached")
        with self.assertRaises(jobs.Cancelled):
            review(good, check=lambda: (_ for _ in ()).throw(jobs.Cancelled()))

    def test_explicit_selection_and_verification_boundary(self):
        src, db = self.build(sample_tasks.signal_note(code=0) + sample_tasks.mapping_note())
        with patch.object(elf_mapping, "review", side_effect=AssertionError):
            self.assertNotIn("elf_mapping", capture_check.verify(db, src, review_signal=True))
            report = capture_check.verify(db, src, mapping="fault", review_signal=True)
            self.assertEqual(report["elf_mapping"]["status"], "No resolved fault address")
            with self.assertRaises(ValueError):
                capture_check.verify(db, src, mapping="fault")
            raw = src.read_bytes()
            src.write_bytes(raw[:-1] + b"!")
            self.assertEqual(capture_check.verify(db, src, mapping="1")["elf_mapping"], {"status": "Withheld"})
            src.write_bytes(raw)
            with patch.object(capture_check, "_same_map", return_value=False):
                self.assertEqual(capture_check.verify(db, src, mapping="1")["elf_mapping"], {"status": "Withheld"})
            with closing(sqlite3.connect(db)) as conn, conn:
                legacy(conn)
            with self.assertRaises(ValueError):
                capture_check.verify(db, src, mapping="1")

    def test_independent_cli_exports_preserve_the_capture_and_case(self):
        src, db = self.build(sample_tasks.signal_note() + sample_tasks.thread_note() + sample_tasks.mapping_note())
        raw, before = src.read_bytes(), db.read_bytes()
        direct = capture_check.verify(db, src, mapping=str(BASE+3))
        self.assertNotIn("elf_signal", direct)
        self.assertEqual(direct["elf_mapping"]["basis"], "Analyst")
        for fmt in ("csv", "json"):
            blob = subprocess.check_output([sys.executable, "-m", "strata", "verify-memory", db, src,
                                            "--elf-mapping", "fault", "--elf-signal", "--elf-threads",
                                            "--address", hex(BASE), "--length", "3", "--format", fmt],
                                           stderr=subprocess.DEVNULL, timeout=60)
            self.assertNotIn(b"OMIT_", blob)
            for item in (raw, b"OMIT_MAPPED_NAME"):
                self.assertIn(sha256(item).hexdigest().encode(), blob)
            if fmt == "json":
                result = json.loads(blob)["elf_mapping"]
                self.assertEqual(result["basis"], "NT_SIGINFO")
                self.assertEqual((result["capture_offset"], result["mapped_file_offset"]), ("4099", "8195"))
            else:
                thread, part = csv.DictReader(StringIO(blob.decode("utf-8-sig")))
                self.assertEqual((thread["record_type"], part["record_type"]), ("Thread note", "Range part"))
                self.assertEqual(thread["elf_mapping_mapped_file_offset"], "8195")
                self.assertEqual(thread["elf_mapping_extent_bytes"], "4096")
                self.assertEqual(part["elf_mapping_captured_bytes"], str(len(raw) - 4096))
                self.assertEqual(part["elf_mapping_capture_offset"], "4099")
                self.assertEqual(thread["elf_mapping_name_offset"], str(raw.index(b"OMIT_MAPPED_NAME")))
        self.assertEqual((src.read_bytes(), db.read_bytes()), (raw, before))
