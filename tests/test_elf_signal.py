"""Opt-in signal review on generated process-core byte sequences."""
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

from strata import assistant, capture_check, case, elf_signal, jobs, memory_layout, notebook, sample_tasks, timeline
from strata.manager import readonly
from tests.test_map_validation import legacy
from tests.test_memory_layout import changed


def note(owner=b"CORE\0", kind=1, data=b"OMIT_PRIVATE"):
    def pad(value):
        return value + bytes(-len(value) % 4)
    return struct.pack("<III", len(owner), len(data), kind) + pad(owner) + pad(data)


def review(raw, check=lambda: None):
    stream = BytesIO(raw)
    return elf_signal.review(stream, memory_layout.inspect(stream), check)


class SignalReview(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, raw, name="OMIT_NAME"):
        source = self.root / (name + ".core")
        dest = source.with_suffix(".sqlite")
        source.write_bytes(raw)
        case.build(source, dest, fmt="memory", memory_os="linux")
        self.assertNotIn(b"OMIT_PRIVATE", dest.read_bytes())
        return source, dest

    def test_four_supported_abis_and_exact_offsets(self):
        other = note(data=b"OMIT_REGISTERS")
        for bits, machine in ((32, 3), (32, 40), (64, 62), (64, 183)):
            with self.subTest(bits=bits, machine=machine):
                build = sample_tasks.elf32 if bits == 32 else sample_tasks.elf
                address = 0xfffff003 if bits == 32 else 0xffff800000001003
                raw = build(machine, notes=other + sample_tasks.signal_note(bits))
                src, db = self.build(raw, "OMIT_" + str(machine))
                before = db.read_bytes()
                with patch.object(elf_signal, "review", side_effect=AssertionError):
                    self.assertNotIn("elf_signal", capture_check.verify(db, src))
                result = capture_check.verify(db, src, review_signal=True)
                signal = result["elf_signal"]
                self.assertEqual(result["result"], "Matched")
                self.assertEqual(result["case_sha256"], sha256(raw).hexdigest())
                self.assertEqual(signal["status"], "Recorded")
                self.assertEqual(signal["notes_checked"], 2)
                self.assertEqual(signal["program_header_index"], 0)
                self.assertEqual(signal["note_offset"], str(256+len(other)))
                self.assertEqual(signal["descriptor_offset"], str(276+len(other)))
                self.assertEqual(signal["header_offset"], str(52 if bits == 32 else 64))
                self.assertEqual(signal["si_addr"], hex(address))
                offset = int(signal["address_offset"])
                self.assertEqual(int.from_bytes(raw[offset:offset+bits//8], "little"), address)
                self.assertEqual(signal["signal_name"], "SIGSEGV")
                self.assertEqual(signal["code_name"], "SEGV_ACCERR")
                self.assertEqual(signal["load_index"], 2)
                self.assertEqual(signal["permissions"], "r-x")
                self.assertEqual(signal["file_offset"], "4099")
                self.assertNotIn("OMIT_", str(result))
                with closing(readonly(db)) as conn:
                    lookup = memory_layout.lookup(conn, address=hex(address))
                    self.assertEqual(lookup["lookup"]["file_offset"], signal["file_offset"])
                    self.assertNotIn("elf_signal", lookup["coverage"])
                    self.assertNotIn("SIGSEGV", str(timeline.page(conn, {})))
                self.assertEqual(src.read_bytes(), raw)
                self.assertEqual(db.read_bytes(), before)

    def test_union_access_only_for_whitelisted_faults(self):
        class Limited(BytesIO):
            def read(self, n=-1):
                if (self.tell(), n) not in ((64, 56), (256, 12), (288, 12), (300, 5), (308, 12)):
                    raise AssertionError((self.tell(), n))
                return super().read(n)

        for number, code in ((11, -6), (11, 0), (11, 128), (11, 8), (11, 77), (6, 2), (64, -1)):
            raw = sample_tasks.elf(notes=note() + sample_tasks.signal_note(number=number, code=code))
            layout = memory_layout.inspect(BytesIO(raw))
            result = elf_signal.review(Limited(raw), layout, lambda: None)
            self.assertEqual((result["si_signo"], result["si_code"]), (number, code))
            if code == -6:
                self.assertEqual(result["code_name"], "SI_TKILL")
            self.assertFalse({"si_addr", "file_offset", "mapping", "address_offset"}.intersection(result))
        for address, status in ((0, "Outside declared ranges"), (0x400001, "Unbacked"),
                                (0xffff800000001fff, "Unbacked"), (2**64-1, "Outside declared ranges")):
            result = review(sample_tasks.elf(notes=sample_tasks.signal_note(number=7, address=address)))
            self.assertEqual(result["code_name"], "BUS_ADRERR")
            self.assertEqual(result["si_addr"], hex(address))
            self.assertEqual(result["mapping"], status)
            self.assertNotIn("file_offset", result)
        self.assertEqual(review(sample_tasks.elf32(notes=sample_tasks.signal_note(32, address=0xffffffff)))["mapping"],
                         "Unbacked")

    def test_rejects_ambiguous_or_incomplete_sequences(self):
        valid = sample_tasks.signal_note()
        malformed = ((b"", "No matching note"), (note(b"LINUX\0", elf_signal.NT_SIGINFO), "No matching note"),
                     (valid + valid, "Multiple matching notes"), (valid + b"short", "Incomplete note header"),
                     (valid + struct.pack("<III", 5, 0xffffffff, 0), "Invalid note extent"),
                     (note(kind=elf_signal.NT_SIGINFO, data=bytes(127)), "Unsupported descriptor size"),
                     (note(kind=elf_signal.NT_SIGINFO, data=bytes(129)), "Unsupported descriptor size"),
                     (sample_tasks.signal_note(number=0), "Invalid signal number"))
        for data, status in malformed:
            report = review(sample_tasks.elf(notes=data))
            self.assertEqual(report["status"], status)
            self.assertFalse({"si_signo", "si_code", "si_addr"}.intersection(report))
        with patch.object(elf_signal, "MAX_NOTES", 1):
            limited = review(sample_tasks.elf(notes=valid+note()))
            self.assertEqual(limited["status"], "Note limit reached")
            self.assertEqual(limited["stopped_offset"], "404")
            self.assertNotIn("si_addr", limited)
        raw = sample_tasks.elf(notes=valid)
        self.assertEqual(review(changed(raw, 112, "Q", 8))["status"], "Unsupported note alignment")
        with self.assertRaises(jobs.Cancelled):
            review(raw, lambda: (_ for _ in ()).throw(jobs.Cancelled()))

    def test_uniqueness_across_program_headers(self):
        data = bytearray(sample_tasks.elf(notes=sample_tasks.signal_note()))
        # Replace the omitted PT_LOAD with another PT_NOTE. Preserve the file-backed load.
        second = sample_tasks.signal_note(number=6)
        data[1024:1024+len(second)] = second
        struct.pack_into("<II6Q", data, 120, 4, 0, 1024, 0, 0, len(second), 0, 4)
        self.assertEqual(review(data)["status"], "Multiple matching notes")
        struct.pack_into("<I", data, 264, 1)
        result = review(data)
        self.assertEqual(result["signal_name"], "SIGABRT")
        self.assertEqual(result["program_header_index"], 1)
        self.assertEqual(result["note_offset"], "1024")

    def test_no_review_on_mismatch_or_unindexed_case(self):
        raw = sample_tasks.elf(notes=sample_tasks.signal_note())
        src, path = self.build(raw)
        with patch.object(elf_signal, "review", side_effect=AssertionError):
            for data in (raw[:-1], raw[:-1]+b"!"):
                src.write_bytes(data)
                result = capture_check.verify(path, src, review_signal=True)
                self.assertEqual(result["elf_signal"], {"status": "Withheld"})
                self.assertNotEqual(result["result"], "Matched")
            src.write_bytes(raw)
            different = memory_layout.inspect(BytesIO(changed(raw, 180, "I", 6)))
            with patch.object(memory_layout, "inspect", return_value=different):
                self.assertEqual(capture_check.verify(path, src, review_signal=True)["result"], "Map differs")
            with closing(sqlite3.connect(path)) as db, db:
                legacy(db)
            self.assertEqual(capture_check.verify(path, src)["result"], "Matched")
            with patch.object(capture_check, "_capture_path", side_effect=AssertionError):
                for invalid in (True, 1, "yes"):
                    with self.assertRaises(ValueError):
                        capture_check.verify(path, src, review_signal=invalid)

    def test_cli_csv_and_combined_range_hashes_exclude_private_fields(self):
        raw = sample_tasks.elf(notes=note() + sample_tasks.signal_note())
        src, path = self.build(raw)
        book = notebook.Notebook(self.root / "book")
        preview = assistant.preview(path, book, {"scope": "timeline", "details": True, "paths": True})
        self.assertNotIn("SEGV_ACCERR", str(preview))
        for ranged in (True, False):
            extra = ["--address", "0xffff800000001003", "--length", "3", "--whole-range"] if ranged else []
            for fmt in ("json", "csv"):
                data = subprocess.check_output([sys.executable, "-m", "strata", "verify-memory", path, src,
                                                "--elf-signal", "--format", fmt, *extra],
                                               stderr=subprocess.DEVNULL, timeout=60)
                self.assertNotIn(b"OMIT_", data)
                self.assertNotIn(str(self.root).encode(), data)
                self.assertIn(sha256(raw).hexdigest().encode(), data)
                if ranged:
                    self.assertIn(sha256(raw[4099:4102]).hexdigest().encode(), data)
                if fmt == "json":
                    signal = json.loads(data)["elf_signal"]
                    self.assertEqual(signal["file_offset"], "4099")
                else:
                    row, = csv.DictReader(StringIO(data.decode("utf-8-sig")))
                    self.assertEqual(row["elf_signal_si_addr"], "0xffff800000001003")
                    self.assertEqual(row["elf_signal_program_header_index"], "0")
