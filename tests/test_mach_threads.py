"""Synthetic Mach-O thread framing and packed XNU command bounds."""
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

from strata import assistant, capture_check, case, jobs, mach_file, mach_threads, memory_layout, notebook, timeline
from strata.manager import readonly
from strata.sample_tasks import core, mach_states
from tests.test_map_validation import legacy
from tests.test_memory_layout import changed

X86 = 0x01000007
ARM = 0x0100000C


def block(flavor, words):
    return struct.pack("<II", flavor, words) + b"OMIT_REGISTERS".ljust(words*4, b"\0")[:words*4]


def command(*parts, kind=4):
    body = b"".join(parts)
    return struct.pack("<II", kind, len(body)+8) + body


def review(raw, stream=BytesIO, check=lambda: None):
    return mach_threads.review(stream(raw), memory_layout.inspect(BytesIO(raw)), check)


class MachThreads(unittest.TestCase):
    def build(self, raw):
        root = Path(self.enterContext(TemporaryDirectory()))
        source, db = root / "OMIT_SOURCE.core", root / "case.sqlite"
        source.write_bytes(raw)
        case.build(source, db, fmt="memory", memory_os="macos")
        return source, db

    def test_xnu_packed_wrapper_and_arm_commands_only_read_headers(self):
        for cpu, headers, words, width in ((X86, [112, 296, 836], [44, 133, 6], 764),
                                           (ARM, [112, 392], [68, 4], 312)):
            with self.subTest(cpu=cpu):
                raw = mach_states(cpu)
                seen = []

                class Limited(BytesIO):
                    def read(self, n=-1):
                        if 112 <= self.tell() < 104+width:
                            if n != 8 or self.tell() not in headers:
                                raise AssertionError((self.tell(), n))
                            seen.append(self.tell())
                        return super().read(n)

                layout = memory_layout.inspect(Limited(raw))
                self.assertEqual(seen, headers if cpu == X86 else [])
                seen.clear()
                report = mach_threads.review(Limited(raw), layout, lambda: None)
                self.assertEqual(seen, headers)
                self.assertEqual(report["status"], "Recorded")
                self.assertEqual([r["state_offset"] for r in report["records"]], [str(h+8) for h in headers])
                self.assertEqual([r["words"] for r in report["records"]], words)
                self.assertEqual(report["records"][-1]["state_bytes"], words[-1]*4)
                src, db = self.build(raw)
                with closing(readonly(db)) as conn:
                    page = memory_layout.page(conn)
                    self.assertEqual(page["segments"][1]["header_offset"], str(104+width))
                    self.assertEqual(page["coverage"][mach_file.MARKER], report["command_index_sha256"])
                    item, = [i for i in mach_file.review(conn, {"scope": "commands"})["intervals"]
                             if i["kind"] == "LC_THREAD"]
                    self.assertEqual(item["file_offset"], "104")
                    self.assertEqual(item["bytes"], str(width))
                self.assertEqual(capture_check.verify(db, src, review_mach_threads=True)["mach_threads"], report)

    def test_alignment_exception_requires_all_xnu_headers_and_cpu(self):
        raw = mach_states(X86)
        for offset, value in ((4, ARM), (104, 5), (108, 756), (112, 4), (116, 45),
                              (296, 0), (300, 131), (836, 2), (840, 7)):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                memory_layout.inspect(BytesIO(changed(raw, offset, "I", value)))
        src, db = self.build(raw)
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("UPDATE memory_mach_commands SET code=5 WHERE slot=1")
        with self.assertRaises(ValueError):
            capture_check.verify(db, src, review_mach_threads=True)

    def test_cpu_controls_flavor_and_wrapped_and_direct_sizes(self):
        for cpu, flavor, words, name in ((ARM, 6, 68, "ARM_THREAD_STATE64"),
                                          (X86, 6, 4, "x86_EXCEPTION_STATE64"),
                                          (X86, 4, 42, "x86_THREAD_STATE64")):
            data = mach_states(cpu, commands=[command(block(flavor, words), kind=5)])
            row, = review(data)["records"]
            self.assertEqual((row["command_name"], row["flavor_name"]), ("LC_UNIXTHREAD", name))
            self.assertIsNone(row["review"])
        tail = mach_states(X86, commands=[command(block(5, 131), bytes(4))])
        first, last = review(tail)["records"]
        self.assertEqual(first["flavor_name"], "x86_FLOAT_STATE64")
        self.assertEqual((last["review"], last["remaining_bytes"]), ("Trailing bytes", 4))
        self.assertIsNone(last["flavor"])

    def test_stop_on_bad_count_and_resume_at_next_command(self):
        class Limited(BytesIO):
            def read(self, n=-1):
                if n != 8 or self.tell() not in (112, 152):
                    raise AssertionError((self.tell(), n))
                return super().read(n)

        for flavor, words, error in ((6, 4, "Count differs"), (7, 0, "Zero words"),
                                     (42, 2, "Unknown flavor"), (6, 0xffffffff, "Exceeds command")):
            bad = command(struct.pack("<II", flavor, words), block(7, 4))
            raw = mach_states(commands=[bad, command(block(7, 4), kind=5)])
            data = review(raw, Limited)
            self.assertEqual((data["status"], data["complete_commands"], data["flagged_commands"]),
                             ("Review required", 1, 1))
            first, second = data["records"]
            self.assertEqual((first["review"], first["words"]), (error, words))
            self.assertIsNone(first["state_offset"])
            self.assertEqual((second["command_index"], second["state_offset"]), (2, "160"))
            self.assertIsNone(second["review"])

    def test_limits_cancel_and_absent_commands(self):
        self.assertEqual(review(core())["status"], "No thread commands")
        raw = mach_states(commands=[command(block(7, 4)*4096)])
        self.assertEqual(len(review(raw)["records"]), 4096)
        over = review(mach_states(commands=[command(block(7, 4)*4097)]))
        self.assertEqual((over["status"], over["stopped_offset"]), ("Block limit reached", str(112+4096*24)))
        self.assertNotIn("records", over)
        with self.assertRaises(jobs.Cancelled):
            review(raw, check=Mock(side_effect=[None, None, None, jobs.Cancelled]))

    def test_opt_in_and_verified_index_required(self):
        raw = mach_states()
        src, db = self.build(raw)
        with patch.object(mach_threads, "review", side_effect=AssertionError):
            self.assertNotIn("mach_threads", capture_check.verify(db, src))
            for data in (raw[:-1], raw[:-1]+b"!"):
                src.write_bytes(data)
                report = capture_check.verify(db, src, review_mach_threads=True)
                self.assertEqual(report["mach_threads"], {"status": "Withheld"})
                self.assertNotIn(b"thread_flavor", capture_check.export(report, "csv"))
            src.write_bytes(raw)
            different = memory_layout.inspect(BytesIO(changed(raw, 104, "I", 5)))
            with patch.object(memory_layout, "inspect", return_value=different):
                self.assertEqual(capture_check.verify(db, src, review_mach_threads=True)["result"], "Map differs")
            with closing(sqlite3.connect(db)) as conn, conn:
                legacy(conn)
            self.assertEqual(capture_check.verify(db, src)["result"], "Matched")
            with patch.object(capture_check, "_capture_path", side_effect=AssertionError):
                for invalid in (1, True, None, "yes"):
                    with self.assertRaises(ValueError):
                        capture_check.verify(db, src, review_mach_threads=invalid)

    def test_combined_cli_reports_exclude_registers_and_do_not_change_case(self):
        raw = mach_states(X86)
        src, db = self.build(raw)
        before = db.read_bytes()
        for fmt in ("json", "csv"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "verify-memory", db, src,
                                            "--mach-threads", "--address", "0xffff800000000040", "--length", "3",
                                            "--whole-range", "--format", fmt], timeout=60, stderr=subprocess.DEVNULL)
            self.assertNotIn(b"OMIT_", data)
            self.assertNotIn(str(src.parent).encode(), data)
            self.assertIn(sha256(raw).hexdigest().encode(), data)
            self.assertIn(sha256(b"abc").hexdigest().encode(), data)
            if fmt == "json":
                result = json.loads(data)["mach_threads"]
                self.assertEqual(result["complete_commands"], 1)
            else:
                one, two, three, part = csv.DictReader(StringIO(data.decode("utf-8-sig")))
                self.assertEqual((one["record_type"], part["record_type"]), ("Mach-O block", "Range part"))
                self.assertEqual((one["part_sha256"], part["thread_flavor"]), ("", ""))
                self.assertEqual(two["thread_flavor_name"], "x86_FLOAT_STATE")
                self.assertEqual(three["thread_state_offset"], "844")
                self.assertEqual(part["mach_threads_command_index_sha256"], result["command_index_sha256"])
        book = notebook.Notebook(src.parent / "book")
        self.assertNotIn("x86_FLOAT_STATE", str(assistant.preview(db, book, {"scope": "timeline", "details": True})))
        with closing(readonly(db)) as conn:
            self.assertNotIn("x86_FLOAT_STATE", str(timeline.page(conn, {})))
        self.assertNotIn(b"OMIT_REGISTERS", before)
        self.assertEqual(src.read_bytes(), raw)
        self.assertEqual(db.read_bytes(), before)
