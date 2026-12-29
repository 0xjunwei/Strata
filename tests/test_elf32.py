"""Synthetic ELF32 layouts, including non-identity addresses and omitted bytes."""
from contextlib import chdir, closing, redirect_stdout
from hashlib import sha256
from io import BytesIO, TextIOWrapper
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, investigation, memory_layout, notebook, sample_tasks, timeline
from strata.__main__ import main
from strata.manager import readonly
from tests.test_memory_layout import changed


class ELF32(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.notes = notebook.Notebook(self.root / "library")

    def build(self, raw, label="sample"):
        src = self.root / (label + ".core")
        dest = src.with_suffix(".sqlite")
        src.write_bytes(raw)
        case.build(src, dest, fmt="memory", memory_os="linux")
        self.assertEqual(raw, src.read_bytes())
        self.assertNotIn(b"OMIT_", dest.read_bytes())
        src.rename(src.with_suffix(".offline"))
        return dest

    def test_architecture_header_slots_and_backed_mapping(self):
        for machine, arch in ((3, "i386"), (40, "ARM")):
            raw = sample_tasks.elf32(machine)
            info = memory_layout.inspect(BytesIO(raw))
            self.assertEqual(info.name, "ELF32 core · " + arch)
            self.assertEqual(info.role, "Virtual address")
            self.assertEqual([r.header for r in info.ranges], [84, 116])
            self.assertEqual([r.permissions for r in info.ranges], ["rw-", "r-x"])
            self.assertEqual(info.ranges[1].paddr, 0x13570000)
            self.assertEqual(info.ranges[1].address, 0xfffff000)
            self.assertEqual(info.summary()["File-backed bytes"], str(len(raw)-4096))
            self.assertEqual(info.summary()["Unbacked segment bytes"], str(8192-(len(raw)-4096)))
            self.assertEqual(info.summary()["Address gaps between segments"], 1)
            self.assertEqual(memory_layout.inspect(BytesIO(changed(raw, 7, "B", 3))), info)

    def test_invalid_headers_and_wraparound(self):
        raw = sample_tasks.elf32()
        for offset, fmt, value in (
                (4, "B", 2), (4, "B", 0), (5, "B", 2), (7, "B", 9), (16, "H", 2),
                (18, "H", 62), (18, "H", 183), (20, "I", 0), (28, "I", 51), (28, "I", 54),
                (32, "I", 1), (40, "H", 64), (42, "H", 56), (44, "H", 0), (44, "H", 4097),
                (48, "H", 1), (50, "H", 1), (52, "I", 2), (56, "I", 4096),
                (116, "I", 0), (120, "I", 0), (124, "I", 0x8000), (124, "I", 0xfffff001),
                (132, "I", 5000), (136, "I", 4097), (136, "I", 1), (140, "I", 8), (144, "I", 3)):
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                memory_layout.inspect(BytesIO(changed(raw, offset, fmt, value)))
        for truncated in (raw[:4], raw[:15], raw[:51], raw[:147], raw[:-1]):
            with self.assertRaises(ValueError):
                memory_layout.inspect(BytesIO(truncated))
        def cancel():
            raise InterruptedError
        with self.assertRaises(InterruptedError):
            memory_layout.inspect(BytesIO(raw), cancel)

    def test_rejects_bad_input_without_falling_back_to_flat_scan(self):
        src = self.root / "bad.core"
        src.write_bytes(changed(sample_tasks.elf32(), 136, "I", 4097))
        with self.assertRaises(ValueError):
            case.build(src, self.root / "bad.sqlite", fmt="memory", memory_os="linux")
        self.assertFalse((self.root / "bad.sqlite").exists())

    def test_exact_limits_reverse_mapping_and_exports(self):
        raw = sample_tasks.elf32(40)
        path = self.build(raw)
        before = path.read_bytes()
        with closing(readonly(path)) as db:
            result = memory_layout.lookup(db, address="0xfffff003")
            self.assertEqual(result["lookup"]["file_offset"], "4099")
            self.assertEqual(memory_layout.lookup(db, file_offset="4099"), result)
            self.assertEqual(result["segment"]["header_offset"], "116")
            self.assertEqual(memory_layout.lookup(db, address="0x13570000")["lookup"]["status"],
                             "Outside declared ranges")
            self.assertEqual(memory_layout.lookup(db, address="0xffffffff")["lookup"]["status"], "Unbacked")
            self.assertEqual(memory_layout.lookup(db, file_offset="0x100000000")["lookup"]["status"],
                             "Outside capture")
            for start, count in (("0x100000000", None), ("0xffffffff", "2"), ("1", "4294967296")):
                with self.assertRaisesRegex(ValueError, "ELF32"):
                    memory_layout.lookup(db, address=start, length=count)
            full = memory_layout.lookup(db, address="0", length="4294967296")
            self.assertEqual(full["selection"]["file_backed_bytes"], str(len(raw) - 4096))
            self.assertEqual(full["selection"]["end"], "0xffffffff")
            self.assertEqual([r["status"] for r in full["parts"]], ["Outside declared ranges", "Unbacked",
                             "Outside declared ranges", "File-backed", "Unbacked"])
            for fmt in ("csv", "json"):
                for export in (memory_layout.export_range(full, fmt), memory_layout.export(db, fmt)):
                    for term in (b"0xffffffff", b"0x13570000", b"r-x", b"ELF32 core", sha256(raw).hexdigest().encode()):
                        self.assertIn(term, export)
                    self.assertNotIn(b"OMIT_", export)
        self.assertEqual(path.read_bytes(), before)

    def test_relative_case_argument_and_read_only_uri(self):
        case_path = self.build(sample_tasks.elf32(), "review #1")
        original = case_path.read_bytes()
        relative = "./" + case_path.name
        with chdir(self.root), TextIOWrapper(BytesIO(), encoding="utf-8") as out:
            with patch.object(sys, "argv", ["strata", "memory-map", relative, "--address", "0xfffff003"]):
                with redirect_stdout(out):
                    main()
            out.flush()
            self.assertEqual(json.loads(out.buffer.getvalue())["lookup"]["file_offset"], "4099")
            with closing(readonly(Path(relative))) as db, self.assertRaises(sqlite3.OperationalError):
                db.execute("CREATE TABLE unexpected(value)")
            with self.assertRaises(sqlite3.OperationalError):
                readonly(Path("missing.sqlite"))
            self.assertFalse(Path("missing.sqlite").exists())
        self.assertEqual(case_path.read_bytes(), original)

    def test_undated_findings_and_combined_provenance(self):
        paths = []
        for bits, raw, addr in ((32, sample_tasks.elf32(), "0xfffff003"),
                                (64, sample_tasks.elf(), "0xffff800000001003")):
            path = self.build(raw, str(bits))
            paths.append(path)
            row, = investigation.scan([path], "memory-banner")["records"]
            self.assertIsNone(row["time"])
            self.assertEqual(row["details"]["Recorded address"], addr)
            self.assertEqual(row["details"]["Capture SHA-256"], sha256(raw).hexdigest())
            self.assertEqual(row["details"]["File offset"], "4099")
            self.assertEqual(row["details"]["ELF program header index"], "2")
            self.assertEqual(row["details"]["ELF entry bytes"], "32" if bits == 32 else "56")
            self.assertEqual(row["details"]["ELF table offset"], "52" if bits == 32 else "64")
            self.assertEqual(row["details"]["ELF p_offset"], "4096")
            self.assertEqual(row["details"]["ELF p_align"], "4096")
            with closing(readonly(path)) as db:
                self.assertEqual(timeline.page(db, {"time_scope": "dated"})["total"], 0)
                self.assertEqual(timeline.page(db, {"time_scope": "undated"})["total"], 1)
            self.notes.save(path, row["id"], "Compare header")
            args = dict(scope="findings", paths=True)
            self.assertNotIn(addr, json.dumps(assistant.preview(path, self.notes, args)))
            self.assertIn(addr, json.dumps(assistant.preview(path, self.notes, dict(args, details=True))))
        query = {"scope": "findings", "time_scope": "undated"}
        result = combined.page(paths, query, lambda _: self.notes)
        self.assertEqual(len(result["records"]), 2)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, query, lambda _: self.notes, fmt, result["fingerprint"]))
            for term in (b"0xfffff003", b"0xffff800000001003", b"Compare header", b"ELF flags",
                         b"ELF p_offset", b"ELF p_align", b"ELF program header index", b"File offset 4099"):
                self.assertIn(term, data)
            self.assertNotIn(b"OMIT_", data)

    def test_saved_map_revalidation_before_presenting_a_page(self):
        path = self.build(sample_tasks.elf32())
        with closing(sqlite3.connect(path)) as db:
            raw, = db.execute("SELECT fields FROM memory_segments WHERE id=2").fetchone()
            for changes in ({"p_paddr": "0x100000000"}, {"address_end": "0x100000000"},
                            {"header_offset": "84"}, {"header_offset": "120"}, {"header_offset": "4100"},
                            {"file_offset": "88"}):
                db.execute("UPDATE memory_segments SET fields=? WHERE id=2", (json.dumps({**json.loads(raw), **changes}),))
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    memory_layout.page(db, limit=1)
            db.rollback()
            self.assertEqual(memory_layout.page(db, limit=1)["total"], 2)
