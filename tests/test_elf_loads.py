"""Synthetic ELF program table provenance across imports, old maps and range exports."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import case, investigation, memory_layout as layout, raw_memory, sample_tasks
from strata.manager import readonly
from tests.test_memory_layout import changed


class ELFLoads(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, name, raw):
        src, path = self.root / f"{name}.core", self.root / f"{name}.sqlite"
        src.write_bytes(raw)
        case.build(src, path, fmt="memory", memory_os="linux")
        self.assertEqual(src.read_bytes(), raw)
        src.rename(src.with_suffix(".offline"))
        self.assertNotIn(b"OMIT_", path.read_bytes())
        return path

    def test_zero_file_size_is_never_a_byte_mapping(self):
        for bits, raw, base, offset, width in ((32, sample_tasks.elf32(), 0x8000, 52, 32),
                                               (64, sample_tasks.elf(), 0x400000, 64, 56)):
            path = self.build(bits, raw)
            before = path.read_bytes()
            with self.subTest(bits=bits), closing(readonly(path)) as db:
                data = layout.page(db)
                summary = data["coverage"]
                self.assertEqual(summary["ELF table offset"], str(offset))
                self.assertEqual(summary["ELF entry bytes"], width)
                self.assertEqual(summary["ELF program headers"], 3)
                self.assertEqual(summary["PT_NOTE headers"], 1)
                self.assertEqual(summary["PT_NULL headers"], 0)
                for i, segment in enumerate(data["segments"], 1):
                    self.assertEqual(segment["program_header_index"], i)
                    self.assertEqual(segment["header_offset"], str(offset + i * width))
                    self.assertEqual(segment["p_offset"], "4096")
                    self.assertEqual(segment["p_align"], "4096")
                omitted, mapped = data["segments"]
                self.assertIsNone(omitted["file_offset"])
                self.assertEqual(mapped["file_offset"], "4096")
                self.assertEqual(layout.lookup(db, file_offset="4096")["segment"], mapped)
                self.assertIsNone(layout.lookup(db, file_offset="256")["segment"])
                span = layout.lookup(db, address=str(base-1), length="4098")
                self.assertEqual(span["selection"]["file_backed_bytes"], "0")
                self.assertEqual([p["program_header_index"] for p in span["parts"]], [None, 1, None])
                self.assertTrue(all(p["file_offset"] is None for p in span["parts"]))
                self.assertEqual(json.loads(layout.export_range(span, "json")), span)
                self.assertEqual(json.loads(layout.export(db, "json")), data)
                for buf, pos in ((layout.export(db, "csv"), 0), (layout.export_range(span, "csv"), 1)):
                    saved = list(csv.DictReader(StringIO(buf.decode("utf-8-sig"))))[pos]
                    self.assertEqual(saved["file_offset"], "")
                    self.assertEqual(saved["program_header_index"], "1")
                    self.assertEqual(saved["p_offset"], "4096")
                    self.assertEqual(saved["p_align"], "4096")
                    self.assertEqual(saved["sha256"], sha256(raw).hexdigest())
            self.assertEqual(path.read_bytes(), before)

    def test_zero_index_large_alignment_and_trailing_null(self):
        raw = sample_tasks.elf()
        # Move the note between two loads and place PT_NULL at the end.
        raw = raw[:64] + raw[120:176] + raw[64:120] + raw[176:232] + bytes(56) + raw[288:]
        raw = changed(raw, 56, "H", 4)
        raw = changed(raw, 72, "Q", 0)
        raw = changed(raw, 112, "Q", 0)
        raw = changed(raw, 192, "Q", (1 << 63) + 4096)
        raw = changed(raw, 224, "Q", 1 << 63)
        # The skipped note must remain disjoint from the enlarged table.
        raw = changed(raw, 128, "Q", 512)
        path = self.build("extended", raw)
        with closing(readonly(path)) as db:
            data = layout.page(db)
            first, last = data["segments"]
            self.assertEqual(data["coverage"]["PT_NULL headers"], 1)
            self.assertEqual(data["coverage"]["PT_NOTE headers"], 1)
            self.assertEqual([first["program_header_index"], last["program_header_index"]], [0, 2])
            self.assertEqual([first["p_align"], last["p_align"]], ["0", str(1 << 63)])
            self.assertEqual(first["p_offset"], "0")
            self.assertIsNone(first["file_offset"])
            self.assertIn(str(1 << 63).encode(), layout.export(db, "csv"))
            one = layout.lookup(db, address="0x8000000000001003")
            self.assertEqual(one["lookup"]["file_offset"], "4099")

    def test_banner_omits_conflicting_header_citation(self):
        info = layout.inspect(BytesIO(sample_tasks.elf()))
        fields = info.locate(info.ranges[1], 4099)
        self.assertEqual(raw_memory.citation(fields), fields)
        for key, bad in (("ELF table offset", "64 extra"), ("ELF program header index", "0"),
                         ("ELF entry bytes", "32"), ("ELF p_align", "3"), ("Header offset", "99"),
                         ("ELF p_offset", "4099"), ("ELF table offset", None)):
            with self.subTest(key=key):
                citation = raw_memory.citation({**fields, key: bad})
                self.assertNotIn("ELF program header index", citation)
                self.assertNotIn("ELF p_offset", citation)

    def test_untrusted_index_rejected_before_pagination(self):
        path = self.build("invalid", sample_tasks.elf32())
        with closing(sqlite3.connect(path)) as db:
            report = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
            for key, bad in (("ELF table offset", "84"), ("ELF table offset", "052"),
                             ("ELF entry bytes", 56), ("PT_NULL headers", True),
                             ("PT_NOTE headers", -1), ("ELF program headers", 7)):
                db.execute("UPDATE memory_runs SET report=?", (json.dumps({**report, key: bad}),))
                with self.subTest(key=key), self.assertRaises(ValueError):
                    layout.page(db, limit=1)
                db.rollback()
            for index, bad in ((2, {"program_header_index": 1}), (2, {"program_header_index": True}),
                               (2, {"p_offset": "0"}), (2, {"p_align": "3"}), (2, {"p_align": "4294967296"}),
                               (1, {"p_offset": "4097"}), (1, {"p_offset": "8192"}), (1, {"p_align": None})):
                raw = db.execute("SELECT fields FROM memory_segments WHERE id=?", (index,)).fetchone()[0]
                db.execute("UPDATE memory_segments SET fields=? WHERE id=?", (json.dumps({**json.loads(raw), **bad}), index))
                with self.subTest(index=index, change=bad), self.assertRaises(ValueError):
                    layout.page(db, offset=2-index, limit=1)
                db.rollback()

    def test_legacy_load_maps_require_no_rewrite_or_guessed_indices(self):
        path = self.build("legacy", sample_tasks.elf())
        with closing(sqlite3.connect(path)) as db, db:
            from tests.test_map_validation import legacy
            legacy(db)
            report = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
            for key in layout._ELF_TABLE_FIELDS:
                del report[key]
            db.execute("UPDATE memory_runs SET report=?", (json.dumps(report),))
            with self.assertRaises(ValueError):
                layout.page(db)
            for key, raw in db.execute("SELECT id, fields FROM memory_segments").fetchall():
                fields = json.loads(raw)
                for label in layout._ELF_LOAD_FIELDS:
                    del fields[label]
                db.execute("UPDATE memory_segments SET fields=? WHERE id=?", (json.dumps(fields), key))
        before = path.read_bytes()
        with closing(readonly(path)) as db:
            result = layout.lookup(db, file_offset="4099", length="1")
            self.assertEqual(result["parts"][0]["address_start"], "0xffff800000001003")
            self.assertNotIn("program_header_index", result["parts"][0])
            self.assertNotIn(b"p_align", layout.export(db, "json"))
            self.assertNotIn(b"p_offset", layout.export_range(result, "csv"))
        comparison = investigation.scan([path], "memory-ranges", "virtual 0x400000 1")
        row, = comparison["records"]
        self.assertNotIn("elf_table_offset", row)
        part, = row["parts"]
        self.assertNotIn("program_header_index", part)
        self.assertEqual(part["permissions"], "rw-")
        self.assertNotIn(b"p_offset", investigation.export_csv(comparison))
        self.assertEqual(before, path.read_bytes())
