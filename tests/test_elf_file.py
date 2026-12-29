"""Synthetic ELF header-only file coverage, exclusions and index integrity."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import capture_check, case, elf_file, memory_layout as layout, sample_tasks, timeline, web
from strata.manager import readonly
from tests.test_memory_layout import changed


def scattered():
    """Twenty-six nonempty notes in reverse file order, one empty and one null header."""
    raw = sample_tasks.elf()
    notes = [struct.pack("<II6Q", 4, 0, 3072 - i * 16, 0, 0, 9, 0, 4) for i in range(26)]
    empty = struct.pack("<II6Q", 4, 0, 4096, 0, 0, 0, 0, 4)
    table = raw[120:176] + b"".join(notes) + empty + bytes(56) + raw[176:232]
    out = bytearray(changed(raw[:64], 56, "H", 30) + table)
    out.extend(bytes(4096 - len(out)))
    for i in range(26):
        start = 3072 - i * 16
        out[start:start+9] = b"OMIT_NOTE"
    return bytes(out) + raw[4096:] + b"OMIT_TAIL"


class ELFFile(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, name, raw):
        src = self.root / (name + ".core")
        path = self.root / (name + ".sqlite")
        src.write_bytes(raw)
        case.build(src, path, fmt="memory", memory_os="linux")
        self.assertEqual(src.read_bytes(), raw)
        self.assertNotIn(b"OMIT_", path.read_bytes())
        return src, path

    def test_partition_and_byte_lookups_never_decode_notes(self):
        for raw, bits, width, start in ((sample_tasks.elf32(), 32, 32, 52), (sample_tasks.elf(), 64, 56, 64)):
            class HeadersOnly(BytesIO):
                def read(self, length=-1):
                    if length < 0 or self.tell() + length > start + 3 * width:
                        raise AssertionError("Unexpected payload request")
                    return super().read(length)

            index = layout.inspect(HeadersOnly(raw))
            src, path = self.build(str(bits), raw)
            src.rename(src.with_suffix(".offline"))
            before = path.read_bytes()
            with self.subTest(bits=bits), closing(readonly(path)) as db:
                data = elf_file.review(db, {"scope": "all"})
                self.assertEqual(data["sha256"], sha256(raw).hexdigest())
                self.assertEqual(data["coverage"]["PT_NOTE index SHA-256"], index.summary()["PT_NOTE index SHA-256"])
                self.assertEqual(data["total_bytes"], str(len(raw)))
                rows = data["intervals"]
                self.assertEqual([r["kind"] for r in rows],
                                 ["ELF header", "Program table", "Unclassified", "PT_NOTE", "Unclassified", "PT_LOAD"])
                cursor = 0
                for row in rows:
                    self.assertEqual(int(row["file_offset"]), cursor)
                    cursor += int(row["bytes"])
                    self.assertEqual(int(row["file_end"]), cursor-1)
                    for pos in (row["file_offset"], row["file_end"]):
                        item = layout.lookup(db, file_offset=pos)
                        if row["kind"] == "PT_LOAD":
                            self.assertEqual(item["segment"]["segment"], row["segment"])
                            self.assertIsNotNone(item["lookup"]["address"])
                        else:
                            self.assertIsNone(row["mapped_start"])
                            self.assertIsNone(item["lookup"]["address"])
                            self.assertEqual(item["file_region"], row)
                self.assertEqual(cursor, len(raw))
                self.assertEqual(rows[3]["header_offset"], str(start))
                self.assertEqual(rows[3]["program_header_index"], 0)
                self.assertEqual(rows[-1]["segment"], 2)
                self.assertEqual(elf_file.review(db, {"scope": "loads"})["total_bytes"],
                                 data["coverage"]["File-backed bytes"])
                self.assertEqual(elf_file.review(db, {"scope": "outside"})["total_bytes"],
                                 data["coverage"]["Outside segments (bytes)"])
                self.assertNotIn("file_region", layout.lookup(db, file_offset=str(len(raw))))
                self.assertFalse(timeline.page(db, {"time_scope": "dated"})["records"])
            self.assertEqual(path.read_bytes(), before)

    def test_sorted_filtered_pages_and_complete_exports(self):
        raw = scattered()
        _, path = self.build("=example", raw)
        with closing(readonly(path)) as db:
            result = web.query(db, "elf-file", {"scope": "notes"})
            self.assertEqual(result["coverage"]["Empty PT_NOTE headers"], 1)
            self.assertEqual(result["coverage"]["PT_NULL headers"], 1)
            self.assertEqual(result["total"], 26)
            self.assertEqual(len(result["intervals"]), 25)
            last = web.query(db, "elf-file", {"scope": "notes", "offset": "25"})
            rows = result["intervals"] + last["intervals"]
            self.assertEqual([r["program_header_index"] for r in rows], list(range(26, 0, -1)))
            self.assertEqual(result["bytes_by_kind"]["PT_NOTE"], "234")
            self.assertEqual(elf_file.review(db, {"scope": "unclassified"}, full=True)["intervals"][-1]["bytes"], "9")
            for scope in elf_file.SCOPES:
                args = {"scope": scope}
                data = json.loads(elf_file.export(db, args, "json"))
                table = list(csv.DictReader(StringIO(elf_file.export(db, args, "csv").decode("utf-8-sig"))))
                self.assertEqual(len(table), data["total"])
                self.assertEqual(sum(int(row["bytes"]) for row in table), int(data["total_bytes"]))
                self.assertNotIn("OMIT_", str((data, table)))
                for entry, region in zip(table, data["intervals"], strict=True):
                    self.assertEqual(entry["source"], "'=example.core")
                    self.assertEqual(entry["sha256"], data["sha256"])
                    self.assertEqual(entry["map_sha256"], data["coverage"]["Map SHA-256"])
                    for field in elf_file.COLUMNS:
                        expected = "" if region[field] is None else str(region[field])
                        self.assertEqual(entry[field], expected)
            for bad in ({}, {"scope": "garbage"}, {"scope": "notes", "offset": "2"},
                        {"scope": "notes", "offset": "50"}, {"scope": "notes", "filter": ""}):
                with self.assertRaises(ValueError):
                    elf_file.review(db, bad)
            with self.assertRaises(ValueError):
                elf_file.export(db, {"scope": "all", "offset": "0"}, "csv")

    def test_corrupt_note_inventory_rejected_before_page_or_capture(self):
        src, path = self.build("bad", scattered())
        with closing(sqlite3.connect(path)) as db:
            for change in ("slot=29", "slot=31", "source_id=3", "file_offset=-1", "file_offset=100",
                           "file_offset=4096", "file_offset=3056", "file_offset=3073", "file_offset=9000",
                           "file_bytes=-1", "file_bytes='9x'", "file_bytes=10", "file_bytes=0"):
                db.execute("UPDATE memory_elf_notes SET " + change + " WHERE slot=1")
                with self.subTest(change=change), self.assertRaises(ValueError):
                    elf_file.review(db, {"scope": "loads"})
                db.rollback()
            db.execute("DELETE FROM memory_elf_notes WHERE slot=1")
            db.commit()
            with self.assertRaises(ValueError):
                layout.page(db, limit=1)
            self.assertTrue(case.summary(db)["sources"][0]["memory_map_error"])
        with patch.object(capture_check, "_capture_path", side_effect=AssertionError):
            with self.assertRaises(ValueError):
                capture_check.verify(path, src)

    def test_damaged_note_schema_keeps_other_coverage_available(self):
        _, path = self.build("broken", sample_tasks.elf())
        with closing(sqlite3.connect(path)) as db:
            db.execute("ALTER TABLE memory_elf_notes RENAME COLUMN source_id TO other")
            with self.assertRaises(ValueError):
                elf_file.review(db, {"scope": "all"})
            summary = case.summary(db)
            self.assertTrue(summary["sources"][0]["memory_map_error"])
            self.assertEqual(timeline.page(db, {"time_scope": "undated"})["total"], 1)

    def test_old_checksum_still_verifies_without_invented_note_locations(self):
        raw = sample_tasks.elf()
        src, path = self.build("legacy", raw)
        with closing(sqlite3.connect(path)) as db, db:
            sid, source, digest, size = db.execute("SELECT id,path,sha256,bytes FROM sources").fetchone()
            report = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
            for key in layout._note_summary(()):
                del report[key]
            checksum = layout._map_digest(sid, source, digest, size, report, layout.inspect(BytesIO(raw)).ranges)
            db.execute("UPDATE memory_map_checks SET sha256=?", (checksum,))
            db.execute("UPDATE memory_runs SET report=?", (json.dumps(report),))
            with self.assertRaises(ValueError):
                layout.page(db)
            db.execute("DROP TABLE memory_elf_notes")
        initial = path.read_bytes()
        with closing(readonly(path)) as db:
            self.assertEqual(layout.page(db)["coverage"]["Map check"], "Checksum matched")
            self.assertNotIn("file_region", layout.lookup(db, file_offset="256"))
            with self.assertRaises(ValueError):
                elf_file.review(db, {"scope": "all"})
        self.assertEqual(capture_check.verify(path, src)["result"], "Matched")
        self.assertEqual(initial, path.read_bytes())

    def test_no_notes_and_recheck_with_different_note_coordinates(self):
        raw = changed(sample_tasks.elf(), 64, "I", 0)
        src, path = self.build("none", raw)
        with closing(readonly(path)) as db:
            self.assertFalse(elf_file.review(db, {"scope": "notes"})["intervals"])
            self.assertEqual(layout.lookup(db, file_offset="256")["file_region"]["kind"], "Unclassified")
        self.assertEqual(capture_check.verify(path, src)["result"], "Matched")
        raw = sample_tasks.elf()
        src, path = self.build("note", raw)
        with patch.object(layout, "inspect", return_value=layout.inspect(BytesIO(changed(raw, 72, "Q", 512)))):
            self.assertEqual(capture_check.verify(path, src)["result"], "Map differs")
        with closing(readonly(path)) as db:
            result = layout.lookup(db, file_offset="256", length="2")
            self.assertEqual(result["continuity"]["outside_segments_bytes"], "2")
            self.assertEqual(result["selection"]["file_backed_bytes"], "0")
