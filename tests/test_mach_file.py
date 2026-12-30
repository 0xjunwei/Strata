"""Synthetic core inventories, including opaque commands, high mappings and old cases."""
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

from strata import (assistant, capture_check, case, elf_file, investigation, mach_file, memory_layout as layout,
                    notebook, raw_memory, report, sample_tasks, timeline, web)
from strata.manager import readonly
from tests.test_memory_layout import changed


def many_commands():
    raw = sample_tasks.core()
    threads = b"".join(struct.pack("<II8s", 4, 16, b"OMIT_T") for _ in range(26))
    # Relocate the data and keep both segment references intact.
    raw = changed(changed(raw, 144, "Q", 1024), 216, "Q", 1024 + len(raw) - 513)
    header = changed(changed(raw[:32], 16, "I", 29), 20, "I", 216 + len(threads))
    return (header + raw[32:248] + threads).ljust(1024, b"\0") + raw[512:]


class MachFile(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, raw, name="synthetic"):
        source, dest = self.root / (name + ".core"), self.root / (name + ".sqlite")
        source.write_bytes(raw)
        case.build(source, dest, fmt="memory", memory_os="macos")
        self.assertEqual(source.read_bytes(), raw)
        self.assertNotIn(b"OMIT_", dest.read_bytes())
        return source, dest

    def test_import_reads_only_structural_fields_and_checks_extents(self):
        raw = sample_tasks.mach_commands()

        class Structural(BytesIO):
            def read(self, length=-1):
                start = self.tell()
                for a, b in ((40, 56), (112, 128), (152, 176), (184, 200), (256, 272),
                             (328, 352), (360, 376), (392, len(raw))):
                    if length < 0 or start < b and start + length > a:
                        raise AssertionError("Opaque bytes requested")
                return super().read(length)

        info = layout.inspect(Structural(raw))
        self.assertEqual(info.summary()["Mach-O command bytes"], 360)
        self.assertEqual(info.summary()["Thread commands"], 2)
        for pos, fmt, value in ((128, "Q", 327), (128, "Q", 511), (128, "Q", len(raw)),
                                (148, "I", 24), (356, "I", 48), (16, "I", 6), (20, "I", 352)):
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                layout.inspect(BytesIO(changed(raw, pos, fmt, value)))

    def test_coordinate_partition_both_architectures_and_nonzero_omitted_offset(self):
        for cpu, name in ((0x0100000C, "arm64"), (0x01000007, "x86_64")):
            raw = changed(sample_tasks.mach_commands(cpu), 72, "Q", 512)
            raw = changed(raw, 176 + 68, "I", 5)  # HIGHVM and NORELOC
            source, dest = self.build(raw, name)
            initial = dest.read_bytes()
            self.assertEqual(capture_check.verify(dest, source)["result"], "Matched")
            source.rename(source.with_suffix(".offline"))
            with closing(readonly(dest)) as db:
                data = mach_file.review(db, {"scope": "all"})
                coverage = data["coverage"]
                self.assertEqual(coverage["Layout"], "Mach-O core · " + name)
                self.assertEqual(coverage["LC_NOTE commands"], 2)
                self.assertEqual(coverage["Empty LC_NOTE commands"], 1)
                self.assertEqual(coverage["LC_NOTE file bytes"], "16")
                self.assertEqual(data["total_bytes"], str(len(raw)))
                self.assertEqual(mach_file.review(db, {"scope": "outside"})["total_bytes"],
                                 coverage["Outside segments (bytes)"])
                self.assertEqual(mach_file.review(db, {"scope": "loads"})["total_bytes"],
                                 coverage["File-backed bytes"])
                commands = mach_file.review(db, {"scope": "commands"})["intervals"]
                self.assertEqual([c["command_index"] for c in commands], list(range(7)))
                self.assertEqual(commands[0]["declared_file_offset"], "512")
                self.assertEqual(commands[0]["declared_file_bytes"], "0")
                self.assertEqual(commands[3]["segment_flags"], "0x00000005")
                self.assertTrue(commands[3]["high_vm"])
                self.assertTrue(all(c["mapped_start"] is None for c in commands))
                cursor = 0
                for item in data["intervals"]:
                    self.assertEqual(int(item["file_offset"]), cursor)
                    cursor += int(item["bytes"])
                    self.assertEqual(int(item["file_end"]), cursor-1)
                    for edge, address in (("file_offset", "mapped_start"), ("file_end", "mapped_end")):
                        found = layout.lookup(db, file_offset=item[edge])
                        self.assertEqual(found["file_region"], item)
                        self.assertEqual(found["lookup"]["address"], item[address])
                        if item["kind"] != "Segment data":
                            self.assertIsNone(found["segment"])
                self.assertEqual(cursor, len(raw))
                high = layout.lookup(db, file_offset="512")["file_region"]
                self.assertEqual(high["mapped_start"], "0xffff800000000040")
                self.assertEqual(high["command_index"], 3)
                self.assertEqual(layout.lookup(db, address="0xffff80000000003f")["lookup"]["status"], "Unbacked")
                self.assertNotIn("file_region", layout.lookup(db, file_offset=str(len(raw))))
                self.assertEqual(layout.lookup(db, file_offset="0", length="512")["selection"]["file_backed_bytes"], "0")
                with self.assertRaises(ValueError):
                    elf_file.review(db, {"scope": "all"})
            self.assertEqual(dest.read_bytes(), initial)

    def test_segment_citations_follow_commands_across_gaps_ranges_and_hashes(self):
        raw = changed(changed(sample_tasks.mach_commands(), 72, "Q", 512), 244, "I", 5)
        src, path = self.build(raw)
        before = path.read_bytes()
        selection = dict(address="0xffff80000000003f", length="3")
        verified = capture_check.verify(path, src, dict(selection, whole_range=True))
        self.assertEqual(verified["result"], "Matched")
        self.assertIsNone(verified["range"]["range_sha256"])
        missing, stored = verified["range"]["parts"]
        self.assertIsNone(missing["part_sha256"])
        self.assertEqual(stored["part_sha256"], sha256(raw[512:514]).hexdigest())
        src.unlink()
        with closing(readonly(path)) as db:
            page = layout.page(db, offset=1, limit=1)
            checksum = page["coverage"][mach_file.MARKER]
            self.assertEqual(verified["command_index_sha256"], checksum)
            self.assertEqual(page["segments"][0]["command_index"], 3)
            absent = layout.lookup(db, address="0x1000")["segment"]
            self.assertEqual(absent["command_index"], 0)
            self.assertEqual(absent["declared_file_offset"], "512")
            self.assertEqual(absent["declared_file_bytes"], "0")
            self.assertIsNone(absent["file_offset"])
            span = layout.lookup(db, **selection)
            self.assertEqual([p["file_offset"] for p in span["parts"]], [None, "512"])
            for part in (*span["parts"], missing, stored):
                self.assertEqual((part["segment"], part["command_index"], part["header_offset"]), (2, 3, "176"))
                self.assertEqual(part["segment_flags"], "0x00000005")
                self.assertEqual(part["declared_file_bytes"], str(len(raw) - 513))
            note, = layout.lookup(db, file_offset="400", length="1")["parts"]
            self.assertEqual(note["region_command_index"], 1)
            self.assertIsNone(note["command_index"])
            outside, = layout.lookup(db, address="0x2001", length="1")["parts"]
            self.assertIsNone(outside["command_index"])
            gap, = layout.gaps(db, {"scope": "between"})["intervals"]
            self.assertEqual((gap["previous_command_index"], gap["next_command_index"]), (4, 3))
            self.assertNotIn("command_index", gap)
            unbacked = {"scope": "unbacked"}
            for export, key, indices in (
                    (lambda fmt: layout.export(db, fmt), "segments", [0, 3, 4]),
                    (lambda fmt: layout.export_range(span, fmt), "parts", [3, 3]),
                    (lambda fmt: layout.export_gaps(db, unbacked, fmt), "intervals", [0, 3]),
                    (lambda fmt: capture_check.export(verified, fmt), "range", [3, 3])):
                encoded = export("json")
                rows = json.loads(encoded)[key]
                if key == "range":
                    rows = rows["parts"]
                data = export("csv")
                flat = list(csv.DictReader(StringIO(data.decode("utf-8-sig"))))
                self.assertEqual([r["command_index"] for r in rows], indices)
                self.assertEqual([int(r["command_index"]) for r in flat], indices)
                for payload in (encoded, data):
                    self.assertIn(checksum.encode(), payload)
                    self.assertIn(b"0x00000005", payload)
                    self.assertNotIn(b"OMIT_", payload)
        self.assertEqual(path.read_bytes(), before)

    def test_last_page_at_command_limit(self):
        raw = sample_tasks.core()
        n = layout.LIMIT - 1
        start = 32 + 72 + n * 40
        header = changed(changed(raw[:32], 16, "I", n + 1), 20, "I", start - 32)
        segment = changed(raw[176:248], 40, "Q", start + n * 2)
        notes = b"".join(struct.pack("<II16xQQ", 49, 40, start + i * 2, 1) for i in range(n))
        _, dest = self.build(header + segment + notes + b"\0" * (2 * n + 1))
        with closing(readonly(dest)) as db:
            parts = layout.lookup(db, file_offset="0", length=str(start+n*2+1))["parts"]
            self.assertEqual(len(parts), 12288)
            self.assertEqual(parts[-1]["region_command_index"], 0)
            tail = mach_file.review(db, {"scope": "all", "offset": "12275"})
            self.assertEqual(tail["total"], 1 + layout.LIMIT + n * 2 + 1)
            self.assertEqual(tail["intervals"][-1]["kind"], "Segment data")
            with self.assertRaises(ValueError):
                mach_file.review(db, {"scope": "commands", "offset": "12275"})
        with patch.object(capture_check, "_capture_path", side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError, "256 parts"):
                capture_check.verify(dest, dest.with_suffix(".core"), dict(file_offset="0", length=str(start)))

    def test_filter_pages_exports_and_no_hidden_data(self):
        raw = many_commands()
        _, path = self.build(raw, "=sample")
        with closing(readonly(path)) as db:
            args = {"scope": "commands"}
            page = web.query(db, "mach-file", args)
            tail = web.query(db, "mach-file", dict(args, offset="25"))
            self.assertEqual((page["total"], len(tail["intervals"])), (29, 4))
            self.assertEqual(page["intervals"] + tail["intervals"],
                             json.loads(mach_file.export(db, args, "json"))["intervals"])
            self.assertFalse(mach_file.review(db, {"scope": "notes"})["intervals"])
            for scope in mach_file.SCOPES:
                args = {"scope": scope}
                data = json.loads(mach_file.export(db, args, "json"))
                table = list(csv.DictReader(StringIO(mach_file.export(db, args, "csv").decode("utf-8-sig"))))
                self.assertEqual(len(table), data["total"])
                self.assertEqual(sum(int(r["bytes"]) for r in table), int(data["total_bytes"]))
                self.assertNotIn("OMIT_", str((data, table)))
                for row, item in zip(table, data["intervals"], strict=True):
                    self.assertEqual(row["source"], "'=sample.core")
                    self.assertEqual(row["sha256"], sha256(raw).hexdigest())
                    self.assertEqual(row["map_sha256"], data["coverage"]["Map SHA-256"])
                    self.assertEqual(row["command_index_sha256"], data["coverage"][mach_file.MARKER])
                    for key in mach_file.COLUMNS:
                        self.assertEqual(row[key], "" if item[key] is None else str(item[key]))
            for args in ({}, {"scope": "x"}, {"scope": "commands", "offset": "2"},
                         {"scope": "loads", "offset": "25"}, {"scope": "all", "q": "a"}):
                with self.assertRaises(ValueError):
                    mach_file.review(db, args)
            with self.assertRaises(ValueError):
                mach_file.export(db, {"scope": "all", "offset": "0"}, "json")

    def test_bad_command_table_blocks_filtered_reviews_and_capture_access(self):
        src, path = self.build(sample_tasks.mach_commands())
        with closing(sqlite3.connect(path)) as db:
            for change in ("slot=20", "source_id=7", "width=8", "width=48", "width=10000000000000",
                           "file_offset='x'", "code=-1", "flags=1", "file_bytes=0", "file_offset=390",
                           "file_offset=401", "file_offset=510", "file_bytes=9000"):
                db.execute("UPDATE memory_mach_commands SET " + change + " WHERE slot=1")
                with self.subTest(change=change), self.assertRaises(ValueError):
                    mach_file.review(db, {"scope": "loads"})
                db.rollback()
            for sql in ("DELETE FROM memory_mach_commands WHERE slot=5",
                        "UPDATE memory_mach_commands SET flags=0 WHERE slot=3",
                        "UPDATE memory_mach_commands SET file_bytes=1 WHERE slot=2",
                        "UPDATE memory_mach_commands SET file_offset=412 WHERE slot=4",
                        "DROP TABLE memory_mach_commands"):
                db.execute("BEGIN")
                db.execute(sql)
                with self.subTest(sql=sql), self.assertRaises(ValueError):
                    layout.page(db, limit=1)
                db.rollback()
            db.execute("ALTER TABLE memory_mach_commands RENAME COLUMN flags TO other")
            db.commit()
            self.assertTrue(case.summary(db)["sources"][0]["memory_map_error"])
            self.assertEqual(timeline.page(db, {"time_scope": "undated"})["total"], 1)
        with patch.object(capture_check, "_capture_path", side_effect=AssertionError), self.assertRaises(ValueError):
            capture_check.verify(path, src)

    def test_verification_and_older_checksum_preserve_scope(self):
        raw = sample_tasks.mach_commands()
        src, path = self.build(raw)
        for pos, field, value in ((128, "Q", 425), (320, "I", 4), (176+68, "I", 5), (72, "Q", 123)):
            altered = layout.inspect(BytesIO(changed(raw, pos, field, value)))
            with patch.object(layout, "inspect", return_value=altered):
                self.assertEqual(capture_check.verify(path, src)["result"], "Map differs")
        with closing(sqlite3.connect(path)) as db, db:
            sid, source, digest, size = db.execute("SELECT id,path,sha256,bytes FROM sources").fetchone()
            meta = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
            for key in mach_file.summary(()):
                del meta[key]
            checksum = layout._map_digest(sid, source, digest, size, meta, layout.inspect(BytesIO(raw)).ranges)
            db.execute("UPDATE memory_runs SET report=?", (json.dumps(meta),))
            db.execute("UPDATE memory_map_checks SET sha256=?", (checksum,))
            with self.assertRaises(ValueError):
                layout.page(db)
            db.execute("DROP TABLE memory_mach_commands")
        initial = path.read_bytes()
        with closing(readonly(path)) as db:
            self.assertEqual(layout.page(db)["coverage"]["Map check"], "Checksum matched")
            self.assertNotIn("file_region", layout.lookup(db, file_offset="400"))
            self.assertNotIn("command_index", layout.lookup(db, address="0x1000")["segment"])
            self.assertNotIn(b"command_index", layout.export_gaps(db, {"scope": "all"}, "csv"))
            with self.assertRaises(ValueError):
                mach_file.review(db, {"scope": "notes"})
        self.assertEqual(capture_check.verify(path, src)["result"], "Matched")
        self.assertEqual(initial, path.read_bytes())

    def test_banner_citations_no_execution_or_inferred_time(self):
        raw = sample_tasks.mach_commands()
        _, path = self.build(raw)
        hit, = investigation.scan([path], "memory-banner")["records"]
        details = hit["details"]
        self.assertEqual(details["Mach-O command index"], "3")
        self.assertEqual(details["Mach-O segment flags"], "0x00000001")
        self.assertEqual(details["Header offset"], "176")
        self.assertIsNone(hit["time"])
        for k, v in (("Mach-O command index", "1"), ("Segment", "5"), ("Header offset", "177"),
                     ("Mach-O segment flags", "0x00000008")):
            self.assertNotIn("Mach-O command index", raw_memory.citation(dict(details, **{k: v})))
        with closing(readonly(path)) as db:
            self.assertFalse(timeline.page(db, {"activity": "launch"})["records"])
            for fmt in ("csv", "json"):
                data = b"".join(timeline.export(db, {"time_scope": "undated"}, fmt))
                for marker in ("Mach-O command index", "Mach-O segment flags", sha256(raw).hexdigest(), "File offset 515"):
                    self.assertIn(marker.encode(), data)
                self.assertNotIn(b"OMIT_", data)
        notes = notebook.Notebook(self.root / "library")
        notes.save(path, hit["id"], "Review the segment mapping.")
        html = report.render(notes.report(path))
        self.assertIn(b"Mach-O command index", html)
        self.assertNotIn(b"OMIT_", html)
        self.assertNotIn("Mach-O command index", json.dumps(assistant.preview(path, notes, {"scope": "findings"})))
