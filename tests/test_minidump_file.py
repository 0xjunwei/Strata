"""Synthetic Windows minidump stream coverage, using exact bytes on every platform."""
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

from strata import capture_check, case, memory_layout as layout, minidump_file as files, sample_tasks, timeline, web
from strata.manager import readonly
from tests.test_memory_layout import changed


def relocated(count):
    raw = sample_tasks.minidump()
    directory = raw[32:68] + struct.pack("<III", 0xffffffff, 0, 0) * (count - 3)
    return changed(changed(raw, 8, "I", count), 12, "I", len(raw)) + directory


class MinidumpFile(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, raw, name="=sample"):
        src, path = self.root / (name + ".dmp"), self.root / (name + ".sqlite")
        src.write_bytes(raw)
        case.build(src, path, fmt="memory", memory_os="windows")
        self.assertEqual(src.read_bytes(), raw)
        self.assertNotIn(b"OMIT_", path.read_bytes())
        return src, path

    def test_partition_both_lists_and_offline_exports(self):
        for wide in (False, True):
            raw = sample_tasks.minidump(wide=wide, system_info=True)
            src, path = self.build(raw, "=" + str(wide))
            src.rename(src.with_suffix(".offline"))
            before = path.read_bytes()
            with closing(readonly(path)) as db:
                result = files.review(db, {"scope": "all"})
                directory = sha256(raw[32:68]).hexdigest()
                self.assertEqual(result["coverage"][files.MARKER], directory)
                self.assertEqual(result["sha256"], sha256(raw).hexdigest())
                self.assertEqual(result["total_bytes"], str(len(raw)))
                self.assertEqual(result["bytes_by_kind"]["Directory entry"], "36")
                self.assertEqual(result["bytes_by_kind"]["Memory data"], "19")
                cursor = 0
                for row in result["intervals"]:
                    self.assertEqual(row["file_offset"], str(cursor))
                    cursor += int(row["bytes"])
                    self.assertEqual(row["file_end"], str(cursor-1))
                    self.assertEqual(row["kind"] == "Memory data", row["mapped_start"] is not None)
                self.assertEqual(cursor, len(raw))
                memory = files.review(db, {"scope": "memory"})["intervals"]
                self.assertEqual([r["segment"] for r in memory], [1, 2] if wide else [2, 1])
                high = next(r for r in memory if r["segment"] == 1)
                self.assertEqual((high["directory_offset"], high["stream_type"], high["descriptor_offset"]),
                                 ("56", 9 if wide else 5, "112" if wide else "100"))
                self.assertEqual(high["mapped_end"], "0xffff80000000200c")
                for scope in files.SCOPES:
                    data = web.query(db, "minidump-file", {"scope": scope})
                    self.assertEqual(json.loads(files.export(db, {"scope": scope}, "json")), data)
                    payload = files.export(db, {"scope": scope}, "csv")
                    rows = list(csv.DictReader(StringIO(payload.decode("utf-8-sig"))))
                    self.assertEqual(len(rows), data["total"])
                    self.assertEqual([r["file_offset"] for r in rows], [r["file_offset"] for r in data["intervals"]])
                    for row in rows:
                        self.assertEqual(row["directory_sha256"], directory)
                        self.assertEqual(row["timestamp_or_reserved_raw"], "1700000000")
                        self.assertEqual(row["map_sha256"], result["coverage"]["Map SHA-256"])
                        self.assertTrue(row["source"].startswith("'="))
                    self.assertNotIn(b"OMIT_", payload)
                self.assertEqual(int(files.review(db, {"scope": "outside"})["total_bytes"]), len(raw)-19)
                self.assertEqual(timeline.page(db, {})["total"], 0)
            self.assertEqual(path.read_bytes(), before)

    def test_selected_file_offsets_and_hashes_exclude_opaque_data(self):
        src, path = self.build(sample_tasks.minidump(system_info=True))
        selection = {"file_offset": "159", "length": "118"}
        with closing(readonly(path)) as db:
            comment = layout.lookup(db, file_offset="161")
            self.assertEqual(comment["file_region"]["directory_index"], 0)
            self.assertEqual(comment["file_region"]["stream_name"], "CommentStreamA")
            self.assertIsNone(comment["lookup"]["address"])
            result = layout.lookup(db, **selection)
            parts = result["parts"]
            self.assertEqual([p["region_kind"] for p in parts],
                             ["Unclassified", "Other stream", "Unclassified", "Memory data", "Memory data", "Unclassified"])
            self.assertEqual(parts[1]["region_stream_type"], 10)
            self.assertEqual(parts[1]["region_header_offset"], "32")
            self.assertEqual(parts[3]["header_offset"], "112")
            self.assertEqual(parts[3]["region_header_offset"], "56")
            self.assertEqual(result["selection"]["file_backed_bytes"], "19")
            self.assertEqual(layout.lookup(db, file_offset="352")["file_region"]["kind"], "Unclassified")
        checked = capture_check.verify(path, src, {**selection, "whole_range": True})["range"]
        self.assertIsNone(checked["range_sha256"])
        for p in checked["parts"]:
            self.assertEqual(p["part_sha256"] is not None, p["region_kind"] == "Memory data")

    def test_maximum_directory_including_zero_length_and_paging(self):
        raw = relocated(layout.LIMIT)
        _, path = self.build(raw)
        with closing(readonly(path)) as db:
            first = files.review(db, {"scope": "directory"})
            last = files.review(db, {"scope": "directory", "offset": "4075"})
            self.assertEqual(first["total"], 4096)
            self.assertEqual(first["coverage"]["Empty minidump streams"], 4094)
            entry = last["intervals"][-1]
            self.assertEqual(entry["directory_index"], 4095)
            self.assertEqual(entry["stream_type"], 0xffffffff)
            self.assertIsNone(entry["stream_name"])
            self.assertEqual(entry["file_end"], str(len(raw)-1))
            self.assertEqual(entry["stream_bytes"], "0")
            self.assertEqual(files.review(db, {"scope": "streams"})["total"], 2)
            for invalid in ({}, {"scope": "commands"}, {"scope": "all", "other": "1"},
                            {"scope": "memory", "offset": "25"}, {"scope": "all", "offset": "1"}):
                with self.assertRaises(ValueError):
                    files.review(db, invalid)
            with self.assertRaises(ValueError):
                files.export(db, {"scope": "all", "offset": "25"}, "csv")
        with self.assertRaises(ValueError):
            layout.inspect(BytesIO(relocated(layout.LIMIT+1)))

    def test_cli_exports_entire_filter(self):
        _, path = self.build(relocated(32))
        for fmt in ("json", "csv"):
            payload = subprocess.check_output([sys.executable, "-m", "strata", "memory-map", path,
                                               "--minidump-file", "directory", "--format", fmt],
                                              timeout=60, stderr=subprocess.DEVNULL)
            with closing(readonly(path)) as db:
                self.assertEqual(payload, files.export(db, {"scope": "directory"}, fmt))
            if fmt == "json":
                self.assertEqual(len(json.loads(payload)["intervals"]), 32)

    def test_validate_all_entries_before_filter_or_verification(self):
        src, path = self.build(relocated(31))
        with closing(sqlite3.connect(path)) as db:
            for change in ("UPDATE memory_minidump_streams SET " + assignment + " WHERE slot=30"
                           for assignment in ("slot=32", "source_id=2", "tag=-1", "width=2", "pos=9999",
                                              "tag=4294967296", "pos='bad'", "tag=7", "tag=5", "tag=10")):
                db.execute(change)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    files.export(db, {"scope": "memory"}, "csv")
                db.rollback()
            db.execute("DELETE FROM memory_minidump_streams WHERE slot=30")
            db.commit()
            self.assertTrue(case.summary(db)["sources"][0]["memory_map_error"])
            with self.assertRaises(ValueError):
                layout.page(db)
        with patch.object(capture_check, "_capture_path", side_effect=AssertionError), self.assertRaises(ValueError):
            capture_check.verify(path, src)

    def test_legacy_checksum_and_new_directory_comparison(self):
        raw = sample_tasks.minidump()
        src, path = self.build(raw)
        alternate = layout.inspect(BytesIO(changed(raw, 32, "I", 11)))
        with patch.object(layout, "inspect", return_value=alternate):
            self.assertEqual(capture_check.verify(path, src)["result"], "Map differs")
        with closing(sqlite3.connect(path)) as db, db:
            sid, source, digest, size = db.execute("SELECT id,path,sha256,bytes FROM sources").fetchone()
            meta = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
            del meta["ExceptionStream"]  # The older schema predates both stream indexes.
            for key in files.summary(()):
                del meta[key]
            checksum = layout._map_digest(sid, source, digest, size, meta, layout.inspect(BytesIO(raw)).ranges)
            db.execute("UPDATE memory_runs SET report=?", (json.dumps(meta),))
            db.execute("UPDATE memory_map_checks SET sha256=?", (checksum,))
            with self.assertRaises(ValueError):
                layout.page(db)
            db.execute("DROP TABLE memory_minidump_streams")
        before = path.read_bytes()
        with closing(readonly(path)) as db:
            self.assertNotIn("file_regions", layout.page(db, file_regions=True))
            with self.assertRaises(ValueError):
                files.review(db, {"scope": "all"})
            self.assertEqual(layout.lookup(db, file_offset="256")["lookup"]["address"], "0xffff800000002000")
        self.assertEqual(capture_check.verify(path, src)["result"], "Matched")
        self.assertEqual(path.read_bytes(), before)
