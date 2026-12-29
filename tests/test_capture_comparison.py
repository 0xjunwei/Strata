"""Native input comparison on generated closed STRATA cases."""
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import case, combined, investigation, jobs, memory_layout, notebook, sample_tasks, timeline, volatility
from strata.manager import readonly
from tests.test_flat_verification import WINDOWS
from tests.test_map_validation import legacy
from tests.test_memory_layout import changed

MODE = "memory-captures"


class CaptureComparison(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, label, data, system="windows", title=None):
        source = self.root / f"OMIT_{label}.raw"
        path = self.root / f"case{label}.sqlite"
        source.write_bytes(data)
        case.build(source, path, fmt="memory", memory_os=system, title=title or label)
        source.rename(source.with_suffix(".moved"))
        return path

    def test_shared_without_events_paths_or_originals(self):
        raw = sample_tasks.minidump()
        paths = [self.build(s, raw) for s in ("A", "B", "C")]
        before = [p.read_bytes() for p in paths]
        book = notebook.Notebook(self.root / "book")
        for scope in ("events", "findings"):
            empty = combined.page(paths, {"scope": scope, "source_match": "shared"}, lambda _: book)
            self.assertEqual((empty["records"], empty["source_match"]["checked"]), ([], 0))
        with patch.object(memory_layout, "inspect", side_effect=AssertionError), \
                patch.object(case.raw_memory, "read", side_effect=AssertionError), \
                patch.object(volatility, "run", side_effect=AssertionError):
            result = investigation.scan(paths, MODE, "shared")
        first, second, third = result["records"]
        self.assertEqual(first["status"], "Shared")
        self.assertEqual(first["source_id"], 1)
        self.assertEqual(first["sha256"], sha256(raw).hexdigest())
        self.assertNotEqual(first["map_sha256"], second["map_sha256"])
        self.assertEqual(first["same_map_indexes"], [1, 2])
        self.assertEqual(second["peer_indexes"], [0, 2])
        self.assertEqual(third["peer_indexes"], [0, 1])
        self.assertEqual((first["backed_bytes"], first["outside_bytes"]), ("19", "256"))
        self.assertNotIn("OMIT_", str(result))
        self.assertNotIn(str(self.root), str(result))
        self.assertEqual(before, [p.read_bytes() for p in paths])
        with closing(readonly(paths[0])) as db:
            self.assertEqual(timeline.page(db, {})["total"], 0)

    def test_cross_platform_inputs_digest_filters_and_distinct_groups(self):
        flat = b"synthetic flat input\n" * 128
        paths = [self.build("A", sample_tasks.elf(), "linux"), self.build("B", sample_tasks.mach_states(), "macos"),
                 self.build("C", flat, "linux"), self.build("D", WINDOWS), self.build("E", flat, "macos"),
                 self.build("F", sample_tasks.elf(), "linux")]
        records = investigation.scan(paths, MODE)["records"]
        self.assertEqual([r["reader"] for r in records], ["Linux", "macOS", "Linux", "Windows", "macOS", "Linux"])
        self.assertEqual(records[0]["peer_indexes"], [5])
        self.assertEqual(records[1]["status"], "No match")
        self.assertEqual(records[3]["map_check"], "No map")
        self.assertEqual(records[4]["different_reader_indexes"], [2])
        self.assertEqual(records[4]["no_map_indexes"], [2])
        self.assertIsNone(records[4]["segments"])
        for value, expected in (("shared", [0, 2, 4, 5]), (sha256(flat).hexdigest().upper(), [2, 4]), ("0"*64, [])):
            report = investigation.scan(paths, MODE, value)
            self.assertEqual([r["case_index"] for r in report["records"]], expected)
            self.assertEqual([i for i, c in enumerate(report["cases"]) if c["direct"]], expected)
        self.assertEqual(investigation.scan(paths[:1], MODE)["records"][0]["status"], "No comparison")

    def test_same_hash_conflicting_sizes_quarantines_whole_group(self):
        paths = [self.build(k, WINDOWS) for k in "ABC"]
        with closing(sqlite3.connect(paths[1])) as db, db:
            db.execute("UPDATE sources SET bytes=bytes+1")
        result = investigation.scan(paths, MODE)
        self.assertTrue(all(r["status"] == "Size conflict" and not r["peer_indexes"] for r in result["records"]))
        self.assertEqual(result["records"][1]["conflict_indexes"], [0, 2])
        filtered = investigation.scan(paths, MODE, "shared")
        self.assertEqual(filtered["records"], [])
        self.assertIn("Conflicting sizes", filtered["limits"])

    def test_changed_map_coordinates_and_stale_checks_are_separate(self):
        raw = sample_tasks.minidump()
        original, legacy_copy, damaged = (self.build(k, raw) for k in "ABC")
        with closing(sqlite3.connect(legacy_copy)) as db, db:
            legacy(db)
            fields, = db.execute("SELECT fields FROM memory_segments WHERE id=2").fetchone()
            data = json.loads(fields)
            data.update(address_start="0x5000", address_end="0x5005", mapped_start="0x5000")
            db.execute("UPDATE memory_segments SET fields=? WHERE id=2", (json.dumps(data),))
        with closing(sqlite3.connect(damaged)) as db, db:
            db.execute("UPDATE memory_map_checks SET sha256=?", ("0"*64,))
        report = investigation.scan([original, legacy_copy, damaged], MODE)
        first, second = report["records"]
        self.assertEqual(first["different_map_indexes"], [1])
        self.assertEqual(second["map_check"], "Structure only")
        self.assertEqual(report["cases"][2]["coverage"], "Invalid memory index")

    def test_exported_csv_and_json_full_hash_and_stable_selection_indexes(self):
        raw = sample_tasks.minidump()
        paths = [self.build("one", raw, title="=unsafe"), self.build("two", changed(raw, 256, "B", 0)),
                 self.build("three", raw)]
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "trace", *paths, "--mode", MODE,
                                            "--value", "shared", "--format", fmt], timeout=60, stderr=subprocess.DEVNULL)
            self.assertNotIn(b"OMIT_", data)
            self.assertNotIn(str(self.root).encode(), data)
            self.assertIn(sha256(raw).hexdigest().encode(), data)
            self.assertNotIn(sha256(changed(raw, 256, "B", 0)).hexdigest().encode(), data)
            if fmt == "json":
                first, last = json.loads(data)["records"]
                self.assertEqual((first["case_index"], last["case_index"]), (0, 2))
                self.assertEqual(first["peer_indexes"], [2])
            else:
                first, last = csv.DictReader(StringIO(data.decode("utf-8-sig")))
                self.assertEqual((first["case_index"], last["case_index"]), ("0", "2"))
                self.assertEqual(first["case_title"], "'=unsafe")
                self.assertEqual(json.loads(first["same_map_indexes"]), [2])

    def test_csv_reports_are_not_capture_indexes(self):
        folder = self.root / "csv"
        folder.mkdir()
        name, data = next(iter(sample_tasks.SOCKETS.items()))
        (folder / name).write_bytes(data)
        csv_case = self.root / "reports.sqlite"
        case.build(folder, csv_case)
        native = self.build("A", WINDOWS)
        report = investigation.scan([csv_case, native], MODE)
        row, = report["records"]
        self.assertEqual((row["case_index"], row["peer_indexes"]), (1, []))
        self.assertNotEqual(report["cases"][0]["coverage"], "Indexed")

    def test_filters_case_changes_aliases_and_cancellation(self):
        path = self.build("input", WINDOWS)
        for value in ("short", "f"*63, "x"*64, "shared ", "a"*65):
            with self.assertRaises(ValueError):
                investigation.scan([path], MODE, value)
        with self.assertRaisesRegex(ValueError, "undated"):
            investigation.scan([path], MODE, start="2026-01-01T00:00")
        with self.assertRaisesRegex(ValueError, "distinct"):
            investigation.scan([path, path], MODE)
        with self.assertRaises(jobs.Cancelled):
            investigation.scan([path], MODE, stopped=lambda: True)
        with patch.object(combined, "_stamps", side_effect=[[1], [2]]):
            with self.assertRaisesRegex(ValueError, "changed"):
                investigation.scan([path], MODE)
