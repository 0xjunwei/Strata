"""Read-only input checks on synthetic flat RAM and Windows firewall fragments."""
import csv
import json
import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import capture_check, case, jobs, manager, memory_layout, sample_tasks, volatility

WINDOWS = (b"\x00\n2026-03-12 15:27:04 ALLOW TCP 192.0.2.7 198.51.100.5 52134 443 "
           b"0 - 0 0 0 - - - SEND 614\r\n")


class FlatVerification(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, platform="linux", label="sample", **kwargs):
        source = self.root / (label + "-OMIT_NAME.raw")
        dest = self.root / (label + ".sqlite")
        data = WINDOWS if platform == "windows" else sample_tasks.flat(platform)
        source.write_bytes(data)
        case.build(source, dest, fmt="memory", memory_os=platform, **kwargs)
        return source, dest, data

    def test_relocated_match_exports_without_rescanning_or_modifying(self):
        for name, expected in (("windows", "Windows"), ("linux", "Linux"), ("macos", "macOS")):
            source, dest, data = self.build(name, name)
            moved = source.rename(source.with_suffix(".OMIT_COPY"))
            before = dest.read_bytes()
            with closing(manager.readonly(dest)) as db:
                item, = case.summary(db)["sources"]
                self.assertIn("flat_input", item)
                with self.assertRaisesRegex(ValueError, "No segmented"):
                    memory_layout.page(db)
            progress = []
            with self.subTest(name=name), patch.object(memory_layout, "inspect", side_effect=AssertionError), \
                    patch.object(case.raw_memory, "read", side_effect=AssertionError), \
                    patch.object(volatility, "run", side_effect=AssertionError), patch.object(capture_check, "CHUNK", 37):
                result = capture_check.verify(dest, moved, progress=lambda *event: progress.append(event))
                self.assertEqual(result["result"], "Matched")
                self.assertEqual(result["parser_platform"], expected)
                self.assertEqual(result["source_id"], item["id"])
                self.assertEqual(result["case_bytes"], str(len(data)))
                self.assertEqual(result["case_sha256"], sha256(data).hexdigest())
                self.assertEqual(progress[-1], (1, "Hashing capture", 100))
                self.assertEqual(result["layout"], item["flat_input"])
                self.assertEqual(result["segment_check"], "Not applicable")
                self.assertEqual(result["map_check"], "Not applicable")
                self.assertIsNone(result["segments"])
                self.assertIsNone(result["map_sha256"])
                self.assertNotIn("range", result)
                raw = capture_check.export(result, "json")
                table = capture_check.export(result, "csv").decode("utf-8-sig")
                self.assertEqual(json.loads(raw), result)
                row, = csv.DictReader(StringIO(table))
                self.assertEqual(row, {k: "" if v is None else str(v) for k, v in result.items()})
                for excluded in ("OMIT_", "198.51.100.5", "Darwin Kernel Version", "Linux version"):
                    self.assertNotIn(excluded, table + raw.decode())
                self.assertEqual(dest.read_bytes(), before)
                self.assertEqual(moved.read_bytes(), data)

    def test_legacy_windows_and_ambiguous_reports_fail_before_file_access(self):
        for i, statement in enumerate((
                "DROP TABLE memory_runs",
                "UPDATE memory_runs SET report='{}'",
                "UPDATE memory_runs SET report=replace(report,'{','{\"Mode\":\"bad\",')",
                "UPDATE memory_runs SET report=replace(report,'{','{\"Segments\":1,')",
                "UPDATE memory_runs SET report=zeroblob(5000)",
                "UPDATE sources SET sha256=zeroblob(64)",
                "UPDATE sources SET sha256=printf('%064d',1)||char(0)||'extra'",
                "UPDATE sources SET bytes=-1",
                "UPDATE sources SET kind='Memory observations'",
                "UPDATE memory_runs SET source_id=99",
                "CREATE TABLE memory_segments(source_id INTEGER)",
                "CREATE TABLE memory_map_checks(source_id INTEGER)",
                "INSERT INTO sources(id,kind,bytes,sha256) SELECT 2,kind,bytes,sha256 FROM sources;"
                "INSERT INTO memory_runs SELECT 2,report FROM memory_runs")):
            source, dest, _ = self.build("windows", str(i))
            with self.subTest(statement=statement), closing(sqlite3.connect(dest)) as db:
                db.executescript(statement)
                self.assertIsNone(memory_layout.flat_input(db))
                self.assertFalse(any("flat_input" in s for s in case.summary(db)["sources"]))
                with patch.object(capture_check, "_capture_path", side_effect=AssertionError), self.assertRaises(ValueError):
                    capture_check.verify(dest, source)

    def test_plugin_companions_are_never_the_target(self):
        with patch.object(volatility, "interpreter"), patch.object(volatility, "run", side_effect=ValueError):
            source, dest, data = self.build(volatility=True)
        result = capture_check.verify(dest, source)
        self.assertEqual(result["case_sha256"], sha256(data).hexdigest())
        with closing(sqlite3.connect(dest)) as db, db:
            inputs = [s for s in case.summary(db)["sources"] if "flat_input" in s]
            self.assertEqual([s["id"] for s in inputs], [result["source_id"]])
            db.execute("UPDATE memory_runs SET report=replace(report,?,?) WHERE source_id!=?",
                       (result["case_sha256"], "c"*64, result["source_id"]))
            self.assertIsNone(memory_layout.flat_input(db))
            db.execute("DELETE FROM memory_runs WHERE source_id=?", (result["source_id"],))
            self.assertIsNone(memory_layout.flat_input(db))

    def test_mismatch_range_rejection_and_cancellation(self):
        source, dest, data = self.build()
        with patch.object(capture_check, "_capture_path", side_effect=AssertionError):
            for axis in ("file_offset", "address"):
                with self.assertRaisesRegex(ValueError, "indexed segment map"):
                    capture_check.verify(dest, source, {axis: "0", "length": "1"})
        for alternate, verdict, check in ((data[:-1], "Size differs", "Not checked"),
                                           (data[:-1]+b"!", "SHA-256 differs", "Different")):
            source.write_bytes(alternate)
            result = capture_check.verify(dest, source)
            self.assertEqual(result["result"], verdict)
            self.assertEqual(result["capture_sha256_check"], check)
            self.assertEqual(result["segment_check"], "Not applicable")
            self.assertNotIn(sha256(alternate).hexdigest(), str(result))
        progress = []
        with self.assertRaises(jobs.Cancelled):
            capture_check.verify(dest, source, progress=lambda *e: progress.append(e), stopped=lambda: bool(progress))
        with self.assertRaises(ValueError):
            capture_check.verify(dest, "https://example.invalid/omitted")

    def test_cli_reports_and_exit_status(self):
        source, dest, data = self.build("windows")

        def run(*options):
            return subprocess.run([sys.executable, "-X", "utf8", "-m", "strata", "verify-memory",
                                   dest, source, *options], capture_output=True, timeout=30)

        ok = run()
        self.assertEqual(ok.returncode, 0)
        self.assertEqual(json.loads(ok.stdout)["capture_sha256_check"], "Matched")
        bad = run("--address", "0", "--length", "1")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn(b"indexed segment map", bad.stderr)
        self.assertEqual(bad.stdout, b"")
        source.write_bytes(data[1:])
        other = run("--format", "csv")
        self.assertEqual(other.returncode, 1)
        row, = csv.DictReader(StringIO(other.stdout.decode("utf-8-sig")))
        self.assertEqual(row["result"], "Size differs")
