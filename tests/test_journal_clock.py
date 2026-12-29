"""Clock comparisons always refer to immutable synthetic journal observations."""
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

from strata import case, clock, combined, journal_export, notebook, timeline
from strata.manager import readonly
from strata.sample_unix import JOURNAL_BOOT as BOOT, JOURNAL_CLOCKS as RAW, journal_reading as entry, put

ARGS = {"scope": "journal"}


def review(db, **args):
    return clock.page(db, {**ARGS, **args})


class JournalClock(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "logs"
        self.path = self.root / "test.sqlite"

    def build(self, raw=RAW):
        source = put(self.folder, "journal.export", raw)
        case.build(self.folder, self.path)
        self.assertEqual(source.read_bytes(), raw)
        source.rename(self.root / "offline")
        return self.enterContext(closing(readonly(self.path)))

    def test_export_order_raw_citations_and_unmodified_timeline(self):
        db = self.build()
        before = self.path.read_bytes()
        data = review(db)
        self.assertEqual(data["counts"], dict(negative=1, positive=1, equal=0, unknown=1, paired=3))
        first, second, missing = data["records"]
        self.assertEqual(first["delta_seconds"], "+3.000001")
        self.assertEqual(second["delta_seconds"], "-2.000002")
        self.assertEqual(second["realtime_elapsed_us"], "-1000001")
        self.assertEqual(second["monotonic_elapsed_us"], "1000001")
        self.assertGreater(second["previous"], second["current"])
        self.assertEqual(second["previous_id"], first["current_id"])
        self.assertEqual(second["previous_realtime_us"], "1735689604123457")
        self.assertEqual(second["previous_monotonic_us"], "2000000")
        self.assertEqual(second["current_locator"], "Entry 3 · byte offset 260")
        self.assertEqual(second["current_entry_bytes"], 130)
        self.assertEqual(second["sha256"], sha256(RAW).hexdigest())
        self.assertIsNone(missing["delta_seconds"])
        self.assertEqual(missing["reason"], "Unresolved reception time")
        self.assertIn("Suspend", data["limitation"])
        self.assertIn("warnings", data["notices"][0])
        events = timeline.page(db, {"kind": journal_export.KIND})["records"]
        self.assertEqual([r["id"] for r in events], [1, 3, 2, 4])
        self.assertEqual(events[1]["time"], second["current"])
        notes = notebook.Notebook(self.root / "notes")
        notes.save(self.path, second["current_id"], "Verify suspend records")
        put(self.folder, "another.journal-export", entry(90, 65))
        other = self.root / "other.sqlite"
        case.build(self.folder, other)
        result = combined.page([other, self.path], {"scope": "findings"}, lambda _: notes)
        finding, = result["records"]
        self.assertEqual(finding["locator"], second["current_locator"])
        self.assertEqual(finding["sha256"], second["sha256"])
        self.assertEqual(self.path.read_bytes(), before)

    def test_no_pairs_across_sources_boot_or_skipped_entries(self):
        other = "f"*32
        put(self.folder, "sibling.journal-export", entry(501, 41))
        raw = (entry(100, 1) + entry(200, 2, other) + entry(300, 3, None)
               + entry(400, 4) + b"MESSAGE=OMIT_TOKEN\n\n" + entry(500, 40))
        db = self.build(raw)
        data = review(db)
        self.assertEqual(data["total"], 6)
        self.assertEqual(data["counts"]["paired"], 0)
        self.assertTrue(all(not r["current_id"] and r["delta_seconds"] is None for r in data["records"]))
        self.assertEqual(review(db, source="JOURNAL.EXPORT", boot=BOOT)["total"], 3)
        self.assertEqual(review(db, boot=other)["total"], 1)
        self.assertEqual(review(db, minimum="0.0000001")["total"], 0)
        self.assertEqual(review(db, direction="unknown")["total"], 6)

    def test_ties_decreases_missing_and_ambiguous_readings(self):
        db = self.build(entry(1, 10)+entry(2, 10)+entry(3, 9)+entry(4, None)
                        +entry(5, 12)+b"__REALTIME_TIMESTAMP=7\n"+entry(6, 13))
        data = review(db, order="time")
        self.assertEqual(data["counts"]["unknown"], 5)
        self.assertEqual([r["reason"] for r in data["records"]], [
            "Monotonic time did not increase"]*2 + ["Missing monotonic reading"]*2 + ["Unresolved reception time"])
        self.assertEqual(data["records"][-1]["current_status"], "Repeated")
        self.assertTrue(all(r["realtime_elapsed_us"] is None for r in data["records"]))

    def test_precise_thresholds_even_above_javascript_safe_integers(self):
        big = 2**53 + 1
        db = self.build(entry(big, big)+entry(big+1, big+2)+entry(big+2, big+3))
        diff, same = review(db)["records"]
        self.assertEqual(diff["delta_seconds"], "-0.000001")
        self.assertEqual(diff["previous_realtime_us"], str(big))
        self.assertEqual(diff["previous_monotonic_us"], str(big))
        self.assertEqual(same["delta_seconds"], "0.000000")
        self.assertEqual(review(db, minimum="0.000001")["records"], [diff])
        self.assertEqual(review(db, minimum="0.0000011")["total"], 0)
        self.assertEqual(review(db, direction="equal")["records"], [same])
        self.assertEqual(review(db, direction="positive")["total"], 0)

    def test_full_width_counters_and_spreadsheet_protection(self):
        raw = entry(4, 0) + entry(3, 2**64-1)
        put(self.folder, "=unit.journal-export", raw)
        db = self.build(entry(1, 1))
        args = dict(ARGS, minimum="18446744073709.551616")
        item, = clock.page(db, args)["records"]
        self.assertEqual(item["delta_seconds"], "-18446744073709.551616")
        self.assertEqual(item["monotonic_elapsed_us"], str(2**64-1))
        csv_data = b"".join(clock.export(db, args, "csv")).decode("utf-8-sig")
        row, = csv.DictReader(StringIO(csv_data))
        self.assertEqual(row["source"], "'=unit.journal-export")
        self.assertEqual(row["realtime_elapsed_us"], "-1")

    def test_scan_and_export_bounds(self):
        db = self.build()
        with patch.object(clock, "MAX_ROWS", 2):
            cut = review(db, direction="negative")
            self.assertEqual(cut["total"], 0)
            self.assertIn("Partial", str(cut["notices"]))
        with patch.object(clock, "MAX_BYTES", 1):
            self.assertIn("Partial", str(review(db)["notices"]))
        with patch.object(clock, "PAGE_SIZE", 1):
            self.assertEqual(review(db, offset=1)["records"][0]["direction"], "negative")
            raw = b"".join(clock.export(db, dict(ARGS, offset=1), "json"))
            self.assertEqual(len(json.loads(raw)["records"]), 3)
        for invalid in ({"direction": "forward"}, {"host": "node"}, {"boot": "0"*32}, {"boot": "f"*31},
                        {"boot": None}, {"minimum": "-1"}, {"scope": "wtmp", "boot": BOOT}):
            with self.subTest(invalid), self.assertRaises(ValueError):
                review(db, **invalid)

    def test_malformed_case_cannot_bridge_two_neighbors(self):
        self.build().close()
        with closing(sqlite3.connect(self.path)) as db:
            raw, = db.execute("SELECT details FROM events WHERE id=2").fetchone()
            for key, value in (("Recorded timestamp", "1"), ("Monotonic microseconds", str(2**64)),
                               ("Time status", "Missing"), ("Record number", True), ("Boot ID", "bad"),
                               ("Reception fields", 2), ("Byte offset", 1), ("Entry bytes", 10**8)):
                with self.subTest(key=key):
                    altered = json.dumps({**json.loads(raw), key: value})
                    db.execute("UPDATE events SET details=? WHERE id=2", (altered,))
                    result = review(db)
                    self.assertIn("Skipped 1", str(result["notices"]))
                    self.assertEqual(result["counts"]["paired"], 1)
                    self.assertTrue(all(r["delta_seconds"] is None for r in result["records"]))
            db.execute("UPDATE events SET details=? WHERE id=2", (raw,))
            db.execute("UPDATE sources SET sha256='damaged'")
            self.assertEqual(review(db)["total"], 0)
            db.execute("DROP INDEX by_source")
            self.assertIn("source index", str(review(db)["notices"]))

    def test_readonly_cli_matches_filtered_csv_and_json(self):
        db = self.build()
        args = dict(ARGS, source="journal", boot=BOOT, minimum="2.000002", direction="negative")
        run = [sys.executable, "-m", "strata", "clocks", str(self.path)]
        for option, value in args.items():
            run.extend(("--"+option, value))
        for fmt in ("csv", "json"):
            with subprocess.Popen([*run, "--format", fmt], stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
                data = proc.stdout.read(12000)
                if len(data) >= 12000:
                    proc.kill()
                    self.fail("Unexpected CLI output size")
                self.assertEqual(proc.wait(timeout=30), 0, data[:150])
            self.assertNotIn(b"OMIT_TOKEN", data)
            if fmt == "csv":
                self.assertEqual(data, b"".join(clock.export(db, args, fmt)))
                row, = csv.DictReader(StringIO(data.decode("utf-8-sig")))
            else:
                self.assertEqual(json.loads(data)["records"], clock.page(db, args)["records"])
                row, = json.loads(data)["records"]
            self.assertEqual(row["delta_seconds"], "-2.000002")
            self.assertEqual(row["boot_id"], BOOT)
            self.assertEqual(row["sha256"], sha256(RAW).hexdigest())
