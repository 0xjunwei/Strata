"""Synthetic Linux time-change markers and case-level review. No live accounting files."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, clock, combined, investigation, notebook, sample_ext4, timeline
from strata.manager import readonly
from strata.sample_unix import CLOCK_PAIR, put, wtmp
from strata.unix_artifacts import SESSIONS


class WtmpClocks(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.notes = notebook.Notebook(self.root / "library")

    def build(self, files, name="example"):
        folder, dest = self.root / name, self.root / (name + ".sqlite")
        for path, raw in files.items():
            put(folder, path, raw)
        case.build(folder, dest)
        for path, raw in files.items():
            self.assertEqual((folder / path).read_bytes(), raw)
        return dest

    def test_backward_jump_preserves_both_timeline_records_and_offsets(self):
        path = self.build({"var/log/wtmp": CLOCK_PAIR})
        self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
        with closing(readonly(path)) as db:
            result = clock.page(db, {"scope": "wtmp"})
            row, = result["records"]
            self.assertEqual(row["delta_seconds"], "-300.000001")
            self.assertEqual(row["previous"], "2025-01-01T18:30:04.1234560Z")
            self.assertEqual(row["current"], "2025-01-01T18:25:04.1234550Z")
            self.assertEqual(row["sha256"], sha256(CLOCK_PAIR).hexdigest())
            self.assertEqual(row["previous_locator"], "Record 1 · byte offset 0")
            self.assertEqual(row["current_locator"], "Record 2 · byte offset 384")
            self.assertEqual(row["previous_seconds"], 1735756204)
            self.assertEqual(row["current_microseconds"], 123455)
            self.assertEqual(result["counts"]["paired"], 1)
            self.assertEqual(result["counts"]["backward"], 1)
            self.assertFalse(clock.page(db, {})["records"])
            hits = timeline.page(db, {"kind": SESSIONS, "time_scope": "dated"})["records"]
            self.assertEqual([r["id"] for r in hits], [row["current_id"], row["previous_id"]])
            self.assertEqual([r["name"] for r in hits], ["NEW_TIME", "OLD_TIME"])
            for marker in hits:
                details = json.loads(marker["details"])
                self.assertEqual(details["Precision"], "Microseconds")
                self.assertFalse(set(details) & {"User", "Log PID", "Remote host"})
                self.notes.save(path, marker["id"], "Verify clock")
        self.assertEqual(len(investigation.scan([path], "linux", "NEW_TIME")["records"]), 1)
        preview = assistant.preview(path, self.notes, {"scope": "findings", "paths": True})
        self.assertNotIn("OLD_TIME", json.dumps(preview))
        self.assertTrue(all("details" not in row and "locator" not in row for row in preview["records"]))

    def test_no_link_across_rotations_gaps_boot_or_btmp(self):
        old, new = wtmp(4, 101), wtmp(3, 104)
        path = self.build({"wtmp": old, "wtmp.1": bytes(384) + new,
                           "wtmp.2": old + wtmp(2, 102) + new + old + bytes(384) + new,
                           "btmp.1": old + new})
        with closing(readonly(path)) as db:
            result = clock.page(db, {"scope": "wtmp"})
            self.assertEqual(result["counts"]["unknown"], 6)
            self.assertEqual(result["counts"]["paired"], 0)
            self.assertTrue(all(r["delta_seconds"] is None for r in result["records"]))
            self.assertFalse(any("btmp" in r["source"] for r in result["records"]))
            self.assertFalse(clock.page(db, {"scope": "wtmp", "minimum": "0.0000001"})["records"])
            self.assertTrue(result["notices"])

    def test_invalid_marker_and_truncated_tail_are_visible(self):
        path = self.build({"wtmp": wtmp(4, 12, 1_000_000) + wtmp(3, 21) + wtmp(4, -2) + b"short"})
        with closing(readonly(path)) as db:
            result = clock.page(db, {"scope": "wtmp", "direction": "unknown", "order": "time"})
            pair, orphan = result["records"]
            self.assertEqual(pair["previous_microseconds"], 1_000_000)
            self.assertIsNone(pair["previous"])
            self.assertTrue(pair["previous_id"])
            self.assertEqual(orphan["previous_seconds"], -2)
            self.assertIsNone(orphan["current_id"])
            self.assertTrue(result["notices"])
            self.assertEqual(db.execute("SELECT issues FROM sources").fetchone()[0], 3)
            self.assertEqual(timeline.page(db, {"time_scope": "undated"})["total"], 2)
            self.assertEqual(timeline.page(db, {"time_scope": "dated"})["total"], 1)

    def test_filter_order_limits_and_export_agree(self):
        forward = wtmp(4, 120, 999999) + wtmp(3, 121)
        steady = wtmp(4, 99, 1) + wtmp(3, 99, 1)
        path = self.build({"=input/wtmp": CLOCK_PAIR + forward + steady, "wtmp.1": forward})
        args = dict(scope="wtmp", source="INPUT", order="time")
        with closing(readonly(path)) as db:
            rows = clock.page(db, args)["records"]
            self.assertEqual([r["delta_seconds"] for r in rows], ["0.000000", "+0.000001", "-300.000001"])
            self.assertEqual(clock.page(db, dict(args, direction="forward", minimum="0.000001"))["records"], rows[1:2])
            self.assertEqual(clock.page(db, dict(args, minimum="0.0000011"))["records"], rows[2:])
            with patch.object(clock, "PAGE_SIZE", 1):
                query = dict(args, offset="1")
                self.assertEqual(clock.page(db, query)["records"], rows[1:2])
                data = json.loads(b"".join(clock.export(db, query, "json")))
                self.assertEqual(data["records"], rows)
                self.assertEqual(data["filters"], args)
                text = b"".join(clock.export(db, query, "csv")).decode("utf-8-sig")
                records = list(csv.DictReader(io.StringIO(text)))
                self.assertEqual(len(records), 3)
                for row, record in zip(rows, records):
                    self.assertEqual(record["source"], "'" + row["source"])
                    for key in ("sha256", "previous_id", "current_locator", "current_seconds", "delta_seconds"):
                        self.assertEqual(record[key], str(row[key]))
                    self.assertEqual(record["limitation"], data["limitation"])
            for filters in ({"scope": "other"}, {"scope": "wtmp", "host": "lab"}, {"source": "wtmp"},
                            {"scope": "wtmp", "source": 0}, {"scope": "wtmp", "minimum": "-1"}):
                with self.assertRaises(ValueError):
                    clock.page(db, filters)
            for key, limit in (("MAX_ROWS", 1), ("MAX_BYTES", 4)):
                with patch.object(clock, key, limit):
                    result = clock.page(db, {"scope": "wtmp"})
                    self.assertIn("Partial", " ".join(result["notices"]))
                    self.assertFalse(result["counts"]["paired"])

    def test_inconsistent_case_and_legacy_index(self):
        path = self.build({"wtmp": CLOCK_PAIR + CLOCK_PAIR})
        with closing(sqlite3.connect(path)) as db:
            db.execute("UPDATE events SET locator='Record 1 · byte offset 0' WHERE id=2")
            db.execute("UPDATE events SET time=NULL WHERE id=3")
            result = clock.page(db, {"scope": "wtmp"})
            self.assertIn("Skipped 2", " ".join(result["notices"]))
            self.assertEqual(result["counts"]["unknown"], 2)
            db.execute("DROP INDEX wtmp_clocks")
            db.commit()
        before = path.read_bytes()
        with closing(readonly(path)) as db:
            result = clock.page(db, {"scope": "wtmp"})
            self.assertIn("new case", " ".join(result["notices"]))
            self.assertFalse(result["records"])
        self.assertEqual(path.read_bytes(), before)

    def test_ext4_and_folder_findings_preserve_independent_records(self):
        first = self.build({"wtmp": CLOCK_PAIR})
        raw, second = self.root / "disk.raw", self.root / "ext.sqlite"
        disk = sample_ext4.image(payload=CLOCK_PAIR, name=b"wtmp")
        raw.write_bytes(disk)
        case.build(raw, second)
        self.assertEqual(raw.read_bytes(), disk)
        paths = [first, second]
        for path in paths:
            with closing(readonly(path)) as db:
                pair, = clock.page(db, {"scope": "wtmp"})["records"]
                self.assertEqual(pair["sha256"], sha256(CLOCK_PAIR).hexdigest())
                self.notes.save(path, pair["current_id"], "Verify after adjustment")
                for fmt in ("csv", "json"):
                    export = b"".join(timeline.export(db, {"kind": SESSIONS}, fmt))
                    self.assertIn(b"OLD_TIME", export)
                    self.assertIn(b"NEW_TIME", export)
                    self.assertNotIn(b"OMIT_TOKEN", export)
        query = {"scope": "findings", "kind": SESSIONS}
        def book(_):
            return self.notes
        page = combined.page(paths, query, book)
        self.assertEqual([r["case_index"] for r in page["records"]], [0, 1])
        self.assertEqual(json.loads(page["records"][1]["details"])["Inode"], 11)
        for fmt in ("json", "csv"):
            data = b"".join(combined.export(paths, query, book, fmt, page["fingerprint"]))
            for marker in (b"Verify after adjustment", b"NEW_TIME", b"Record 2", b"123455"):
                self.assertIn(marker, data)
