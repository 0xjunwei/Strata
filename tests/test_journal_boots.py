"""Synthetic boot ID coverage. No host logs or external tools."""
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import boots, case, clock, combined, investigation, notebook, sample_journal, timeline
from strata.manager import readonly
from strata.sample_unix import JOURNAL_BOOT as BOOT, journal_reading as entry, put

GROUPS = {"scope": "journal"}
DETAIL = {"scope": "journal-entries"}


def exported(db, args, fmt):
    raw = b"".join(boots.export(db, args, fmt)).decode("utf-8-sig")
    if "OMIT_TOKEN" in raw:
        raise AssertionError("Unexpected message or argument")
    return json.loads(raw) if fmt == "json" else list(csv.DictReader(StringIO(raw)))


class JournalBoots(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "inputs"
        self.path = self.root / "review.sqlite"

    def build(self, raw):
        put(self.folder, "journal.export", raw)
        case.build(self.folder, self.path)
        self.folder.rename(self.root / "offline")
        return self.enterContext(closing(readonly(self.path)))

    def test_exact_bounds_ties_and_source_order_preserve_raw_clocks(self):
        big = 2**53+1
        raw = (entry(big+1, 0, BOOT.upper()) + entry(None, 2**64-1) +
               entry(big, None) + entry(big, 2) + entry(111, 9, "1"*32))
        db = self.build(raw)
        before = self.path.read_bytes()
        data = boots.page(db, dict(GROUPS, boot=BOOT))
        group, = data["records"]
        self.assertEqual((group["entries"], group["dated"], group["undated"], group["monotonic_readings"]),
                         (4, 3, 1, 3))
        self.assertEqual(group["sha256"], sha256(raw).hexdigest())
        self.assertEqual(group["earliest"]["number"], 3)
        self.assertEqual(group["latest"]["realtime_us"], str(big+1))
        self.assertEqual(group["undated_example"]["monotonic_us"], str(2**64-1))
        args = dict(DETAIL, source_id=group["source_id"], boot=BOOT.upper())
        rows = boots.page(db, args)["records"]
        self.assertEqual([r["number"] for r in rows], [1, 2, 3, 4])
        self.assertEqual(rows[0]["boot_id"], BOOT.upper())
        self.assertEqual(rows[0]["monotonic_us"], "0")
        self.assertIsNone(rows[1]["time"])
        self.assertEqual(rows[2]["locator"], group["earliest"]["locator"])
        self.assertEqual(exported(db, args, "json")["records"], rows)
        self.assertEqual(exported(db, args, "csv")[1]["monotonic_us"], str(2**64-1))
        self.assertEqual(timeline.page(db, {})["total"], 5)
        notes = notebook.Notebook(self.root / "notes")
        notes.save(self.path, rows[1]["id"], "Check unresolved entry")
        other = self.root / "second.sqlite"
        put(self.folder, "second.journal-export", entry(99, 5))
        case.build(self.folder, other)
        finding, = combined.page([other, self.path], {"scope": "findings"}, lambda _: notes)["records"]
        self.assertEqual((finding["locator"], finding["sha256"]), (rows[1]["locator"], group["sha256"]))
        self.assertEqual(before, self.path.read_bytes())

    def test_hex_boot_matching_preserves_originals_across_reviews(self):
        db = self.build(entry(200, 1, BOOT.upper()) + entry(100, 2) +
                        b"_SYSTEMD_UNIT=lower.service\n" + entry(300, 3, None))
        group, = exported(db, dict(GROUPS, boot=BOOT), "csv")
        self.assertEqual((group["earliest_boot_id"], group["latest_boot_id"]), (BOOT, BOOT.upper()))
        for value in (BOOT, BOOT.upper()):
            args = dict(scope="journal", boot=value)
            pair, = clock.page(db, args)["records"]
            self.assertEqual((pair["previous_boot_id"], pair["current_boot_id"]), (BOOT.upper(), BOOT))
            self.assertEqual(pair["realtime_elapsed_us"], "-100")
            self.assertEqual(clock.page(db, dict(args, scope="journal-source"))["total"], 2)
            clocks = b"".join(clock.export(db, args, "csv")).decode("utf-8-sig")
            self.assertEqual(next(csv.DictReader(StringIO(clocks)))["current_boot_id"], BOOT)
            matches = investigation.scan([self.path], "linux", value)["records"]
            self.assertCountEqual([row["details"]["Boot ID"] for row in matches], [BOOT, BOOT.upper()])
        self.assertFalse(investigation.scan([self.path], "linux", "LOWER.service")["records"])
        self.assertEqual(len(investigation.scan([self.path], "linux", "lower.service")["records"]), 1)

    def test_same_id_across_native_export_and_duplicate_files_stays_separate(self):
        raw, offsets, _, arrays = sample_journal.build(compact=True, chained=True)
        put(self.folder, "system.journal", raw)
        boot = sample_journal.BOOT
        put(self.folder, "=copy.journal-export", entry(7, 8, boot))
        db = self.build(entry(7, 8, boot))
        args = dict(GROUPS, boot=boot.upper())
        with patch.object(boots, "PAGE_SIZE", 1):
            data = boots.page(db, dict(args, offset="1"))
            self.assertEqual((data["total"], data["counts"]["entries"]), (3, 4))
            report = exported(db, args, "json")
            self.assertEqual(report["records"][1:2], data["records"])
            table = exported(db, args, "csv")
        self.assertEqual(len({row["source_id"] for row in table}), 3)
        self.assertEqual(len({row["sha256"] for row in table}), 2)
        self.assertTrue(any(row["source"] == "'=copy.journal-export" for row in table))
        native, = [r for r in table if r["kind"] == "Linux native journal"]
        self.assertEqual(native["earliest_sequence"], "2")
        self.assertIn("index slot "+str(arrays[0]+24), native["latest_locator"])
        self.assertIn("byte offset "+str(offsets[0]), native["latest_locator"])
        detail = dict(DETAIL, boot=boot, source_id=native["source_id"])
        self.assertEqual([r["sequence"] for r in exported(db, detail, "json")["records"]], ["1", "2"])
        self.assertEqual(boots.page(db, dict(args, source_id=native["source_id"]))["total"], 1)

    def test_unassigned_and_unresolved_entries_are_visible(self):
        db = self.build(entry(None, 0, None) + entry(41, 7, "0"*32) +
                        b"__REALTIME_TIMESTAMP=5\n" + entry(6, 8))
        all_groups = boots.page(db, GROUPS)
        self.assertEqual(all_groups["counts"], {"entries": 3, "dated": 1, "undated": 2, "missing_id": 2})
        unknown, = boots.page(db, dict(GROUPS, boot="missing"))["records"]
        self.assertIsNone(unknown["boot_id"])
        self.assertEqual(unknown["undated_example"]["number"], 1)
        rows = exported(db, dict(DETAIL, boot="missing", source_id=unknown["source_id"]), "csv")
        self.assertEqual([r["number"] for r in rows], ["1", "2"])
        group, = boots.page(db, dict(GROUPS, boot=BOOT))["records"]
        self.assertIsNone(group["earliest"])
        self.assertIsNone(group["latest"])
        self.assertEqual(group["undated_example"]["status"], "Repeated")

    def test_partial_coverage_is_visible_before_filters_and_in_exports(self):
        db = self.build(entry(5, 1) + entry(6, 2, "1"*32))
        with patch.object(boots, "MAX_ROWS", 1):
            data = boots.page(db, dict(GROUPS, boot="1"*32))
            self.assertEqual(data["total"], 0)
            self.assertIn("Partial journal", str(data["notices"]))
            self.assertIn("Partial journal", exported(db, GROUPS, "csv")[0]["notices"])
        with patch.object(boots, "MAX_BYTES", 1):
            self.assertIn("Partial journal", str(exported(db, GROUPS, "json")["notices"]))
        with closing(sqlite3.connect(self.path)) as con:
            con.execute("UPDATE events SET locator='wrong' WHERE id=1")
            con.commit()
        data = boots.page(db, GROUPS)
        self.assertEqual(data["total"], 1)
        self.assertIn("Skipped 1", str(data["notices"]))

    def test_strict_filters_and_legacy_case_without_source_index(self):
        db = self.build(entry(1, 0))
        for args in (DETAIL, dict(DETAIL, boot=BOOT), dict(DETAIL, source_id=1), dict(GROUPS, anchor=1),
                     dict(GROUPS, boot="0"*32), dict(GROUPS, boot="abc"), dict(GROUPS, source_id=True),
                     dict(GROUPS, offset="-1"), dict(GROUPS, computer="example"), {"scope": "all", "boot": BOOT}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                boots.page(db, args)
        with closing(sqlite3.connect(self.path)) as con:
            con.execute("DROP INDEX by_source")
            con.commit()
        self.assertIn("source index", str(boots.page(db, GROUPS)["notices"]))
