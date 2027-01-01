"""Offline comparisons of saved interpretations for byte-identical synthetic transcripts."""
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, notebook, timeline, transcript_comparison, transcripts
from tests.test_transcript_zones import CANDIDATES, FILENAME, ZONE, transitions


class ClockComparison(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "input"
        self.folder.mkdir()
        (self.folder / FILENAME).write_bytes(transitions())
        self.notes = notebook.Notebook(self.root / "notes")
        self.paths = []
        self.build(transcript_zone=ZONE)
        self.build(transcript_offset="-05:00")

    def build(self, **options):
        path = self.root / f"case-{len(self.paths)}.sqlite"
        case.build(self.folder, path, **options)
        self.paths.append(path)

    def page(self, **filters):
        return combined.page(self.paths, dict(source_match="clocks", **filters), lambda _: self.notes)

    def export(self, fmt, page, **filters):
        return b"".join(combined.export(self.paths, dict(source_match="clocks", **filters),
                                        lambda _: self.notes, fmt, page["fingerprint"]))

    def test_dst_citations_order_same_instant_and_both_candidates(self):
        before = [p.read_bytes() for p in self.paths]
        with patch.object(transcripts, "_rules", side_effect=AssertionError), \
                patch.object(transcripts, "_clock", side_effect=AssertionError):
            page = self.page(pid="77", principal="Avery", activity="transcript")
        info = page["source_match"]["clocks"]
        self.assertEqual((info["shared_markers"], info["differing_markers"], info["skipped_rows"]), (6, 6, 0))
        rows = page["records"]
        self.assertEqual(len(rows), 12)
        self.assertTrue(all(r["time"] for r in rows[:10]))
        self.assertEqual([r["time"] for r in rows[10:]], [None, None])
        self.assertEqual([json.loads(r["details"])["Local time status"] for r in rows[10:]], ["Skipped", "Ambiguous"])
        self.assertEqual(json.loads(rows[-1]["details"])["UTC candidates"], CANDIDATES)
        for row in rows:
            peer, = row["clock_peers"]
            self.assertEqual(peer["case_index"], 1-row["case_index"])
            other, = [r for r in rows if r["id"] == peer["id"] and r["case_index"] == peer["case_index"]]
            self.assertEqual((row["sha256"], row["locator"]), (other["sha256"], other["locator"]))
            self.assertEqual(peer["utc"], other["time"])
            pair = [row["time"], other["time"]]
            reason = ("Dated and undated" if None in pair else
                      "UTC differs" if pair[0] != pair[1] else "Same UTC, different basis")
            self.assertEqual(peer["difference"], reason)
            self.assertNotIn("Machine", peer)
        self.assertEqual([p.read_bytes() for p in self.paths], before)
        self.assertNotIn("DO-NOT-RETAIN", json.dumps(page))
        self.assertEqual((self.folder / FILENAME).read_bytes(), transitions())

    def test_counts_include_only_differing_markers_after_filters(self):
        from strata import combined_counts

        for filters, total in (({}, 12), ({"time_scope": "dated"}, 8), ({"time_scope": "undated"}, 0)):
            page = self.page(**filters)
            args = dict(filters, source_match="clocks", reviewed=page["fingerprint"])
            counts = combined_counts.review(self.paths, args, lambda _: self.notes)
            self.assertEqual(counts["total"], total)
            self.assertEqual([c["total"] for c in counts["cases"]], [total//2]*2)
            self.assertNotIn("Avery", str(counts))
            if not filters:
                self.assertEqual(counts["cases"][0]["first_undated"]["position"], 11)
                self.assertIsNone(counts["cases"][1]["first_undated"])

    def test_all_pages_and_exports_match_filtered_records(self):
        with patch.object(timeline, "PAGE_SIZE", 3):
            first = self.page()
            last = self.page(offset=9, reviewed=first["fingerprint"])
            self.assertTrue(first["more"])
            self.assertFalse(last["more"])
            self.assertEqual(len(last["records"]), 3)
            exported = json.loads(self.export("json", last, offset=9))
            table = list(csv.DictReader(io.StringIO(self.export("csv", last).decode("utf-8-sig"))))
            self.assertEqual(len(table), 12)
            self.assertEqual(exported["source_match"], last["source_match"])
            for record, row in zip(exported["records"], table, strict=True):
                self.assertEqual(record["clock_peers"], json.loads(row["clock_peers"]))
                self.assertEqual(record["details"], json.loads(row["details"]))
                self.assertEqual(record["sha256"], row["sha256"])
            self.assertEqual(exported["records"][-1]["clock_peers"], last["records"][-1]["clock_peers"])
        self.assertEqual(len(self.page(time_scope="dated")["records"]), 8)
        for filters in (dict(time_scope="undated"), dict(detail="America/New_York"),
                        dict(start="2025-03-09T07:30:00", end="2025-03-09T08:30:00")):
            self.assertFalse(self.page(**filters)["records"])
        self.build()
        page = self.page(time_scope="undated")
        self.assertEqual(len(page["records"]), 4)
        self.assertEqual(page["records"][0]["clock_peers"][0]["difference"], "Undated interpretations differ")

    def test_findings_and_masked_review_do_not_cross_scopes(self):
        args = dict(scope="findings")
        self.notes.save(self.paths[0], 5, "Check both interpretations")
        old = self.page(**args)
        self.assertFalse(old["records"])
        self.notes.save(self.paths[1], 5, "Compare source clock")
        with self.assertRaisesRegex(ValueError, "selection changed"):
            self.export("json", old, **args)
        result = self.page(**args)
        self.assertEqual(len(result["records"]), 2)
        self.assertIn(b"Check both interpretations", self.export("csv", result, **args))
        self.assertNotIn(b"Check both interpretations", self.export("json", self.page()))
        preview = assistant.combined_preview(self.paths, lambda _: self.notes,
            {"peers": ["B"], "filters": dict(args, reviewed=result["fingerprint"], offset=0, source_match="clocks"),
             "rows": [[r["case_index"], r["id"]] for r in result["records"]]})
        self.assertEqual(len(preview["records"]), 2)
        for token in ("Check both", "clock_peers", "America/", "UTC candidates", "DO-NOT-RETAIN", FILENAME):
            self.assertNotIn(token, json.dumps(preview))

    def test_same_inputs_identical_rules_or_different_bytes(self):
        self.paths[1] = self.root / "another.sqlite"
        case.build(self.folder, self.paths[1], transcript_zone=ZONE)
        same = self.page()
        self.assertFalse(same["records"])
        self.assertEqual(same["source_match"]["clocks"]["shared_markers"], 6)
        (self.folder / FILENAME).write_bytes(transitions()+b"\r\x00\n\x00")
        self.paths[1] = self.root / "different.sqlite"
        case.build(self.folder, self.paths[1], transcript_offset="-05:00")
        self.assertEqual(self.page()["source_match"]["clocks"]["shared_markers"], 0)
        self.assertFalse(self.page()["records"])

    def test_invalid_clocks_locators_and_hashes_are_never_grouped(self):
        def edit(sql):
            with closing(sqlite3.connect(self.paths[1])) as db, db:
                db.executescript(sql)

        edit("""UPDATE events SET locator='other' WHERE id=1;
                UPDATE events SET time=NULL WHERE id=2;
                UPDATE events SET time='2025-01-01T00:00:00.0000000Z' WHERE id=3;
                UPDATE events SET details='{"Line":1,"Line":2}' WHERE id=4;
                UPDATE events SET details=replace(details,'20251102013000','20250230010000') WHERE id=5;
                UPDATE events SET details=zeroblob(8193) WHERE id=6;""")
        invalid = self.page()
        self.assertEqual(invalid["source_match"]["clocks"]["skipped_rows"], 6)
        self.assertFalse(invalid["records"])
        edit("UPDATE sources SET sha256='missing';")
        self.assertEqual(self.page()["source_match"]["unavailable"], 6)

    def test_duplicates_multiple_cases_limits_and_unchanged_default(self):
        (self.folder / "PowerShell_transcript.copy.txt").write_bytes(transitions())
        self.build(transcript_offset="-05:00")
        page = self.page()
        self.assertEqual(len(page["records"]), 24)
        self.assertEqual(page["source_match"]["clocks"]["shared_markers"], 6)
        peer, copy = page["records"][0]["clock_peers"]
        self.assertEqual((peer["case_index"], copy["case_index"], copy["count"]), (1, 2, 2))
        with patch.object(transcript_comparison, "LIMIT", 23), self.assertRaisesRegex(ValueError, "23"):
            self.page()
        with self.assertRaises(ValueError):
            self.page(kind=case.EVENTS)
        ordinary = combined.page(self.paths, {"source_match": "shared"}, None)
        self.assertNotIn("clock_peers", ordinary["records"][0])
        self.assertNotIn("clocks", ordinary["source_match"])
        with self.assertRaisesRegex(ValueError, "selection changed"):
            self.export("json", ordinary)

    def test_conflicting_copies_and_inconsistent_candidate_arithmetic(self):
        (self.folder / "PowerShell_transcript.copy.txt").write_bytes(transitions())
        self.build(transcript_offset="-05:00")
        with closing(sqlite3.connect(self.paths[2])) as db, db:
            db.execute("UPDATE events SET time=NULL WHERE id=1")
            data = json.loads(db.execute("SELECT details FROM events WHERE id=1").fetchone()[0])
            data.pop("UTC offset")
            data["Time basis"] = "Transcript wall time, UTC offset unknown"
            data["Local time status"] = "Undated"
            db.execute("UPDATE events SET details=? WHERE id=1", (json.dumps(data),))
        result = self.page()
        self.assertEqual(result["source_match"]["clocks"]["skipped_rows"], 4)
        self.assertEqual(len(result["records"]), 20)
        with closing(sqlite3.connect(self.paths[0])) as db, db:
            db.execute("UPDATE events SET details=replace(details,'05:30:00','05:31:00') WHERE id=5")
        self.assertEqual(self.page()["source_match"]["clocks"]["skipped_rows"], 5)
