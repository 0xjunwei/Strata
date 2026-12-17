"""End-to-end safeguards for Source → History view → case row → export."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from strata import assistant, case, history_recovery, history_wal, navigation, sample, timeline
from tests.test_history_disk import committed_history
from tests.test_visit_import import browsing_history


class HistoryViewTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.ev = self.root / "acquisition"
        self.ev.mkdir()
        self.main = self.ev / "History"
        self.wal = self.ev / "History-wal"
        self.journal = self.ev / "History-journal"
        self.output = self.root / "index.sqlite"

    def pair(self):
        original, log, checkpoint = committed_history(self.root / "History")
        self.main.write_bytes(original)
        self.wal.write_bytes(log)
        return checkpoint

    def run_case(self, mode="wal"):
        def files():
            return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.ev.rglob("*") if p.is_file()}
        orig = files()
        info = case.build(self.ev, self.output, history_mode=mode)
        self.assertEqual(files(), orig)
        db = self.enterContext(closing(sqlite3.connect(self.output)))
        self.assertEqual(db.execute("PRAGMA quick_check").fetchone(), ("ok",))
        self.assertEqual(case.summary(db), info)
        return db, {s["kind"]: s for s in info["sources"]}

    def test_delta_counts_and_coverage_do_not_duplicate_observations(self):
        checkpoint = self.pair()
        db, sources = self.run_case()
        report = sources[case.VISITS]["history"]
        self.assertEqual(report["state"], "wal")
        self.assertEqual(report["view_sha256"], sha256(checkpoint).hexdigest())
        self.assertEqual(report["comparison"], dict(state="complete", added=1, changed=0,
                                                    main_only=1, main_only_locators=["visits.id=43"], unchanged=2))
        self.assertEqual(timeline.page(db, {})["total"], 5)
        self.assertEqual(sources[case.BROWSER]["history"]["comparison"]["added"], 1)
        self.assertEqual(report["facts"]["Excluded bytes"], 0)

    def test_matching_strings_are_not_comparison_labels(self):
        work = self.root / "History"
        browsing_history(work)
        with closing(sqlite3.connect(work)) as db:
            db.execute("UPDATE urls SET title='View only' WHERE id=7")
            db.commit()
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("UPDATE urls SET title='Same as main' WHERE id=8")
            db.commit()
            self.main.write_bytes(work.read_bytes())
            self.wal.write_bytes(work.with_name("History-wal").read_bytes())
        db, sources = self.run_case()
        scope = dict(history_source=str(sources[case.VISITS]["id"]))
        self.assertEqual(timeline.page(db, dict(scope, history_change="added"))["total"], 0)
        filters = dict(scope, history_change="changed")
        row, = timeline.page(db, filters)["records"]
        self.assertEqual(row["locator"], "visits.id=42")
        details = json.loads(row["details"])
        self.assertEqual(details["Changed History fields"], ["Title"])
        self.assertEqual(details["History comparison"], "Changed from main")
        self.assertEqual(details["History sidecar SHA-256"], sha256(self.wal.read_bytes()).hexdigest())
        for fmt in ("csv", "json"):
            exported = b"".join(timeline.export(db, filters, fmt))
            self.assertIn(b"visits.id=42", exported)
            self.assertNotIn(b"visits.id=41", exported)
            self.assertIn(details["History view SHA-256"].encode(), exported)
        preview = assistant.preview(self.output, None, {"scope": "timeline", "filters": filters})
        self.assertEqual(preview["matched"], 1)
        self.assertNotIn("example.invalid", json.dumps(preview))
        self.assertNotIn(details["History sidecar SHA-256"], json.dumps(preview))
        for invalid in ({"history_change": "changed"}, dict(scope, history_change=""),
                        dict(scope, history_change={}), dict(scope, history_change="maybe")):
            with self.assertRaises(ValueError):
                timeline.page(db, invalid)

    def test_bad_tail_does_not_hide_verified_commit_or_silence_warning(self):
        self.pair()
        self.wal.write_bytes(self.wal.read_bytes() + b"torn")
        db, sources = self.run_case()
        for s in sources.values():
            self.assertEqual(s["history"]["state"], "wal")
            self.assertEqual(s["history"]["facts"]["Excluded bytes"], 4)
            self.assertIn("incomplete", s["warnings"])
        self.assertEqual(timeline.page(db, {})["total"], 5)

    def test_conflicting_sidecars_cannot_change_the_main(self):
        self.pair()
        self.journal.write_bytes(b"other")
        db, sources = self.run_case("both")
        for s in sources.values():
            self.assertEqual(s["history"]["state"], "skipped")
            self.assertIn("Conflicting", s["warnings"])
            self.assertEqual(s["sha256"], s["history"]["view_sha256"])
        self.assertEqual(timeline.page(db, {})["total"], 4)

    def test_zero_length_rollback_file_does_not_block_wal(self):
        self.pair()
        self.journal.touch()
        _, sources = self.run_case()
        report = sources[case.VISITS]["history"]
        self.assertEqual(report["state"], "wal")
        self.assertIn(sha256(b"").hexdigest(), [file["sha256"] for file in report["sidecars"]])

    def test_main_only_never_opens_a_sidecar(self):
        self.pair()
        with patch.object(history_recovery, "_copy", side_effect=AssertionError("sidecar read")) as read:
            db, sources = self.run_case("main")
        read.assert_not_called()
        self.assertEqual(timeline.page(db, {})["total"], 4)
        self.assertIsNone(sources[case.VISITS]["history"]["sidecars"][0]["sha256"])

    def test_no_false_view_only_claims_after_late_main_warning(self):
        work = self.root / "History"
        browsing_history(work)
        with closing(sqlite3.connect(work)) as db:
            db.execute("UPDATE visits SET visit_time=0 WHERE id=43")
            db.commit()
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("UPDATE visits SET visit_time=100 WHERE id=43")
            db.commit()
            self.main.write_bytes(work.read_bytes())
            self.wal.write_bytes(work.with_name("History-wal").read_bytes())
        db, sources = self.run_case()
        self.assertEqual(sources[case.VISITS]["history"]["comparison"]["state"], "unavailable")
        self.assertEqual(sources[case.BROWSER]["history"]["comparison"]["unchanged"], 1)
        for row in timeline.page(db, {"kind": case.VISITS})["records"]:
            self.assertNotIn("History comparison", json.loads(row["details"]))

    def test_structurally_invalid_view_falls_back(self):
        self.pair()
        def corrupt(main, side, output, check):
            output.write_bytes(b"invalid")
            return {"Commit frame": 1}
        with patch.object(history_wal, "recover", corrupt):
            db, sources = self.run_case()
        self.assertEqual(sources[case.BROWSER]["history"]["state"], "skipped")
        self.assertEqual(timeline.page(db, {})["total"], 4)

    def test_rollback_candidate_is_opt_in(self):
        work = self.root / "temp.db"
        before = browsing_history(work)
        with closing(sqlite3.connect(work)) as db:
            db.execute("PRAGMA synchronous=OFF")
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE downloads SET state=0")
            db.execute("DELETE FROM visits WHERE id=43")
            db.execute("PRAGMA user_version=17")
            self.journal.write_bytes(work.with_name("temp.db-journal").read_bytes())
            db.commit()
            self.main.write_bytes(work.read_bytes())
        original, rows = self.run_case()
        self.assertEqual(rows[case.VISITS]["history"]["state"], "skipped")
        self.assertEqual(timeline.page(original, {})["total"], 3)
        self.output = self.root / "candidate.sqlite"
        candidate, rows = self.run_case("both")
        view = rows[case.VISITS]["history"]
        self.assertEqual(view["state"], "rollback", view)
        self.assertEqual(view["view_sha256"], sha256(before).hexdigest())
        self.assertEqual(view["comparison"]["added"], 1)
        self.assertEqual(rows[case.BROWSER]["history"]["comparison"]["changed"], 1)
        self.assertEqual(timeline.page(candidate, {})["total"], 4)
        self.assertIn("Rollback candidate", json.dumps(timeline.page(candidate, {})))

    def test_zeroed_journal_and_main_physical_surplus_reported_independently(self):
        original = browsing_history(self.main)
        self.main.write_bytes(original + bytes(1024))
        self.journal.write_bytes(bytes(512))
        db, sources = self.run_case("both")
        for source in sources.values():
            report = source["history"]
            self.assertEqual(report["state"], "skipped")
            self.assertEqual(report["facts"]["Bytes beyond declared size"], 1024)
            self.assertEqual(report["facts"]["Main physical pages"], len(original) // 512 + 2)
            self.assertIn("Zeroed", report["reason"])
            self.assertIn("1,024 bytes", report["reason"])
        self.assertEqual(timeline.page(db, {})["total"], 4)

    def test_cancel_during_recovery_prevents_publication(self):
        self.pair()
        cancel = Event()
        def interrupt(main, side, output, check):
            cancel.set()
            check()
        with patch.object(history_wal, "recover", interrupt), self.assertRaises(case.ImportCancelled):
            case.build(self.ev, self.output, cancel=cancel)
        self.assertFalse(self.output.exists())

    def test_changed_sidecar_during_copy_invalidates_both_readers(self):
        self.pair()
        read = history_recovery._copy
        def change(*args):
            read(*args)
            self.wal.write_bytes(b"substituted")
        with patch.object(history_recovery, "_copy", change):
            result = case.build(self.ev, self.output)
        source, = result["sources"]
        self.assertIn("changed", source["warnings"])
        self.assertEqual(source["n"], 0)
        self.assertIsNone(source["sha256"])

    def test_equal_main_hash_cannot_pair_distinct_views(self):
        self.pair()
        db, sources = self.run_case()
        visit = sources[case.VISITS]
        report = dict(visit["history"], view_sha256="0" * 64)
        db.execute("UPDATE history_recovery SET report=? WHERE source_id=?", (json.dumps(report), visit["id"]))
        row = timeline.page(db, {"activity": "download"})["records"][0]
        with self.assertRaises(ValueError):
            navigation.page(db, {"record": row["id"]})
        with self.assertRaises(ValueError):
            timeline.page(db, {"history_source": str(visit["id"])})

    def test_demo_profile_comparison(self):
        sample._browser(self.ev)
        db, sources = self.run_case()
        filters = {"history_source": sources[case.BROWSER]["id"]}
        for option, locators in [("added", ["visits.id=211"]), ("changed", ["downloads.id=1"]),
                                 ("unchanged", ["visits.id=201", "visits.id=205"])]:
            params = dict(filters, history_change=option)
            report = json.loads(b"".join(timeline.export(db, params, "json")))
            self.assertEqual(report["filters"], params)
            self.assertEqual([row["locator"] for row in report["records"]], locators)
            self.assertEqual(timeline.page(db, params)["total"], len(locators))
        self.assertEqual(len(navigation.profile_sources(db, filters["history_source"])), 2)
