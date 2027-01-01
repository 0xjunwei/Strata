"""Synthetic Safari main, WAL and rollback files. No browser or live profile required."""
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

from strata import (assistant, case, combined, indicators, investigation, notebook, observables,
                    report, sample_apfs, sample_unix, timeline, unix_artifacts as ua)
from strata.manager import Manager, readonly
from tests.test_history_journal import segment


class SafariRecovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.main, self.wal = sample_unix.safari_wal(self.root)
        self.folder = self.root / "folder"
        self.db = sample_unix.put(self.folder, "Library/Safari/History.db", self.main)
        self.log = self.db.with_name("History.db-wal")
        self.log.write_bytes(self.wal)
        self.dest = self.root / "case.sqlite"
        self.notes = notebook.Notebook(self.root / "library")

    def test_committed_pair_and_profile_filters(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected lookup")):
            source, = case.build(self.folder, self.dest)["sources"]
        view = source["history"]
        self.assertEqual((view["state"], source["issues"]), ("wal", 0))
        self.assertEqual(view["comparison"], dict(state="complete", added=1, changed=1, unchanged=1, main_only=0))
        self.assertEqual(source["sha256"], sha256(self.main).hexdigest())
        self.assertEqual(view["sidecars"][0]["sha256"], sha256(self.wal).hexdigest())
        self.assertNotEqual(view["view_sha256"], source["sha256"])
        self.assertEqual(self.db.read_bytes(), self.main)
        self.assertEqual(self.log.read_bytes(), self.wal)
        self.assertEqual(len(list(self.db.parent.iterdir())), 2)
        self.assertNotIn(b"OMIT_TOKEN", self.dest.read_bytes())
        markers = [source["sha256"], sha256(self.wal).hexdigest(), view["view_sha256"], "History.db-wal",
                   "Changed from main", "history_items.id=6", "history_items.id=9", "757382400.125"]
        with closing(readonly(self.dest)) as db:
            for change, expected in (("added", 13), ("unchanged", 12), ("changed", 11)):
                query = dict(history_source=source["id"], history_change=change, activity="visit")
                row, = timeline.page(db, query)["records"]
                self.assertEqual(timeline.histogram(db, query)["dated"], 1)
                self.assertTrue(row["locator"].startswith(f"history_visits.id={expected} "))
            data = json.loads(row["details"])
            self.assertEqual(data["Main History locator"], "history_visits.id=11 · history_items.id=6")
            self.assertEqual(data["Changed History fields"], ["History item ID", "Web host"])
            self.assertEqual(data["WAL commit frame"], view["facts"]["Commit frame"])
            for fmt in ("csv", "json"):
                output = b"".join(timeline.export(db, query, fmt))
                for marker in markers:
                    self.assertIn(marker.encode(), output)
                self.assertNotIn(b"history_visits.id=13", output)
        self.notes.save(self.dest, row["id"], "Verify pairing")
        html = report.render(self.notes.report(self.dest))
        for marker in markers + ["Main database SHA-256", "Verify pairing"]:
            self.assertIn(marker.encode(), html)
        self.assertNotIn("wal.example", json.dumps(assistant.preview(self.dest, self.notes, {"scope": "findings"})))
        self.assertNotIn(b"OMIT_TOKEN", html)

    def test_apfs_file_references_and_combined_findings(self):
        disk = sample_apfs.image(directory="Library/Safari", name="History.db", payload=self.main,
                                 sidecar=("History.db-wal", self.wal), hashed=True)
        image = self.root / "volume.raw"
        image.write_bytes(disk)
        peer = self.root / "peer.sqlite"
        case.build(self.folder, self.dest)
        info = case.build(image, peer)
        source, = [s for s in info["sources"] if s["kind"] == ua.SAFARI]
        self.assertEqual(source["history"]["comparison"]["unchanged"], 1)
        paths = [self.dest, peer]
        scan = investigation.scan(paths, "domain", "wal.example")
        self.assertEqual(len(scan["records"]), 4)
        inode = next(r["details"] for r in scan["records"] if "Inode" in r["details"])
        self.assertEqual(inode["Inode"], "17")
        reference = inode["History sidecar reference"]
        self.assertRegex(reference, r"^APFS inode 27 · directory record · container byte [0-9]+$")
        self.assertIn(reference.encode(), investigation.export_csv(scan))
        hits = indicators.scan([peer], observables.parse("domain,wal.example"))
        self.assertIn(sha256(self.wal).hexdigest(), json.dumps(hits))
        for row in scan["records"]:
            if row["details"]["Visit ID"] == "11":
                self.notes.save(paths[row["case_index"]], row["id"], "Recheck synchronization")
        query = {"activity": "visit", "scope": "findings"}
        findings = combined.page(paths, query, lambda _: self.notes)
        self.assertEqual(len(findings["records"]), 2)
        for clock in findings["clocks"]:
            self.assertEqual(clock["hash_scope"], "Main database SHA-256")
            self.assertEqual(clock["fields"]["History sidecar SHA-256"], sha256(self.wal).hexdigest())
        for fmt in ("csv", "json"):
            output = b"".join(combined.export(paths, query, lambda _: self.notes, fmt, findings["fingerprint"]))
            if fmt == "json":
                details = [row["details"] for row in json.loads(output)["records"]]
            else:
                details = [json.loads(row["details"]) for row in csv.DictReader(io.StringIO(output.decode("utf-8-sig")))]
            self.assertIn(reference, [data.get("History sidecar reference") for data in details])
            for marker in ("Recheck synchronization", "history_items.id=6", "history_items.id=9"):
                self.assertIn(marker.encode(), output)
            self.assertNotIn(b"OMIT_TOKEN", output)
        with patch("strata.history_recovery._copy", side_effect=AssertionError("Sidecar read")):
            info = case.build(image, self.root / "main.sqlite", history_mode="main")
        source, = [s for s in info["sources"] if s["kind"] == ua.SAFARI]
        self.assertEqual(source["n"], 2)
        self.assertIsNone(source["history"]["sidecars"][0]["sha256"])
        self.assertEqual(image.read_bytes(), disk)

    def test_unrelated_files_and_fresh_inspection(self):
        manager = Manager(self.root / "manager")
        self.addCleanup(manager.close)
        self.log.rename(self.log.with_name("History-wal"))
        sample_unix.put(self.folder, "Elsewhere/History.db-wal", self.wal)
        source, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual(source["history"]["sidecars"], [])
        self.log.write_bytes(self.wal)
        data = manager.inspect(str(self.folder), "folder")
        self.assertEqual((data["history_mains"], data["history_sidecars"]), (1, 1))
        self.log.write_bytes(self.wal[:-1])
        manager.action("create", dict(key=data["key"], title="Safari", directory=str(manager.library)))
        manager.worker.join(5)
        self.assertIn("changed", manager.state()["job"]["message"])

    def test_conflict_or_broken_commit_retains_main(self):
        self.log.write_bytes(self.wal[:-1])
        source, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual((source["history"]["state"], source["n"]), ("skipped", 2))
        self.log.write_bytes(self.wal)
        self.db.with_name("History.db-journal").write_bytes(b"other log")
        source, = case.build(self.folder, self.root / "conflict.sqlite", history_mode="both")["sources"]
        self.assertIn("Conflicting", source["history"]["reason"])
        self.assertIsNone(source["history"]["comparison"])

    def test_incomplete_read_has_no_comparison_labels(self):
        with patch.object(ua, "_MAX", 2):
            source, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual(source["history"]["state"], "wal")
        self.assertEqual(source["history"]["comparison"]["state"], "unavailable")
        with closing(readonly(self.dest)) as db:
            rows = timeline.page(db, {"history_source": source["id"]})["records"]
            self.assertEqual(len(rows), 2)
            self.assertTrue(all("History comparison" not in json.loads(row["details"]) for row in rows))

    def test_wrong_schema_in_committed_view_keeps_main(self):
        work = self.root / "incompatible.db"
        sample_unix.safari(work)
        with closing(sqlite3.connect(work)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.executescript("DROP TABLE history_visits; CREATE TABLE visits(id INTEGER PRIMARY KEY);")
            self.db.write_bytes(work.read_bytes())
            self.log.write_bytes(work.with_suffix(".db-wal").read_bytes())
        source, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual((source["history"]["state"], source["n"]), ("skipped", 2))
        self.assertIn("validation", source["history"]["reason"])

    def test_optional_rollback_and_main_only_locators(self):
        # Record the prior generation of every page, then commit a new visit to the main file.
        self.log.unlink()
        work = self.root / "previous.db"
        sample_unix.safari(work)
        before = work.read_bytes()
        with closing(sqlite3.connect(work)) as writer:
            writer.executescript("INSERT INTO history_visits VALUES(14,6,0,NULL,1,0);")
        self.db.write_bytes(work.read_bytes())
        pages = len(before) // 512
        journal = segment([(i+1, before[512*i:512*i+512]) for i in range(pages)], pages)
        self.db.with_name("History.db-journal").write_bytes(journal)
        source, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual((source["history"]["state"], source["n"]), ("skipped", 3))
        source, = case.build(self.folder, self.root / "rollback.sqlite", history_mode="both")["sources"]
        self.assertEqual((source["history"]["state"], source["n"]), ("rollback", 2))
        self.assertEqual(source["history"]["comparison"]["main_only_locators"],
                         ["history_visits.id=14 · history_items.id=6"])
