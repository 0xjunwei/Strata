"""Synthetic Launch Services databases and isolated SQLite companions."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, indicators, investigation, notebook, observables, quarantine,
                    report, sample_apfs, sample_unix, timeline, unix_artifacts)
from strata.manager import Manager, readonly
from tests.test_history_journal import segment


EVENT = "ab000001-3333-4000-8000-000000000001"
ROWID = "9007199254740993"


class QuarantineRecovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.main, self.wal = sample_unix.quarantine_wal(self.root)
        self.folder = self.root / "folder"
        self.source = sample_unix.put(self.folder, quarantine.NAME, self.main)
        self.log = sample_unix.put(self.folder, quarantine.SIDECARS[0], self.wal)
        self.output = self.root / "case.sqlite"

    def test_compare_signed_and_large_ids_and_exclude_unindexed_values(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected lookup")):
            source, = case.build(self.folder, self.output)["sources"]
        view = source["history"]
        self.assertEqual((view["state"], source["issues"]), ("wal", 0))
        self.assertEqual(view["comparison"], dict(state="complete", added=1, changed=1, unchanged=1, main_only=0))
        self.assertEqual(self.log.read_bytes(), self.wal)
        self.assertEqual(self.source.read_bytes(), self.main)
        self.assertEqual(set(self.folder.iterdir()), {self.source, self.log})
        self.assertNotIn(b"OMIT_", self.output.read_bytes())
        with closing(readonly(self.output)) as db:
            for key, rid in (("added", ROWID), ("unchanged", "8"), ("changed", "-4")):
                query = dict(history_source=source["id"], history_change=key)
                row, = timeline.page(db, query)["records"]
                self.assertEqual(timeline.histogram(db, query)["dated"], 1)
                self.assertEqual(row["locator"], "LSQuarantineEvent · rowid " + rid)
                self.assertEqual(row["sha256"], sha256(self.main).hexdigest())
            data = json.loads(row["details"])
            self.assertEqual(data["Changed History fields"], ["Origin URL host"])
            self.assertEqual(data["Recorded timestamp"], "-0.125")
            self.assertEqual(data["Database view"], "Committed WAL")
            for fmt in ("csv", "json"):
                output = b"".join(timeline.export(db, query, fmt))
                for term in ("changed.example", "Changed from main", "WAL commit frame", view["view_sha256"],
                             sha256(self.wal).hexdigest(), sha256(self.main).hexdigest()):
                    self.assertIn(term.encode(), output)
                self.assertNotIn(b"wal.example", output)
        hit, = indicators.scan([self.output], observables.parse("domain,wal.example"))["cases"][0]["results"]
        self.assertEqual(hit["count"], 1)
        self.assertEqual(hit["samples"][0]["history"]["History sidecar SHA-256"], sha256(self.wal).hexdigest())

    def test_apfs_folder_findings_trace_and_combined_exports(self):
        disk = self.root / "disk.raw"
        raw = sample_apfs.image(directory="Library/Preferences", name=quarantine.NAME, payload=self.main,
                                sidecar=(quarantine.SIDECARS[0], self.wal), hashed=True)
        disk.write_bytes(raw)
        peer = self.root / "disk.sqlite"
        case.build(disk, peer)
        case.build(self.folder, self.output)
        book = notebook.Notebook(self.root / "notes")
        paths = [self.output, peer]
        before = [p.read_bytes() for p in paths]
        trace = investigation.scan(paths, "macos-quarantine", EVENT.upper())
        self.assertEqual(len(trace["records"]), 2)
        reference = trace["records"][1]["details"]["History sidecar reference"]
        self.assertIn("APFS inode 27 · directory record · container byte", reference)
        for record in trace["records"]:
            self.assertEqual(record["time"], "2025-01-01T00:00:00.1250000Z")
            self.assertEqual(record["details"]["Quarantine rowid"], ROWID)
            self.assertEqual(record["details"]["History comparison"], "View only")
            self.assertEqual(record["details"]["Data URL host"], "wal.example")
            self.assertFalse(record["stages"])
            book.save(paths[record["case_index"]], record["id"], "Verify generation")
        self.assertEqual(len(investigation.scan(paths, "domain", "wal.example")["records"]), 2)
        args = {"kind": quarantine.KIND, "scope": "findings"}
        page = combined.page(paths, args, lambda _: book)
        self.assertEqual(len(page["records"]), 2)
        for clock in page["clocks"]:
            self.assertEqual(clock["hash_scope"], "Main database SHA-256")
            self.assertEqual(clock["fields"]["History sidecar SHA-256"], sha256(self.wal).hexdigest())
        for data in (report.render(book.report(peer)), investigation.export_csv(trace), json.dumps(trace).encode(),
                     *(b"".join(combined.export(paths, args, lambda _: book, fmt, page["fingerprint"]))
                       for fmt in ("csv", "json"))):
            for term in (EVENT, ROWID, "APFS inode 27", "WAL commit frame", "View only", sha256(self.wal).hexdigest()):
                self.assertIn(term.encode(), data)
            self.assertNotIn(b"OMIT_", data)
        preview = json.dumps(assistant.preview(peer, book, {"scope": "findings", "details": True}))
        for term in (EVENT, "wal.example", "OMIT_"):
            self.assertNotIn(term, preview)
        self.assertEqual([p.read_bytes() for p in paths], before)
        self.assertEqual(disk.read_bytes(), raw)

    def test_main_only_and_changed_since_inspection(self):
        with patch("strata.history_recovery._copy", side_effect=AssertionError("Unexpected copy")):
            source, = case.build(self.folder, self.output, history_mode="main")["sources"]
        self.assertIsNone(source["history"]["sidecars"][0]["sha256"])
        self.assertEqual(source["n"], 2)
        self.assertFalse(investigation.scan([self.output], "macos-quarantine")["records"])
        manager = Manager(self.root / "manager")
        self.addCleanup(manager.close)
        data = manager.inspect(str(self.folder), "folder")
        self.assertEqual((data["history_mains"], data["history_sidecars"]), (1, 1))
        self.log.write_bytes(self.wal[:-1])
        manager.action("create", dict(key=data["key"], title="Launch Services", directory=str(manager.library)))
        manager.worker.join(5)
        self.assertIn("changed", manager.state()["job"]["message"])

    def test_missing_conflicting_or_invalid_sidecars_keep_main(self):
        self.log.rename(self.log.with_name(quarantine.SIDECARS[0].lower()+"-other"))
        sample_unix.put(self.folder, "Elsewhere/"+quarantine.SIDECARS[0], self.wal)
        source, = case.build(self.folder, self.output)["sources"]
        self.assertFalse(source["history"]["sidecars"])
        for index, raw in enumerate((self.wal[:-1], self.wal[:-1]+bytes([self.wal[-1]^1]), self.wal)):
            self.log.write_bytes(raw)
            if raw == self.wal:
                sample_unix.put(self.folder, quarantine.SIDECARS[1], b"conflict")
            source, = case.build(self.folder, self.root / f"skip{index}.sqlite", history_mode="both")["sources"]
            self.assertEqual((source["history"]["state"], source["n"]), ("skipped", 2))
            self.assertTrue(source["issues"])
            self.assertIsNone(source["history"]["comparison"])

    def test_wrong_case_sidecar_is_not_paired(self):
        image = self.root / "volume.raw"
        image.write_bytes(sample_apfs.image(directory="Library", name=quarantine.NAME, payload=self.main,
                                            sidecar=(quarantine.SIDECARS[0].lower(), self.wal)))
        source, = [s for s in case.build(image, self.output)["sources"] if s["kind"] == quarantine.KIND]
        self.assertIn("Ambiguous", source["history"]["reason"])
        self.assertEqual(source["n"], 2)
        self.assertIsNone(source["history"]["sidecars"][0]["sha256"])

    def test_legacy_main_only_case_still_compares_without_writes(self):
        from tests.test_quarantine_attr import pair, EVENT as legacy_event
        legacy = self.root / "legacy"
        legacy.mkdir()
        _, path = pair(legacy)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("DELETE FROM history_recovery")
            db.execute("UPDATE events SET details=json_remove(details, '$.\"History view\"')")
        before = path.read_bytes()
        row, = investigation.scan([path], "macos-quarantine", legacy_event)["records"]
        self.assertIn("WAL excluded", row["details"]["Database view"])
        self.assertEqual(path.read_bytes(), before)

    def test_incomplete_prefix_and_limit(self):
        self.log.write_bytes(self.wal+b"partial")
        source, = case.build(self.folder, self.output)["sources"]
        self.assertEqual(source["history"]["state"], "wal")
        self.assertIn("Caution", source["history"]["facts"])
        self.assertEqual(source["history"]["facts"]["Excluded bytes"], 7)
        with patch.object(unix_artifacts, "_MAX", 2):
            source, = case.build(self.folder, self.root / "short.sqlite")["sources"]
        self.assertEqual(source["history"]["comparison"]["state"], "unavailable")

    def test_incompatible_schema_retains_main(self):
        work = self.root / "schema.sqlite"
        work.write_bytes(self.main)
        with closing(sqlite3.connect(work)) as db:
            db.executescript("""
                BEGIN;
                DROP TABLE LSQuarantineEvent;
                CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp INTEGER PRIMARY KEY) WITHOUT ROWID;
                COMMIT;
            """)
            self.log.write_bytes(work.with_suffix(".sqlite-wal").read_bytes())
        source, = case.build(self.folder, self.output)["sources"]
        self.assertEqual((source["history"]["state"], source["n"]), ("skipped", 2))
        self.assertIn("validation", source["history"]["reason"])

    def test_uuid_join_requires_matching_citations(self):
        case.build(self.folder, self.output)
        row, = investigation.scan([self.output], "macos-quarantine")["records"]
        with closing(sqlite3.connect(self.output)) as db:
            original = json.loads(db.execute("SELECT details FROM events WHERE id=?", (row["id"],)).fetchone()[0])
            for key, value in (("History view SHA-256", "0"*64), ("History sidecar SHA-256", "0"*64),
                               ("WAL commit frame", True), ("History sidecar", "History.db-wal"),
                               ("Database view", "Main database only · WAL excluded"), ("History sidecar reference", "bad")):
                with db:
                    db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps({**original, key: value}), row["id"]))
                self.assertFalse(investigation.scan([self.output], "macos-quarantine")["records"], key)

    def test_rollback_requires_opt_in_and_retains_main_only_locator(self):
        work = self.root / "prior.sqlite"
        with closing(sqlite3.connect(work)) as db:
            db.executescript("""
                PRAGMA page_size=512;
                CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp, LSQuarantineEventIdentifier);
            """)
            db.execute("INSERT INTO LSQuarantineEvent VALUES (1, ?)", (EVENT,))
            db.commit()
            before = work.read_bytes()
            db.executescript("INSERT INTO LSQuarantineEvent VALUES(2,NULL);")
        pages = len(before)//512
        journal = segment([(i+1, before[512*i:512*i+512]) for i in range(pages)], pages)
        self.source.write_bytes(work.read_bytes())
        self.log.write_bytes(b"")
        sample_unix.put(self.folder, quarantine.SIDECARS[1], journal)
        source, = case.build(self.folder, self.output)["sources"]
        self.assertEqual((source["history"]["state"], source["n"]), ("skipped", 2))
        target = self.root / "rollback.sqlite"
        source, = case.build(self.folder, target, history_mode="both")["sources"]
        self.assertEqual(source["history"]["comparison"]["main_only_locators"], ["LSQuarantineEvent · rowid 2"])
        row, = investigation.scan([target], "macos-quarantine")["records"]
        self.assertEqual(row["details"]["History view"], "Rollback candidate")
        self.assertNotIn("WAL commit frame", row["details"])
