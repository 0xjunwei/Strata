"""Lastlog2 database recovery, using disposable synthetic SQLite generations."""
import csv
import io
import json
import sqlite3
import unittest
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import (assistant, case, combined, indicators, investigation, notebook, observables,
                    report, sample_ext4, sample_unix, timeline, unix_artifacts as ua)
from strata.manager import Manager, readonly
from tests.test_history_journal import segment


class Lastlog2Recovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "inputs"
        self.main, self.wal = sample_unix.lastlog2_wal(self.root)
        self.path = sample_unix.put(self.folder, "var/lib/lastlog/lastlog2.db", self.main)
        self.sidecar = self.path.with_name("lastlog2.db-wal")
        self.sidecar.write_bytes(self.wal)
        self.dest = self.root / "case.sqlite"
        self.book = notebook.Notebook(self.root / "notes")

    def pair(self, before, after):
        work = self.root / "another.sqlite"
        sample_unix.lastlog2(work)
        with closing(sqlite3.connect(work)) as writer:
            writer.executescript(before)
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.executescript("BEGIN;" + after + "COMMIT;")
            self.path.write_bytes(work.read_bytes())
            self.sidecar.write_bytes(work.with_suffix(".sqlite-wal").read_bytes())

    def test_account_key_differs_from_rowid_and_never_casefolds(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected name lookup")):
            source, = case.build(self.folder, self.dest)["sources"]
        view = source["history"]
        self.assertEqual((source["issues"], view["state"]), (0, "wal"))
        self.assertEqual(view["comparison"], dict(state="complete", changed=1, added=1, unchanged=0, main_only=0))
        self.assertEqual(self.main, self.path.read_bytes())
        self.assertEqual(self.wal, self.sidecar.read_bytes())
        self.assertEqual(len(list(self.path.parent.iterdir())), 2)
        self.assertNotIn(b"OMIT_TOKEN", self.dest.read_bytes())
        self.assertEqual(source["sha256"], sha256(self.main).hexdigest())
        self.assertEqual(view["sidecars"][0]["sha256"], sha256(self.wal).hexdigest())
        self.assertNotEqual(source["sha256"], view["view_sha256"])
        query = dict(history_source=source["id"], history_change="changed", principal="Vale", ip="192.0.2.62")
        with closing(readonly(self.dest)) as db:
            row, = timeline.page(db, query)["records"]
            self.assertEqual(timeline.histogram(db, query)["dated"], 1)
            self.assertEqual(row["time"], "2038-01-19T03:14:10.0000000Z")
            data = json.loads(row["details"])
            self.assertEqual(data["WAL commit frame"], view["facts"]["Commit frame"])
            self.assertEqual(data["Changed History fields"], ["Unix seconds", "Terminal", "Remote host"])
            self.assertEqual(data["Main History locator"], "Lastlog2 · rowid 23")
            self.assertEqual(row["locator"], "Lastlog2 · rowid 24")
            for other in (dict(principal="vale"), dict(ip="2001:db8::27"), dict(history_change="added")):
                self.assertEqual(timeline.page(db, query | other)["total"], 0)
            added, = timeline.page(db, dict(history_source=source["id"], history_change="added"))["records"]
            self.assertEqual((added["path"], added["locator"]), ("vale", "Lastlog2 · rowid 23"))
            self.assertNotIn("Main History locator", json.loads(added["details"]))
            markers = [source["sha256"], sha256(self.wal).hexdigest(), view["view_sha256"],
                       "rowid 23", "rowid 24", "2147483650", "Changed from main"]
            for fmt in ("csv", "json"):
                output = b"".join(timeline.export(db, query, fmt))
                for marker in markers:
                    self.assertIn(marker.encode(), output)
                self.assertNotIn(b"2147483651", output)
        self.book.save(self.dest, row["id"], "Confirm independently")
        html = report.render(self.book.report(self.dest))
        for marker in markers:
            self.assertIn(marker.encode(), html)
        masked = json.dumps(assistant.preview(self.dest, self.book, dict(scope="timeline", filters=query, paths=True)))
        self.assertNotIn("OMIT_TOKEN", masked)
        self.assertNotIn("192.0.2.62", masked)
        self.assertNotIn("Vale", masked)

    def test_moved_row_and_main_only_and_same_rowid_new_name(self):
        self.pair("INSERT INTO Lastlog2 VALUES('One',12,NULL,NULL,NULL);",
                  """UPDATE Lastlog2 SET rowid=55 WHERE Name='Vale';
                     UPDATE Lastlog2 SET Name='Two' WHERE Name='One';""")
        source, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual(source["history"]["comparison"], dict(state="complete", changed=0, added=1,
                         unchanged=1, main_only=1, main_only_locators=["Lastlog2 · rowid 24"]))
        with closing(readonly(self.dest)) as db:
            row, = timeline.page(db, dict(history_source=source["id"], history_change="unchanged"))["records"]
            self.assertEqual(row["locator"], "Lastlog2 · rowid 55")
            self.assertEqual(json.loads(row["details"])["Main History locator"], "Lastlog2 · rowid 23")

    def test_late_invalid_main_row_rolls_back_all_labels(self):
        self.pair("INSERT INTO Lastlog2 VALUES ('Bad',0,NULL,NULL,NULL);",
                  "UPDATE Lastlog2 SET Time=33;")
        source, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual(source["history"]["comparison"]["state"], "unavailable")
        with closing(readonly(self.dest)) as db:
            rows = timeline.page(db, {})["records"]
            self.assertEqual(len(rows), 2)
            for row in rows:
                self.assertNotIn("History comparison", row["details"])
                self.assertNotIn("Main History locator", row["details"])

    def test_conflicting_journals_and_schema_drift(self):
        journal = self.path.with_name("lastlog2.db-journal")
        journal.write_bytes(b"unrelated")
        source, = case.build(self.folder, self.dest, history_mode="both")["sources"]
        self.assertIn("Conflicting", source["history"]["reason"])
        journal.unlink()
        self.pair("", "ALTER TABLE Lastlog2 ADD COLUMN Other TEXT;")
        source, = case.build(self.folder, self.root / "schema.sqlite")["sources"]
        self.assertEqual((source["history"]["state"], source["n"]), ("skipped", 1))
        self.assertIn("validation", source["history"]["reason"])

    def test_rollback_candidate_requires_explicit_choice(self):
        self.sidecar.unlink()
        work = self.root / "original.db"
        sample_unix.lastlog2(work)
        before = work.read_bytes()
        with closing(sqlite3.connect(work)) as writer:
            writer.executescript("UPDATE Lastlog2 SET Service='login';")
        self.path.write_bytes(work.read_bytes())
        pages = len(before) // 512
        journal = segment([(i+1, before[512*i:512*i+512]) for i in range(pages)], pages)
        self.path.with_name("lastlog2.db-journal").write_bytes(journal)
        source, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual(source["history"]["state"], "skipped")
        path = self.root / "rollback.sqlite"
        source, = case.build(self.folder, path, history_mode="both")["sources"]
        self.assertEqual(source["history"]["state"], "rollback")
        with closing(readonly(path)) as db:
            row, = timeline.page(db, {})["records"]
            data = json.loads(row["details"])
            self.assertEqual(data["Changed History fields"], ["PAM service"])
            self.assertEqual(data["PAM service"], "sshd")

    def disk(self, name=b"lastlog2.db-wal"):
        return sample_ext4.image(directory=b"var/lib/lastlog", name=b"lastlog2.db", payload=self.main,
                                 sidecar=(name, self.wal))

    def test_ext4_and_combined_findings_carry_sidecar_reference(self):
        image = self.disk()
        disk = sample_unix.put(self.root, "volume.raw", image)
        peer = self.root / "volume.sqlite"
        case.build(self.folder, self.dest)
        info = case.build(disk, peer)
        source, = [s for s in info["sources"] if s["kind"] == ua.LASTLOG2]
        ref = "ext4 inode 15 · parent inode 14 · entry +44"
        self.assertEqual(source["history"]["sidecars"][0]["reference"], ref)
        paths = [self.dest, peer]
        scan = investigation.scan(paths, "ip", "192.0.2.62")
        self.assertEqual(len(scan["records"]), 2)
        self.assertIn(ref.encode(), investigation.export_csv(scan))
        self.assertEqual(str(scan["records"][1]["details"]["Inode"]), "11")
        for row in scan["records"]:
            self.assertFalse(row["host"])
            self.book.save(paths[row["case_index"]], row["id"], "Verify service")
        hits = indicators.scan([peer], observables.parse("ip,192.0.2.62"))
        self.assertIn(sha256(self.wal).hexdigest(), json.dumps(hits))
        query = dict(scope="findings", kind=ua.LASTLOG2, principal="Vale", ip="192.0.2.62")
        result = combined.page(paths, query, lambda _: self.book)
        self.assertEqual(len(result["records"]), 2)
        for clock in result["clocks"]:
            self.assertEqual(clock["hash_scope"], "Main database SHA-256")
            self.assertEqual(clock["fields"]["History sidecar SHA-256"], sha256(self.wal).hexdigest())
        for fmt in ("csv", "json"):
            output = b"".join(combined.export(paths, query, lambda _: self.book, fmt, result["fingerprint"]))
            if fmt == "json":
                details = [r["details"] for r in json.loads(output)["records"]]
            else:
                rows = csv.DictReader(io.StringIO(output.decode("utf-8-sig")))
                details = [json.loads(r["details"]) for r in rows]
            self.assertIn(ref, [d.get("History sidecar reference") for d in details])
            self.assertIn(b"Verify service", output)
            self.assertNotIn(b"OMIT_TOKEN", output)
        self.assertEqual(disk.read_bytes(), image)

    def test_main_only_and_ext4_case_mismatch(self):
        with patch("strata.history_recovery._copy", side_effect=AssertionError("Read sidecar")):
            for name, source in (("main", self.folder), ("disk", sample_unix.put(self.root, "main.raw", self.disk())),
                                 ("mismatch", sample_unix.put(self.root, "other.raw", self.disk(b"LASTLOG2.DB-WAL")))):
                mode = "wal" if name == "mismatch" else "main"
                info = case.build(source, self.root / (name + ".sqlite"), history_mode=mode)
                item, = [s for s in info["sources"] if s["kind"] == ua.LASTLOG2]
                self.assertEqual((item["history"]["state"], item["n"]), ("skipped", 1))
                self.assertIsNone(item["history"]["sidecars"][0]["sha256"])

    def test_inspection_rejects_changed_sidecar_and_ignores_orphans(self):
        manager = Manager(self.root / "manager")
        self.addCleanup(manager.close)
        sample_unix.put(self.folder, "elsewhere/lastlog2.db-wal", self.wal)
        self.path.with_name("History.db-wal").write_bytes(self.wal)
        data = manager.inspect(str(self.folder), "folder")
        self.assertEqual((data["history_mains"], data["history_sidecars"]), (1, 1))
        self.sidecar.write_bytes(self.wal[:-1])
        manager.action("create", dict(key=data["key"], title="Lastlog2", directory=str(manager.library)))
        manager.worker.join(5)
        self.assertIn("changed", manager.state()["job"]["message"])
