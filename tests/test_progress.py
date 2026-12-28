import errno
import hashlib
import sqlite3
import unittest
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from strata import case, sample
from tests.test_images import ntfs


class ImportProgressTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "inputs"
        self.folder.mkdir()
        self.output = self.root / "result.sqlite"

    def assert_unpublished(self):
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(".strata-*")), [])

    def test_title_hash_and_throttling(self):
        disk = self.root / "sample.img"
        disk.write_bytes(ntfs() + bytes(6 * 1024 * 1024))
        updates = []
        with patch("strata.case.monotonic", return_value=1):
            result = case.build(disk, self.output, title="Test · 合同", progress=updates.append)
        self.assertEqual(result["title"], "Test · 合同")
        self.assertEqual(result["image"]["parts"][0]["sha256"], hashlib.sha256(disk.read_bytes()).hexdigest())
        self.assertEqual(len([x for x in updates if "%" in x]), 1)
        self.assertTrue(any("100%" in x for x in updates))
        self.assertEqual(updates[-1], "Saving case")

    def test_interrupt_during_image_hash(self):
        disk = self.root / "sample.img"
        disk.write_bytes(ntfs() + bytes(6 * 1024 * 1024))
        stop = Event()
        updates = []

        def progress(message):
            updates.append(message)
            if "%" in message:
                stop.set()

        with patch("strata.case.monotonic", side_effect=count()):
            with self.assertRaises(case.ImportCancelled):
                case.build(disk, self.output, progress=progress, cancel=stop)
        self.assertNotIn("100%", updates[-1])
        self.assert_unpublished()

    def test_interrupt_while_parsing_and_reconstructing(self):
        data = sample.file_record(0, "example.txt", "09:45") * 512
        artifact = self.folder / "$MFT"
        artifact.write_bytes(data)
        for stage in ("Reading MFT · 256 records", "Reconstructing historical paths · 256 records",
                      "Indexing the case", "Saving case"):
            stop = Event()

            def cancel(message):
                if message == stage:
                    stop.set()

            with self.subTest(stage=stage), patch("strata.case.monotonic", side_effect=count()):
                with self.assertRaises(case.ImportCancelled):
                    case.build(self.folder, self.output, progress=cancel, cancel=stop)
                self.assert_unpublished()
                self.assertEqual(artifact.read_bytes(), data)

    def test_sql_interrupt_maps_to_import_cancelled(self):
        stop = Event()
        job = case._Progress(cancel=stop)
        # The SQLite VM stops a running query on its next progress check.
        with self.assertRaises(case.ImportCancelled):
            with job.database(":memory:") as db:
                db.create_function("stop_job", 0, lambda: stop.set())
                db.execute("""WITH RECURSIVE nums(i) AS
                    (SELECT 1 UNION ALL SELECT i+1 FROM nums WHERE i<10000)
                    SELECT count(stop_job()) FROM nums""").fetchone()
        with self.assertRaises(sqlite3.OperationalError):
            with case._Progress().database(":memory:") as db:
                db.execute("SELECT * FROM missing_table")

    @unittest.skipUnless(hasattr(sqlite3, "LEGACY_TRANSACTION_CONTROL"), "Requires Python 3.12 transaction control")
    def test_staging_scripts_share_the_import_transaction(self):
        stage = self.root / "staging.sqlite"
        with case._Progress().database(stage) as db:
            db.executescript("CREATE TABLE example(n INTEGER);")
            db.execute("INSERT INTO example VALUES (1)")
            db.executescript("CREATE INDEX by_n ON example(n);")
            db.rollback()
            self.assertFalse(db.execute("SELECT 1 FROM sqlite_master WHERE name='example'").fetchone())
            db.executescript("CREATE TABLE example(n INTEGER); INSERT INTO example VALUES (2);")
            db.commit()
        with case._Progress().database(stage) as db:
            self.assertEqual(db.execute("SELECT n FROM example").fetchall(), [(2,)])
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))

    def test_cancelled_copy_to_removable_media(self):
        stage = self.root / "staging.sqlite"
        stage.write_bytes(bytes(512))
        stop = Event()

        def unavailable(*_):
            stop.set()
            raise OSError(errno.ENOTSUP, "No hard link support")

        with patch("strata.case.os.link", side_effect=unavailable):
            with self.assertRaises(case.ImportCancelled):
                case._publish(stage, self.output, case._Progress(cancel=stop))
        self.assert_unpublished()
        self.assertEqual(stage.stat().st_size, 512)
