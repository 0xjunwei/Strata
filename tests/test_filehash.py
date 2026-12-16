"""Use only in-memory, synthetic NTFS records."""
import hashlib
import io
import json
import sqlite3
import struct
import threading
import unittest
from contextlib import nullcontext
from unittest.mock import patch

from dissect.ntfs import NTFS

from strata import case, filehash, sample
from tests.test_images import ntfs


class FileHashTests(unittest.TestCase):
    def setUp(self):
        image = bytearray(ntfs())
        image[10240:11264] = sample.file_record(6, "Users", "12:00", seq=1, directory=True)
        start = 11264
        # Keep the resident bytes intact, changing only name and parent.
        off = image.index(sample.wide("notes.lnk"), start)
        image[off:off+18] = sample.wide("setup.EXE")
        struct.pack_into("<Q", image, off-66, 6 | 1 << 48)
        self.fs = NTFS(io.BytesIO(image))
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.progress = case._Progress()
        case.ingest(self.db, "MFT", "$MFT", lambda: nullcontext(self.fs.mft.fh))
        case._reconstruct(self.db, self.progress)

    def collect(self):
        return filehash.collect(self.db, self.fs, self.progress)

    def details(self):
        return json.loads(self.db.execute("SELECT details FROM events WHERE name='setup.EXE'").fetchone()[0])

    def test_exact_snapshot_sha256(self):
        data = sample.link(r"C:\notes.txt")
        self.assertEqual(self.collect(), {"hashed": 1, "bytes": len(data), "skipped": 0, "errors": 0})
        details = self.details()
        self.assertEqual(details["File SHA-256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(details["File size"], len(data))
        self.assertEqual(details["Parent reference"], "6:1")
        self.assertEqual(self.db.execute("SELECT count(*) FROM events WHERE details LIKE '%File SHA-256%'")
                         .fetchone()[0], 1)

    def test_scope(self):
        for root in ["Users", "Tools", "Shares", "ProgramData", "Windows\\Temp"]:
            for ext in filehash.EXTENSIONS:
                name = "test." + ext.upper()
                self.assertTrue(filehash._selected("\\" + root + "\\Folder\\" + name, name))
        for path in [r"\User\test.exe", r"\Users\..\test.exe", r"\Windows\test.exe",
                     r"\Windows\TempX\test.exe", r"\Users\test.exe:secret", r"\Tools\test.txt"]:
            self.assertFalse(filehash._selected(path, path.split("\\")[-1]))
        self.db.execute("UPDATE historical SET status='partial'")
        with patch.object(self.fs.mft, "get", side_effect=AssertionError):
            self.assertEqual(self.collect()["hashed"], 0)
        self.assertNotIn("File hash status", self.details())

    def test_ref_flags_and_budgets(self):
        rec = self.fs.mft.get(7)
        with patch.object(self.fs.mft, "get", return_value=rec), patch.object(rec, "open") as opened:
            for key in ("MAX_FILE", "MAX_FILES", "MAX_TOTAL"):
                with self.subTest(key=key), patch.object(filehash, key, 0):
                    self.assertEqual(self.collect()["skipped"], 1)
                    self.assertNotIn("File SHA-256", self.details())
            with patch.object(rec, "is_reparse_point", return_value=True):
                self.assertEqual(self.collect()["skipped"], 1)
                self.assertIn("Reparse", self.details()["File hash reason"])
            rec.header.Flags = 0
            self.assertEqual(self.collect()["skipped"], 1)
            rec.header.Flags = 1
            rec.header.SequenceNumber = 2
            self.assertEqual(self.collect()["skipped"], 1)
            self.assertIn("Stale", self.details()["File hash reason"])
            opened.assert_not_called()

    def test_short_stream_and_cancellation(self):
        rec = self.fs.mft.get(7)
        with patch.object(self.fs.mft, "get", return_value=rec), patch.object(rec, "open", return_value=io.BytesIO(b"x")):
            self.assertEqual(self.collect()["errors"], 1)
            self.assertEqual(self.details()["File hash status"], "Error")
            self.assertNotIn("File SHA-256", self.details())
        cancel = threading.Event()
        self.progress = case._Progress(cancel=cancel)
        with patch.object(filehash, "_record", side_effect=lambda *_: (cancel.set(), self.progress.check())):
            with self.assertRaises(case.ImportCancelled):
                self.collect()
