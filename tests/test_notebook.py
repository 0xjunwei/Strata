import hashlib
import json
import os
import shutil
import sqlite3
import unittest
from types import SimpleNamespace
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import __version__, case, notebook, sample, timeline
from strata.manager import readonly


class NotebookTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.library = self.root / "Local library"
        self.path = self.root / "Evidence #1 Δ.sqlite"
        sample.generate(self.root / "data")
        case.build(self.root / "data", self.path, demo=True)
        self.book = notebook.Notebook(self.library)
        with closing(readonly(self.path)) as db:
            rows = timeline.page(db, {"reference": "8:3"})["records"]
        self.first, self.last = rows[0]["id"], rows[-1]["id"]

    def test_persistent_notes_and_read_only_evidence(self):
        before, mtime = self.path.read_bytes(), self.path.stat().st_mtime_ns
        first = self.book.list(self.path)
        self.assertEqual(first, {"case_sha256": hashlib.sha256(before).hexdigest(), "findings": []})
        self.assertFalse(self.library.exists())
        self.book.save(self.path, self.last, "")
        self.book.save(self.path, self.first, "Preliminary")
        text = "See old name Δ.xlsx\nCheck user's folder"
        revision = self.book.save(self.path, self.first, text)
        self.assertEqual([row["note"] for row in revision["findings"]], [text, ""])
        reopened = notebook.Notebook(self.library)
        self.assertEqual(reopened.list(self.path), revision)
        report = reopened.report(self.path)
        self.assertEqual(revision["findings"], report["findings"])
        self.assertEqual(report["strata"], __version__)
        self.assertEqual(report["case"]["demo"], 1)
        item = report["findings"][0]
        for stamp in (item["saved_utc"], report["exported_utc"]):
            self.assertEqual(datetime.fromisoformat(stamp).tzinfo, timezone.utc)
        record = item["record"]
        self.assertEqual(tuple(record), timeline.FIELDS)
        self.assertIsInstance(record["details"], dict)
        self.assertEqual(record["historical_path"], r"\Planning\Budget draft.xlsx")
        self.assertEqual(len(record["sha256"]), 64)
        self.assertEqual(json.loads(json.dumps(report)), report)
        remaining = reopened.remove(self.path, self.first)
        self.assertEqual([row["note"] for row in remaining["findings"]], [""])
        self.assertEqual(self.book.remove(self.path, self.last), first)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.path.stat().st_mtime_ns, mtime)
        self.assertFalse(list(self.root.glob("*.sqlite-*")))

    def test_identical_copies_share_notes_changed_cases_do_not(self):
        other = self.root / "another.sqlite"
        shutil.copyfile(self.path, other)
        saved = self.book.save(self.path, self.first, "Bound to exact content")
        self.assertEqual(self.book.list(other), saved)
        with closing(sqlite3.connect(other)) as db, db:
            db.execute("UPDATE events SET name = 'changed' WHERE id=?", (self.first,))
        with self.assertRaisesRegex(ValueError, "case changed"):
            self.book.remove(other, self.first)
        changed = self.book.list(other)
        self.assertNotEqual(changed["case_sha256"], saved["case_sha256"])
        self.assertEqual(changed["findings"], [])
        self.book.save(other, self.first, "New observation")
        self.assertEqual(self.book.list(self.path), saved)

    def test_digest_cache_invalidated_by_replacement(self):
        with patch.object(hashlib, "file_digest", wraps=hashlib.file_digest) as digest:
            # Re-reading findings for the same immutable file must avoid another full scan.
            self.assertEqual(digest.call_count, 0)
            self.book.list(self.path)
            self.book.save(self.path, self.first, "")
            self.book.report(self.path)
            self.assertEqual(digest.call_count, 1)
            replacement = self.root / "moved.sqlite"
            shutil.copy2(self.path, replacement)
            os.replace(replacement, self.path)
            self.assertEqual(len(self.book.list(self.path)["findings"]), 1)
            self.assertEqual(digest.call_count, 2)

    def test_distinct_handle_and_path_metadata_do_not_look_like_a_change(self):
        # Simulate a stable Windows file identified differently by the two APIs.
        original = os.fstat

        def handle_stat(fd):
            info = original(fd)
            return SimpleNamespace(st_dev=info.st_dev + 1, st_ino=info.st_ino, st_size=info.st_size,
                                   st_mtime_ns=info.st_mtime_ns, st_ctime_ns=info.st_ctime_ns + 1)

        with patch.object(os, "fstat", handle_stat), patch.object(hashlib, "file_digest", wraps=hashlib.file_digest) as hashed:
            initial = self.book.list(self.path)
            saved = self.book.save(self.path, self.first, "Verified")
            self.assertEqual(self.book.list(self.path), saved)
            self.assertEqual(initial["case_sha256"], hashlib.sha256(self.path.read_bytes()).hexdigest())
            self.assertEqual(hashed.call_count, 1)

    def test_rejects_a_different_open_file_even_if_path_stamp_is_stable(self):
        other = self.root / "different.sqlite"
        shutil.copy2(self.path, other)
        original = Path.open
        opened = False

        def swap_once(path, *args, **kwargs):
            nonlocal opened
            if path == self.path and not opened:
                opened = True
                path = other
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", swap_once), self.assertRaisesRegex(ValueError, "case changed"):
            self.book.save(self.path, self.first, "Must not commit")
        self.assertFalse(self.library.exists())

    def test_journal_and_mid_save_changes_are_refused(self):
        self.book.list(self.path)
        for suffix in ("-journal", "-wal", "-shm"):
            marker = Path(str(self.path) + suffix)
            marker.write_bytes(b"occupied")
            with self.assertRaisesRegex(ValueError, "journal"):
                self.book.save(self.path, self.first, "")
            self.assertEqual(marker.read_bytes(), b"occupied")
            marker.unlink()
        fetch = notebook.records

        def concurrent_change(db, ids):
            rows = fetch(db, ids)
            marker.write_bytes(b"started")
            return rows

        with patch.object(notebook, "records", concurrent_change), self.assertRaises(ValueError):
            self.book.save(self.path, self.first, "Do not commit")
        marker.unlink()
        self.assertEqual(self.book.list(self.path)["findings"], [])
        self.assertEqual(len(self.book.save(self.path, self.first, "")["findings"]), 1)

    def test_input_validation_and_capacity_rollback(self):
        for invalid in (True, "1", None, 0, 2**63, 123456):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.book.save(self.path, invalid, "")
        for note in (None, "a\0b", "a" * 4001, 4):
            with self.subTest(note_type=type(note)), self.assertRaises(ValueError):
                self.book.save(self.path, self.first, note)
        self.assertFalse(self.library.exists())
        with patch.object(notebook, "MAX_FINDINGS", 1):
            self.book.save(self.path, self.first, "a" * 4000)
            edited = self.book.save(self.path, self.first, "Edited")
            with self.assertRaisesRegex(ValueError, "Save up to"):
                self.book.save(self.path, self.last, "")
        self.assertEqual(self.book.list(self.path), edited)

    def test_legacy_cases_and_arbitrary_record_lookup(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE historical")
            rows = notebook.records(db, [self.last, self.first, self.first, 123456])
            self.assertEqual([row["id"] for row in rows], [self.first, self.last])
            self.assertIsNone(rows[0]["historical_path"])
            self.assertEqual(notebook.records(db, []), [])
            with self.assertRaises(ValueError):
                notebook.records(db, [self.first] * 501)
            with self.assertRaises(ValueError):
                notebook.records(db, ["1) OR 1=1"])
        saved = self.book.save(self.path, self.first, "Review")
        self.assertIsNone(saved["findings"][0]["record"]["path_status"])
        self.assertEqual(self.book.report(self.path)["case"]["path_counts"], {})

    def test_unrecognized_database_never_overwritten(self):
        self.library.mkdir()
        shutil.copyfile(self.path, self.book.path)
        before = self.book.path.read_bytes()
        for path in (self.book.path, self.path):
            with self.assertRaises(ValueError):
                self.book.save(path, self.first, "Keep unrelated database")
        self.assertEqual(self.book.path.read_bytes(), before)
