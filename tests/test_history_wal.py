"""Only disposable SQLite databases and synthetic WAL frames are used here."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import history_wal


def _wal(size, frames, order="little"):
    """Encode deterministic fixtures, independent of the recovery module."""
    a = b = 0

    def digest(data):
        nonlocal a, b
        for pos in range(0, len(data), 8):
            a = (a + b + int.from_bytes(data[pos:pos + 4], order)) % (1 << 32)
            b = (a + b + int.from_bytes(data[pos + 4:pos + 8], order)) % (1 << 32)
        return pack(">II", a, b)

    salts = bytes.fromhex("0102030405060708")
    magic = 0x377F0682 if order == "little" else 0x377F0683
    header = pack(">IIII", magic, 3007000, size, 17) + salts
    output = bytearray(header + digest(header))
    for page, count, body in frames:
        prefix = pack(">II", page, count)
        output.extend(prefix + salts + digest(prefix + body) + body)
    return output


def _page_count(page_one, n):
    return page_one[:28] + pack(">I", n) + page_one[32:]


class HistoryWalTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.main = self.root / "main"
        self.sidecar = self.root / "sidecar"
        self.output = self.root / "derived"

    def writer(self, size=512, auto_vacuum=0):
        self.source = self.root / f"live-{size}"
        db = self.enterContext(closing(sqlite3.connect(self.source, isolation_level=None)))
        db.execute(f"PRAGMA page_size={size}")
        db.execute(f"PRAGMA auto_vacuum={auto_vacuum}")
        self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("PRAGMA synchronous=OFF")
        db.execute("CREATE TABLE urls(url TEXT)")
        return db

    def capture(self):
        self.main.write_bytes(self.source.read_bytes())
        self.sidecar.write_bytes(self.source.with_name(self.source.name + "-wal").read_bytes())

    def checkpoint(self):
        db = self.writer()
        db.execute("INSERT INTO urls VALUES ('base')")
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.capture()
        original = self.main.read_bytes()
        self.assertEqual(len(original), 1024)
        return original[:512], original[512:]

    def recover(self, **kwargs):
        return history_wal.recover(self.main, self.sidecar, self.output, **kwargs)

    def urls(self):
        uri = self.output.as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            self.assertEqual(db.execute("PRAGMA quick_check").fetchall(), [("ok",)])
            return [row[0] for row in db.execute("SELECT url FROM urls ORDER BY rowid")]

    def rejected(self, pattern):
        with self.assertRaisesRegex(ValueError, pattern):
            self.recover()
        self.assertFalse(self.output.exists())

    def test_growth_updates_and_vacuum_match_native_sqlite_checkpoints(self):
        for size in (512, 4096, 65536):
            with self.subTest(page_size=size):
                db = self.writer(size)
                db.execute("INSERT INTO urls VALUES ('before')")
                db.execute("UPDATE urls SET url='after'")
                db.execute("INSERT INTO urls VALUES (?)", ("a" * 132000,))
                if size == 4096:
                    db.execute("DELETE FROM urls WHERE rowid=2")
                    db.execute("VACUUM")
                expected = [row[0] for row in db.execute("SELECT url FROM urls ORDER BY rowid")]
                self.capture()
                before = self.main.read_bytes(), self.sidecar.read_bytes()
                report = self.recover()
                self.assertEqual(self.urls(), expected)
                self.assertGreaterEqual(report["Commit markers"], 4)
                self.assertGreater(report["Commit frame"], report["Previous commit frame"])
                self.assertEqual(report["Page size"], size)
                self.assertEqual(report["Commit end offset"], len(before[1]))
                self.assertEqual(report["Excluded bytes"], 0)
                self.assertNotIn("Caution", report)
                self.assertEqual(report, json.loads(json.dumps(report)))
                self.assertEqual(before, (self.main.read_bytes(), self.sidecar.read_bytes()))
                db.execute("PRAGMA wal_checkpoint(FULL)")
                self.assertEqual(self.source.read_bytes(), self.output.read_bytes())
                self.output.unlink()

    def test_full_checkpoint_and_reset_ignore_stale_tail(self):
        db = self.writer()
        for n in range(8):
            db.execute("INSERT INTO urls VALUES (?)", (str(n),))
        db.execute("PRAGMA wal_checkpoint(RESTART)")
        self.capture()
        before = self.recover()
        self.assertEqual(self.output.read_bytes(), self.main.read_bytes())
        self.output.unlink()
        db.execute("UPDATE urls SET url='new' WHERE rowid=1")
        self.capture()
        report = self.recover()
        self.assertEqual(report["Checkpoint sequence"], before["Checkpoint sequence"] + 1)
        self.assertIn("Salt mismatch", report["Caution"])
        self.assertGreater(report["WAL frames"], report["Valid frames"])
        self.assertEqual(report["Commit frame"], 1)
        self.assertEqual(report["Previous commit frame"], 0)
        self.assertEqual(report["Pages from WAL"], 1)
        self.assertEqual(self.urls(), ["new", "1", "2", "3", "4", "5", "6", "7"])

    def test_partial_checkpoint_uses_main_and_later_wal_frames(self):
        db = self.writer()
        db.execute("INSERT INTO urls VALUES ('original')")
        with closing(sqlite3.connect(self.source)) as reader:
            reader.execute("BEGIN")
            self.assertEqual(reader.execute("SELECT * FROM urls").fetchall(), [("original",)])
            db.execute("INSERT INTO urls VALUES ('new')")
            busy, log, copied = db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            self.assertEqual(busy, 0)
            self.assertTrue(0 < copied < log)
            self.capture()
        self.recover()
        self.assertEqual(self.urls(), ["original", "new"])

    def test_short_main_requires_matching_committed_page_one_and_all_missing_pages(self):
        first, base = self.checkpoint()
        self.main.write_bytes(first)
        self.sidecar.write_bytes(_wal(512, [(2, 2, base)]))
        self.rejected("no committed page one matches")
        self.sidecar.write_bytes(_wal(512, [(1, 2, first)]))
        self.rejected("missing")
        self.sidecar.write_bytes(_wal(512, [(1, 0, first), (2, 2, base)]))
        self.assertIn("partial checkpoint", self.recover()["Caution"])
        self.assertEqual(self.urls(), ["base"])

    def test_auto_vacuum_discards_spilled_pages_beyond_final_size(self):
        db = self.writer(auto_vacuum=1)
        db.execute("PRAGMA cache_size=4")
        db.execute("PRAGMA cache_spill=ON")
        db.execute("BEGIN")
        db.execute("INSERT INTO urls VALUES (zeroblob(65536))")
        db.execute("DELETE FROM urls")
        db.execute("COMMIT")
        self.capture()
        report = self.recover()
        self.assertGreater(report["Commit frame"], report["Database pages"])
        self.assertEqual(self.urls(), [])
        db.execute("PRAGMA wal_checkpoint(FULL)")
        self.assertEqual(self.output.read_bytes(), self.source.read_bytes())

    def test_sqlite_uncommitted_cache_spill_never_visible(self):
        db = self.writer()
        db.execute("INSERT INTO urls VALUES ('committed')")
        db.execute("PRAGMA cache_size=5")
        db.execute("PRAGMA cache_spill=ON")
        db.execute("BEGIN")
        db.execute("INSERT INTO urls VALUES (?)", ("b" * 120000,))
        self.capture()
        report = self.recover()
        self.assertEqual(self.urls(), ["committed"])
        self.assertGreater(report["Uncommitted frames"], 0)
        self.assertIn("Uncommitted", report["Caution"])
        self.assertEqual(report["Valid frames"], report["WAL frames"])
        self.assertEqual(report["Excluded bytes"], report["Uncommitted frames"] * 536)

    def test_both_checksum_orders_and_multiple_versions(self):
        _, base = self.checkpoint()
        for order in ("little", "big"):
            frames = [(2, 2, base), (2, 2, base.replace(b"base", b"next")),
                      (2, 0, base.replace(b"base", b"last"))]
            self.sidecar.write_bytes(_wal(512, frames, order))
            report = self.recover()
            self.assertEqual(self.urls(), ["next"])
            self.assertEqual(report["Checkpoint sequence"], 17)
            self.assertEqual(report["Commit frame"], 2)
            self.assertEqual(report["Previous commit frame"], 1)
            self.assertEqual(report["Commit markers"], 2)
            self.assertEqual(report["Valid frames"], 3)
            self.assertEqual(report["Uncommitted frames"], 1)
            self.assertEqual(report["Commit end offset"], 32 + 2 * 536)
            self.assertEqual(report["Pages from WAL"], 1)
            self.output.unlink()

    def test_corrupt_middle_frame_stops_even_if_later_frame_has_a_correct_checksum(self):
        _, base = self.checkpoint()
        rows = [(2, 2, base.replace(b"base", name)) for name in (b"good", b"lost", b"late")]
        for within, message in ((8, "Salt"), (12, "Salt"), (16, "Checksum"),
                                (20, "Checksum"), (24, "Checksum"), (535, "Checksum")):
            data = _wal(512, rows)
            data[32 + 536 + within] ^= 1
            self.sidecar.write_bytes(data)
            report = self.recover()
            self.assertIn(message, report["Caution"])
            self.assertEqual(report["Valid frames"], 1)
            self.assertEqual(report["Commit frame"], 1)
            self.assertEqual(report["WAL frames"], 3)
            self.assertEqual(report["Excluded bytes"], 1072)
            self.assertEqual(self.urls(), ["good"])
            self.output.unlink()

    def test_incomplete_commit_never_included(self):
        _, base = self.checkpoint()
        data = _wal(512, [(2, 2, base), (2, 0, base.replace(b"base", b"next")), (2, 2, base)])
        for n in (1, 23, 24, 535):
            self.sidecar.write_bytes(data[:32 + 2 * 536 + n])
            report = self.recover()
            self.assertIn("incomplete", report["Caution"])
            self.assertIn("Uncommitted", report["Caution"])
            self.assertEqual(report["Excluded bytes"], 536 + n)
            self.assertEqual(report["WAL frames"], 2)
            self.assertEqual(report["Commit frame"], 1)
            self.assertEqual(self.urls(), ["base"])
            self.output.unlink()

    def test_reject_inconsistent_main_headers(self):
        first, base = self.checkpoint()
        self.sidecar.write_bytes(_wal(512, [(2, 2, base)]))
        for pos in (0, 16, 17, 18, 19, 21, 23, 24, 31, 92):
            data = bytearray(first + base)
            data[pos] ^= 1
            self.main.write_bytes(data)
            self.rejected("SQLite")
        self.main.write_bytes(first + base[:-1])
        self.rejected("length")
        self.main.write_bytes(first[:99])
        self.rejected("header")

    def test_reject_invalid_header_or_first_frame(self):
        _, base = self.checkpoint()
        data = _wal(512, [(2, 2, base)])
        for pos in (0, 4, 8, 16, 24, 28, 32, 36, 40, 44, 48, 52, 56):
            changed = data[:]
            changed[pos] ^= 1
            self.sidecar.write_bytes(changed)
            self.rejected("WAL")
        for end in (0, 31, 32, 33, 56, len(data) - 1):
            self.sidecar.write_bytes(data[:end])
            self.rejected("WAL")
        self.sidecar.write_bytes(_wal(1024, [(2, 2, base + base)]))
        self.rejected("page sizes")
        self.sidecar.write_bytes(_wal(512, [(2, 0, base)]))
        self.rejected("commit")

    def test_reject_checksum_valid_but_impossible_page_layouts(self):
        first, base = self.checkpoint()
        for frames in (
            [(0, 2, base)],
            [(0xFFFFFFFF, 2, base)],
            [(1, 0xFFFFFFFF, first)],
            [(3, 2, base)],
            [(1, 1, first)],
            [(1, 2, first[:18] + b"\x01\x01" + first[20:])],
            [(1, 0, _page_count(first, 4)), (4, 4, base)],
            [(1, 1, _page_count(first, 1)), (1, 2, first)],
            [(1, 0, _page_count(first, 3)), (3, 3, base), (1, 2, first),
             (1, 3, _page_count(first, 3))],
            [(2, 2, base), (2, 1, base)],
            [(1, 2, first), (2, 3, base)],
        ):
            self.sidecar.write_bytes(_wal(512, frames))
            self.rejected("WAL|SQLite")

    def test_limits_apply_to_each_input_and_output(self):
        _, base = self.checkpoint()
        self.sidecar.write_bytes(_wal(512, [(2, 2, base)]))
        with patch.object(history_wal, "_LIMIT", 1023):
            self.rejected("limit")
        with patch.object(history_wal, "_LIMIT", 1024):
            self.sidecar.write_bytes(_wal(512, [(2, 2, base)] * 2))
            self.rejected("limit")
            self.sidecar.write_bytes(_wal(512, [(2, 3, base)]))
            self.rejected("oversized")

    def test_cancellation_and_existing_destination(self):
        _, base = self.checkpoint()
        self.sidecar.write_bytes(_wal(512, [(2, 2, base)]))

        def cancel():
            if self.output.exists():
                raise RuntimeError("cancelled")

        with self.assertRaisesRegex(RuntimeError, "cancelled"):
            self.recover(check=cancel)
        self.assertFalse(self.output.exists())
        self.output.write_bytes(b"preserve me")
        with self.assertRaises(FileExistsError):
            self.recover()
        self.assertEqual(self.output.read_bytes(), b"preserve me")
        with self.assertRaises(FileExistsError):
            history_wal.recover(self.main, self.sidecar, self.main)
        self.assertEqual(self.main.read_bytes()[512:], base)

    def test_input_changed_during_copy_is_discarded(self):
        _, base = self.checkpoint()
        self.sidecar.write_bytes(_wal(512, [(2, 2, base)]))

        def mutate():
            if self.output.exists():
                with self.sidecar.open("ab") as f:
                    f.write(b"x")

        with self.assertRaisesRegex(ValueError, "changed"):
            self.recover(check=mutate)
        self.assertFalse(self.output.exists())
