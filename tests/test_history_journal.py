import json
import sqlite3
import struct
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from strata import history_journal


MAGIC = bytes.fromhex("d9d505f920a163d7")
MASK = 0xffffffff


def put(raw, offset, value):
    return raw[:offset] + struct.pack(">I", value) + raw[offset + 4:]


def generation(data, value):
    return put(put(data, 24, value), 92, value)


def segment(records, pages=3, *, sector=512, nonce=MASK, count=None, repeats=False):
    """Build a journal independently with positive-stride checksum samples."""
    page = len(records[0][1])
    count = len(records) if count is None else count
    header = struct.pack(">8s5I", MAGIC, count, nonce, pages, sector, page)
    out = header.ljust(sector, b"\0")
    if repeats:
        block = header if count == MASK else bytes(12) + header[12:]
        out = out[:page] + block.ljust(page, b"\0") * (sector // page - 1)
    for number, data in records:
        checksum = nonce
        for i in range(page % 200, page, 200):
            checksum = (checksum + data[i]) & MASK
        out += struct.pack(">I", number) + data + struct.pack(">I", checksum)
    return out


class JournalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.main = self.root / "Main"
        self.sidecar = self.root / "Journal"
        self.result = self.root / "View"
        with closing(sqlite3.connect(self.main, isolation_level=None)) as db:
            db.executescript("""
                PRAGMA page_size=512;
                PRAGMA auto_vacuum=NONE;
                CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER);
                CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT);
                INSERT INTO visits VALUES (1, 1);
                INSERT INTO urls VALUES (1, 'https://example.invalid/');
            """)
            self.before = self.main.read_bytes()
            db.execute("UPDATE visits SET url=2")
        self.current = self.main.read_bytes()
        self.assertEqual(len(self.current), 3 * 512)
        self.first = (1, self.before[:512])
        self.second = (2, self.before[512:1024])
        self.third = (3, self.before[1024:])
        self.valid = segment([self.second, self.first])

    def recover(self, data, **kwargs):
        self.sidecar.write_bytes(data)
        return history_journal.recover(self.main, self.sidecar, self.result, **kwargs)

    def reject(self, data, reason=None):
        with self.assertRaisesRegex(ValueError, reason or "."):
            self.recover(data)
        self.assertFalse(self.result.exists())

    def test_real_sqlite_journals_agree_with_sqlite_on_disposable_copies(self):
        # Capture the journal during a synthetic transaction. Pair it with
        # the resulting pages to model an interruption before unlink.
        for page in (512, 4096, 65536):
            with self.subTest(page=page):
                dbfile = self.root / f"Source{page}"
                with closing(sqlite3.connect(dbfile, isolation_level=None)) as db:
                    db.executescript(f"""
                        PRAGMA page_size={page};
                        PRAGMA auto_vacuum=NONE;
                        PRAGMA journal_mode=DELETE;
                        PRAGMA synchronous=OFF;
                        CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER);
                        INSERT INTO visits VALUES(1, 1);
                    """)
                    before = dbfile.read_bytes()
                    db.executescript("""
                        BEGIN IMMEDIATE;
                        UPDATE visits SET url=2;
                        PRAGMA user_version=17;
                    """)
                    data = dbfile.with_name(dbfile.name + "-journal").read_bytes()
                    db.commit()
                main = dbfile.read_bytes()
                self.assertNotEqual(main, before)
                self.main.write_bytes(main)
                self.result = self.root / f"View{page}"
                info = self.recover(data)
                self.assertEqual(info["Page size"], page)
                self.assertEqual(info["Journal pages"], 2)
                self.assertEqual(info["Journal segments"], 1)
                self.assertEqual(info["Record count mode"], "To end of file")
                self.assertNotIn(str(self.root), json.dumps(info))
                self.assertEqual(self.result.read_bytes(), before)
                self.assertEqual(self.main.read_bytes(), main)
                self.assertEqual(self.sidecar.read_bytes(), data)
                # Only SQLite's own synthetic data goes to this oracle.
                other = self.root / f"Oracle{page}"
                other.write_bytes(main)
                other.with_name(other.name + "-journal").write_bytes(data)
                with closing(sqlite3.connect(other)) as oracle:
                    self.assertEqual(oracle.execute("SELECT url FROM visits").fetchone(), (1,))
                self.assertEqual(other.read_bytes(), self.result.read_bytes())

    def test_segment_alignment_and_order_with_per_header_nonce(self):
        a = segment([self.second], nonce=16384)
        b = segment([self.first], nonce=27)
        info = self.recover(a + bytes(-len(a) % 512) + b)
        self.assertEqual(info["Journal segments"], 2)
        self.assertEqual(info["Journal pages"], 2)
        self.assertEqual(self.result.read_bytes(), self.before)

    def test_repeated_header_blocks_with_large_sector(self):
        for count in (2, MASK):
            with self.subTest(count=count):
                self.result = self.root / f"View{count}"
                info = self.recover(segment([self.first, self.second], count=count, sector=4096, repeats=True))
                self.assertEqual(info["Sector size"], 4096)
                self.assertEqual(self.result.read_bytes(), self.before)

    def test_truncate_newly_appended_pages(self):
        self.main.write_bytes(put(self.current, 28, 4) + bytes(512))
        info = self.recover(self.valid)
        self.assertEqual(info["Original database pages"], 3)
        self.assertEqual(self.result.read_bytes(), self.before)

    def test_shrunk_main_needs_coverage_of_every_missing_page(self):
        self.main.write_bytes(put(self.current[:1024], 28, 2))
        self.reject(self.valid, "lacks pages")
        self.recover(segment([self.third, self.second, self.first]))
        self.assertEqual(self.result.read_bytes(), self.before)

    def test_wraparound_and_checksum_overflow(self):
        self.main.write_bytes(generation(self.current, 0))
        # Exercise two unsigned checksum samples in unused space on page 2.
        before = bytearray(self.before)
        before[512 + 112] = 255
        before[512 + 312] = 128
        old = generation(bytes(before), MASK)
        data = segment([(1, old[:512]), (2, old[512:1024])], nonce=MASK)
        self.assertEqual(int.from_bytes(data[-4:], "big"), 382)
        self.recover(data)
        self.assertEqual(self.result.read_bytes(), old)

    def test_equal_generation_requires_identical_first_page(self):
        self.main.write_bytes(put(self.before, 60, 9))
        self.reject(self.valid, "same change counter")
        self.main.write_bytes(self.before)
        self.recover(self.valid)
        self.assertEqual(self.result.read_bytes(), self.before)

    def test_invalid_magic_and_terminal_super_journal(self):
        for raw in (b"", bytes(28), bytes(512), self.valid[:19], b"badMagic" + self.valid[8:]):
            with self.subTest(size=len(raw)):
                self.reject(raw)
        self.reject(self.valid + b"untrusted" + MAGIC, "super-journal")

    def test_count_and_dimension_bounds(self):
        for offset, value in ((8, 0), (8, 1), (8, 3), (8, MASK - 1), (16, 0), (16, 4),
                              (16, MASK), (20, 0), (20, 16), (20, 513), (20, 131072),
                              (24, 0), (24, 1024), (24, MASK)):
            with self.subTest(offset=offset, value=value):
                self.reject(put(self.valid, offset, value))

    def test_bad_record_or_incomplete_tail_discards_whole_candidate(self):
        first = segment([self.first])
        aligned = first + bytes(-len(first) % 512)
        damaged = bytearray(self.valid)
        damaged[512 + 4 + 312] ^= 1
        for i, raw in enumerate((
            damaged, self.valid[:-1], self.valid + b"\x00", self.valid + b"junk",
            self.valid[:-1] + bytes([self.valid[-1] ^ 1]), put(self.valid, 28, 1),
            put(self.valid, 8, MASK) + b"\x00", aligned + segment([self.second], count=MASK),
            aligned + segment([self.second], pages=4), aligned + segment([self.second], sector=1024),
            aligned + segment([self.first]), aligned, aligned + bytes(512),
            aligned + segment([self.second])[:-1], first + b"\xff" + aligned[len(first)+1:] + segment([self.second]),
        )):
            with self.subTest(i=i):
                self.reject(raw)

    def test_unknown_generation_invalid_page_ids_and_duplicate_pages(self):
        self.reject(segment([self.second]), "Missing journal page 1")
        for n in (0, 2, 4, 0x00200001, MASK):
            with self.subTest(n=n):
                self.reject(put(self.valid, 512 + 520, n), "Duplicate|out-of-range")
        old = int.from_bytes(self.before[24:28], "big")
        self.reject(segment([(1, generation(self.first[1], old - 1))]), "Stale")

    def test_reject_unrelated_schema_or_incompatible_database(self):
        for offset in (0, 16, 18, 22, 28, 40, 56, 68, 72, 92, 500):
            with self.subTest(offset=offset):
                changed = bytearray(self.before[:512])
                changed[offset] ^= 1
                self.reject(segment([(1, changed), self.second]))
        self.main.write_bytes(self.current[:18] + b"\x02\x02" + self.current[20:])
        self.reject(self.valid, "rollback mode")
        self.main.write_bytes(self.current[:-1])
        self.reject(self.valid, "page count")

    def test_size_limit_on_inputs_and_candidate(self):
        with patch.object(history_journal, "_LIMIT", 1500):
            self.reject(self.valid, "limit")
            self.reject(segment([self.first]), "limit")
            self.main.write_bytes(put(self.current[:1024], 28, 2))
            self.reject(segment([self.first]), "oversized")

    def test_cancellation_removes_only_our_partial_file(self):
        def cancel():
            if self.result.exists():
                raise RuntimeError("Cancelled")

        with self.assertRaisesRegex(RuntimeError, "Cancelled"):
            self.recover(self.valid, check=cancel)
        self.assertFalse(self.result.exists())
        self.assertEqual(self.main.read_bytes(), self.current)
        self.assertEqual(self.sidecar.read_bytes(), self.valid)

    def test_exclusive_output_never_replaces_inputs(self):
        for target in (self.main, self.sidecar, self.result):
            with self.subTest(target=target.name):
                self.result.write_bytes(b"preserve")
                self.sidecar.write_bytes(self.valid)
                with self.assertRaises(FileExistsError):
                    history_journal.recover(self.main, self.sidecar, target)
                self.assertEqual(self.main.read_bytes(), self.current)
                self.assertEqual(self.sidecar.read_bytes(), self.valid)
                self.assertEqual(self.result.read_bytes(), b"preserve")
