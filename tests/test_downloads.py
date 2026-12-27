import io
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import downloads


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.file = self.root / "History"
        self.events = []
        self.warnings = []

    def fixture(self, sql, params=()):
        with closing(sqlite3.connect(self.file)) as db:
            db.executescript(sql)
            for statement, values in params:
                db.execute(statement, values)
            db.commit()

    def collect(self, **options):
        def emit(path, action, locator, details, *, time):
            self.assertEqual(action, "Browser download")
            self.events.append((path, locator, details, time))

        with self.file.open("rb") as stream:
            downloads.read(stream, emit, self.warnings.append, **options)

    def test_modern_history_and_redirects(self):
        target = r"C:\Users\Zoë\Downloads\客户.csv"
        self.fixture("""
            CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid TEXT, target_path TEXT, current_path TEXT,
                state INTEGER, hash BLOB, start_time INTEGER, end_time INTEGER, received_bytes INTEGER,
                total_bytes INTEGER, opened INTEGER, referrer TEXT, tab_url TEXT, last_access_time INTEGER);
            CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT, PRIMARY KEY(id, chain_index));
            INSERT INTO downloads_url_chains VALUES(7,0,'https://unrelated.invalid/'),
                (19,1,'https://cdn.invalid/file'), (19,0,'https://site.invalid/file'),
                (25,0,'https://other.invalid/path');
        """, [("INSERT INTO downloads VALUES(19,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               ("example", target, target + ".crdownload", 4, bytes(range(32)), 11644473600123456,
                11644473601000000, 10, 20, 0, "https://ref.invalid/", "https://tab.invalid/", 0))])
        original = self.file.read_bytes()
        self.collect()
        self.assertEqual(self.warnings, [])
        (path, locator, meta, start), = self.events
        self.assertEqual((path, locator, start), (target, "downloads.id=19", "1970-01-01T00:00:00.1234560Z"))
        self.assertEqual(meta["End time (UTC)"], "1970-01-01T00:00:01.0000000Z")
        self.assertNotIn("Last access time (UTC)", meta)
        self.assertEqual(meta["Start time (raw)"], "11644473600123456")
        self.assertEqual(meta["Current path"], target + ".crdownload")
        self.assertEqual(meta["Download state"], "Interrupted")
        self.assertEqual(meta["Browser SHA-256"], bytes(range(32)).hex())
        self.assertEqual(meta["Received bytes"], 10)
        self.assertEqual(meta["Total bytes"], 20)
        self.assertEqual(meta["URL [0]"], "https://site.invalid/file")
        self.assertEqual(meta["URL [1]"], "https://cdn.invalid/file")
        self.assertEqual(meta["Referrer"], "https://ref.invalid/")
        self.assertEqual(meta["Tab URL"], "https://tab.invalid/")
        self.assertEqual(self.file.read_bytes(), original)
        self.assertEqual(list(self.root.iterdir()), [self.file])

    def test_legacy_schema_uses_unix_seconds(self):
        self.fixture("""
            CREATE TABLE downloads(id INTEGER PRIMARY KEY, full_path TEXT, url TEXT, start_time, end_time, state);
            INSERT INTO downloads VALUES(1,'old.csv','https://example.invalid/file',946684800,0,1);
        """)
        self.collect()
        (path, _, meta, start), = self.events
        self.assertEqual((path, start), ("old.csv", "2000-01-01T00:00:00.0000000Z"))
        self.assertEqual(meta["URL"], "https://example.invalid/file")
        self.assertEqual(meta["Download state"], "Complete")
        self.assertNotIn("End time (UTC)", meta)
        self.assertEqual(self.warnings, [])

    def test_partial_records_timestamps_and_invalid_bytes(self):
        self.fixture("""
            CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path, current_path, start_time, state, hash, tab_url);
            INSERT INTO downloads VALUES
                (1,'','partial.crdownload',0,0,X'',''),
                (2,'target.pdf','',9223372036854775807,2,X'01',CAST(X'ff' AS TEXT)),
                (3,NULL,NULL,0,99,X'',NULL),
                (4,'ok.pdf',NULL,11644473600000000,94,NULL,'');
        """)
        self.collect()
        self.assertEqual([r[0] for r in self.events], ["partial.crdownload", "target.pdf", "ok.pdf"])
        self.assertEqual(self.events[0][2]["Path field"], "current_path")
        self.assertEqual([r[3] for r in self.events], [None, None, "1970-01-01T00:00:00.0000000Z"])
        self.assertEqual(self.events[1][2]["Download state"], "Cancelled")
        self.assertNotIn("Browser SHA-256", self.events[1][2])
        self.assertNotIn("Tab URL", self.events[1][2])
        self.assertEqual(self.events[2][2]["State code"], 94)
        self.assertEqual(self.events[2][2]["Download state"], "Unknown")
        self.assertEqual(len(self.warnings), 4)

    def test_ambiguous_ids_and_redirect_limits(self):
        self.fixture("""
            CREATE TABLE downloads(id, target_path);
            INSERT INTO downloads VALUES(2,'ambiguous-a'),(2,'ambiguous-b'),(7,'file'),(8,'other');
            CREATE TABLE downloads_url_chains(id, chain_index, url);
            INSERT INTO downloads_url_chains VALUES(2,0,'unrelated'), (7,1,'second'), (7,3,'fourth'),
                (8,0,'redirect'), (8,1,'last');
        """)
        with patch.object(downloads, "MAX_URLS", 1):
            self.collect()
        self.assertEqual([r[0] for r in self.events], ["file", "other"])
        self.assertNotIn("URL [0]", self.events[0][2])
        self.assertEqual(self.events[0][2]["URL [1]"], "second")
        self.assertEqual(self.events[1][2]["URL [0]"], "redirect")
        self.assertNotIn("URL [1]", self.events[1][2])
        self.assertEqual(len(self.warnings), 3)

    def test_duplicate_position_has_no_winner_even_with_invalid_data(self):
        for index, value in ((1, "other"), (1, None), (1.0, "other")):
            for reverse in (False, True):
                with self.subTest(index=index, value=value, reverse=reverse):
                    rows = [(1, "first"), (index, value), (2, "last")]
                    if reverse:
                        rows.reverse()
                    with closing(sqlite3.connect(":memory:")) as db:
                        db.execute("CREATE TABLE downloads_url_chains(id, chain_index, url)")
                        db.executemany("INSERT INTO downloads_url_chains VALUES(1,?,?)", rows)
                        warnings = []
                        (_, data), = downloads._chains(db, warnings.append, lambda: None)
                    self.assertEqual(data, {"URL [2]": "last",
                                            "Redirect chain status": downloads.CHAIN_AMBIGUOUS})
                    self.assertEqual(len(warnings), 1)

    def test_reversed_clocks_do_not_replace_browser_state_or_start(self):
        _, _, details = downloads._record(dict(id=1, full_path="file", start_time=2,
                                                end_time=1, state=2), True, {}, self.warnings.append)
        self.assertEqual(details["Download state"], downloads.STATES[2])
        self.assertEqual(details["Download time status"], downloads.REVERSED_TIMES)
        self.assertLess(details["End time (UTC)"], details["Start time (UTC)"])
        self.assertEqual(len(self.warnings), 1)

    def test_wal_is_not_replayed_or_touched(self):
        self.fixture("""
            CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path);
            INSERT INTO downloads VALUES(1,'main.txt');
        """)
        with closing(sqlite3.connect(self.file)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("INSERT INTO downloads VALUES(2,'uncheckpointed.txt')")
            db.commit()
            before = {p: p.read_bytes() for p in self.root.iterdir()}
            self.collect()
            self.assertEqual([r[0] for r in self.events], ["main.txt"])
            self.assertEqual(before, {p: p.read_bytes() for p in self.root.iterdir()})

    def test_bad_headers_and_unsafe_schema(self):
        for blob in (b"not sqlite", b"SQLite format 3\0broken"):
            with self.assertRaises(ValueError):
                downloads.read(io.BytesIO(blob), self.fail, self.warnings.append)
        for sql in ("CREATE TABLE downloads(id, unrelated)",
                    "CREATE VIEW downloads AS SELECT 1 id, 'not a table' target_path",
                    "CREATE TABLE downloads(id, target_path TEXT GENERATED ALWAYS AS ('computed'))",
                    "CREATE TABLE downloads(id,target_path); CREATE VIEW downloads_url_chains AS SELECT 1"):
            with self.subTest(sql=sql), self.assertRaises(ValueError):
                self.file.unlink(missing_ok=True)
                self.fixture(sql)
                self.collect()
        self.assertEqual(self.events, [])

    def test_interrupt_and_output_failure_cleanup(self):
        self.fixture("""
            CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path);
            INSERT INTO downloads VALUES(1,'file.txt');
        """)
        seen = []

        def cancel():
            seen.append(1)
            if len(seen) == 2:
                raise RuntimeError("cancel import")

        with patch.object(downloads, "TemporaryDirectory", lambda **kw: TemporaryDirectory(dir=self.root, **kw)):
            with self.assertRaisesRegex(RuntimeError, "cancel import"):
                self.collect(check=cancel)
            self.assertEqual(list(self.root.iterdir()), [self.file])

            def write_failure(*args, **kwargs):
                raise sqlite3.OperationalError("case write failed")

            with self.file.open("rb") as stream, self.assertRaisesRegex(sqlite3.OperationalError, "case write failed"):
                downloads.read(stream, write_failure, self.warnings.append)
            self.assertEqual(list(self.root.iterdir()), [self.file])

    def test_cancel_inside_sqlite_preserves_original_exception(self):
        # No primary key, so SQLite must sort the IDs before yielding the first row.
        self.fixture("""
            CREATE TABLE downloads(id INTEGER, target_path TEXT);
            WITH RECURSIVE ids(x) AS (SELECT 4096 UNION ALL SELECT x-1 FROM ids WHERE x>1)
            INSERT INTO downloads SELECT x, 'file' FROM ids;
        """)
        def cancel():
            raise RuntimeError("cancelled by investigator")

        with self.assertRaisesRegex(RuntimeError, "cancelled by investigator"):
            next(downloads._history(self.file, self.warnings.append, cancel))
