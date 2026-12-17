"""Synthetic Chromium History main databases. All URLs are inert evidence."""
import io
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import downloads, visits


TABLES = """
    CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
                        from_visit INTEGER, transition INTEGER, visit_duration INTEGER);
    CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, last_visit_time INTEGER);
    CREATE TABLE visit_source(id INTEGER PRIMARY KEY, source INTEGER);
"""


class VisitTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.file = self.root / "History"
        self.events = []
        self.warnings = []

    def fixture(self, sql):
        with closing(sqlite3.connect(self.file)) as db:
            db.executescript(sql)

    def collect(self, **options):
        def emit(url, action, locator, meta, *, time):
            self.assertEqual(action, "Browser visit")
            self.assertEqual(url, meta["URL"])
            self.assertEqual(locator, "visits.id=" + meta["Visit ID"])
            self.events.append((meta, time))

        with self.file.open("rb") as stream:
            visits.read(stream, emit, self.warnings.append, **options)

    def test_one_record_per_visit_precise_ids_and_time_from_visits_only(self):
        self.fixture(TABLES + """
            INSERT INTO urls VALUES
                (9007199254741007, 'https://example.invalid/Ü?a=1%20b#Frag', 'Überblick', 999),
                (123, 'https://unused.invalid/', 'Unvisited', 777);
            INSERT INTO visits VALUES
                (9007199254740993,9007199254741007,11644473600123456,0,0x32000001,9007199254740995),
                (9007199254740994,9007199254741007,11644473601000001,9007199254740993,0,0);
        """)
        self.collect()
        (first, start), (second, later) = self.events
        self.assertEqual(start, "1970-01-01T00:00:00.1234560Z")
        self.assertEqual(later, "1970-01-01T00:00:01.0000010Z")
        self.assertEqual(first["Visit time (raw)"], "11644473600123456")
        self.assertEqual(first["Visit ID"], "9007199254740993")
        self.assertEqual(first["URL ID"], "9007199254741007")
        self.assertEqual(first["URL"], "https://example.invalid/Ü?a=1%20b#Frag")
        self.assertEqual(first["Title"], "Überblick")
        self.assertEqual(first["Transition"], "Typed")
        self.assertEqual(first["Transition qualifiers"], "From address bar, Chain start, Chain end")
        self.assertEqual(first["Duration (µs)"], "9007199254740995")
        self.assertNotIn("From visit ID", first)
        self.assertEqual(second["From visit ID"], first["Visit ID"])
        self.assertEqual(second["Transition"], "Link")
        self.assertEqual(second["Duration (µs)"], "0")
        self.assertEqual(second["Visit source"], "Browsed (default, no source row)")
        self.assertNotIn("Visit source code", second)
        self.assertEqual(self.warnings, [])

    def test_signed_server_redirect_and_unknown_bits(self):
        self.fixture(TABLES + """
            INSERT INTO urls VALUES(1,'about:blank','',0);
            INSERT INTO visits VALUES(1,1,1,0,-1610612736,0), (2,1,2,1,0x808001ff,0),
                                     (3,1,3,2,0x40000007,0), (4,1,4,3,4294967296,0);
        """)
        self.collect()
        first, second, third, fourth = [row for row, _ in self.events]
        self.assertEqual(first["Transition code"], -1610612736)
        self.assertEqual(first["Transition qualifiers"], "Chain end, Server redirect")
        self.assertEqual(first["Transition"], "Link")
        self.assertEqual(second["Transition"], "Unknown")
        self.assertEqual(second["Transition qualifiers"], "Blocked, Server redirect, Unknown bits 0x00000100")
        self.assertEqual(third["Transition qualifiers"], "Client redirect")
        self.assertEqual(third["Transition"], "Form submit")
        self.assertNotIn("Transition", fourth)
        self.assertIn("visits.id=4: invalid transition", self.warnings)

    def test_synced_originator_ids_and_opener_are_distinct_from_local_referrer(self):
        self.fixture(TABLES + """
            ALTER TABLE visits ADD COLUMN opener_visit;
            ALTER TABLE visits ADD COLUMN originator_cache_guid;
            ALTER TABLE visits ADD COLUMN originator_visit_id;
            ALTER TABLE visits ADD COLUMN originator_from_visit;
            ALTER TABLE visits ADD COLUMN originator_opener_visit;
            ALTER TABLE visits ADD COLUMN is_known_to_sync;
            ALTER TABLE visits ADD COLUMN external_referrer_url;
            INSERT INTO urls VALUES(1,'https://example.invalid','test',0);
            INSERT INTO visits VALUES
                (7,1,1,2,3,100,4,'remote',50,51,52,1,''),
                (8,1,2,0,3,100,0,'',0,0,0,1,'https://external.invalid/'),
                (9,1,3,0,3,100,0,'remote',12,13,14,1,NULL);
            INSERT INTO visit_source VALUES (7,0);
        """)
        self.collect()
        remote, local, ambiguous = [row for row, _ in self.events]
        self.assertEqual(remote["Visit source code"], 0)
        self.assertEqual(remote["Visit source"], "Synced")
        self.assertEqual(remote["From visit ID"], "2")
        self.assertEqual(remote["Opener visit ID"], "4")
        self.assertEqual(remote["Originator cache GUID"], "remote")
        self.assertEqual(remote["Originator visit ID"], "50")
        self.assertEqual(remote["Originator from visit ID"], "51")
        self.assertEqual(remote["Originator opener visit ID"], "52")
        self.assertTrue(local["Known to sync"])
        self.assertEqual(local["Visit source"], "Browsed (default, no source row)")
        self.assertEqual(local["External referrer URL"], "https://external.invalid/")
        self.assertNotIn("From visit ID", local)
        self.assertNotIn("Opener visit ID", local)
        self.assertEqual(ambiguous["Visit source"], "Unknown")
        self.assertNotIn("From visit ID", ambiguous)
        self.assertEqual(self.warnings, [])

    def test_sources_unknown_value_preserved(self):
        self.fixture(TABLES + """
            INSERT INTO urls VALUES(42,'file:///C:/download.txt',NULL,0);
            INSERT INTO visit_source VALUES (1,1),(2,2),(3,3),(4,4),(5,5),(6,6),(7,7),(8,82);
            INSERT INTO visits SELECT id,42,1,NULL,0,0 FROM visit_source;
        """)
        self.collect()
        self.assertEqual([row["Visit source"] for row, _ in self.events], [
            "Browsed", "Extension", "Firefox import", "Internet Explorer import", "Safari import",
            "Actor", "OS migration import", "Unknown",
        ])
        self.assertEqual(self.events[-1][0]["Visit source code"], 82)
        self.assertEqual(self.warnings, [])

    def test_missing_optional_tables_and_columns(self):
        self.fixture("""
            CREATE TABLE visits(id,url,visit_time);
            CREATE TABLE urls(id,url);
            INSERT INTO visits VALUES(1,10,11644473600000000);
            INSERT INTO urls VALUES(10,'https://example.invalid/');
        """)
        self.collect()
        (meta, timestamp), = self.events
        self.assertEqual(timestamp, "1970-01-01T00:00:00.0000000Z")
        self.assertEqual(meta["Visit source"], "Unknown")
        for field in ("Title", "Transition", "Duration (µs)", "From visit ID"):
            self.assertNotIn(field, meta)
        self.assertEqual(self.warnings, [])

    def test_corrupt_source_keys_suppress_default_without_losing_supported_sources(self):
        self.fixture(TABLES + """
            DROP TABLE visit_source;
            CREATE TABLE visit_source(id,source);
            INSERT INTO urls VALUES(1,'https://example.invalid/',NULL,0);
            INSERT INTO visits VALUES (1,1,1,0,0,0), (2,1,2,1,0,0), (3,1,3,2,0,0);
            INSERT INTO visit_source VALUES ('1',0), (2,2), (3,9223372036854775807);
        """)
        self.collect()
        self.assertEqual([r["Visit source"] for r, _ in self.events], ["Unknown", "Extension", "Unknown"])
        self.assertIn("Invalid visit_source.id", self.warnings[0])
        self.assertIn("visits.id=3", self.warnings[1])

    def test_incomplete_source_schema_preserves_visits_without_attribution(self):
        self.fixture(TABLES + """
            DROP TABLE visit_source;
            CREATE TABLE visit_source(id INTEGER PRIMARY KEY, other);
            INSERT INTO urls VALUES(1,'https://example.invalid/',NULL,0);
            INSERT INTO visits VALUES(1,1,1,0,1,0);
        """)
        self.collect()
        self.assertEqual(self.events[0][0]["Visit source"], "Unknown")
        self.assertIn("Missing visit_source columns", self.warnings[0])

    def test_ambiguous_ids_cannot_fan_out_into_new_observations(self):
        self.fixture("""
            CREATE TABLE visits(id,url,visit_time);
            CREATE TABLE urls(id,url);
            CREATE TABLE visit_source(id,source);
            INSERT INTO visits VALUES (1,10,1),(1,11,2),(2,11,3),(3,10,4),(4,12,5),
                                      (5,'10',6),('6',10,7),(7,10,8),(8,13,9);
            INSERT INTO urls VALUES (10,'good'), (11,'left'), (11,'right'), ('13','text');
            INSERT INTO visit_source VALUES (3,0),(3,1),(7,2);
        """)
        self.collect()
        self.assertEqual([(r["Visit ID"], r["Visit source"]) for r, _ in self.events],
                         [("3", "Unknown"), ("7", "Extension")])
        issues = " ".join(self.warnings)
        self.assertIn("Duplicate visits.id=1", issues)
        self.assertIn("visits.id=2: missing, invalid or ambiguous URL ID", issues)
        self.assertIn("visits.id=3: duplicate or invalid visit_source", issues)
        self.assertIn("Invalid visits.id", issues)

    def test_bad_timestamps_retained_undated_without_guessing(self):
        self.fixture(TABLES + """
            INSERT INTO urls VALUES(1,'https://example.invalid/',NULL,11644473600000000);
            INSERT INTO visits VALUES(1,1,0,0,0,1),(2,1,-1,0,0,1),(3,1,9223372036854775807,0,0,1),
                                     (4,1,'text',0,0,1),(5,1,NULL,0,0,1),(6,1,1,0,0,1);
        """)
        self.collect()
        self.assertEqual([time for _, time in self.events], [None] * 5 + ["1601-01-01T00:00:00.0000010Z"])
        self.assertEqual(self.events[2][0]["Visit time (raw)"], "9223372036854775807")
        self.assertEqual(len(self.warnings), 5)

    def test_malformed_optional_fields_and_invalid_urls(self):
        self.fixture(TABLES + """
            ALTER TABLE visits ADD COLUMN is_known_to_sync;
            INSERT INTO urls VALUES(1,'good',cast(x'ff' AS TEXT),0),(2,x'ffff','binary',0),
                   (3,cast(x'610062' as TEXT),NULL,0),(4,'excessive',NULL,0),(5,'ok','oversized',0);
            INSERT INTO visits VALUES(1,1,1,-1,'X',-2,2),(2,2,1,0,0,0,1),(3,3,1,0,0,0,0),
                   (4,4,1,0,0,0,1),(5,5,1,0,0,0,0);
            INSERT INTO visit_source VALUES(1,NULL);
        """)
        with patch.object(downloads, "MAX_TEXT", 5):
            self.collect()
        first, last = [row for row, _ in self.events]
        self.assertEqual(first["URL"], "good")
        self.assertEqual(last["URL"], "ok")
        self.assertEqual(first["Visit source"], "Unknown")
        for field in ("Title", "Transition", "Duration (µs)", "From visit ID", "Known to sync"):
            self.assertNotIn(field, first)
        self.assertNotIn("Title", last)
        self.assertEqual(len(self.warnings), 10)

    def test_requires_ordinary_tables_and_usable_schema(self):
        with self.assertRaises(ValueError):
            visits.read(io.BytesIO(b"not sqlite"), self.fail, self.fail)
        for sql in ("", "DROP TABLE visits", "DROP TABLE urls",
                    "DROP TABLE urls; CREATE TABLE urls(id, unrelated)",
                    "DROP TABLE visits; CREATE VIEW visits AS SELECT 1 id, 1 url, 1 visit_time",
                    "DROP TABLE urls; CREATE TABLE urls(id, url TEXT AS ('computed'))",
                    "DROP TABLE visit_source; CREATE VIEW visit_source AS SELECT 1 id, 1 source"):
            with self.subTest(sql=sql), self.assertRaises(ValueError):
                self.file.unlink(missing_ok=True)
                self.fixture((TABLES if sql else "CREATE TABLE unrelated(x);") + sql)
                self.collect()
        self.assertEqual(self.events, [])

    def test_ignore_live_wal_dont_modify_evidence(self):
        self.fixture(TABLES + """
            INSERT INTO urls VALUES(1,'https://example.invalid/',NULL,0);
            INSERT INTO visits VALUES(1,1,1,0,1,0);
        """)
        with closing(sqlite3.connect(self.file)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("INSERT INTO visits VALUES(2,1,2,1,0,0)")
            db.commit()
            before = {p: p.read_bytes() for p in self.root.iterdir()}
            self.collect()
            self.assertEqual(before, {p: p.read_bytes() for p in self.root.iterdir()})
            self.assertEqual([r["Visit ID"] for r, _ in self.events], ["1"])

    def test_cancellation_and_case_write_failures_propagate(self):
        self.fixture(TABLES + """
            INSERT INTO urls VALUES(1,'https://example.invalid/',NULL,0);
            INSERT INTO visits VALUES(1,1,1,0,1,0),(2,1,2,1,0,0);
        """)

        def cancel():
            if self.events:
                raise RuntimeError("stop import")

        def fail(*args, **kwargs):
            raise sqlite3.OperationalError("case is full")

        with patch.object(downloads, "TemporaryDirectory", lambda **kw: TemporaryDirectory(dir=self.root, **kw)):
            with self.assertRaisesRegex(RuntimeError, "stop import"):
                self.collect(check=cancel)
            with self.file.open("rb") as stream, self.assertRaisesRegex(sqlite3.OperationalError, "case is full"):
                visits.read(stream, fail, self.fail)
            self.assertEqual(list(self.root.iterdir()), [self.file])

    def test_interrupt_inside_sqlite_join(self):
        self.fixture("""
            CREATE TABLE visits(id,url,visit_time);
            CREATE TABLE urls(id,url);
            INSERT INTO urls VALUES(1,'https://example.invalid/');
            WITH RECURSIVE ids(x) AS (SELECT 4096 UNION ALL SELECT x-1 FROM ids WHERE x>1)
            INSERT INTO visits SELECT x,1,x FROM ids;
        """)

        def cancel():
            raise RuntimeError("cancel query")

        with self.assertRaisesRegex(RuntimeError, "cancel query"):
            next(downloads._history(self.file, self.warnings.append, cancel, visits._records))
