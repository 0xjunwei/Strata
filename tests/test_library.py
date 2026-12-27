import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import case
from strata.library import browser_inventory, inventory


class LibraryTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "Local #1.sqlite"
        self.recent = [{"path": str(self.path), "title": "Local"}]
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(case.SCHEMA + case.SOURCE_TOTALS + """
                INSERT INTO info VALUES ('Local', 0);
                INSERT INTO sources (kind,issues) VALUES ('USN Journal',1),('MFT',0),('USN Journal',2),('MFT',5);
                INSERT INTO source_totals(source_id,n,first,last) VALUES (1,3,'2024-03','2024-05'),(2,2,NULL,NULL),(3,5,'2024-02','2024-04');
            """)

    def query(self):
        card, = inventory(self.root, self.recent)
        return card

    def change(self, sql):
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(sql)

    def test_aggregates_cached_totals_without_reading_events(self):
        before = self.path.stat()
        connect = sqlite3.connect
        reads = set()

        def checked(address, **kwargs):
            self.assertTrue(address.endswith("?mode=ro&immutable=1"))
            db = connect(address, **kwargs)

            def authorize(action, table, *args):
                if action == sqlite3.SQLITE_READ:
                    reads.add(table)
                return sqlite3.SQLITE_OK

            db.set_authorizer(authorize)
            return db

        with patch("strata.library.sqlite3.connect", checked):
            card = self.query()
        self.assertEqual(card["status"], "ready")
        self.assertEqual(card["records"], 10)
        self.assertEqual(card["bytes"], before.st_size)
        self.assertIsNone(card["format"])
        self.assertEqual(card["kinds"], [
            dict(kind="MFT", n=2, inputs=2, issues=5, first=None, last=None),
            dict(kind="USN Journal", n=8, inputs=2, issues=3, first="2024-02", last="2024-05"),
        ])
        self.assertNotIn("events", reads)
        self.assertEqual(self.path.stat().st_mtime_ns, before.st_mtime_ns)

    def test_browser_spans_keep_ticks_and_exclude_unverified_ranges(self):
        def stamp(tick, suffix="Z"):
            return f"2024-01-01T00:00:00.{tick:07}{suffix}"

        big = 2**53 + 1
        self.change("CREATE TABLE inventory_totals(kind,inputs,n,issues,first,last)")
        with closing(sqlite3.connect(self.path)) as db:
            db.executemany("INSERT INTO inventory_totals VALUES (?,1,?,?,?,?)", [
                ("MFT", big, big, stamp(1), stamp(2)),
                ("USN Journal", 2, 0, stamp(2, "+00:00"), stamp(5, "+00:00")),
                ("Local", 1, 0, stamp(6, ""), stamp(7, "")),
                ("Invalid", 1, 0, stamp(6), stamp(7, "1Z")),
                ("Missing", 1, 0, None, None),
            ])
            db.commit()
        before = self.path.read_bytes()
        card, = browser_inventory(self.root, self.recent)
        rows = {row["kind"]: row for row in card["kinds"]}
        self.assertEqual(rows["MFT"]["span"], [0, 25])
        self.assertEqual(rows["USN Journal"]["span"], [25, 100])
        for kind in ("Local", "Invalid", "Missing"):
            self.assertNotIn("span", rows[kind])
        self.assertEqual(rows["Local"]["first"], stamp(6, ""))
        self.assertEqual(rows["USN Journal"]["last"], stamp(5, "+00:00"))
        self.assertEqual(card["records"], str(big + 5))
        self.assertEqual(rows["MFT"]["n"], str(big))
        self.assertEqual(rows["MFT"]["issues"], str(big))
        self.assertEqual(self.query()["records"], big + 5)
        self.assertEqual(self.path.read_bytes(), before)

    def test_large_legacy_inventory_preserves_totals(self):
        self.change("""WITH RECURSIVE seq(i) AS (
                       VALUES (1) UNION ALL SELECT i+1 FROM seq WHERE i<20000)
                       INSERT INTO sources(kind) SELECT 'Zone.Identifier' FROM seq;
                       INSERT INTO source_totals(source_id,n,first,last) SELECT id,1,NULL,NULL FROM sources WHERE id>4;""")
        card = self.query()
        self.assertEqual(card["status"], "ready")
        self.assertEqual(card["records"], 20010)
        self.assertEqual(card["kinds"][-1]["inputs"], 20000)

    def test_new_inventory_is_bounded_by_kind_instead_of_stream_count(self):
        self.change("""DROP TABLE source_totals;
                       CREATE TABLE historical(event_id INTEGER PRIMARY KEY,path TEXT,status TEXT);
                       WITH RECURSIVE seq(i) AS (
                       VALUES (1) UNION ALL SELECT i+1 FROM seq WHERE i<100000)
                       INSERT INTO sources(kind) SELECT 'Zone.Identifier' FROM seq;
                       INSERT INTO events(source_id,entity,name,path,action)
                       SELECT id,'zone:'||id,'x','x','Zone identifier' FROM sources WHERE id>4;""")
        with closing(sqlite3.connect(self.path)) as db:
            db.create_function("fold", 1, str.casefold)
            db.executescript(case.INDEXES)
        with patch("strata.library._counts", side_effect=AssertionError("Unbounded source scan")):
            card = self.query()
        self.assertEqual(card["status"], "ready")
        self.assertEqual(card["records"], 100000)
        self.assertEqual(card["kinds"][-1], dict(kind="Zone.Identifier", n=100000,
                         inputs=100000, issues=0, first=None, last=None))
        self.assertEqual(card["kinds"][0]["issues"], 5)

    def test_rejects_invalid_inventory_totals(self):
        self.change("CREATE TABLE inventory_totals(kind,inputs,n,issues,first,last)")
        for row in (("MFT", 0, 1, 0, None, None), ("MFT", 1, -1, 1, None, None),
                    ("MFT", 1, 1, -1, None, None), ("MFT", 1, 1, 0, "later", "earlier")):
            with self.subTest(row=row), closing(sqlite3.connect(self.path)) as db:
                db.execute("DELETE FROM inventory_totals")
                db.execute("INSERT INTO inventory_totals VALUES (?,?,?,?,?,?)", row)
                db.commit()
                self.assertEqual(self.query()["status"], "unavailable")
        self.change("""DROP TABLE inventory_totals;
                       CREATE VIEW inventory_totals AS SELECT * FROM events""")
        self.assertEqual(self.query()["status"], "unavailable")

    def test_provenance_exposes_only_volume_fields(self):
        image = dict(format="VMDK", disk_size=1024, serial="A000", volume=2)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO provenance VALUES (?)", (json.dumps(dict(image, parts=["private"])),))
        card = self.query()
        self.assertEqual({key: card[key] for key in image}, image)
        self.assertNotIn("private", str(card))
        self.change("DROP TABLE source_totals")
        card = self.query()
        self.assertEqual(card["status"], "legacy")
        self.assertIsNone(card["records"])

    def test_external_and_malformed_recents_do_not_touch_filesystem(self):
        entries = [{"path": p, "title": "Other"} for p in (
            str(self.root.parent / "external.sqlite"), str(self.root / "sub" / "nested.sqlite"),
            "relative.sqlite", "//host/share/file.sqlite", r"\\host\share\file.sqlite",
            str(self.root / ".." / "escape.sqlite"), "file:///x.sqlite", "\x00", 42)]
        with patch.object(Path, "lstat", side_effect=AssertionError), \
                patch.object(Path, "stat", side_effect=AssertionError), \
                patch("strata.library.sqlite3.connect", side_effect=AssertionError):
            cards = inventory(self.root, entries)
        self.assertEqual([c["status"] for c in cards], ["external", "external"])
        self.assertTrue(all(c["records"] is None and c["bytes"] is None for c in cards))

    def test_missing_bad_and_linked_cases(self):
        bad = self.root / "bad.sqlite"
        bad.write_bytes(b"not SQLite")
        paths = [bad, self.root / "absent.sqlite", self.root / "text.txt"]
        try:
            link = self.root / "link.sqlite"
            link.symlink_to(self.path)
            paths.append(link)
        except OSError:
            pass  # Windows can disable unprivileged symlinks.
        cards = inventory(self.root, [{"path": str(p), "title": p.stem} for p in paths] + self.recent)
        self.assertEqual([c["status"] for c in cards], ["unavailable"] * len(paths) + ["ready"])

    def test_rejects_forged_and_excessive_metadata(self):
        self.change("UPDATE source_totals SET n=-1")
        self.assertEqual(self.query()["status"], "unavailable")
        self.change("UPDATE source_totals SET n=1; UPDATE sources SET kind=zeroblob(500000)")
        self.assertEqual(self.query()["status"], "unavailable")
        self.change("UPDATE sources SET kind='MFT'; DROP TABLE source_totals;"
                    "CREATE VIEW source_totals AS SELECT source_id,count(*) n,min(time) first,"
                    " max(time) last FROM events GROUP BY source_id")
        self.assertEqual(self.query()["status"], "unavailable")
