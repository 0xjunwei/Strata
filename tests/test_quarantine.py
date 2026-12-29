"""Offline Launch Services records. Fixtures contain only synthetic URLs and clocks."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, indicators, investigation, notebook, observables,
                    quarantine, relationship_keys, report, sample_apfs, timeline, unix_artifacts as unix)
from strata.manager import readonly

NAME = "com.apple.LaunchServices.QuarantineEventsV2"
ORIGIN = "https://OMIT_USER:OMIT_TOKEN@Review.Example:8443/OMIT_PATH?q=192.0.2.17#OMIT_TOKEN"
DATA = "http://[2001:db8::42]:8080/OMIT_TOKEN?OMIT_TOKEN"
ROW = 9007199254740993


def fixture(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
            PRAGMA page_size=512;
            CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp,LSQuarantineEventIdentifier,
                LSQuarantineAgentName,LSQuarantineAgentBundleIdentifier,LSQuarantineTypeNumber,
                LSQuarantineOriginURLString,LSQuarantineDataURLString,LSQuarantineSenderAddress);
        """)
        db.execute("INSERT INTO LSQuarantineEvent(rowid,LSQuarantineTimeStamp,LSQuarantineEventIdentifier,"
                   "LSQuarantineAgentName,LSQuarantineAgentBundleIdentifier,LSQuarantineTypeNumber,"
                   "LSQuarantineOriginURLString,LSQuarantineDataURLString,LSQuarantineSenderAddress)"
                   " VALUES(?,?,?,?,?,?,?,?,?)", (ROW, -0.125, "synthetic-1", "Demo", "org.example.demo",
                                                  3, ORIGIN, DATA, "OMIT_MAIL"))


class QuarantineEvents(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "input"
        self.source = self.folder / NAME
        fixture(self.source)
        self.dest = self.root / "case.sqlite"
        self.book = notebook.Notebook(self.root/"notes")

    def read(self, check=lambda: None):
        rows, issues = [], []

        def collect(*args, time=None):
            rows.append((*args, time))

        unix.quarantine(BytesIO(self.source.read_bytes()), collect, issues.append, check=check)
        self.assertNotIn("OMIT_", str((rows, issues)))
        return rows, issues

    def edit(self, sql):
        with closing(sqlite3.connect(self.source)) as db:
            db.executescript(sql)

    def test_selected_fields_exact_rowid_before_epoch_and_main_only(self):
        wal = self.source.with_name(NAME+"-wal")
        wal.write_bytes(b"OMIT_WAL")
        before = self.source.read_bytes()
        with patch("socket.getaddrinfo", side_effect=AssertionError), patch("socket.create_connection", side_effect=AssertionError):
            case.build(self.folder, self.dest)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(wal.read_bytes(), b"OMIT_WAL")
        self.assertNotIn(b"OMIT_", self.dest.read_bytes())
        with closing(readonly(self.dest)) as db:
            row, = timeline.page(db, {"kind": unix.QUARANTINE, "ip": "2001:db8:0:0::42"})["records"]
            meta = json.loads(row["details"])
            self.assertEqual(row["sha256"], sha256(before).hexdigest())
            self.assertEqual(row["locator"], f"LSQuarantineEvent · rowid {ROW}")
            self.assertEqual(meta["Quarantine rowid"], str(ROW))
            self.assertEqual(meta["Origin URL host"], "Review.Example")
            self.assertEqual(meta["Data URL host"], "2001:db8::42")
            self.assertEqual(meta["Origin URL scheme"], "https")
            self.assertEqual(meta["Data URL scheme"], "http")
            self.assertEqual(meta["Clock storage"], "real")
            self.assertEqual(meta["Date bits"], struct.pack(">d", -0.125).hex())
            self.assertEqual(meta["Recorded timestamp"], "-0.125")
            self.assertEqual(row["time"], "2000-12-31T23:59:59.8750000Z")
            self.assertIn("WAL excluded", meta["Database view"])
            for filters in ({"activity": "download"}, {"activity": "visit"}, {"ip": "192.0.2.17"},
                            {"computer": "Review.Example"}, {"q": "OMIT_TOKEN"}):
                self.assertFalse(timeline.page(db, filters)["records"])
            for fmt in ("csv", "json"):
                data = b"".join(timeline.export(db, {"ip": "2001:db8::42"}, fmt))
                for token in ("Origin URL host", "Data URL host", str(ROW), meta["Date bits"]):
                    self.assertIn(token.encode(), data)
                self.assertExcluded(data)

    def assertExcluded(self, data):
        for marker in (b"OMIT_", b":8443", b":8080", b"192.0.2.17", b"://"):
            self.assertNotIn(marker, data)

    def test_invalid_or_unsupported_hosts_and_clocks_stay_visible(self):
        self.edit("""
            DELETE FROM LSQuarantineEvent;
            INSERT INTO LSQuarantineEvent(LSQuarantineTimeStamp,LSQuarantineOriginURLString,LSQuarantineDataURLString)
              VALUES (0,'file:///OMIT_X','ftp://hidden.example/OMIT_X'),
               (1e-10,'http://[::1]OMIT_X','https://bad.example:70000/OMIT_X'),
               ('OMIT_TOKEN',CAST(X'FF' AS TEXT),zeroblob(90000)),
               (252423993600,NULL,'http://a.example@b.example@hidden.example'),
               (NULL,'https://[fe80::1%en0]/',NULL),
               (0.123456789,'https://origin.example/'||hex(zeroblob(32768)),'https://bad.example:0');
            UPDATE LSQuarantineEvent SET LSQuarantineAgentName=zeroblob(120000) WHERE rowid=3;
        """)
        rows, issues = self.read()
        self.assertEqual(len(rows), 6)
        self.assertTrue(issues)
        self.assertTrue(all(not list(quarantine.hosts(r[3])) for r in rows))
        self.assertEqual(rows[0][3]["Origin URL status"], "Outside HTTP and HTTPS scope")
        self.assertEqual(rows[0][3]["Clock storage"], "integer")
        self.assertEqual(rows[0][-1], "2001-01-01T00:00:00.0000000Z")
        self.assertEqual(rows[-1][-1], "2001-01-01T00:00:00.123456789Z")
        self.assertEqual([r[3]["Time status"] for r in rows[1:5]],
                         ["Finer than 1 ns", "Invalid timestamp", "Outside supported UTC range", "Missing timestamp"])
        self.assertTrue(all(r[-1] is None for r in rows[1:5]))
        self.assertNotIn("hidden.example", str((rows, issues)))

    def test_schema_limits_and_cancellation(self):
        def stop():
            raise case.ImportCancelled

        with self.assertRaises(case.ImportCancelled):
            self.read(stop)
        self.edit("""DROP TABLE LSQuarantineEvent;
            CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp);
            INSERT INTO LSQuarantineEvent VALUES(1),(2);""")
        with patch.object(unix, "_MAX", 1):
            rows, issues = self.read()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][3]["Data URL status"], "Column absent")
            self.assertIn("limit", " ".join(issues))
        self.edit("DROP TABLE LSQuarantineEvent; "
                  "CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp, ROWID INTEGER);")
        with self.assertRaises(ValueError):
            self.read()
        self.edit("DROP TABLE LSQuarantineEvent; CREATE VIEW LSQuarantineEvent AS SELECT 1 AS LSQuarantineTimeStamp;")
        with self.assertRaises(ValueError):
            self.read()

    def test_equal_hosts_keep_both_roles_but_count_once(self):
        self.edit("UPDATE LSQuarantineEvent SET LSQuarantineDataURLString='https://review.example/OMIT_PATH';")
        case.build(self.folder, self.dest)
        items = observables.parse("domain,review.example\ndomain,example\ntcp,192.0.2.17:443\nfilename,org.example.demo")
        result, = indicators.scan([self.dest], items)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [1, 0, 0, 0])
        self.assertEqual(result["results"][0]["by_field"], {"Origin and data URL host": 1})
        self.assertIn(quarantine.CAUTION, result["warnings"])
        row, = investigation.scan([self.dest], "domain", "Review.Example")["records"]
        self.assertEqual(row["matches"], {"Origin URL host": "Review.Example", "Data URL host": "review.example"})
        self.assertFalse(row["host"])
        self.assertFalse(row["stages"])
        with closing(readonly(self.dest)) as db:
            entry, = notebook.records(db, [row["id"]])
        key, = relationship_keys.extract(entry)
        self.assertEqual(key.fields, ("Data URL host", "Origin URL host"))
        self.assertIn(quarantine.CAUTION, key.caution)
        self.assertFalse(investigation.scan([self.dest], "network")["records"])

    def test_apfs_combined_review_findings_and_masking(self):
        raw = self.source.read_bytes()
        image, other = self.root / "volume.raw", self.root / "second.sqlite"
        disk = sample_apfs.image(directory="Library/Preferences", name=NAME, payload=raw)
        image.write_bytes(disk)
        case.build(self.folder, self.dest)
        case.build(image, other)
        self.assertEqual(image.read_bytes(), disk)
        paths = [self.dest, other]
        before = [p.read_bytes() for p in paths]
        for mode, term in (("macos", "Review.Example"), ("ip", "2001:db8::42"), ("domain", "review.example")):
            result = investigation.scan(paths, mode, term)
            self.assertEqual(len(result["records"]), 2)
            self.assertEqual(result["records"][-1]["details"]["Inode"], "17")
            self.assertExcluded(investigation.export_csv(result))
        query = {"kind": unix.QUARANTINE, "ip": "2001:db8::42"}
        page = combined.page(paths, query, lambda _: self.book)
        self.assertEqual(len(page["records"]), 2)
        for row in page["records"]:
            self.assertEqual(row["sha256"], sha256(raw).hexdigest())
            self.book.save(paths[row["case_index"]], row["id"], "Compare origin and data fields")
        for path in paths:
            html = report.render(self.book.report(path))
            self.assertIn(b"Review.Example", html)
            self.assertIn(b"Verify file receipt", html)
            self.assertNotIn(b"OMIT_", html)
            for explicit in (True, False):
                options = {"scope": "findings", "paths": True, "details": explicit}
                preview = json.dumps(assistant.preview(path, self.book, options))
                self.assertNotIn("Review.Example", preview)
                self.assertNotIn("2001:db8", preview)
        query["scope"] = "findings"
        page = combined.page(paths, query, lambda _: self.book)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, query, lambda _: self.book, fmt, page["fingerprint"]))
            self.assertIn(b"Compare origin and data fields", data)
            self.assertIn(b"2001:db8::42", data)
            self.assertExcluded(data)
        self.assertEqual([p.read_bytes() for p in paths], before)
