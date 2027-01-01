"""Synthetic util-linux Lastlog2 snapshots, including malformed SQLite fields."""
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
                    relationship_keys, sample_ext4, sample_unix, timeline, unix_artifacts as ua)
from strata.manager import readonly


class Lastlog2Tests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "input"
        self.main = self.folder / "var/lib/lastlog/lastlog2.db"
        sample_unix.lastlog2(self.main)
        self.dest = self.root / "single.sqlite"
        self.book = notebook.Notebook(self.root / "notes")

    def edit(self, sql):
        with closing(sqlite3.connect(self.main)) as db:
            db.executescript(sql)

    def parse(self, check=lambda: None):
        rows, warnings = [], []

        def emit(path, action, locator, meta, *, time):
            rows.append((path, time, meta, locator))

        ua.lastlog2(io.BytesIO(self.main.read_bytes()), emit, warnings.append, check=check)
        return rows, warnings

    def test_default_path_invalid_wal_and_no_lookups(self):
        before = self.main.read_bytes()
        sidecar = sample_unix.put(self.folder, "var/lib/lastlog/lastlog2.db-wal", b"OMIT_TOKEN")
        for name in ("lastlog2.db", "var/lib/lastlog2.db", "var/lib/lastlog/Lastlog2.db.bak"):
            sample_unix.put(self.folder, name, b"OMIT_TOKEN")
        with patch("socket.getaddrinfo", side_effect=AssertionError("unexpected lookup")):
            source, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual(source["kind"], ua.LASTLOG2)
        self.assertEqual(source["issues"], 1)
        self.assertEqual(source["history"]["state"], "skipped")
        self.assertEqual(source["sha256"], sha256(before).hexdigest())
        self.assertEqual(self.main.read_bytes(), before)
        self.assertEqual(sidecar.read_bytes(), b"OMIT_TOKEN")
        self.assertFalse(self.main.with_name("lastlog2.db-shm").exists())
        self.assertNotIn(b"OMIT_TOKEN", self.dest.read_bytes())
        with closing(readonly(self.dest)) as db:
            query = {"principal": "Vale", "ip": "2001:0db8::27"}
            row, = timeline.page(db, query)["records"]
            self.assertEqual(row["time"], "2038-01-19T03:14:08.0000000Z")
            self.assertEqual(row["locator"], "Lastlog2 · rowid 23")
            data = json.loads(row["details"])
            self.assertEqual(data["Unix seconds"], 2147483648)
            self.assertEqual(data["PAM service"], "sshd")
            self.assertEqual(data["Terminal"], "pts/9")
            self.assertIn("WAL excluded", data["Database view"])
            self.assertNotIn("UID", data)
            for args in ({"principal": "vale"}, {"pid": "23"}, {"activity": "network"}, {"q": "OMIT_TOKEN"}):
                self.assertFalse(timeline.page(db, args)["total"])
            for fmt in ("csv", "json"):
                out = b"".join(timeline.export(db, query, fmt))
                for marker in (b"rowid 23", b"2147483648", b"Vale", source["sha256"].encode()):
                    self.assertIn(marker, out)
                self.assertNotIn(b"OMIT_TOKEN", out)

    def test_time_boundaries_field_limits_and_invalid_rows(self):
        self.edit("""
            DELETE FROM Lastlog2;
            INSERT INTO Lastlog2 VALUES
              ('Last',253402300799,NULL,NULL,NULL),
              ('Beyond',253402300800,NULL,NULL,NULL),
              ('Wide',9223372036854775807,NULL,NULL,NULL),
              ('Epoch',0,'pts/3',NULL,NULL),
              ('Negative',-1,NULL,NULL,NULL),
              ('Missing',NULL,NULL,NULL,NULL),
              ('Real',1.5,NULL,NULL,NULL),
              ('Bad','OMIT_TOKEN',x'FF',CAST(x'FF' AS TEXT),hex(zeroblob(999))),
              ('Line',1,'pts'||char(10)||'OMIT_TOKEN','',NULL),
              (NULL,42,NULL,NULL,NULL), (' ',42,NULL,NULL,NULL),
              (CAST(x'FF' AS TEXT),42,NULL,NULL,NULL), ('name'||char(0),42,NULL,NULL,NULL);
        """)
        rows, warnings = self.parse()
        self.assertEqual(len(rows), 9)
        self.assertEqual(rows[0][1], "9999-12-31T23:59:59.0000000Z")
        self.assertEqual(rows[-1][1], "1970-01-01T00:00:01.0000000Z")
        self.assertEqual(rows[2][2]["Unix seconds"], 2**63-1)
        for _, instant, fields, _ in rows[1:-1]:
            self.assertIsNone(instant)
            self.assertIn("Time status", fields)
        self.assertNotIn("Unix seconds", rows[-2][2])
        for field in ("Remote host", "Terminal", "PAM service"):
            self.assertNotIn(field, rows[-2][2])
        self.assertNotIn("OMIT_TOKEN", json.dumps([rows, warnings]))
        self.assertEqual(sum("Row omitted" in w for w in warnings), 4)
        summary, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual(summary["issues"], len(warnings))
        with closing(readonly(self.dest)) as db:
            self.assertEqual(timeline.histogram(db, {"kind": ua.LASTLOG2})["undated"], 7)
            self.assertEqual(timeline.page(db, {"time_scope": "undated"})["total"], 7)

    def test_reject_views_rowid_shadows_generated_columns_and_wrong_schema(self):
        for ddl in ("VIEW Lastlog2 AS SELECT 1 AS Name", "TABLE Lastlog2(Name TEXT, Time INTEGER)",
                    "TABLE Lastlog2(Name TEXT, Time INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT)",
                    "TABLE Lastlog2(Name TEXT PRIMARY KEY, Time INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT, rowid TEXT)",
                    "TABLE Lastlog2(Name TEXT PRIMARY KEY, Time INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT) WITHOUT ROWID",
                    "TABLE Lastlog2(Name TEXT PRIMARY KEY, Time INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT AS (TTY))"):
            with self.subTest(ddl=ddl):
                self.main.unlink()
                self.edit("CREATE " + ddl)
                with self.assertRaises(ValueError):
                    self.parse()

    def test_cancel_and_row_limit(self):
        self.edit("INSERT INTO Lastlog2 VALUES ('Other', 22, NULL, NULL, NULL)")
        with patch.object(ua, "_MAX", 1):
            rows, warnings = self.parse()
            self.assertEqual([r[0] for r in rows], ["Vale"])
            self.assertIn("limit", warnings[0])
        with self.assertRaises(InterruptedError):
            self.parse(check=unittest.mock.Mock(side_effect=InterruptedError))

    def test_host_mentions_only_and_masked_review(self):
        self.edit("""INSERT INTO Lastlog2 VALUES
            ('tool.exe',1,'192.0.2.19','Example.test','192.0.2.20'),
            ('192.0.2.18',2,NULL,NULL,NULL);""")
        case.build(self.folder, self.dest)
        items = observables.parse("domain,example.test\nip,2001:db8::27\nip,192.0.2.18\nip,192.0.2.19\n"
                                  "ip,192.0.2.20\nfilename,tool.exe\ntcp,[2001:db8::27]:22")
        result, = indicators.scan([self.dest], items)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [1, 1, 0, 0, 0, 0, 0])
        self.assertIn("Lastlog2", " ".join(result["warnings"]))
        for mode, value in (("ip", "2001:db8::27"), ("domain", "EXAMPLE.TEST")):
            row, = investigation.scan([self.dest], mode, value)["records"]
            self.assertFalse(row["host"])
            self.assertEqual(row["stages"], [])
            self.assertEqual(row["matches"], {"Remote host": row["details"]["Remote host"]})
            with closing(readonly(self.dest)) as db:
                record, = notebook.records(db, [row["id"]])
            self.assertTrue(relationship_keys.extract(record, mode))
            self.assertFalse(relationship_keys.extract(record, "tcp"))
        self.assertFalse(investigation.scan([self.dest], "network")["records"])
        args = dict(scope="timeline", filters={"kind": ua.LASTLOG2}, paths=True)
        masked = json.dumps(assistant.preview(self.dest, self.book, args))
        for marker in ("Vale", "sshd", "tool.exe", "2001:db8", "192.0.2", "Example.test"):
            self.assertNotIn(marker, masked)
        expanded = json.dumps(assistant.preview(self.dest, self.book, dict(args, details=True)))
        self.assertIn("Vale", expanded)
        self.assertIn("sshd", expanded)
        self.assertNotIn("OMIT_TOKEN", expanded)

    def test_ext4_and_folder_findings_and_exports(self):
        before = self.main.read_bytes()
        image = bytes(sample_ext4.image(payload=before, name=b"lastlog2.db", directory=b"var/lib/lastlog"))
        disk = sample_unix.put(self.root, "fixture.raw", image)
        paths = [self.dest, self.root / "disk.sqlite"]
        case.build(self.folder, paths[0])
        case.build(disk, paths[1])
        saved = [p.read_bytes() for p in paths]
        report = investigation.scan(paths, "linux", "Vale")
        self.assertEqual([r["case_index"] for r in report["records"]], [0, 1])
        self.assertIn("WAL", report["limits"])
        for row in report["records"]:
            self.assertEqual(row["matches"], {"User": "Vale"})
            self.assertEqual(row["sha256"], sha256(before).hexdigest())
            self.book.save(paths[row["case_index"]], row["id"], "Verify independently")
        self.assertEqual(report["records"][1]["details"]["Inode"], "11")
        self.assertEqual(report["records"][1]["source"], "/var/lib/lastlog/lastlog2.db")
        csv_rows = list(csv.DictReader(io.StringIO(investigation.export_csv(report).decode("utf-8-sig"))))
        self.assertEqual(len(csv_rows), 2)
        for scope in ("events", "findings"):
            args = dict(scope=scope, kind=ua.LASTLOG2, principal="Vale", ip="2001:db8::27")
            result = combined.page(paths, args, lambda _: self.book)
            self.assertEqual(len(result["records"]), 2)
            for fmt in ("csv", "json"):
                out = b"".join(combined.export(paths, args, lambda _: self.book, fmt, result["fingerprint"]))
                self.assertIn(b"Lastlog2", out)
                self.assertIn(sha256(before).hexdigest().encode(), out)
                self.assertEqual(b"Verify independently" in out, scope == "findings")
        self.assertEqual([p.read_bytes() for p in paths], saved)
        self.assertEqual(disk.read_bytes(), image)
