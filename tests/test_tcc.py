"""Synthetic privacy settings only. Never open a live TCC store."""
from contextlib import closing
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, indicators, investigation, notebook, observables,
                    sample_apfs, sample_unix, tcc, timeline)
from strata.manager import readonly


class PrivacySettings(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "input"
        self.main = self.folder / "Library/Application Support/com.apple.TCC/TCC.db"
        sample_unix.tcc(self.main)
        self.dest = self.root / "case.sqlite"
        self.notes = notebook.Notebook(self.root / "library")

    def edit(self, sql):
        with closing(sqlite3.connect(self.main)) as db:
            db.executescript(sql)

    def read(self, check=lambda: None):
        rows, warnings = [], []
        def emit(path, action, locator, data, *, time):
            rows.append((path, action, locator, data, time))
        tcc.read(io.BytesIO(self.main.read_bytes()), emit, warnings.append, check=check)
        return rows, warnings

    def test_read_only_folder_scope_and_exports(self):
        raw = self.main.read_bytes()
        sample_unix.put(self.folder, "TCC.db", raw)
        wal = self.main.with_name("TCC.db-wal")
        wal.write_bytes(b"OMIT_TOKEN")
        with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected lookup")):
            source, = case.build(self.folder, self.dest)["sources"]
        self.assertEqual(self.main.read_bytes(), raw)
        self.assertEqual(wal.read_bytes(), b"OMIT_TOKEN")
        self.assertFalse(self.main.with_name("TCC.db-shm").exists())
        self.assertNotIn(b"OMIT_TOKEN", self.dest.read_bytes())
        self.assertEqual(source["kind"], tcc.KIND)
        self.assertEqual(source["sha256"], sha256(raw).hexdigest())
        self.assertEqual(source["issues"], 1)
        with closing(readonly(self.dest)) as db:
            query = {"activity": "privacy"}
            self.assertEqual(timeline.page(db, query)["total"], 2)
            self.assertEqual(timeline.histogram(db, query)["dated"], 1)
            row, = timeline.page(db, dict(query, time_scope="dated"))["records"]
            self.assertEqual((row["time"], row["path"]), ("2025-01-01T00:00:00.0000000Z", "org.example.viewer"))
            self.assertEqual(timeline.page(db, dict(query, start="2025-01-01"))["records"], [row])
            data = json.loads(row["details"])
            self.assertEqual(data["TCC service"], "kTCCServiceCamera")
            self.assertEqual(data["Stored decision"], "Allowed")
            self.assertEqual(data["Decision field"], "auth_value")
            self.assertEqual(data["Authorization reason code"], "2")
            self.assertEqual(data["Recorded timestamp"], "1735689600")
            self.assertIn("WAL excluded", data["Database view"])
            other, = timeline.page(db, dict(query, time_scope="undated"))["records"]
            data = json.loads(other["details"])
            self.assertIsNone(other["time"])
            self.assertEqual(other["path"], "kTCCServiceMicrophone")
            self.assertEqual(data["Client form"], "Path omitted")
            self.assertEqual(data["Stored decision"], "Denied")
            self.assertEqual(data["Recorded timestamp"], "0")
            self.assertNotIn("Client bundle ID", data)
            for filters in ({"activity": "launch"}, {"activity": "visit"}, {"q": "OMIT_TOKEN"},
                            {"principal": "org.example.viewer"}):
                self.assertEqual(timeline.page(db, filters)["total"], 0)
            for fmt in ("csv", "json"):
                export = b"".join(timeline.export(db, query, fmt))
                for value in (b"org.example.viewer", b"Path omitted", b"access \xc2\xb7 rowid 1",
                              b"1735689600", b"auth_value", source["sha256"].encode()):
                    self.assertIn(value, export)
                self.assertNotIn(b"OMIT_TOKEN", export)

    def test_different_meaning_of_code_one_and_missing_clock(self):
        self.edit("UPDATE access SET auth_value=rowid*2-1")
        (one, three), _ = self.read()
        self.assertEqual(one[3]["Stored decision"], "Unknown")
        self.assertEqual(three[3]["Stored decision"], "Limited")
        self.edit("""DROP TABLE access;
            CREATE TABLE access(service,client,client_type,allowed);
            INSERT INTO access VALUES('kTCCServiceCamera','org.example.viewer',0,1),
                                     ('kTCCServiceCamera','org.example.other',0,0);""")
        rows, warnings = self.read()
        self.assertEqual(warnings, [])
        self.assertEqual([r[3]["Stored decision"] for r in rows], ["Allowed", "Not allowed"])
        for _, _, _, data, time in rows:
            self.assertIsNone(time)
            self.assertIn("Missing last_modified", data["Time status"])
            self.assertEqual(data["Decision field"], "allowed")
        case.build(self.folder, self.dest)
        row, = investigation.scan([self.dest], "macos", "Allowed")["records"]
        self.assertEqual(row["path"], "org.example.viewer")

    def test_malformed_fields_and_bounds(self):
        self.edit("""UPDATE access SET rowid=9007199254740993,client='/OMIT_TOKEN',auth_value=99,
                         last_modified=9223372036854775807 WHERE rowid=1;
            UPDATE access SET client_type=7,auth_value='OMIT_TOKEN',last_modified=42.5 WHERE rowid=2;
            INSERT INTO access(service) VALUES ('<OMIT_TOKEN>'),(CAST(X'FF' AS TEXT)),(zeroblob(2048));""")
        rows, warnings = self.read()
        self.assertNotIn("OMIT_TOKEN", str((rows, warnings)))
        self.assertEqual(len(rows), 2)
        self.assertEqual(sum("unsupported service" in w for w in warnings), 3)
        for _, _, _, data, time in rows:
            self.assertIsNone(time)
            self.assertEqual(data["Stored decision"], "Unresolved")
            self.assertEqual(data["Client form"], "Unresolved client")
        self.assertNotIn("Recorded timestamp", rows[0][3])
        self.assertEqual(rows[1][3]["Recorded timestamp"], "9223372036854775807")
        self.assertEqual(rows[1][2], "access · rowid 9007199254740993")

    def test_unsupported_or_ambiguous_schema(self):
        for ddl in ("CREATE VIEW access AS SELECT 1", "CREATE TABLE access(service,client,client_type)",
                    "CREATE TABLE access(service,client,client_type,allowed,auth_value)",
                    "CREATE TABLE access(service,client,client_type,allowed,ROWID)",
                    "CREATE TABLE access(service,client,client_type,allowed AS (1))",
                    "CREATE TABLE access(service PRIMARY KEY,client,client_type,allowed) WITHOUT ROWID"):
            with self.subTest(ddl=ddl):
                self.edit("DROP TABLE access; " + ddl)
                with self.assertRaises(ValueError):
                    self.read()
                if "VIEW" in ddl:
                    self.edit("DROP VIEW access; CREATE TABLE access(dummy)")

    def test_limits_and_cancellation(self):
        with patch.object(tcc, "LIMIT", 1):
            rows, warnings = self.read()
            self.assertEqual(len(rows), 1)
            self.assertIn("limit", " ".join(warnings))
        def cancel():
            raise InterruptedError("Cancel")
        with self.assertRaises(InterruptedError):
            self.read(check=cancel)

    def test_scoped_review_and_untrusted_case_metadata(self):
        case.build(self.folder, self.dest)
        for paths in (True, False):
            args = dict(scope="timeline", filters={"activity": "privacy"}, paths=paths)
            masked = json.dumps(assistant.preview(self.dest, self.notes, args))
            self.assertNotIn("org.example.viewer", masked)
            self.assertNotIn("kTCCService", masked)
            details = json.dumps(assistant.preview(self.dest, self.notes, dict(args, details=True)))
            self.assertIn("kTCCServiceCamera", details)
            self.assertNotIn("OMIT_TOKEN", details)
        path, action, loc, data, time = self.read()[0][0]
        self.assertEqual(tcc.verified_fields(action, time, loc, path, dict(data, User="OMIT_TOKEN")), data)
        for key, val in (("Stored decision", "Denied"), ("Decision code", "1"), ("Recorded timestamp", None),
                         ("Access rowid", []), ("Client bundle ID", "/OMIT_TOKEN"), ("Decision field", {})):
            self.assertFalse(tcc.verified_fields(action, time, loc, path, {**data, key: val}))
        self.assertFalse(tcc.verified_fields(action, time, "access · rowid 2", path, data))

    def test_no_execution_or_host_inference(self):
        case.build(self.folder, self.dest)
        items = observables.parse("domain,org.example.viewer\nfilename,org.example.viewer")
        result, = indicators.scan([self.dest], items)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [0, 0])
        for mode, name in (("domain", "org.example.viewer"), ("macos", "viewer"), ("macos", "OMIT_TOKEN"),
                           ("macos", "org.example.Viewer"), ("network", "")):
            self.assertFalse(investigation.scan([self.dest], mode, name)["records"])
        for label, key in (("TCC service", "kTCCServiceCamera"), ("Client bundle ID", "org.example.viewer"),
                           ("Stored decision", "Allowed")):
            hit, = investigation.scan([self.dest], "macos", key)["records"]
            self.assertEqual(hit["matches"], {label: key})
            self.assertFalse(hit["host"])
            self.assertFalse(hit["stages"])

    def test_apfs_combined_findings_and_citations(self):
        raw = self.main.read_bytes()
        case.build(self.folder, self.dest)
        before = self.dest.read_bytes()
        image, other = self.root / "volume.raw", self.root / "volume.sqlite"
        disk = sample_apfs.image(directory="Library/Application Support/com.apple.TCC", name="TCC.db", payload=raw)
        image.write_bytes(disk)
        case.build(image, other)
        self.assertEqual(image.read_bytes(), disk)
        cases = [self.dest, other]
        hits = investigation.scan(cases, "macos", "org.example.viewer")
        self.assertEqual(len(hits["records"]), 2)
        for label in ("Inode", "Inode byte offset", "Filesystem UUID", "Container UUID", "Checkpoint XID", "Volume XID"):
            self.assertTrue(hits["records"][1]["details"][label])
        self.assertNotIn(b"OMIT_TOKEN", investigation.export_csv(hits))
        query = {"activity": "privacy", "time_scope": "undated"}
        page = combined.page(cases, query, lambda _: self.notes)
        self.assertEqual(len(page["records"]), 2)
        for row in page["records"]:
            self.assertEqual(row["sha256"], sha256(raw).hexdigest())
            self.notes.save(cases[row["case_index"]], row["id"], "Check scope")
        query["scope"] = "findings"
        findings = combined.page(cases, query, lambda _: self.notes)
        self.assertEqual(len(findings["records"]), 2)
        for fmt in ("csv", "json"):
            export = b"".join(combined.export(cases, query, lambda _: self.notes, fmt, findings["fingerprint"]))
            if fmt == "json":
                self.assertEqual([r["locator"] for r in json.loads(export)["records"]], ["access · rowid 2"] * 2)
            else:
                self.assertIn("access · rowid 2".encode(), export)
            for value in (b"Check scope", b"Path omitted", b"Decision field"):
                self.assertIn(value, export)
            self.assertNotIn(b"OMIT_TOKEN", export)
        self.assertEqual(self.dest.read_bytes(), before)
