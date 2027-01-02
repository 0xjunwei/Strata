"""Synthetic macOS receipts, APFS provenance and scoped install history leads."""
from contextlib import closing
from datetime import datetime
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import plistlib
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import (assistant, case, combined, combined_counts, investigation, mac_receipts as receipts,
                    notebook, report, sample_apfs, sample_unix, timeline, unix_artifacts)
from strata.manager import readonly

ID = "org.example.tools"
NAME = ID+".plist"
DATE = datetime(2025, 10, 27, 3, 4, 5, 125000)
STAMP = "2025-10-27T03:04:05.1250000Z"
BASE = {"PackageIdentifier": ID, "PackageVersion": "2.1.104", "InstallDate": DATE,
        "PackageFileName": "OMIT_FILE", "InstallPrefixPath": "OMIT_PATH", "InstallProcessName": "OMIT_PROCESS",
        "Extra": [b"OMIT_DATA", {"Other": "OMIT_OTHER"}]}
RAW = plistlib.dumps(BASE, fmt=plistlib.FMT_BINARY)
QUERY = {"activity": receipts.MODE}


def fixture(root, name="first", raw=RAW, history=True):
    source = root/name
    folder = source/"private/var/db/receipts"
    folder.mkdir(parents=True)
    (folder/"renamed.plist").write_bytes(raw)
    (folder/"unrelated.bom").write_bytes(b"OMIT_BOM")
    if history:
        log = source/"Library/Receipts/InstallHistory.plist"
        log.parent.mkdir(parents=True)
        log.write_bytes(sample_unix.HISTORY)
    path = root/(name+".sqlite")
    case.build(source, path)
    return path


class Receipts(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def parse(self, raw):
        rows, issues = [], []
        receipts.read(BytesIO(raw), lambda *args, time: rows.append((*args, time)), issues.append,
                      filename=NAME, check=lambda: None)
        row, = rows
        self.assertNotIn("OMIT_", str((row, issues)))
        return row, issues

    def test_binary_object_coordinates_and_xml_fraction(self):
        (name, action, locator, data, time), issues = self.parse(RAW)
        self.assertFalse(issues)
        self.assertEqual((name, action, time), (ID, receipts.ACTION, STAMP))
        for loc, key in ((locator, "PackageIdentifier"), (data["Version location"], "PackageVersion"),
                         (data["Date location"], "InstallDate")):
            self.assertIn(key, loc)
            pos = int(loc.split()[-1])
            if key == "InstallDate":
                self.assertEqual(RAW[pos], 0x33)
                self.assertEqual(RAW[pos+1:pos+9].hex(), data["Date bits"])
            else:
                self.assertIn(BASE[key].encode(), RAW[pos:pos+32])
        xml = plistlib.dumps(BASE).replace(b"03:04:05Z", b"03:04:05.000000001Z")
        (_, _, locator, data, time), issues = self.parse(xml)
        self.assertFalse(issues)
        self.assertEqual(time, "2025-10-27T03:04:05.000000001Z")
        self.assertEqual(data["Recorded timestamp"], time)
        self.assertEqual(locator, "Root dictionary · PackageIdentifier")

    def test_undated_and_unsupported_optional_fields(self):
        for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
            for changed in ({}, {"InstallDate": "OMIT_TEXT"}, {"PackageVersion": 4}, {"PackageVersion": "x"*256}):
                (name, _, _, data, time), issues = self.parse(plistlib.dumps({"PackageIdentifier": ID, **changed}, fmt=fmt))
                self.assertIsNone(time)
                self.assertEqual(name, ID)
                self.assertNotIn("Receipt version", data)
                self.assertEqual(data["Time status"] == "InstallDate absent", "InstallDate" not in changed)
                self.assertTrue(issues)
        xml = plistlib.dumps(BASE).replace(b"2025-10-27", b"2025-02-30")
        (_, _, _, data, time), issues = self.parse(xml)
        self.assertIsNone(time)
        self.assertIn("2025-02-30", data["Recorded timestamp"])
        self.assertEqual(len(issues), 1)

    def test_scope_and_malformed_inputs(self):
        for scope in (("receipts", NAME), (NAME,), ("var", "db", "receipts", ".plist"),
                      ("var", "db", "receipts", "x.bom"), ("var", "db", "receipts", "other", NAME)):
            self.assertNotEqual(unix_artifacts.identify(scope), receipts.KIND)
        self.assertEqual(unix_artifacts.identify(("var", "db", "receipts", NAME)), receipts.KIND)
        for raw in (b"bplist00", RAW[:-4], b"x"*(receipts.LIMIT+1), plistlib.dumps([BASE]),
                    plistlib.dumps({"InstallDate": DATE}), plistlib.dumps(dict(BASE, PackageIdentifier="x/y")),
                    plistlib.dumps(BASE).replace(b"<key>Extra</key>", b"<key>PackageIdentifier</key>"),
                    b'<!DOCTYPE plist [<!ENTITY a "OMIT_TEXT">]><plist><dict/></plist>'):
            with self.assertRaises(ValueError):
                self.parse(raw)

    def test_offline_folder_and_apfs_filters_citations_findings(self):
        path = fixture(self.root)
        image = self.root/"apfs.raw"
        disk = sample_apfs.image(payload=RAW, directory="private/var/db/receipts", name=NAME)
        image.write_bytes(disk)
        volume = self.root/"apfs.sqlite"
        case.build(image, volume)
        self.assertEqual(image.read_bytes(), disk)
        paths = [path, volume]
        before = [p.read_bytes() for p in paths]
        book = notebook.Notebook(self.root/"book")
        digest = sha256(RAW).hexdigest()
        for i, file in enumerate(paths):
            with closing(readonly(file)) as db:
                row, = timeline.page(db, QUERY)["records"]
                self.assertEqual((row["time"], row["sha256"]), (STAMP, digest))
                data = json.loads(row["details"])
                self.assertEqual(data["Filename check"], ("Filename differs from identifier", "Matches identifier")[i])
                self.assertEqual(timeline.histogram(db, QUERY)["dated"], 1)
                self.assertEqual(timeline.page(db, dict(QUERY, time_scope="undated"))["total"], 0)
                if i:
                    self.assertEqual(data["Inode"], "17")
                    self.assertIn("Volume XID", data)
                for fmt in ("json", "csv"):
                    export = b"".join(timeline.export(db, QUERY, fmt))
                    self.assertIn(digest.encode(), export)
                    self.assertIn(data["Date bits"].encode(), export)
                    self.assertIn(row["locator"].encode(), export)
                    self.assertNotIn(b"OMIT_", export)
            book.save(file, row["id"], "Compare identifiers")
            html = report.render(book.report(file))
            self.assertIn(digest.encode(), html)
            self.assertIn(b"InstallDate", html)
            preview = assistant.preview(file, book, {"scope": "findings", "paths": True, "details": True})
            self.assertNotIn(ID, json.dumps(preview))
        review = investigation.scan(paths, "packages", ID)
        self.assertEqual(len(review["records"]), 3)
        first, other = [r["details"] for r in review["records"] if r["kind"] == receipts.KIND]
        self.assertEqual(first["History rows in results"], 1)
        self.assertEqual(other["History rows in results"], 0)
        self.assertEqual(other["Inode"], "17")
        self.assertIn(first["History example"].encode(), investigation.export_csv(review))
        query = dict(QUERY, scope="findings")
        page = combined.page(paths, query, lambda _: book)
        self.assertEqual(len(page["records"]), 2)
        counts = combined_counts.review(paths, dict(query, reviewed=page["fingerprint"]), lambda _: book)
        self.assertEqual(counts["total"], 2)
        for fmt in ("json", "csv"):
            export = b"".join(combined.export(paths, query, lambda _: book, fmt, page["fingerprint"]))
            for marker in (digest.encode(), b"InstallDate", b"Compare identifiers", b"Volume XID"):
                self.assertIn(marker, export)
            self.assertNotIn(b"OMIT_", export)
        self.assertEqual(before, [p.read_bytes() for p in paths])

    def test_repeated_identifiers_count_records_once_and_missing_date_stays_undated(self):
        folder = self.root/"software"
        sample_unix.put(folder, "var/db/receipts/"+NAME, plistlib.dumps({"PackageIdentifier": ID}))
        history = [dict(sample_unix.INSTALL, packageIdentifiers=ids) for ids in ([ID, ID], [ID.upper()], [ID])]
        sample_unix.put(folder, "Library/Receipts/InstallHistory.plist", plistlib.dumps(history))
        path = self.root/"history.sqlite"
        case.build(folder, path)
        result = investigation.scan([path], "packages")
        receipt, = [r for r in result["records"] if r["kind"] == receipts.KIND]
        self.assertIsNone(receipt["time"])
        self.assertEqual(receipt["details"]["History rows in results"], 2)
        with closing(readonly(path)) as db:
            row, = timeline.page(db, dict(QUERY, time_scope="undated"))["records"]
            self.assertEqual(row["id"], receipt["id"])
            self.assertEqual(timeline.histogram(db, QUERY)["undated"], 1)
            self.assertEqual(timeline.page(db, dict(QUERY, time_scope="dated"))["total"], 0)

    def test_exact_filtered_leads_and_inconsistent_receipt(self):
        path = fixture(self.root)
        for mode in ("packages", "macos"):
            self.assertFalse(investigation.scan([path], mode, ID.upper())["records"])
            record, = investigation.scan([path], mode, "2.1.104")["records"]
            self.assertEqual(record["details"]["History rows in results"], 0)
            record, = investigation.scan([path], mode, ID, start="2025-10-27T00:00")["records"]
            self.assertNotIn("History example", record["details"])
        with closing(sqlite3.connect(path)) as db:
            db.execute("UPDATE events SET time=NULL WHERE action=?", (receipts.ACTION,))
            db.commit()
        record, = investigation.scan([path], "packages", ID)["records"]
        self.assertEqual(record["kind"], unix_artifacts.INSTALL)
