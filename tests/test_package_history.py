"""Synthetic package histories. Never open a system log, receipt store or package manager."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import plistlib
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, install_history, investigation, notebook,
                    sample_apfs, sample_ext4, sample_unix as sample, timeline, unix_artifacts as ua)
from strata.manager import readonly


class PackageHistory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.book = notebook.Notebook(self.root/"library")

    def parse(self, raw, reader=install_history.read):
        rows, warnings = [], []
        reader(BytesIO(raw), lambda name, action, locator, data, time=None:
               rows.append((name, action, locator, data, time)), warnings.append, check=lambda: None)
        self.assertNotIn("OMIT_TOKEN", repr((rows, warnings)))
        return rows, warnings

    def test_dpkg_record_roles_and_locations(self):
        for name in ("dpkg.log", "dpkg.log.0", "dpkg.log.180", "dpkg.log.gz", "dpkg.log.1.gz"):
            self.assertEqual(ua.identify((name,)), ua.DPKG)
        for name in ("dpkg.log.1.gz.gz", "dpkg.log.any", "otherdpkg.log"):
            self.assertIsNone(ua.identify((name,)))
        rows, errors = self.parse(sample.DPKG, ua.dpkg)
        self.assertFalse(errors)
        upgrade, status = rows
        self.assertEqual(upgrade[0], "example-tool:amd64")
        self.assertEqual(upgrade[1], "dpkg upgrade recorded")
        self.assertEqual(upgrade[2], f"Line 2 · byte offset {sample.DPKG.index(b'2025', 1)}")
        self.assertEqual(upgrade[3]["Installed version"], "1:2.0-1")
        self.assertEqual(upgrade[3]["Available version"], "1:2.1~rc1-2")
        self.assertNotIn("Package state", upgrade[3])
        self.assertEqual(status[3]["Package state"], "installed")
        self.assertEqual(status[3]["Recorded timestamp"], "2025-10-26 02:15:00")
        self.assertTrue(all(r[-1] is None for r in rows))

    def test_dpkg_omissions_clocks_and_limits(self):
        prefix = b"2025-02-30 12:00:00 "
        rows, issues = self.parse(b"".join(prefix+item+b"\n" for item in (
            b"install xy <none> 2.3", b"remove xy:arm64 2.3 <none>", b"status not-installed xy <none>",
            b"install xy 1 2 OMIT_TOKEN", b"install OMIT_TOKEN 1 2", b"status OMIT_TOKEN xy 2",
            b"configure xy 1 \xff", b"purge x/y 1 <none>", b"unknown OMIT_TOKEN", b"x"*65536)), ua.dpkg)
        self.assertEqual(len(issues), 10)
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(row[3]["Time status"] == "Invalid timestamp" for row in rows))
        with patch.object(ua, "_MAX", 2):
            rows, issues = self.parse(sample.DPKG, ua.dpkg)
            self.assertEqual(len(rows), 1)
            self.assertIn("Line limit", issues[-1])

    def test_binary_and_xml_dates_are_independent_of_examiner_zone(self):
        for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
            example = dict(sample.INSTALL, displayName="Tools / Édition")
            raw = plistlib.dumps([example, example, {"packageIdentifiers": ["org.example.only"]}], fmt=fmt)
            rows, issues = self.parse(raw)
            self.assertEqual(len(issues), 1)
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[0][0], "Tools / Édition")
            self.assertEqual(rows[1][2], "Root array · index 1")
            self.assertEqual(rows[2][0], "org.example.only")
            self.assertIsNone(rows[2][-1])
            if fmt == plistlib.FMT_BINARY:
                self.assertEqual(rows[0][-1], "2025-10-26T01:15:00.1250000Z")
                self.assertIn(bytes.fromhex(rows[0][3]["Date bits"]), raw)
            else:
                raw = raw.replace(b"01:15:00Z", b"01:15:00.000000001Z")
                result = self.parse(raw)[0][0]
                self.assertEqual(result[-1], "2025-10-26T01:15:00.000000001Z")
                self.assertEqual(result[3]["Recorded timestamp"], result[-1])

    def test_multiple_byte_references_and_shared_binary_values(self):
        entries = [dict(sample.INSTALL, displayName=f"Tool {i}") for i in range(300)]
        raw = plistlib.dumps(entries, fmt=plistlib.FMT_BINARY)
        rows, issues = self.parse(raw)
        self.assertEqual(len(rows), 300)
        self.assertFalse(issues)
        self.assertEqual(rows[-1][0], "Tool 299")
        self.assertEqual(rows[-1][2], "Root array · index 299")
        self.assertEqual(rows[0][-1], rows[-1][-1])
        with patch.object(install_history, "_MAX_RECORDS", 299), self.assertRaises(ValueError):
            self.parse(raw)
        # Repeated references must not allow unlimited expansion of stored strings.
        entry = dict(sample.INSTALL, packageIdentifiers=["org.example."+"x"*190]*128)
        repeated = plistlib.dumps([entry]*30, fmt=plistlib.FMT_BINARY)
        with patch.object(install_history, "_MAX_BYTES", len(repeated)):
            rows, issues = self.parse(repeated)
            self.assertLess(len(rows), 30)
            self.assertTrue(issues)

    def test_invalid_dates_stay_visible(self):
        xml = plistlib.dumps([sample.INSTALL])
        for stamp in (b"2025-02-30T01:15:00Z", b"2025-10-26T01:15:00", b"2025-10-26T01:15:00.1234567891Z"):
            rows, issues = self.parse(xml.replace(b"2025-10-26T01:15:00Z", stamp))
            self.assertIsNone(rows[0][-1])
            self.assertEqual(rows[0][3]["Recorded timestamp"], stamp.decode())
            self.assertTrue(issues)
        bits = bytes.fromhex(self.parse(sample.HISTORY)[0][0][3]["Date bits"])
        for number in (float("inf"), float("nan"), 1e-10, -1e30):
            rows, issues = self.parse(sample.HISTORY.replace(bits, struct.pack(">d", number)))
            self.assertTrue(issues)
            self.assertIsNone(rows[0][-1])
        negative = sample.HISTORY.replace(bits, struct.pack(">d", -0.125))
        self.assertEqual(self.parse(negative)[0][0][-1], "2000-12-31T23:59:59.8750000Z")

    def test_malformed_structures_are_bounded(self):
        raw = sample.HISTORY
        for bad in (b"bplist00", raw[:-1], raw[:-24]+b"\xff"*8+raw[-16:], raw[:-8]+bytes(8),
                    plistlib.dumps({}, fmt=plistlib.FMT_BINARY), b"<plist><dict/></plist>",
                    b"<plist><array>"+b"<array>"*40+b"</array>"*40+b"</array></plist>",
                    b'<!DOCTYPE plist [<!ENTITY a "OMIT_TOKEN">]><plist><array/></plist>'):
            with self.assertRaisesRegex(ValueError, "Malformed or unsupported"):
                self.parse(bad)
        with patch.object(install_history, "_MAX_BYTES", len(raw)-1), self.assertRaises(ValueError):
            self.parse(raw)
        for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
            bad = plistlib.dumps([{"displayName": "OMIT_TOKEN", "packageIdentifiers": ["x"]*129},
                                  {"displayName": "OMIT_TOKEN", "processName": 7}, sample.INSTALL], fmt=fmt)
            rows, errors = self.parse(bad)
            self.assertEqual(len(errors), 2)
            self.assertEqual(len(rows), 1)
        xml = plistlib.dumps([sample.INSTALL]).replace(b"<key>Other</key>", b"<key>displayName</key>")
        self.assertFalse(self.parse(xml)[0])

    def test_disk_sources_and_combined_review(self):
        systems = [
            (sample_ext4.image(payload=sample.DPKG, name=b"dpkg.log"), sample.DPKG, 11, ua.DPKG),
            (sample_apfs.image(payload=sample.HISTORY, directory="Receipts", name="InstallHistory.plist"),
             sample.HISTORY, "17", ua.INSTALL)]
        cases = []
        for i, (disk, payload, inode, kind) in enumerate(systems):
            src, path = self.root/f"volume{i}.raw", self.root/f"case{i}.sqlite"
            src.write_bytes(disk)
            case.build(src, path)
            cases.append(path)
            self.assertEqual(src.read_bytes(), disk)
            self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
            with closing(readonly(path)) as db:
                query = {"kind": kind, "time_scope": "dated" if i else "undated"}
                rows = timeline.page(db, query)["records"]
                self.assertEqual(len(rows), 1 if i else 2)
                for row in rows:
                    self.assertEqual(json.loads(row["details"])["Inode"], inode)
                    self.assertEqual(row["sha256"], sha256(payload).hexdigest())
                    self.book.save(path, row["id"], "Check package history")
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, query, fmt))
                    self.assertIn(rows[0]["sha256"].encode(), data)
                    self.assertNotIn(b"OMIT_TOKEN", data)
            preview = {"scope": "findings", "paths": True}
            marker = "org.example.tools" if i else "example-tool"
            self.assertNotIn(marker, json.dumps(assistant.preview(path, self.book, preview)))
            self.assertIn(marker, json.dumps(assistant.preview(path, self.book, dict(preview, details=True))))
        history = investigation.scan(cases, "packages")
        self.assertEqual([r["case_index"] for r in history["records"]], [1, 0, 0])
        self.assertEqual(len(investigation.scan(cases, "packages", start="2000-01-01T00:00")["records"]), 1)
        for term, count in (("example-tool", 2), ("example-tool:amd64", 2), ("1:2.0-1", 1),
                            ("org.example.helper", 1), ("Example Tools", 1), ("example tools", 0)):
            self.assertEqual(len(investigation.scan(cases, "packages", term)["records"]), count)
        self.assertIn("Root array · index 0", investigation.export_csv(history).decode("utf-8-sig"))
        query = {"scope": "findings"}
        page = combined.page(cases, query, lambda _: self.book)
        self.assertEqual(len(page["records"]), 3)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(cases, query, lambda _: self.book, fmt, page["fingerprint"]))
            for marker in (b"Check package history", b"example-tool", b"org.example.tools",
                           b"2025-10-26 02:15:00", b"Root array", b"byte offset", b"Date bits"):
                self.assertIn(marker, data)
            self.assertNotIn(b"OMIT_TOKEN", data)
