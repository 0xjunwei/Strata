"""Synthetic Safari download lists. No access to browser profiles."""
from contextlib import closing
import csv
from datetime import datetime
from hashlib import sha256
import io
import json
from pathlib import Path
import plistlib
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, indicators, investigation, notebook, observables,
                    relationship_keys, report, safari_downloads as sd, sample_apfs, sample_unix, timeline)
from strata.manager import readonly


def plist(*entries, fmt=plistlib.FMT_BINARY):
    return plistlib.dumps({"DownloadHistory": list(entries)}, fmt=fmt)


def read(raw, check=lambda: None):
    rows, warnings = [], []

    def add(path, action, loc, meta, *, time):
        rows.append((path, action, loc, meta, time))

    sd.read(io.BytesIO(raw), add, warnings.append, check=check)
    return rows, warnings


class SafariPlistTests(unittest.TestCase):
    def test_clocks_are_distinct_and_missing_dates_are_undated(self):
        rows, warnings = read(sample_unix.SAFARI_DOWNLOADS)
        self.assertEqual(warnings, [])
        added, finished, undated = rows
        self.assertEqual(added[:3], ("files.example · Review.zip", "Safari download added",
                                    "DownloadHistory[0] · DownloadEntryDateAddedKey"))
        self.assertEqual(finished[2], "DownloadHistory[0] · DownloadEntryDateFinishedKey")
        self.assertEqual(added[-1], "2025-01-02T11:22:30.1250000Z")
        self.assertEqual(finished[-1], "2025-01-02T11:22:35.0000000Z")
        self.assertEqual(added[3]["Date bits"], struct.pack(">d", 757509750.125).hex())
        self.assertEqual(added[3]["Progress bytes"], "2048")
        self.assertEqual(undated[2], "DownloadHistory[1]")
        self.assertEqual(undated[3]["Expected bytes"], "Unknown (-1)")
        self.assertIsNone(undated[-1])
        self.assertNotIn("OMIT_TOKEN", str(rows))

    def test_preserve_fraction_and_warn_without_reordering_keys(self):
        xml = plist({sd.ADDED: datetime(2025, 2, 1), sd.FINISHED: datetime(2025, 2, 1)},
                    {sd.FINISHED: datetime(2025, 2, 2)}, fmt=plistlib.FMT_XML)
        xml = xml.replace(b"01T00:00:00Z", b"01T00:00:00.000000001Z", 1).replace(
            b"02T00:00:00Z", b"30T00:00:00Z")
        rows, warnings = read(xml)
        self.assertEqual(len(warnings), 2)
        self.assertEqual([r[-1] for r in rows], ["2025-02-01T00:00:00.000000001Z",
                                               "2025-02-01T00:00:00.0000000Z", None])
        self.assertEqual(rows[0][3]["Precision"], "9 fractional digits")
        self.assertIn("Finish precedes addition", rows[1][3].values())
        self.assertEqual(rows[2][3]["Recorded timestamp"], "2025-02-30T00:00:00Z")
        self.assertNotIn("Entry clocks", rows[2][3])

    def test_partial_and_nonfinite_clocks_keep_original_bits(self):
        stamp = datetime(2001, 1, 1, 0, 0, 1)
        raw = plist({sd.ADDED: stamp, sd.FINISHED: "OMIT_TOKEN"}, {sd.FINISHED: stamp})
        for value in (float("inf"), float("nan"), 1.0000000001):
            bits = struct.pack(">d", value)
            rows, warnings = read(raw.replace(b"\x33" + struct.pack(">d", 1.), b"\x33" + bits))
            self.assertEqual(len(warnings), 3)
            self.assertEqual(rows[0][3]["Date bits"], bits.hex())
            self.assertTrue(all(r[-1] is None for r in rows))
            self.assertNotIn("OMIT_TOKEN", str((rows, warnings)))
        rows, warnings = read(raw)
        self.assertEqual(len(warnings), 1)
        self.assertEqual(rows[0][-1], rows[2][-1])
        self.assertIsNone(rows[1][-1])

    def test_projection_limits_and_exact_wide_counts(self):
        for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
            good = {"DownloadEntryPath": "/OMIT_TOKEN/レビュー.zip", "DownloadEntryURL":
                    "https://OMIT_TOKEN@Files.Example:443/" + "x"*800 + "?OMIT_TOKEN#OMIT_TOKEN",
                    "DownloadEntryProgressTotalToLoad": 2**64-1, "DownloadEntryProgressBytesSoFar": 2**53+1}
            rows, warnings = read(plist(good, {"DownloadEntryURL": "https://[::1]bad/OMIT_TOKEN"},
                {"DownloadEntryURL": "file:///OMIT_TOKEN", "DownloadEntryProgressBytesSoFar": True},
                {"DownloadEntryPath": "https://OMIT_TOKEN"}, {"DownloadEntryBookmarkBlob": b"OMIT_TOKEN"},
                {"DownloadEntryURL": "https://files.example/" + "x"*65536}, fmt=fmt))
            self.assertEqual(rows[0][0], "Files.Example · レビュー.zip")
            self.assertEqual(rows[0][3]["Expected bytes"], str(2**64-1))
            self.assertEqual(rows[0][3]["Progress bytes"], str(2**53+1))
            self.assertTrue(all("Web host" not in r[3] for r in rows[1:]))
            self.assertNotIn("OMIT_TOKEN", str((rows, warnings)))
            self.assertEqual(len(warnings), 5)

    def test_malformed_roots_duplicate_keys_cancellation_and_limits(self):
        item = b"<key>DownloadEntryURL</key><string>https://files.example</string>"
        root = b"<key>DownloadHistory</key><array><dict>" + item*2 + b"</dict></array>"
        rows, warnings = read(b"<plist><dict>"+root+b"</dict></plist>")
        self.assertFalse(rows)
        self.assertEqual(len(warnings), 1)
        for raw in (b"bplist00", b"bplist00"+b"\0"*39, b"<plist><dict>"+root*2+b"</dict></plist>",
                    b'<!DOCTYPE a [<!ENTITY a "text">]><plist><array/></plist>', plistlib.dumps([]),
                    plistlib.dumps({"DownloadHistory": "wrong type"})):
            with self.assertRaises(ValueError):
                read(raw)
        with patch.object(sd, "_MAX_ENTRIES", 1), self.assertRaises(ValueError):
            read(sample_unix.SAFARI_DOWNLOADS)
        with patch.object(sd, "_MAX_BYTES", 15), self.assertRaises(ValueError):
            read(sample_unix.SAFARI_DOWNLOADS)
        shared = {"DownloadEntryURL": "https://files.example/"+"x"*60000}
        rows, warnings = read(plist(*[shared]*400))
        self.assertLess(len(rows), 400)
        self.assertIn("reference limit", warnings[-1])

        def cancel():
            raise InterruptedError

        with self.assertRaises(InterruptedError):
            read(sample_unix.SAFARI_DOWNLOADS, cancel)


class SafariCases(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "inputs"
        self.raw = sample_unix.SAFARI_DOWNLOADS
        self.source = sample_unix.put(self.folder, "Library/Safari/Downloads.plist", self.raw)
        sample_unix.put(self.folder, "Other/Downloads.plist", self.raw)
        self.path = self.root / "safari.sqlite"
        self.book = notebook.Notebook(self.root / "notes")

    def test_labels_filters_indicator_roles_and_masking(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected lookup")):
            info = case.build(self.folder, self.path)
        source, = info["sources"]
        self.assertEqual((source["n"], source["undated"]), (3, 1))
        self.assertEqual(source["sha256"], sha256(self.raw).hexdigest())
        self.assertNotIn(b"OMIT_TOKEN", self.path.read_bytes())
        self.assertEqual(self.source.read_bytes(), self.raw)
        with closing(readonly(self.path)) as db:
            self.assertEqual(timeline.page(db, {"activity": "download", "q": "review.zip"})["total"], 2)
            self.assertEqual(timeline.page(db, {"activity": "visit"})["total"], 0)
            self.assertEqual(timeline.page(db, {"activity": "launch"})["total"], 0)
            self.assertEqual(timeline.page(db, {"ip": "2001:0db8::42"})["total"], 1)
            rows = notebook.records(db, [1, 2, 3])
            self.assertEqual(len(rows), 3)
            for row in rows:
                key, = relationship_keys.extract(row)
                self.assertIn(key.kind, ("domain", "ip"))
                self.assertIn(sd.CAUTION, key.caution)
            data = json.loads(b"".join(timeline.export(db, {"activity": "download"}, "json")))
            self.assertEqual([r["time"] for r in rows], [r["time"] for r in data["records"]])
        parsed = observables.parse("domain,files.example\ndomain,Review.zip\nfilename,Review.zip\nip,2001:db8::42")
        result, = indicators.scan([self.path], parsed)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [2, 0, 0, 1])
        self.assertIn(sd.CAUTION, result["warnings"])
        self.assertFalse(investigation.scan([self.path], "network")["records"])
        self.assertEqual(len(investigation.scan([self.path], "macos", "Review.zip")["records"]), 2)
        args = dict(scope="timeline", filters={"activity": "download"}, paths=True)
        masked = json.dumps(assistant.preview(self.path, self.book, args))
        for value in ("files.example", "Review.zip", "2001:db8"):
            self.assertNotIn(value, masked)
        preview = json.dumps(assistant.preview(self.path, self.book, dict(args, details=True)))
        self.assertIn("Review.zip", preview)
        self.assertNotIn("OMIT_TOKEN", preview)

    def test_folder_and_apfs_combined_findings(self):
        disk = sample_apfs.image(directory="Library/Safari", name="Downloads.plist", payload=self.raw)
        image, peer = self.root / "disk.raw", self.root / "apfs.sqlite"
        image.write_bytes(disk)
        case.build(self.folder, self.path)
        case.build(image, peer)
        paths = [self.path, peer]
        before = [p.read_bytes() for p in paths]
        scan = investigation.scan(paths, "domain", "FILES.EXAMPLE")
        self.assertEqual(len(scan["records"]), 4)
        self.assertEqual(scan["records"][-1]["details"]["Inode"], "17")
        for row in scan["records"]:
            self.assertEqual(row["sha256"], sha256(self.raw).hexdigest())
            self.book.save(paths[row["case_index"]], row["id"], "Verify provenance")
        html = report.render(self.book.report(peer))
        self.assertIn(b"DownloadEntryDateFinishedKey", html)
        self.assertIn(b"Verify provenance", html)
        self.assertNotIn(b"OMIT_TOKEN", html)
        for scope in ("events", "findings"):
            args = dict(scope=scope, activity="download", q="Review.zip")
            data = combined.page(paths, args, lambda _: self.book)
            self.assertEqual(len(data["records"]), 4)
            for fmt in ("csv", "json"):
                raw = b"".join(combined.export(paths, args, lambda _: self.book, fmt, data["fingerprint"]))
                self.assertNotIn(b"OMIT_TOKEN", raw)
                self.assertEqual(b"Verify provenance" in raw, scope == "findings")
                rows = (json.loads(raw)["records"] if fmt == "json" else
                        list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))))
                for field in ("sha256", "locator", "time"):
                    self.assertEqual([r[field] for r in rows], [r[field] for r in data["records"]])
        self.assertEqual(before, [p.read_bytes() for p in paths])
        self.assertEqual(image.read_bytes(), disk)
