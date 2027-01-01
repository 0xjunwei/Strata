"""Synthetic Volatility CSV and MFT comparisons. Paths never refer to files on the examiner host."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import case, investigation, jobs, sample, windows_handles
from tests.test_handle_names import HEADER, build

NAME = "\\Reports\\Café.TXT"
DEVICE = r"\Device\HarddiskVolume7"


def line(pid, value, label, kind="File"):
    return (f"{pid},reader.exe,0xffff800000000001,{value},{kind},0x120089,{label},OMIT_CMD\r\n").encode()


RAW = (HEADER + line(73, "0x40", DEVICE+NAME) + line(73, "0x44", "C:"+NAME+" ")
       + line(73, "0x48", r"\Device\NamedPipe\Outside") + line(73, "0x50", NAME, "Key")
       + line(0, "0x40", r"\??\D:"+NAME) + line(42, "0x40", NAME.lower())
       + line(43, "0x40", NAME.replace("é", "e\u0301")) + line(44, "0x40", "-"))


def volume(root, number=1, *, duplicate=False, parent=6):
    folder = root / f"volume-{number}"
    folder.mkdir()
    names = ["$MFT", "", "", "", "", ".", "Reports", "Café.TXT"]
    if duplicate:
        names.append(names[-1])
    raw = b"".join(sample.file_record(i, name, "10:00:01", seq=1 if i in (5, 6) else 3,
                                      directory=i in (5, 6), parent=parent if i >= 7 else 5)
                   if name else bytes(1024) for i, name in enumerate(names))
    (folder / "$MFT").write_bytes(raw)
    path = folder.with_suffix(".sqlite")
    case.build(folder, path)
    return path


def pair(root):
    return volume(root), build(root, RAW)


class HandleComparison(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.disk, self.capture = pair(self.root)

    def scan(self, value="73", *paths, **options):
        return investigation.scan(paths or [self.disk, self.capture], windows_handles.MODE, value, **options)

    def test_pid_first_citations_and_undated_coverage(self):
        hashes = [p.read_bytes() for p in (self.disk, self.capture)]
        review = self.scan()
        a, b = review["cases"]
        self.assertEqual((a["mft_names"], b["file_handles"], b["outside_paths"]), (1, 3, 1))
        self.assertEqual((a["undated"], b["undated"]), (1, 3))
        handle, mft, spaced, pipe = review["records"]
        self.assertTrue(all(r["time"] is None and r["host"] is None for r in review["records"]))
        self.assertEqual(handle["matches"], {"PID": "73"})
        self.assertEqual(handle["sha256"], sha256(RAW).hexdigest())
        data = handle["details"]
        self.assertEqual((data["Process"], data["Object name"]), ("reader.exe", DEVICE+NAME))
        self.assertEqual((data["Prefix removed"], data["Volume-relative path"]), (DEVICE, NAME))
        self.assertEqual((handle["locator"], int(data["CSV byte offset"])), ("CSV row 2", len(HEADER)))
        self.assertEqual(data["CSV row bytes"], len(line(73, "0x40", DEVICE+NAME)))
        self.assertEqual(data["Offset"], "0xffff800000000001")
        self.assertEqual(mft["matches"], {"Volume-relative path": NAME})
        self.assertEqual((mft["case_index"], mft["reference"], mft["locator"]), (0, "ntfs:7:3", "FILE 7 · offset 7168"))
        self.assertEqual(mft["sha256"], sha256((self.root / "volume-1/$MFT").read_bytes()).hexdigest())
        self.assertEqual(mft["details"]["Parent reference"], "6:1")
        self.assertEqual(mft["details"]["$SI CreationTime"], "2026-03-12T10:00:01.0000000Z")
        self.assertEqual(mft["details"]["Comparison"], "Path only")
        self.assertEqual(spaced["details"]["Comparison"], "No MFT candidate")
        self.assertEqual(spaced["details"]["Name spacing"], "1 trailing space")
        self.assertEqual(pipe["details"]["Comparison"], "Outside path comparison")
        self.assertNotIn("Volume-relative path", pipe["details"])
        self.assertNotIn("OMIT_CMD", str(review))
        self.assertEqual(hashes, [p.read_bytes() for p in (self.disk, self.capture)])

    def test_exact_path_reverses_order_and_preserves_spelling(self):
        handle, zero, disk = self.scan(NAME, self.capture, self.disk)["records"]
        self.assertEqual(handle["details"]["Comparison"], "Different prefixes")
        self.assertEqual(zero["details"]["PID"], 0)
        self.assertEqual(zero["details"]["Prefix removed"], r"\??\D:")
        self.assertEqual(disk["details"]["File handle rows"], 2)
        for value, pid in ((NAME+" ", 73), (NAME.lower(), 42), (NAME.replace("é", "e\u0301"), 43)):
            only, = self.scan(value)["records"]
            self.assertEqual(only["details"]["PID"], pid)
            self.assertEqual(only["details"]["MFT rows"], 0)
        self.assertFalse(self.scan(r"\Other\Café.TXT")["records"])
        self.assertEqual(self.scan("0")["records"][-1]["details"]["Comparison"], "Path only")
        self.assertEqual(self.scan("44")["cases"][1]["unnamed_handles"], 1)
        only, = self.scan(NAME, self.disk)["records"]
        self.assertEqual(only["details"]["Comparison"], "No File handle")

    def test_copies_and_multiple_references(self):
        copy = volume(self.root, 2)
        rows = self.scan("0", self.disk, self.capture, copy)["records"]
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["details"]["Distinct MFT hash and reference pairs"], 1)
        different = volume(self.root, 3, duplicate=True)
        rows = self.scan("0", self.disk, different, self.capture)["records"]
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(r["details"]["Comparison"] == "Multiple MFT candidates" for r in rows))
        self.assertEqual(rows[0]["details"]["Distinct MFT hash and reference pairs"], 3)

    def test_exclude_partial_chains_unallocated_and_inconsistent_references(self):
        missing = volume(self.root, 2, parent=4)
        self.assertFalse(self.scan(NAME, missing)["records"])
        with closing(sqlite3.connect(self.disk)) as db:
            for field, replacement in (("entity", "ntfs:7:0"), ("locator", "FILE 7 · offset 1024"),
                                       ("name", "different")):
                db.execute(f"UPDATE events SET {field}=? WHERE id=4", (replacement,))
                db.commit()
                result = self.scan(NAME, self.disk)
                self.assertFalse(result["records"])
                self.assertEqual(result["cases"][0]["ambiguous"], 1)
                db.execute("UPDATE events SET entity='ntfs:7:3',name='Café.TXT',locator='FILE 7 · offset 7168' WHERE id=4")
            db.execute("""UPDATE events SET details=replace(details,'"In use": true','"In use": false') WHERE id=4""")
            db.commit()
        self.assertFalse(self.scan(NAME, self.disk)["records"])

    def test_legacy_unverified_names_and_inconsistent_spans(self):
        with closing(sqlite3.connect(self.capture)) as db:
            db.execute("""UPDATE events SET details=json_remove(details,'$."Object name basis"','$."Name length"')
                          WHERE id=1""")
            db.execute("""UPDATE events SET details=json_set(details,'$."CSV byte offset"','900000') WHERE id=2""")
            db.execute("""UPDATE events SET details='{"PID":73,' || substr(details,2) WHERE id=3""")
            db.commit()
        result = self.scan()
        self.assertEqual(result["cases"][1]["ambiguous"], 2)
        self.assertEqual(result["cases"][1]["legacy_names"], 1)
        legacy, = result["records"]
        self.assertEqual(legacy["details"]["Comparison"], "Outside path comparison")
        self.assertNotIn("Volume-relative path", legacy["details"])
        zero, = self.scan(NAME, self.capture)["records"]
        self.assertEqual(zero["details"]["PID"], 0)

    def test_older_case_without_paths_warns_and_remains_unchanged(self):
        with closing(sqlite3.connect(self.disk)) as db:
            db.execute("DROP TABLE historical")
            db.commit()
        before = self.disk.read_bytes()
        result = self.scan("0")
        self.assertTrue(result["cases"][0]["missing_mft_paths"])
        handle, = result["records"]
        self.assertEqual(handle["details"]["Comparison"], "No MFT candidate")
        self.assertEqual(before, self.disk.read_bytes())

    def test_no_namespace_guessing_or_dot_resolution(self):
        bad = ("", "4294967296", "reader.exe", "C:"+NAME, DEVICE+NAME, r"\Device\Mup\share\file",
               r"\\host\share\file", r"\??\UNC\host\share", r"\Reports\.\a", r"\Reports\..\a",
               r"\Reports\\a", r"\Reports\x:stream", r"\Reports\a/b", r"\Reports\*.TXT",
               r"\SystemRoot\file", r"\pipe\file", "\\bad\ufffd", "９")
        for value in bad:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "decimal PID"):
                self.scan(value)
        with self.assertRaisesRegex(ValueError, "UTC"):
            self.scan("73", start="2026-03-12T00:00")
        with self.assertRaises(jobs.Cancelled):
            self.scan(stopped=lambda: True)
        with patch.object(investigation, "LIMIT", 1), self.assertRaisesRegex(ValueError, "2,000"):
            self.scan()
        with patch.object(investigation, "MAX_BYTES", 2), self.assertRaisesRegex(ValueError, "12 MiB"):
            self.scan()

    def test_cross_case_cli_exports(self):
        expected = self.scan()["records"]
        for fmt in ("csv", "json"):
            raw = subprocess.check_output([sys.executable, "-B", "-m", "strata", "trace", self.disk,
                                           self.capture, "--mode", "windows-handles", "--value", "73", "--format", fmt])
            rows = (json.loads(raw)["records"] if fmt == "json" else
                    list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))))
            for field in ("locator", "sha256", "source", "action"):
                self.assertEqual([r[field] for r in rows], [r[field] for r in expected])
            for row, original in zip(rows, expected):
                details = json.loads(row["details"]) if fmt == "csv" else row["details"]
                self.assertEqual(details, original["details"])
            self.assertNotIn(b"OMIT_CMD", raw)
