"""Synthetic Windows error reports, including copies in different cases."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, investigation, notebook, sample, timeline, wer
from strata.manager import readonly
from strata.sample_unix import put
from tests.test_images import gpt, ntfs

GUID = "12345678-90ab-cdef-1234-567890abcdef"
TEXT = ("Version=1\r\nEventType=APPCRASH\r\nNsAppName=Éditeur.exe\r\n"
        "EventTime=133801632000000007\r\nReportIdentifier=" + GUID + "\r\n"
        "Sig[2].Name=Exception Code\r\nSig[2].Value=c0000005\r\n"
        "Sig[5].Value=Review.dll\r\nSig[5].Name=Fault Module Name\r\n"
        "LoadedModule[1]=OMIT_TOKEN\r\nAppPath=OMIT_TOKEN\r\nCommandLine=OMIT_TOKEN\r\n"
        "UserName=OMIT_TOKEN\r\nPID=4444\r\nUploadTime=133801632000000000\r\n")
CRASH = b"\xff\xfe" + TEXT.encode("utf-16-le")
VARIANT = TEXT.replace("0000007\r", "0000009\r").replace(GUID, GUID.upper()).encode("utf-8")
HANG = (b"\xef\xbb\xbfVersion=1\nEventType=AppHangB1\nNsAppName=Archive Helper.exe\n"
        b"EventTime=0\nSig[0].Name=Exception Code\nSig[0].Value=deadbeef\nUploadTime=133801632000000000\n")
FILTER = {"activity": "wer"}


def fixtures(root):
    paths = []
    for name, files in (("Primary", (CRASH, HANG)), ("Peer", (CRASH, VARIANT))):
        folder = root / name
        put(folder, "ReportQueue/First/Report.wer", files[0])
        put(folder, "ReportArchive/Second/REPORT.WER", files[1])
        put(folder, "other.wer", CRASH)
        path = root / (name + ".sqlite")
        case.build(folder, path, title=name)
        paths.append(path)
    return paths


def parse(raw):
    rows, warnings = [], []
    wer.read(BytesIO(raw), lambda *r, time: rows.append((*r, time)), warnings.append, check=lambda: None)
    (app, action, loc, data, time), = rows
    assert wer.verified(action, time, loc, app, data)
    return data, loc, time, warnings


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_filetime_offsets_and_signature_roles(self):
        for payload, codec, tick in ((CRASH, "utf-16-le", "7"), (VARIANT, "utf-8", "9")):
            data, loc, time, warnings = parse(payload)
            self.assertFalse(warnings)
            self.assertEqual(loc, "EventTime · line 4 · byte offset " + str(payload.index("EventTime".encode(codec))))
            self.assertEqual(time, "2025-01-01T00:00:00.000000" + tick + "Z")
            self.assertEqual(data["Fault Module Name"], "Review.dll")
            self.assertEqual(data["Exception Code"], "c0000005")
            self.assertIn("Sig[5].Value · line 8 · byte offset " + str(payload.index("Sig[5].Value".encode(codec))),
                          data["Fault Module Name locator"])
            self.assertNotIn("PID", data)
            self.assertNotIn("OMIT_TOKEN", str(data))
        data, loc, time, warnings = parse(HANG)
        self.assertEqual(data["Encoding"], "UTF-8 BOM")
        self.assertNotIn("Exception Code", data)
        self.assertIsNone(time)
        self.assertTrue(warnings)

    def test_unknown_clocks_never_use_upload_time(self):
        for line in (b"", b"EventTime=OMIT_TOKEN\n", b"EventTime=18446744073709551615\n"):
            data, loc, time, warnings = parse(HANG.replace(b"EventTime=0\n", line))
            self.assertTrue(warnings)
            self.assertIsNone(time)
            self.assertTrue(loc.startswith("EventTime" if line else "EventType"))
            self.assertNotIn("OMIT_TOKEN", str((data, warnings)))
            if line.startswith(b"EventTime=1"):
                self.assertEqual(data["EventTime"], "18446744073709551615")

    def test_bounds_ambiguity_and_omissions(self):
        for bad in (CRASH[:-1], CRASH + b"\0\0", HANG.replace(b"Version=1", b"Version=2"),
                    HANG.replace(b"AppHangB1", b"Kernel"), HANG + b"EventTime=1\n", HANG + b"eventtime=1\n",
                    HANG.replace(b"Helper.exe", b"dir\\app"), HANG + b"x" * wer.MAX_BYTES,
                    HANG + b"\n" * wer.MAX_LINES, HANG + b"x" * 32769, HANG + b"NsAppName =Test\n"):
            with self.assertRaises(ValueError):
                parse(bad)
        bad = (VARIANT + b"Sig[3].Name=Fault Module Name\nSig[3].Value=Other.dll\n").replace(
            GUID.upper().encode(), b"00000000-0000-0000-0000-000000000000").replace(b"c0000005", b"OMIT_TOKEN")
        data, _, _, warnings = parse(bad)
        self.assertEqual(len(warnings), 3)
        for key in ("Fault Module Name", "Exception Code", "ReportIdentifier"):
            self.assertNotIn(key, data)
        self.assertNotIn("OMIT_TOKEN", str((data, warnings)))
        directory = self.root / "input"
        put(directory, "Report.wer", HANG + b"x" * wer.MAX_BYTES)
        source, = case.build(directory, self.root / "size.sqlite")["sources"]
        self.assertFalse(source["sha256"])
        self.assertIn("1 MiB", str(source["warnings"]))

    def test_ntfs_and_case_validation(self):
        volume = bytearray(ntfs())
        block = sample.file_record(6, "Report.wer", "12:00", seq=1, parent=5)
        used, = struct.unpack_from("<I", block, 24)
        volume[10240:11264] = sample._block(6, 1, False, block[56:used-8] + sample._resident(128, HANG, 2))
        path, disk = self.root / "volume.sqlite", self.root / "sample.raw"
        original = gpt(volume)
        disk.write_bytes(original)
        case.build(disk, path)
        row, = investigation.scan([path], "wer")["records"]
        self.assertEqual(row["details"]["NTFS reference"], "ntfs:6:1")
        self.assertEqual(row["sha256"], sha256(HANG).hexdigest())
        self.assertEqual(disk.read_bytes(), original)
        with closing(sqlite3.connect(path)) as db:
            for key, bad in (("NTFS reference", "ntfs:6:0"), ("EventTime", "3"), ("EventType", "APPCRASH"),
                             ("EventTime locator", []), ("ReportIdentifier", None), ("Application", "Other.exe"),
                             ("Encoding", {}), ("Exception Code", "deadbeef")):
                fields = {k: v for k, v in row["details"].items() if k != "Rows with same SHA-256"}
                fields[key] = bad
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(fields), row["id"]))
                db.commit()
                result = investigation.scan([path], "wer")
                self.assertFalse(result["records"])
                self.assertEqual(result["cases"][0]["ambiguous"], 1)

    def test_filtered_comparisons_and_cli(self):
        paths = fixtures(self.root)
        result = investigation.scan(paths, "wer")
        rows = result["records"]
        self.assertEqual([r["details"]["Rows with same SHA-256"] for r in rows], [2, 2, 1, 1])
        self.assertEqual([r["details"].get("Distinct hashes for report ID") for r in rows], [2, 2, 2, None])
        self.assertEqual(rows[0]["details"]["Same SHA-256 example"], f"B R{rows[1]['id']}")
        self.assertEqual(rows[0]["details"]["Same ID, different hash example"], f"B R{rows[2]['id']}")
        self.assertFalse(wer.match({"Application": GUID}, GUID))
        self.assertEqual([c["undated"] for c in result["cases"]], [1, 0])
        self.assertTrue(all(not r["host"] and not r["stages"] for r in rows))
        single, = investigation.scan(paths[:1], "wer", start="2025-01-01T00:00")["records"]
        self.assertEqual(single["details"]["Rows with same SHA-256"], 1)
        self.assertEqual(single["details"]["Distinct hashes for report ID"], 1)
        for value, count in ((GUID, 3), ("Éditeur.EXE", 3), ("REVIEW.DLL", 3), ("C0000005", 3),
                             ("apphangb1", 1), ("Editor.exe", 0), ("Review", 0), ("4444", 0)):
            self.assertEqual(len(investigation.scan(paths, "wer", value)["records"]), count)
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "trace", *paths, "--mode", "wer",
                                            "--value", GUID, "--format", fmt], stderr=subprocess.DEVNULL, timeout=60)
            records = list(csv.DictReader(StringIO(data.decode("utf-8-sig")))) if fmt == "csv" else json.loads(data)["records"]
            self.assertEqual(len(records), 3)
            for payload in (CRASH, VARIANT):
                self.assertIn(sha256(payload).hexdigest().encode(), data)
            self.assertIn(b"Distinct hashes for report ID", data)
            self.assertNotIn(b"OMIT_TOKEN", data)

    def test_timelines_findings_exports_and_masking(self):
        paths = fixtures(self.root)
        before = [path.read_bytes() for path in paths]
        book = notebook.Notebook(self.root / "library")
        for path, undated in zip(paths, (1, 0)):
            self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
            with closing(readonly(path)) as db:
                rows = timeline.page(db, FILTER)["records"]
                self.assertEqual(len({r["entity"] for r in rows}), 2)
                self.assertEqual(timeline.histogram(db, FILTER)["undated"], undated)
                for query in ({"activity": "launch"}, {"pid": "4444"}):
                    self.assertFalse(timeline.page(db, query)["records"])
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, FILTER, fmt))
                    self.assertIn(b"133801632000000007", data)
                    self.assertIn(b"Sig[2].Name", data)
                book.save(path, rows[0]["id"], "Check report")
            for scope in ("timeline", "findings"):
                options = dict(scope=scope, paths=True, details=True, citations=True)
                if scope == "timeline":
                    options["filters"] = FILTER
                preview = json.dumps(assistant.preview(path, book, options))
                for omitted in ("diteur", "Archive Helper", "Review.dll", "Check report", ".wer", GUID):
                    self.assertNotIn(omitted, preview)
        for scope in ("findings", "events"):
            query = dict(FILTER, scope=scope)
            page = combined.page(paths, query, lambda _: book)
            self.assertEqual(len(page["records"]), 2 if scope == "findings" else 4)
            for fmt in ("csv", "json"):
                data = b"".join(combined.export(paths, query, lambda _: book, fmt, page["fingerprint"]))
                self.assertIn(b"Review.dll", data)
                self.assertIn(b"EventTime", data)
                self.assertEqual(b"Check report" in data, scope == "findings")
                self.assertNotIn(b"OMIT_TOKEN", data)
        self.assertEqual([path.read_bytes() for path in paths], before)
