"""Synthetic Recycle Bin headers, damaged UTF-16LE fields and independent companions."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest

from strata import case, combined, combined_counts, indicators, investigation, notebook, observables, readers, recycle, report, timeline
from strata.manager import readonly

TICKS = 133500000000000001
STAMP = "2024-01-17T21:20:00.0000001Z"
SIZE = 9007199254740993
PATH = r"C:\docs\example.txt"
WIDE = PATH.encode("utf-16le")
NUL = b"\0\0"
BAD = WIDE+NUL+"OMIT_SUFFIX".encode("utf-16le")+NUL
PAYLOAD = b"OMIT_PAYLOAD"


def item(raw, *, ticks=TICKS, count=None):
    return pack("<QQQI", 2, SIZE, ticks, len(raw)//2 if count is None else count)+raw


def fixtures(root):
    folder = root/"folder"/"$Recycle.Bin"
    folder.mkdir(parents=True)
    (folder/"$I000001.txt").write_bytes(item(BAD))
    (folder/"$R000001.txt").write_bytes(PAYLOAD)
    (folder/"$I000002.txt").write_bytes(item(WIDE+NUL))
    first, second = root/"folder.sqlite", root/"more.sqlite"
    case.build(folder.parent, first)
    other = root/"other"/"$Recycle.Bin"
    other.mkdir(parents=True)
    (other/"$I000003.txt").write_bytes(item(WIDE+b"\x00\xd8"+NUL, ticks=0))
    case.build(other.parent, second)
    return [first, second]


class BinPathTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def parse(self, data):
        rows, issues = [], []
        readers.recycle(BytesIO(data), lambda *a, time: rows.append((*a, time)), issues.append)
        row, = rows
        return row, issues

    def test_complete_header_is_independent_of_path(self):
        header = pack("<QQQ", 2, SIZE, TICKS)
        v1 = pack("<QQQ", 1, SIZE, TICKS)
        for raw, reason in (
            (header, "Truncated length field"), (header+b"\x01\0", "Truncated length field"),
            (item(b""), "Empty path field"), (item(NUL), "Empty path field"),
            (item(WIDE), "Missing path terminator"), (item(BAD), "Early path terminator"),
            (item(WIDE+NUL+b"x", count=len(WIDE)//2+1), "Data after path terminator"),
            (item(WIDE+b"\0", count=len(WIDE)//2+1), "Truncated path field"),
            (item(WIDE+NUL, count=2**32-1), "Path exceeds review limit"),
            (item(WIDE+b"\0\xd8"+NUL), "Invalid UTF-16LE"),
            (item(WIDE+b"\n\0"+NUL), "Unusable path text"),
            (v1+WIDE+NUL, "Truncated path field"),
            (v1+BAD.ljust(520, b"\0"), "Data after path terminator"),
        ):
            with self.subTest(reason=reason):
                (path, _, location, data, time), issues = self.parse(raw)
                self.assertEqual(path, "")
                self.assertEqual(time, STAMP)
                self.assertEqual(data["FILETIME"], str(TICKS))
                self.assertEqual(data["Original size"], SIZE)
                self.assertEqual(data["Original path status"], reason)
                self.assertEqual(data["Path field offset"], 24 if raw.startswith(v1) else 28)
                self.assertIn("offset 16", location)
                self.assertIn(reason, issues[0])
                self.assertNotIn("OMIT_", str((data, issues)))
        for raw in (header[:23], bytes(24), pack("<QQQ", 3, SIZE, TICKS)):
            with self.assertRaises(ValueError):
                self.parse(raw)

    def test_path_spans_and_clocks(self):
        target = PATH+"-📂"
        wide = target.encode("utf-16le")
        for version, raw in ((1, pack("<QQQ", 1, SIZE, TICKS)+wide.ljust(520, b"\0")), (2, item(wide+NUL))):
            (path, _, locator, data, time), issues = self.parse(raw)
            self.assertFalse(issues)
            self.assertEqual((path, time, locator), (target, STAMP, f"$I v{version} · offset 16"))
            start, stop = data["Path field offset"], data["Terminator offset"]
            self.assertEqual(raw[start:stop], wide)
            self.assertEqual(data["Path field bytes"], len(raw)-start)
            if version == 2:
                self.assertEqual(data["Declared UTF-16 units"], len(wide)//2+1)
        for ticks in (0, 2**64-1):
            (path, _, _, data, time), issues = self.parse(item(BAD, ticks=ticks))
            self.assertEqual(data["FILETIME"], str(ticks))
            self.assertIsNone(time)
            self.assertEqual(path, "")
            self.assertEqual(len(issues), 2)

    def test_folder_case_citations_filters_and_findings(self):
        paths = fixtures(self.root)
        before = [p.read_bytes() for p in paths]
        book = notebook.Notebook(self.root/"library")
        args = {"activity": "bin-unresolved"}
        for i, path in enumerate(paths):
            with closing(readonly(path)) as db:
                self.assertEqual(timeline.page(db, {"activity": "bin"})["total"], 2-i)
                row, = timeline.page(db, args)["records"]
                self.assertEqual((row["name"], row["path"]), ("", ""))
                self.assertEqual(row["time"], (STAMP, None)[i])
                self.assertEqual(timeline.histogram(db, args)["dated"], 1-i)
                self.assertEqual(timeline.histogram(db, args)["undated"], i)
                self.assertEqual(timeline.page(db, dict(args, q="example.txt"))["total"], 0)
                self.assertFalse(case.history(db, row["id"], related=True))
                self.assertEqual(len(case.search(db, "example.txt")), 1-i)
                self.assertEqual(len(case.history(db, row["id"])), 1)
                data = json.loads(row["details"])
                if not i:
                    self.assertEqual(row["sha256"], sha256(item(BAD)).hexdigest())
                    self.assertEqual(data["Paired $R SHA-256"], sha256(PAYLOAD).hexdigest())
                    self.assertFalse(data["Paired size matches"])
                for fmt in ("csv", "json"):
                    exported = b"".join(timeline.export(db, args, fmt))
                    for value in ("Original path status", str(SIZE), row["sha256"], row["locator"]):
                        self.assertIn(value.encode(), exported)
                    self.assertNotIn(b"OMIT_", exported)
            book.save(path, row["id"], "Verify header")
            html = report.render(book.report(path))
            self.assertIn(row["sha256"].encode(), html)
            self.assertIn(data["Original path status"].encode(), html)
        args["scope"] = "findings"
        page = combined.page(paths, args, lambda _: book)
        self.assertEqual([r["time"] for r in page["records"]], [STAMP, None])
        counts = combined_counts.review(paths, dict(args, reviewed=page["fingerprint"]), lambda _: book)
        self.assertEqual(counts["total"], 2)
        for fmt in ("csv", "json"):
            exported = b"".join(combined.export(paths, args, lambda _: book, fmt, page["fingerprint"]))
            for token in (b"Verify header", b"Early path terminator", b"Invalid UTF-16LE", str(TICKS).encode()):
                self.assertIn(token, exported)
            self.assertNotIn(b"OMIT_", exported)
        self.assertEqual(before, [p.read_bytes() for p in paths])
        for raw in before:
            self.assertNotIn(b"OMIT_", raw)
            self.assertNotIn("OMIT_SUFFIX".encode("utf-16le"), raw)

    def test_two_damaged_ntfs_paths_stay_separate_and_companion_is_verifiable(self):
        from tests.test_images import ntfs
        from tests.test_zone_ntfs import resident, zone_record

        disk = bytearray(ntfs())
        for n, (name, data) in enumerate((("$I123456.txt", item(BAD)), ("$R123456.txt", PAYLOAD),
                                          ("$I234567.txt", item(WIDE))), 1):
            pos = 4096 + n*1024
            disk[pos:pos+1024] = zone_record(resident(data, "", 3), index=n, target=name)
        image, path = self.root/"copy.raw", self.root/"copy.sqlite"
        image.write_bytes(disk)
        case.build(image, path)
        with closing(readonly(path)) as db:
            rows = timeline.page(db, {"activity": "bin-unresolved"})["records"]
            self.assertEqual(len(rows), 2)
            self.assertNotEqual(rows[0]["entity"], rows[1]["entity"])
            for row in rows:
                self.assertEqual(len(case.history(db, row["id"])), 1)
                self.assertFalse(case.history(db, row["id"], related=True))
            paired, = [r for r in rows if r["sha256"] == sha256(item(BAD)).hexdigest()]
            self.assertTrue(json.loads(paired["details"])["Paired $R NTFS reference"])
        target = self.root/"exports"
        target.mkdir()
        recycle.recover(path, paired["id"], image, target/"copy.bin")
        self.assertEqual((target/"copy.bin").read_bytes(), PAYLOAD)
        self.assertEqual(image.read_bytes(), disk)

    def test_no_partial_identity_or_grouping(self):
        paths = fixtures(self.root)
        for mode, key in (("filename", "example.txt"), ("path", PATH), ("artifacts", "example.txt")):
            match, = investigation.scan(paths, mode, key)["records"]
            self.assertEqual(match["path"], PATH)
        review = investigation.scan(paths, "artifacts")
        rows = list(csv.DictReader(StringIO(investigation.export_csv(review).decode("utf-8-sig"))))
        self.assertEqual(len(rows), 3)
        self.assertEqual([json.loads(r["details"]) for r in rows], [r["details"] for r in review["records"]])
        row, = investigation.scan(paths, "sha256", sha256(PAYLOAD).hexdigest())["records"]
        self.assertEqual(row["path"], "")
        self.assertEqual(row["details"]["Original path status"], "Early path terminator")
        scan = indicators.scan(paths, observables.parse("filename,example.txt"))
        self.assertEqual([r["count"] for r in scan["cases"][0]["results"]], [1])
        self.assertEqual([r["count"] for r in scan["cases"][1]["results"]], [0])
        target = self.root/"output"
        target.mkdir()
        recycle.recover(paths[0], row["id"], self.root/"folder"/"$Recycle.Bin"/"$R000001.txt", target/"copy.bin")
        self.assertEqual((target/"copy.bin").read_bytes(), PAYLOAD)
