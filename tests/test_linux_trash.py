"""Freedesktop Trash metadata from synthetic directories and allocated ext4 files."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, investigation, linux_trash as trash, notebook, report, sample_ext4, timeline, unix_artifacts
from strata.manager import readonly
from strata.sample_unix import put


PREFIX = b"[Trash Info]\r\nExtra=OMIT_PRIVATE\r\n"
TARGET = b"Path=docs/Design%20%2B%20caf%C3%A9.txt\r\n"
CLOCK = b"DeletionDate=2024-11-03T01:15:00\n"
DATA = PREFIX + TARGET + CLOCK + b"Path=OMIT_SECOND\nDeletionDate=OMIT_CLOCK\n"
NAME = "Design + café.txt"
SOURCE = ".Trash-42/info/renamed.trashinfo"


def fixtures(root):
    first, second = root/"folder.sqlite", root/"ext4.sqlite"
    put(root/"folder", SOURCE, DATA)
    put(root/"folder", "profile/.local/share/Trash/info/name.trashinfo",
        b"[Trash Info]\nDeletionDate=20240310T02:30:00\nPath=/work/a%5Cb%2520c.txt\n")
    put(root/"folder", ".Trash/42/info/unsafe.trashinfo",
        b"[Trash Info]\nPath=docs/%2E%2e/other\nDeletionDate=2024-02-31T12:00:00\n")
    case.build(root/"folder", first)
    image = root/"disk.raw"
    image.write_bytes(sample_ext4.image(directory=b".Trash-42/info", name=b"renamed.trashinfo", payload=DATA,
                                       trash_item=(b"renamed", b"OMIT_ITEM")))
    case.build(image, second)
    image.rename(root/"moved.raw")
    return first, second


class TrashTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_directory_and_ext4_clocks_paths_and_provenance(self):
        paths = fixtures(self.root)
        before = [p.read_bytes() for p in paths]
        for mode in ("linux", trash.MODE):
            hits = investigation.scan(paths, mode, NAME)["records"]
            self.assertEqual([r["source"] for r in hits], [SOURCE, "/"+SOURCE])
            self.assertEqual(hits[1]["details"]["Inode"], "11")
            for r in hits:
                self.assertEqual(r["path"], "docs/"+NAME)
                self.assertIsNone(r["time"])
                self.assertEqual(r["sha256"], sha256(DATA).hexdigest())
                self.assertEqual(r["locator"], f"Path Line 3 · byte offset {len(PREFIX)} · "
                                 f"DeletionDate Line 4 · byte offset {len(PREFIX+TARGET)}")
                d = r["details"]
                self.assertEqual(d["Path value"], TARGET[5:-2].decode())
                self.assertEqual(d["Path occurrences"], 2)
                self.assertEqual(d["DeletionDate occurrences"], 2)
                self.assertEqual(d["DeletionDate"], "2024-11-03T01:15:00")
                self.assertEqual(d["Time status"], "Local time only")
                self.assertNotIn("OMIT_", str(r))
            for value in ("docs/"+NAME, "2024-11-03T01:15:00", "Volume .Trash-UID"):
                self.assertEqual(len(investigation.scan(paths, mode, value)["records"]), 2)
            for value in (NAME.lower(), "42", "renamed", "other", trash.UNKNOWN):
                self.assertFalse(investigation.scan(paths, mode, value)["records"])
        home, = investigation.scan(paths, trash.MODE, "a\\b%20c.txt")["records"]
        self.assertEqual(home["path"], "/work/a\\b%20c.txt")
        self.assertEqual(home["details"]["DeletionDate"], "20240310T02:30:00")
        self.assertIsNone(home["time"])
        unknown, = investigation.scan(paths, trash.MODE, "Volume .Trash/UID")["records"]
        self.assertEqual(unknown["path"], trash.UNKNOWN)
        self.assertEqual(unknown["details"]["Time status"], "Invalid DeletionDate")
        self.assertFalse(investigation.scan(paths, "linux", start="2020-01-01T00:00")["records"])
        with self.assertRaisesRegex(ValueError, "UTC"):
            investigation.scan(paths, trash.MODE, end="2025-01-01T00:00")
        self.assertEqual(before, [p.read_bytes() for p in paths])
        self.assertNotIn(b"OMIT_PRIVATE", before[0])

    def test_timeline_coverage_exports_findings_and_masked_preview(self):
        paths = fixtures(self.root)
        notes = notebook.Notebook(self.root/"library")
        filters = {"kind": trash.KIND, "time_scope": "undated"}
        for i, path in enumerate(paths):
            with closing(readonly(path)) as db:
                def rows(**kwargs):
                    return timeline.page(db, {**filters, **kwargs})["records"]
                self.assertEqual(len(rows()), (3, 1)[i])
                self.assertFalse(rows(time_scope="dated"))
                self.assertFalse(rows(principal="42"))
                self.assertFalse(rows(ip="192.0.2.1"))
                row, = rows(q=NAME)
                self.assertEqual(row["name"], NAME)
                self.assertGreaterEqual(db.execute("SELECT issues FROM sources WHERE sha256=?",
                                                   (sha256(DATA).hexdigest(),)).fetchone()[0], 2)
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, filters, fmt))
                    self.assertIn(b"2024-11-03T01:15:00", data)
                    self.assertNotIn(b"OMIT_", data)
            notes.save(path, row["id"], "Check item independently")
            html = report.render(notes.report(path))
            self.assertIn(b"permanent deletion", html)
            self.assertIn(b"2024-11-03T01:15:00", html)
            for details in (False, True):
                preview = assistant.preview(path, notes, {"scope": "timeline", "filters": filters,
                                                        "paths": details, "details": details})
                self.assertTrue(preview["records"])
                for value in ("Design", "renamed", "docs/", "01:15:00", "OMIT_"):
                    self.assertNotIn(value, json.dumps(preview))
        args = dict(filters, scope="findings")
        page = combined.page(paths, args, lambda _: notes)
        self.assertEqual(len(page["records"]), 2)
        for fmt in ("csv", "json"):
            exported = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            self.assertIn(b"Check item independently", exported)
            self.assertIn(sha256(DATA).hexdigest().encode(), exported)
            self.assertIn(b"Path Line 3", exported)
            self.assertNotIn(b"OMIT_", exported)
        review = investigation.scan(paths, trash.MODE)
        lines = list(csv.DictReader(io.StringIO(investigation.export_csv(review).decode("utf-8-sig"))))
        self.assertEqual(len(lines), 4)

    def test_item_citations_and_separate_findings(self):
        paths = fixtures(self.root)
        disk = paths[1]
        before = disk.read_bytes()
        self.assertNotIn(b"OMIT_ITEM", before)
        digest = sha256((self.root/"moved.raw").read_bytes()).hexdigest()
        scan = investigation.scan(paths, trash.MODE, NAME)
        folder, row = scan["records"]
        self.assertEqual(folder["details"]["Item review"], "Folder metadata only")
        self.assertNotIn("Item record", folder["details"])
        d = row["details"]
        self.assertEqual(d["Item review"], "File lead")
        self.assertEqual(d["Volume SHA-256"], digest)
        self.assertEqual(d["Item size (bytes)"], "9")
        self.assertEqual(d["Item generation"], "101")
        self.assertNotIn("Item path", investigation.scan([disk], "linux", NAME)["records"][0]["details"])
        notes = notebook.Notebook(self.root/"notes")
        for label, path in (("Info", "/"+SOURCE), ("Item", "/.Trash-42/files/renamed")):
            rid = int(d[label+" record"])
            with closing(readonly(disk)) as db:
                entry, = [r for r in timeline.page(db, {"q": path})["records"] if r["id"] == rid]
                self.assertEqual(entry["action"], "ext4 modification time")
                self.assertEqual(entry["path"], path)
                self.assertEqual(entry["locator"], d[label+" modification locator"])
                self.assertEqual(str(json.loads(entry["details"])["Parent inode"]), d[label+" parent inode"])
                self.assertEqual(d[label+" entry offset"], "24")
            notes.save(disk, rid, label+" lead")
        html = report.render(notes.report(disk))
        self.assertIn(b"Item lead", html)
        self.assertIn(b"Info lead", html)
        self.assertIn(digest.encode(), html)
        self.assertNotIn(b"OMIT_ITEM", html)
        exported = csv.DictReader(io.StringIO(investigation.export_csv(scan).decode("utf-8-sig")))
        self.assertEqual(json.loads(list(exported)[1]["details"]), d)
        self.assertEqual(before, disk.read_bytes())

    def test_directory_with_undated_modification_field(self):
        from struct import pack_into

        block = sample_ext4.BLOCK
        raw = sample_ext4.image(directory=b".Trash-42/info", name=b"renamed.trashinfo",
                                payload=DATA, trash_item=(b"renamed", b""))
        # Make inode 14 an empty directory with an invalid nanosecond fraction.
        pos = block*4 + 13*256
        pack_into("<H", raw, pos, 0o40755)
        pack_into("<I", raw, pos+4, block)
        pack_into("<I", raw, pos+136, 1_000_000_000 << 2)
        pack_into("<IHBB1s", raw, block*9, 14, 12, 1, 2, b".")
        pack_into("<IHBB2s", raw, block*9+12, 15, block-12, 2, 2, b"..")
        raw[block*10+24+7] = 2
        src, path = self.root/"dir.raw", self.root/"dir.sqlite"
        src.write_bytes(raw)
        case.build(src, path)
        row, = investigation.scan([path], trash.MODE)["records"]
        self.assertIsNone(row["time"])
        self.assertEqual(row["details"]["Item review"], "Directory lead")
        with closing(readonly(path)) as db:
            event, = [e for e in timeline.page(db, {"time_scope": "undated"})["records"]
                      if str(e["id"]) == row["details"]["Item record"]]
            self.assertEqual(event["action"], "ext4 modification field")

    def test_literal_filename_and_no_cross_case_fallback(self):
        cases = []
        for i, name in enumerate(("café%20.trashinfo", "cafe\u0301%20.trashinfo",
                                  "Café%20.trashinfo", "café .trashinfo", "renamed")):
            image = self.root/f"volume{i}.raw"
            image.write_bytes(sample_ext4.image(directory=b"profile/Trash/info",
                                                name="café%20.trashinfo.trashinfo".encode(), payload=DATA,
                                                trash_item=(name.encode(), b"OMIT_ITEM")))
            cases.append(image.with_suffix(".sqlite"))
            case.build(image, cases[-1])
        for pair in (cases, cases[::-1]):
            results = investigation.scan(pair, trash.MODE, NAME)["records"]
            self.assertEqual(len(results), len(cases))
            for record in results:
                fields = record["details"]
                if pair[record["case_index"]] == cases[0]:
                    self.assertEqual(fields["Item path"], "/profile/Trash/files/café%20.trashinfo")
                else:
                    self.assertEqual(fields["Item review"], "No indexed item")
                    self.assertNotIn("Item record", fields)

    def test_unverified_item_is_never_linked(self):
        _, path = fixtures(self.root)
        original = path.read_bytes()
        for statement in (
            "UPDATE sources SET bytes=1 WHERE id=2",
            "UPDATE sources SET sha256='invalid' WHERE id=1",
            "INSERT INTO sources SELECT 3,kind,path,bytes,sha256,issues,warnings FROM sources WHERE id=1",
            "UPDATE events SET entity='ext4:2:14' WHERE id=22",
            "UPDATE events SET locator='unverified' WHERE id=17",
            "UPDATE events SET time=NULL WHERE id=22",
            "UPDATE events SET details='{}' WHERE id=13",
            "INSERT INTO events SELECT 50,source_id,entity,name,folded,path,action,time,locator,details "
            "FROM events WHERE id=22",
        ):
            with self.subTest(statement=statement):
                path.write_bytes(original)
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute(statement)
                row, = investigation.scan([path], trash.MODE)["records"]
                self.assertEqual(row["details"]["Item review"], "Unverified entry")
                self.assertNotIn("Item record", row["details"])
                self.assertIsNone(row["time"])
        for rid, key, value in (
            (21, "Inode generation", 102), (21, "Inode", "11"), (21, "Inode byte offset", 123),
            (21, "Filesystem UUID", sample_ext4.UUID_TEXT[:-1]+"5"), (13, "Parent inode", 2),
            (22, "Parent inode", 13), (22, "Mode", "0o120777"), (22, "Directory status", "Duplicate"),
            (17, "Directory entry offset", 1), (22, "Path display", "Percent-escaped bytes"),
            (22, "Size", True), (22, "Seconds word", "0x00000000"),
        ):
            with self.subTest(rid=rid, key=key):
                path.write_bytes(original)
                with closing(sqlite3.connect(path)) as db, db:
                    data = json.loads(db.execute("SELECT details FROM events WHERE id=?", (rid,)).fetchone()[0])
                    data[key] = value
                    db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(data), rid))
                row, = investigation.scan([path], trash.MODE)["records"]
                self.assertEqual(row["details"]["Item review"], "Unverified entry")
                self.assertNotIn("Item record", row["details"])

    def test_strict_locations_first_values_and_malformed_input(self):
        for label in ("Trash/files/x.trashinfo", "info/x.trashinfo", "Trash/info/.trashinfo",
                      ".Trash-abc/info/x.trashinfo", "Trash/info/x.TRASHINFO", "etc/x.trashinfo"):
            self.assertIsNone(unix_artifacts.identify(label.split("/")))
        def parse(raw):
            records, warnings = [], []
            trash.read(io.BytesIO(raw), lambda *args: records.append(args), warnings.append,
                       source=SOURCE, check=lambda: None)
            return records, warnings
        for raw in (b"", b" [Trash Info]\nPath=x", PREFIX, PREFIX+b"Path="+b"x"*65536):
            records, warnings = parse(raw)
            self.assertFalse(records)
            self.assertTrue(warnings)
        for value in (b"%", b"bad%FG", b"a%00b", b"%2E%2E%2Fetc", b"x%0ay", b"\xff", b"%ff", b"z"*12289):
            records, warnings = parse(PREFIX+b"Path="+value+b"\nPath=OMIT_OTHER\n")
            self.assertTrue(warnings)
            self.assertEqual(records[0][0], trash.UNKNOWN)
            self.assertEqual(records[0][3]["Time status"], "Missing DeletionDate")
            self.assertNotIn("OMIT_", str(records)+str(warnings))
        records, _ = parse(PREFIX+b"Path=a+b.txt\nDeletionDate=2024-11-03T01:15:00Z\n")
        self.assertEqual(records[0][0], "a+b.txt")
        self.assertEqual(records[0][3]["Time status"], "Invalid DeletionDate")
        with self.assertRaises(InterruptedError):
            trash.read(io.BytesIO(DATA), None, None, source=SOURCE, check=lambda: (_ for _ in ()).throw(InterruptedError))

    def test_conflicting_citations_are_not_matched(self):
        path, _ = fixtures(self.root)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET path='docs/other.txt', name='other.txt' WHERE path=?", ("docs/"+NAME,))
        for mode in (trash.MODE, "linux"):
            data = investigation.scan([path], mode)
            self.assertEqual(data["cases"][0]["ambiguous"], 1)
            self.assertFalse(investigation.scan([path], mode, "other.txt")["records"])
