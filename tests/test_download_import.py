"""Import a Chromium SQLite stream directly and from a synthetic NTFS volume."""
import hashlib
import json
import sqlite3
import struct
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from strata import case, sample
from tests.test_images import ewf_part, mbr, ntfs
from tests.test_vmdk import descriptor


TARGET = r"C:\Users\Casey\Downloads\budget.xlsx"
KIND = "Browser downloads"


def history(path):
    """Use small pages to keep the entire database inside the small test disk."""
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA page_size=512;
            CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT,
                                   start_time INTEGER, state INTEGER);
            CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER,
                                              url TEXT, PRIMARY KEY(id,chain_index));
            INSERT INTO downloads_url_chains VALUES (23, 0, 'https://example.invalid/budget.xlsx');
        """)
        db.execute("INSERT INTO downloads VALUES (23, ?, ?, 1)", (TARGET, sample.stamp("12:05") // 10))
        db.commit()
    return path.read_bytes()


def ntfs_history(data, directory_name="User Data"):
    """Insert a nonresident History stream and two sidecar names under different parents."""
    disk = bytearray(ntfs())

    def record(index, name, parent=5, directory=False, attribute=b""):
        block = sample.file_record(index, name, "12:00", seq=1, parent=parent, directory=directory)
        used, = struct.unpack_from("<I", block, 24)
        block[used - 8:used - 8 + len(attribute)] = attribute
        struct.pack_into("<I", block, used - 8 + len(attribute), 0xffffffff)
        struct.pack_into("<I", block, 24, used + len(attribute))
        start = 4096 + 1024 * index
        disk[start:start + 1024] = block

    record(1, directory_name, directory=True)
    record(2, "Profile 2", parent=1, directory=True)
    record(3, "History-wal")  # Wrong parent, never pair it with Profile 2.
    record(4, "History-journal", parent=2)
    clusters = (len(data) + 511) // 512
    lcn = 32
    attr = struct.pack("<IIBBHHHQQHHIQQQ", 128, 72, 1, 0, 0, 0, 2, 0, clusters - 1,
                       64, 0, 0, clusters * 512, len(data), len(data))
    record(6, "History", parent=2, attribute=attr + bytes([0x11, clusters, lcn]) + bytes(5))
    disk[512 * lcn:512 * lcn + len(data)] = data
    record(7, "notes.txt")
    return mbr(bytes(disk))


class DownloadImportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "extracted"
        self.folder.mkdir()
        self.output = self.root / "case.sqlite"

    def check_source(self, result, payload, output):
        source, = [s for s in result["sources"] if s["kind"] == KIND]
        self.assertEqual(source["n"], 1, source)
        self.assertEqual(source["bytes"], len(payload))
        self.assertEqual(source["sha256"], hashlib.sha256(payload).hexdigest())
        with closing(sqlite3.connect(output)) as db:
            group, = case.search(db, TARGET)
            event, = case.history(db, group["id"])
            self.assertEqual(event["entity"], "path:" + TARGET.casefold())
            self.assertEqual(event["time"], "2026-03-12T12:05:00.0000000Z")
            self.assertIn("23", event["locator"])
            self.assertEqual(event["sha256"], source["sha256"])
        return source

    def test_flat_extracted_history_stays_unchanged(self):
        file = self.folder / "History"
        data = history(file)
        result = case.build(self.folder, self.output)
        source = self.check_source(result, data, self.output)
        self.assertEqual(source["issues"], 0, source)
        self.assertEqual(set(self.folder.iterdir()), {file})
        self.assertEqual(file.read_bytes(), data)

    def test_profile_sidecars_are_scoped_and_unrelated_text_is_ignored(self):
        chrome = self.folder / "Google" / "Chrome" / "User Data" / "Default"
        edge = self.folder / "Microsoft" / "Edge" / "User Data" / "Profile 3"
        chrome.mkdir(parents=True)
        edge.mkdir(parents=True)
        history(chrome / "History")
        history(edge / "HISTORY")
        (chrome / "History-WAL").write_bytes(b"not replayed")
        (chrome / "History-journal").write_bytes(b"not replayed")
        (edge / "History-journal").mkdir()
        (self.folder / "shell").mkdir()
        (self.folder / "shell" / "History").write_text("text only")
        result = case.build(self.folder, self.output)
        source, other = result["sources"]
        self.assertEqual([source["n"], other["n"]], [1, 1])
        self.assertIn("Chrome", source["path"])
        self.assertIn("history-wal", source["warnings"].lower())
        self.assertIn("history-journal", source["warnings"].lower())
        self.assertIn("Edge", other["path"])
        self.assertEqual(other["issues"], 0)
        self.assertEqual((chrome / "History-WAL").read_bytes(), b"not replayed")

    def test_invalid_history_isolated_as_coverage_issue(self):
        (self.folder / "History").write_bytes(b"SQLite format 3\0truncated")
        (self.folder / "good.lnk").write_bytes(sample.link(TARGET))
        result = case.build(self.folder, self.output)
        bad, good = result["sources"]
        self.assertEqual((bad["kind"], bad["n"]), (KIND, 0))
        self.assertTrue(json.loads(bad["warnings"]))
        self.assertEqual(good["n"], 1)

    def test_links_are_skipped(self):
        original = self.root / "original"
        history(original)
        try:
            (self.folder / "History").symlink_to(original)
        except OSError:
            self.skipTest("Symlinks unavailable")
        self.assertEqual(case.collect(self.folder), [])

    def test_browser_parser_receives_import_cancel_check(self):
        history(self.folder / "History")
        cancel = Event()

        def interrupt(stream, emit, warn, *, check):
            cancel.set()
            check()

        with patch.dict(case.READERS, {KIND: interrupt}), self.assertRaises(case.ImportCancelled):
            case.build(self.folder, self.output, cancel=cancel)
        self.assertFalse(self.output.exists())

    def test_image_history_selection_uses_profile_context_and_sqlite_signature(self):
        for name, data, expected in (("shell", b"text", None),
                                     ("User Data", b"truncated", 0),
                                     ("custom", history(self.root / "History"), 1)):
            with self.subTest(directory=name):
                raw = self.root / (name + ".img")
                raw.write_bytes(ntfs_history(data, name))
                result = case.build(raw, self.root / (name + ".sqlite"))
                found = [s["n"] for s in result["sources"] if s["kind"] == KIND]
                self.assertEqual(found, [] if expected is None else [expected])

    def test_nonresident_history_in_raw_segmented_e01_and_flat_vmdk(self):
        payload = history(self.root / "History")
        disk = ntfs_history(payload)
        raw = self.root / "source.dd"
        raw.write_bytes(disk)
        first = self.root / "source.E01"
        first.write_bytes(ewf_part(1, disk[:32768], len(disk), False))
        (self.root / "source.E02").write_bytes(ewf_part(2, disk[32768:], len(disk), True))
        vmdk = self.root / "disk.vmdk"
        (self.root / "disk-flat.vmdk").write_bytes(disk)
        vmdk.write_bytes(descriptor(f'RW {len(disk)//512} FLAT "disk-flat.vmdk" 0'))
        for image in (raw, first, vmdk):
            with self.subTest(image=image.name):
                out = self.root / (image.name + ".sqlite")
                source = self.check_source(case.build(image, out), payload, out)
                self.assertEqual(source["path"], r"\User Data\Profile 2\History")
                self.assertIn("History-journal", source["warnings"])
                self.assertNotIn("History-wal", source["warnings"])
