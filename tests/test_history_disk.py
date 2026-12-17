"""Recover a real SQLite transaction from nonresident NTFS streams in each image format."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import case, navigation, sample, timeline
from tests.test_download_import import ntfs_history
from tests.test_images import ewf_part
from tests.test_visit_import import browsing_history
from tests.test_vmdk import descriptor


def committed_history(path):
    """Capture the pair before checkpointing, then let SQLite produce the reference image."""
    browsing_history(path)
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        main = path.read_bytes()
        db.execute("DELETE FROM visits WHERE id=43")
        db.execute("INSERT INTO urls VALUES (9, 'https://example.invalid/report.pdf', 'Report')")
        db.execute("INSERT INTO visits VALUES (44, 9, ?, 42, 0)", (sample.stamp("12:04") // 10,))
        db.execute("INSERT INTO downloads VALUES (24, ?, ?, 1)",
                   (r"C:\Reports\report.pdf", sample.stamp("12:06") // 10))
        db.execute("INSERT INTO downloads_url_chains VALUES (24, 0, 'https://example.invalid/report.pdf')")
        db.commit()
        wal = path.with_name("History-wal").read_bytes()
        db.execute("PRAGMA wal_checkpoint(FULL)").fetchone()
        return main, wal, path.read_bytes()


def history_disk(main, wal, variant="paired"):
    """Replace the two sidecar entries in the profile fixture with actual WAL streams."""
    disk = bytearray(ntfs_history(main))

    def record(index, name, parent, sector, *, active=True, reparse=False):
        block = sample.file_record(index, name, "12:00", seq=1, parent=parent)
        if not active:
            struct.pack_into("<H", block, 22, 0)
        clusters = (len(wal) + 511) // 512
        attr = struct.pack("<IIBBHHHQQHHIQQQ", 128, 72, 1, 0, 0, 0, 2, 0, clusters - 1,
                           64, 0, 0, clusters * 512, len(wal), len(wal))
        attr += struct.pack("<BBh4x", 0x21, clusters, sector)
        if reparse:
            # A resident $REPARSE_POINT with a symlink tag alongside the valid data stream.
            value = struct.pack("<IHHHHHHI", 0xA000000C, 12, 0, 0, 0, 0, 0, 1)
            attr += struct.pack("<IIBBHHHIHBB", 0xC0, 48, 0, 0, 0, 0, 3, len(value), 24, 0, 0)
            attr += value.ljust(24, b"\0")
        used, = struct.unpack_from("<I", block, 24)
        block[used-8:used-8+len(attr)] = attr
        struct.pack_into("<I", block, used-8+len(attr), 0xffffffff)
        struct.pack_into("<I", block, 24, used+len(attr))
        start = 4096 + 4096 + 1024 * index
        disk[start:start+1024] = block
        start = 4096 + sector * 512
        disk[start:start+len(wal)] = wal

    record(3, "History-wal", 2 if variant == "duplicate" else 5, 80)
    # Profile 2 is FILE 2, sequence 1. A matching segment alone is insufficient.
    parent = {"wrong": 1, "stale": 2 | (2 << 48)}.get(variant, 2)
    # Sector 54 puts this stream across the 32 KiB E01/E02 boundary.
    record(4, "HISTORY-WAL", parent, 54, active=variant != "deleted", reparse=variant == "reparse")
    return bytes(disk)


class HistoryDiskTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.main, self.wal, self.checkpoint = committed_history(self.root / "History")
        self.assertNotEqual(self.main, self.checkpoint)

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def check_case(self, source, recovered, **opts):
        output = self.root / (source.name + ".sqlite")
        result = case.build(source, output, **opts)
        readers = [s for s in result["sources"] if s["kind"] in (case.BROWSER, case.VISITS)]
        self.assertCountEqual([s["kind"] for s in readers], [case.BROWSER, case.VISITS])
        original = sha256(self.main).hexdigest()
        derived = sha256(self.checkpoint).hexdigest()
        for reader in readers:
            self.assertEqual(reader["path"], r"\User Data\Profile 2\History")
            self.assertEqual((reader["bytes"], reader["sha256"]), (len(self.main), original))
            if recovered:
                report = reader["history"]
                self.assertEqual(report["state"], "wal", report)
                self.assertEqual(report["view_sha256"], derived)
                sidecar, = report["sidecars"]
                self.assertEqual(sidecar["name"], "HISTORY-WAL")
                self.assertEqual(sidecar["bytes"], len(self.wal))
                self.assertEqual(sidecar["sha256"], sha256(self.wal).hexdigest())
        with closing(sqlite3.connect(output)) as db:
            args = {"history_source": str(readers[0]["id"])}
            data = json.loads(b"".join(timeline.export(db, args, "json")))
            rows = data["records"]
            expected = ["downloads.id=23", "visits.id=41", "visits.id=42"]
            expected.extend(["downloads.id=24", "visits.id=44"] if recovered else ["visits.id=43"])
            self.assertCountEqual([r["locator"] for r in rows], expected)
            if recovered:
                for row in rows:
                    self.assertEqual(row["sha256"], original)
                    self.assertTrue(row["details"]["History view"])
                    self.assertEqual(row["details"]["History view SHA-256"], derived)
                download, = [r for r in rows if r["locator"] == "downloads.id=24"]
                match, = navigation.page(db, {"record": download["id"]})["records"]
                trail = navigation.page(db, {"record": match["id"]})["records"]
                self.assertEqual([v["visit_id"] for v in trail], ["44", "42", "41"])

    def test_committed_wal_in_raw_segmented_ewf_and_flat_vmdk(self):
        disk = history_disk(self.main, self.wal)
        raw = self.write("evidence.dd", disk)
        first = self.write("evidence.E01", ewf_part(1, disk[:32768], len(disk), False))
        second = self.write("evidence.E02", ewf_part(2, disk[32768:], len(disk), True))
        flat = self.write("disk-flat.vmdk", disk)
        vmdk = self.write("disk.vmdk", descriptor(f'RW {len(disk)//512} FLAT "disk-flat.vmdk" 0'))
        originals = {p: p.read_bytes() for p in (raw, first, second, flat, vmdk)}
        for image in (raw, first, vmdk):
            with self.subTest(image=image.name):
                self.check_case(image, True)
        for path, payload in originals.items():
            self.assertEqual(path.read_bytes(), payload)

    def test_main_only_retains_pre_checkpoint_rows(self):
        raw = self.write("main.dd", history_disk(self.main, self.wal))
        self.check_case(raw, False, history_mode="main")

    def test_unrelated_deleted_ambiguous_or_reparse_wal_is_never_applied(self):
        for variant in ("wrong", "stale", "deleted", "duplicate", "reparse"):
            with self.subTest(variant=variant):
                raw = self.write(variant + ".dd", history_disk(self.main, self.wal, variant))
                self.check_case(raw, False)
