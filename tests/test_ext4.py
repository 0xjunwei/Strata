"""Compact generated layouts for ext4 stream and partition checks."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
import zipfile

from strata import case, ext4, investigation, sample_ext4 as sample, timeline, unix_artifacts
from strata.images import open_image
from strata.manager import Manager, readonly
from tests.test_images import gpt, mbr, ntfs


class ExtTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.source = self.root / "disk.raw"
        self.output = self.root / "case.sqlite"

    def test_volume_and_source_hashes(self):
        data = sample.image()
        self.source.write_bytes(data)
        result = case.build(self.source, self.output)
        self.assertEqual(result["image"]["serial"], sample.UUID_TEXT)
        self.assertEqual(result["image"]["filesystem"], "ext4")
        self.assertEqual(result["image"]["parts"][0]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(self.source.read_bytes(), data)
        with closing(readonly(self.output)) as db:
            auth, = timeline.page(db, {"kind": unix_artifacts.AUTH})["records"]
            self.assertEqual(auth["source"], "/auth.log")
            self.assertEqual(auth["sha256"], hashlib.sha256(sample.AUTH).hexdigest())
            self.assertEqual(json.loads(auth["details"])["Inode"], 11)
            self.assertEqual(auth["time"], "2025-01-02T01:01:01.0000000Z")
            self.assertEqual(timeline.page(db, {"q": "/linked.log"})["total"], 4)
            item, = case.search(db, "/auth.log")
            self.assertEqual(item["n"], 8)
            self.assertEqual(timeline.page(db, {"kind": ext4.KIND})["total"], 12)
        result = investigation.scan([self.output], "ext4", "/auth.log")
        self.assertEqual(len(result["records"]), 4)
        self.assertEqual(result["records"][-1]["time"], "2024-07-03T09:46:42.1234567Z")
        self.assertEqual(result["records"][0]["details"]["Inode generation"], "101")
        self.assertFalse(investigation.scan([self.output], "ext4", "/AUTH.LOG")["records"])

    def test_mixed_partitions(self):
        self.source.write_bytes(mbr(ntfs(), sample.image()))
        with closing(Manager(self.root / "output", recent_limit=0)) as app:
            inspected = app.inspect(str(self.source), "image")
            self.assertEqual([v["filesystem"] for v in inspected["volumes"]], ["NTFS", "ext4"])
        with self.assertRaisesRegex(ValueError, "--volume"):
            case.build(self.source, self.output)
        with self.assertRaisesRegex(ValueError, "Windows"):
            case.build(self.source, self.output, volume=2, transcript_offset="+01:00")
        result = case.build(self.source, self.output, volume=2)
        self.assertEqual(result["image"]["offset"], 4096 + len(ntfs()))
        self.assertEqual(result["image"]["size"], len(sample.image()))
        with closing(readonly(self.output)) as db:
            self.assertEqual(timeline.page(db, {"kind": "MFT"})["total"], 0)
            self.assertEqual(timeline.page(db, {"kind": unix_artifacts.AUTH})["total"], 1)

    def test_gpt_and_standalone_zip(self):
        self.source.write_bytes(gpt(sample.image()))
        with open_image(self.source) as raw:
            self.assertEqual(raw.select(None).filesystem, "ext4")
        zipped = self.source.with_suffix(".zip")
        with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("disk.raw", sample.image())
        result = case.build(zipped, self.output)
        self.assertEqual(result["image"]["member"]["sha256"], hashlib.sha256(sample.image()).hexdigest())

    def test_precision_dirty_and_unallocated(self):
        data = sample.image()
        struct.pack_into("<H", data, 1024+58, 0)
        struct.pack_into("<I", data, 4*sample.BLOCK+10*256+136, 123456789 << 2)
        self.source.write_bytes(data)
        result = case.build(self.source, self.output)
        self.assertTrue(any("Unclean" in row["warnings"] for row in result["sources"]))
        match, = [r for r in investigation.scan([self.output], "ext4", "/auth.log")["records"]
                  if r["action"] == "ext4 modification time"]
        self.assertEqual(match["time"], "2024-07-03T09:46:42.123456789Z")
        self.assertTrue(match["details"]["Recorded timestamp"].endswith(".123456789Z"))
        data[3*sample.BLOCK+1] &= ~4
        self.source.write_bytes(data)
        out = self.root / "unallocated.sqlite"
        result = case.build(self.source, out)
        self.assertFalse(any(r["kind"] == unix_artifacts.AUTH for r in result["sources"]))
        self.assertTrue(any("unallocated" in row["warnings"] for row in result["sources"]))

    def test_skip_bad_names_without_losing_later_entries(self):
        data = sample.image()
        data[5*sample.BLOCK+32] = 0xff
        self.source.write_bytes(data)
        result = case.build(self.source, self.output)
        self.assertTrue(any("UTF-8" in row["warnings"] for row in result["sources"]))
        self.assertEqual(len(investigation.scan([self.output], "ext4", "/linked.log")["records"]), 4)

    def test_epoch_extension_and_missing_precision(self):
        data = sample.image()
        inode = 4*sample.BLOCK+10*256
        struct.pack_into("<i", data, inode+16, -1)
        struct.pack_into("<I", data, inode+136, 1)
        for extra, expected in ((0, "1969-12-31T23:59:59Z"), (32, "2106-02-07T06:28:15.000000000Z")):
            struct.pack_into("<H", data, inode+128, extra)
            self.source.write_bytes(data)
            out = self.root / f"clock-{extra}.sqlite"
            case.build(self.source, out)
            match, = [r for r in investigation.scan([out], "ext4", "/auth.log")["records"]
                      if r["action"] == "ext4 modification time"]
            self.assertEqual(match["details"]["Recorded timestamp"], expected)
            self.assertEqual(match["details"]["Precision"], "nanoseconds" if extra else "seconds")

    def test_reject_invalid_inputs(self):
        for offset, fmt, value in ((1024+24, "I", 31), (1024+4, "I", 1000), (5*sample.BLOCK+4, "H", 0),
                                   (4*sample.BLOCK+256+60, "I", 999), (4*sample.BLOCK+256+46, "H", 12)):
            with self.subTest(offset=offset):
                data = sample.image()
                struct.pack_into("<"+fmt, data, offset, value)
                self.source.write_bytes(data)
                with self.assertRaises(ValueError):
                    case.build(self.source, self.output)
                self.assertFalse(self.output.exists())

    def test_unsafe_file_content_never_parsed(self):
        for offset, fmt, value in ((32, "I", 0x80800), (32, "I", 0x10000000),
                                   (60, "I", 999), (0, "H", 0o120777)):
            with self.subTest(value=value):
                data = sample.image()
                struct.pack_into("<"+fmt, data, 4*sample.BLOCK+10*256+offset, value)
                self.source.write_bytes(data)
                result = case.build(self.source, self.root / f"{value}.sqlite")
                self.assertEqual({r["kind"] for r in result["sources"]}, {ext4.KIND})
