"""Synthetic APFS disk selection, source integrity and review."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import apfs, case, combined, investigation, notebook, sample_apfs as sample, timeline, unix_artifacts
from strata.images import open_image
from strata.manager import readonly
from tests.test_images import gpt, mbr, ntfs

B = apfs.BLOCK


class ApfsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.source = self.root / "disk.raw"
        self.output = self.root / "review.sqlite"

    def test_selected_sources_and_clocks(self):
        raw = sample.image(hashed=True)
        self.source.write_bytes(gpt(raw))
        before = self.source.read_bytes()
        info = case.build(self.source, self.output)
        self.assertEqual(info["image"]["filesystem"], "APFS")
        self.assertEqual(info["image"]["serial"], sample.UUID_TEXT)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertNotIn(b"OMIT_TOKEN", self.output.read_bytes())
        with closing(readonly(self.output)) as db:
            job, = timeline.page(db, {"kind": unix_artifacts.LAUNCH})["records"]
            self.assertEqual(job["sha256"], hashlib.sha256(sample.PLIST).hexdigest())
            self.assertEqual(json.loads(job["details"])["Inode"], "17")
            self.assertEqual(json.loads(job["details"])["Checkpoint XID"], "7")
            self.assertEqual(job["source"], "/LaunchAgents/review.plist")
            self.assertEqual(len(case.search(db, job["source"])), 1)
            chart = timeline.histogram(db, {"kind": apfs.KIND})
            self.assertEqual((chart["dated"], chart["undated"]), (12, 0))
        rows = investigation.scan([self.output], "apfs", job["source"])["records"]
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(r["sha256"] == hashlib.sha256(raw).hexdigest() for r in rows))
        self.assertTrue(all("container byte" in r["locator"] for r in rows))
        self.assertEqual(rows[0]["time"], "2024-07-03T09:46:40.1234567Z")
        self.assertEqual(rows[-1]["time"], "2024-07-03T09:46:40.123457001Z")
        self.assertEqual(rows[-1]["details"]["Recorded timestamp"], "2024-07-03T09:46:40.123457001Z")
        self.assertFalse(investigation.scan([self.output], "apfs", "/launchagents/review.plist")["records"])

    def test_sibling_volumes_and_findings(self):
        self.source.write_bytes(mbr(ntfs(), sample.image(second=True)))
        with open_image(self.source) as disk:
            self.assertEqual([v.filesystem for v in disk.volumes], ["NTFS", "APFS", "APFS"])
            self.assertEqual(disk.select(2).offset, disk.select(3).offset)
        with self.assertRaisesRegex(ValueError, "--volume"):
            case.build(self.source, self.output)
        case.build(self.source, self.output, volume=2)
        sibling = self.root / "sibling.sqlite"
        info = case.build(self.source, sibling, volume=3)
        self.assertEqual(info["image"]["serial"], sample.SECOND)
        self.assertEqual(len(investigation.scan([sibling], "apfs")["records"]), 4)
        paths = [self.output, sibling]
        notes = notebook.Notebook(self.root / "notes")
        query = {"kind": apfs.KIND, "q": "/LaunchAgents/review.plist", "time_scope": "dated"}
        rows = combined.page(paths, query, lambda _: notes)["records"]
        self.assertEqual(len(rows), 4)
        row = rows[-1]
        self.assertEqual(row["case_index"], 0)
        notes.save(self.output, row["id"], "Verify access precision")
        query["scope"] = "findings"
        page = combined.page(paths, query, lambda _: notes)
        for fmt in ("csv", "json"):
            raw = b"".join(combined.export(paths, query, lambda _: notes, fmt, page["fingerprint"]))
            self.assertIn(b"Verify access precision", raw)
            self.assertIn(b".123457001Z", raw)
            self.assertIn(sample.UUID_TEXT.encode(), raw)
            self.assertNotIn(sample.SECOND.encode(), raw)

    def test_encrypted_sealed_and_bad_checkpoints(self):
        for block, pos, value, reason in ((4, 264, 0, "Encrypted"), (4, 56, 32, "Sealed"),
                                          (0, 104, 100000, "checkpoint"), (1, 64, 256, "container"),
                                          (4, 36, 99, "superblock")):
            with self.subTest(reason=reason):
                raw = sample.image()
                struct.pack_into("<I", raw, block*B+pos, value)
                sample.seal(raw, block)
                self.source.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, reason):
                    case.build(self.source, self.output)
                self.assertFalse(self.output.exists())

    def test_unsupported_sibling_is_reported(self):
        raw = sample.image(second=True)
        raw[10*B+264] = 0
        sample.seal(raw, 10)
        self.source.write_bytes(raw)
        info = case.build(self.source, self.output)
        self.assertIn("Encrypted", " ".join(info["image"]["warnings"]))
        self.assertEqual(info["image"]["serial"], sample.UUID_TEXT)

    def test_structural_damage_never_publishes_partial_case(self):
        for offset, value, seal in ((32, 0, False), (36, 1025, True), (56, 4095, True), (24, 3, True)):
            with self.subTest(offset=offset):
                raw = sample.image()
                struct.pack_into("<I", raw, 7*B+offset, value)
                if seal:
                    sample.seal(raw, 7)
                self.source.write_bytes(raw)
                with self.assertRaises(ValueError):
                    case.build(self.source, self.output)
                self.assertFalse(self.output.exists())

    def test_bad_extents_keep_inode_only(self):
        for i, (field, value) in enumerate(((0, 0), (8, 25), (16, 2))):
            raw = sample.image()
            val = struct.unpack_from("<H", raw, 7*B+56+5*8+4)[0]
            struct.pack_into("<Q", raw, 8*B-40-val+field, value)
            sample.seal(raw, 7)
            self.source.write_bytes(raw)
            result = case.build(self.source, self.root / f"{i}.sqlite")
            self.assertEqual({s["kind"] for s in result["sources"]}, {apfs.KIND})
            self.assertTrue(result["sources"][0]["issues"])

    def test_virtual_child_and_stale_mapping(self):
        raw = sample.image()
        # Move the records to a non-root, virtual leaf. Its value area has no footer.
        start = 18*B
        raw[start:start+B] = raw[7*B:8*B]
        raw[start+2048:start+B] = raw[8*B-2048-40:8*B-40]
        struct.pack_into("<Q", raw, start+8, 3000)
        struct.pack_into("<I", raw, start+24, 3)
        struct.pack_into("<H", raw, start+32, 2)
        sample.seal(raw, 18)
        # A single internal record points at OID 3000 in the volume object map.
        struct.pack_into("<HHI", raw, 7*B+32, 1, 1, 1)
        struct.pack_into("<4H", raw, 7*B+56, 0, 8, 8, 8)
        struct.pack_into("<Q", raw, 8*B-48, 3000)
        sample.seal(raw, 7)
        struct.pack_into("<I", raw, 6*B+36, 4)
        for i, (version, block) in enumerate(((5, 19), (6, 18), (8, 20)), 1):
            struct.pack_into("<HH", raw, 6*B+56+i*4, i*16, (i+1)*16)
            struct.pack_into("<QQ", raw, 6*B+312+i*16, 3000, version)
            struct.pack_into("<IIQ", raw, 7*B-40-(i+1)*16, 0, B, block)
        sample.seal(raw, 6)
        self.source.write_bytes(raw)
        case.build(self.source, self.output)
        job, = investigation.scan([self.output], "macos")["records"]
        self.assertGreater(int(job["details"]["Inode byte offset"]), start)
        # A deleted mapping at the selected transaction must not resurrect a stale block.
        struct.pack_into("<I", raw, 7*B-40-3*16, 1)
        sample.seal(raw, 6)
        self.source.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "Missing"):
            case.build(self.source, self.root / "deleted.sqlite")
