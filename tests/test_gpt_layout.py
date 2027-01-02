"""Synthetic partition claims with intact CRCs, independent of filesystem validity."""
from contextlib import closing
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile
import zlib

from strata import case, combined, gpt, notebook, report, sample_apfs, sample_ext4, timeline, unix_artifacts
from strata.images import open_image
from strata.manager import readonly
from strata.sample_gpt import disk
from tests.test_images import ntfs


def table(data, entries, sector=512, stride=128, copies=("Primary", "Backup")):
    for copy in copies:
        offset = sector if copy == "Primary" else len(data)-sector
        start = gpt.HEADER.unpack_from(data, offset)[10]*sector
        content = bytearray(16384)
        for slot, kind, uid, first, last in entries:
            pos = (slot-1)*stride
            struct.pack_into("<16s16sQQ", content, pos, kind, uid, first, last)
            content[pos+56:pos+65] = b"OMIT_NAME"
        data[start:start+len(content)] = content
        struct.pack_into("<III", data, offset+80, len(content)//stride, stride, zlib.crc32(content))
        struct.pack_into("<I", data, offset+16, 0)
        struct.pack_into("<I", data, offset+16, zlib.crc32(data[offset:offset+92]))
    return data


def inspect(data, sector=512, **kwargs):
    return gpt.inspect(io.BytesIO(data), len(data), sector, lambda: None, **kwargs)


class GPTLayout(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_overlap_despite_identical_copies_and_all_matching_crcs(self):
        src = self.root/"disk.raw"
        for part in (ntfs(), sample_ext4.image(), sample_apfs.image()):
            for sector in (512, 4096):
                raw = disk(part, sector, overlap=True)
                src.write_bytes(raw)
                first = 2+16384//sector
                last = first+len(part)//sector-1
                with open_image(src) as image:
                    self.assertEqual(image.select(1).offset, first*sector)
                    result = image.gpt
                self.assertEqual(result["status"], "Review required")
                self.assertEqual(result["entry_arrays"], "Matched")
                self.assertEqual(result["shared_fields"], "Matched")
                self.assertTrue(all(row["status"] == "Matched" for row in result["checks"]))
                self.assertIn("Overlapping ranges", gpt.warning(result))
                for row in result["checks"][1::2]:
                    info = row["layout"]
                    self.assertEqual((info["used"], info["slots"]), (2, 128))
                    issue, = info["issues"]
                    self.assertEqual((issue["affected"], issue["reason"]), (2, "Overlapping ranges"))
                    self.assertEqual((issue["shared_first"], issue["shared_last"]), (str(last), str(last)))
                    self.assertEqual(issue["example"], [
                        dict(slot=1, offset=row["offset"], first=str(first), last=str(last)),
                        dict(slot=3, offset=str(int(row["offset"])+256), first=str(last), last=str(last))])
                self.assertEqual(src.read_bytes(), raw)

    def test_nested_transitive_and_disjoint_groups_count_distinct_slots(self):
        # Slots 2 and 7 are adjacent. Slot 5 contains both and touches slot 1.
        claims = [(2, 34, 35), (7, 36, 37), (5, 34, 40), (1, 40, 43),
                  (8, 44, 45), (9, 51, 51), (10, 51, 51)]
        entries = [(slot, b"T", bytes([slot]), a, b) for slot, a, b in claims]
        raw = table(disk(bytes(40*512)), entries)
        issue, = inspect(raw)["checks"][1]["layout"]["issues"]
        self.assertEqual(issue["affected"], 6)
        self.assertEqual((issue["shared_first"], issue["shared_last"]), ("34", "35"))
        self.assertEqual([v["slot"] for v in issue["example"]], [2, 5])
        self.assertEqual(inspect(table(raw, entries[:2]))["status"], "Checks passed")

    def test_outside_inverted_missing_repeated_and_unused_slots(self):
        raw = disk(bytes(8*512))
        entries = [(1, b"T", b"OMIT_GUID", 34, 34), (2, b"T", b"OMIT_GUID", 36, 35),
                   (3, b"T", b"OMIT_GUID", 37, 2**64-1), (4, b"T", b"", 33, 33),
                   (5, b"T", b"", 35, 35), (6, b"", b"OMIT_GUID", 0, 2**64-1)]
        result = inspect(table(raw, entries))
        self.assertNotIn("OMIT_", json.dumps(result))
        self.assertEqual(result["status"], "Review required")
        for row in result["checks"][1::2]:
            info = row["layout"]
            self.assertEqual(info["used"], 5)
            issues = {i["reason"]: i["affected"] for i in info["issues"]}
            self.assertEqual(issues, {"Outside usable range": 2, "Reversed range": 1,
                                      "Repeated partition GUID": 3, "Missing partition GUID": 2})
        lines = "\n".join(gpt.lines(result))
        self.assertIn("LBAs 37–18446744073709551615", lines)
        self.assertNotIn("OMIT_", lines)

    def test_individual_issues_and_backup_only_conflict(self):
        raw = disk(bytes(8*512))
        for reason, uid, start, end in (("Repeated partition GUID", b"U", 35, 35),
                                        ("Missing partition GUID", b"", 35, 35),
                                        ("Outside usable range", b"V", 35, 42),
                                        ("Reversed range", b"V", 36, 35)):
            result = inspect(table(raw, [(1, b"T", b"U", 34, 34), (3, b"T", uid, start, end)]))
            self.assertEqual(result["status"], "Review required")
            self.assertIn(reason, gpt.warning(result))
            self.assertEqual(result["entry_arrays"], "Matched")
        raw = table(disk(bytes(8*512)), [(1, b"T", b"A", 34, 36), (2, b"T", b"B", 36, 38)], copies=("Backup",))
        result = inspect(raw)
        self.assertEqual(result["checks"][1]["layout"]["issues"], [])
        self.assertEqual(result["checks"][3]["layout"]["issues"][0]["affected"], 2)
        self.assertIn("Backup slots", gpt.warning(result))
        self.assertNotIn("Primary slots", gpt.warning(result))

    def test_strides_across_chunks_and_partial_reads(self):
        raw = table(disk(bytes(8*512)), [(1, b"T", b"U", 34, 41), (4, b"T", b"V", 35, 35)], stride=4096)
        with patch.object(gpt, "CHUNK", 512):
            result = inspect(raw)
        self.assertEqual(result["checks"][1]["layout"]["issues"][0]["example"][1]["offset"], str(1024+3*4096))
        self.assertEqual(result["checks"][1]["layout"]["entry_bytes"], 4096)
        partial = gpt.inspect(io.BytesIO(raw[:1024+8192]), len(raw), 512, lambda: None)
        self.assertEqual(partial["checks"][1]["status"], "Short read")
        self.assertNotIn("layout", partial["checks"][1])
        self.assertNotIn("layout", partial["checks"][3])
        for row in result["checks"][1::2]:
            del row["layout"]
        self.assertIn("Primary partition checks unavailable", "\n".join(gpt.lines(result)))

    def test_zip_deferral_cannot_hide_primary_overlap(self):
        archive = self.root/"disk.zip"
        raw = disk(sample_ext4.image(), overlap=True)
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("disk.raw", raw)
        with open_image(archive) as image:
            self.assertEqual(image.gpt["status"], "Review required")
            self.assertIn("Primary slots", gpt.warning(image.gpt))
            self.assertNotIn("Backup slots", gpt.warning(image.gpt))
            self.assertEqual(image.gpt["checks"][3]["status"], "Deferred until import")
            self.assertNotIn("layout", image.gpt["checks"][3])
            meta = image.metadata(image.select(1), lambda _: None)
        self.assertEqual(meta["member"]["sha256"], sha256(raw).hexdigest())
        self.assertEqual(len([w for w in meta["warnings"] if "Overlapping ranges" in w]), 1)
        self.assertIn("Backup slots", gpt.warning(meta["gpt"]))

    def test_case_coverage_and_filtered_findings_do_not_change_records(self):
        notes = notebook.Notebook(self.root/"notes")
        args = {"kind": unix_artifacts.AUTH, "q": "Demo"}
        paths, extracts = [], []
        for i in range(2):
            src = self.root/"disk.raw"
            raw = disk(sample_ext4.image(), overlap=bool(i))
            src.write_bytes(raw)
            dest = self.root/f"case{i}.sqlite"
            paths.append(dest)
            meta = case.build(src, dest, hash_disk_range=True)["image"]
            self.assertEqual(meta["parts"][0]["sha256"], sha256(raw).hexdigest())
            before = dest.read_bytes()
            with closing(readonly(dest)) as db:
                row, = timeline.page(db, args)["records"]
                extracts.append(b"".join(timeline.export(db, args, "csv")))
                saved = json.loads(b"".join(timeline.export(db, args, "json")))["case"]["image"]["gpt"]
                self.assertEqual(saved, meta["gpt"])
            notes.save(dest, row["id"], "Review partition claims")
            findings = notes.report(dest)
            self.assertEqual(findings["case"]["image"]["gpt"], saved)
            html = report.render(findings)
            self.assertEqual(b"Slot 3 at byte 1280" in html, bool(i))
            self.assertEqual(b"Overlapping ranges" in html, bool(i))
            self.assertEqual((dest.read_bytes(), src.read_bytes()), (before, raw))
        self.assertEqual(extracts[0], extracts[1])
        result = combined.page(paths, dict(args, scope="findings"), lambda _: notes)
        self.assertEqual(len(result["records"]), 2)
