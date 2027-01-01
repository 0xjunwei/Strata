"""GPT copy checks on generated logical disks, without mounting them."""
from contextlib import closing, redirect_stdout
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

from strata import case, combined, finding_export, gpt, notebook, sample_apfs, sample_ext4, timeline, unix_artifacts
from strata.__main__ import main
from strata.images import open_image
from strata.manager import readonly
from strata.sample_gpt import disk
from tests.test_images import ewf_part, mbr, ntfs
from tests.test_vmdk import descriptor


def refresh(data, offset, array=None, count=128):
    if array is not None:
        struct.pack_into("<I", data, offset+80, count)
        struct.pack_into("<I", data, offset+88, zlib.crc32(data[array:array+count*128]))
    struct.pack_into("<I", data, offset+16, 0)
    struct.pack_into("<I", data, offset+16, zlib.crc32(data[offset:offset+92]))


class GPTTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.source = self.root / "disk.raw"

    def inspect(self, raw):
        self.source.write_bytes(raw)
        with open_image(self.source) as image:
            return image.gpt, image.warnings

    def test_logical_sectors_and_filesystems(self):
        for part in (ntfs(), sample_ext4.image(), sample_apfs.image()):
            for sector in (512, 4096):
                with self.subTest(size=len(part), sector=sector):
                    raw = disk(part, sector)
                    result, warnings = self.inspect(raw)
                    self.assertEqual(result["status"], "Checks passed")
                    self.assertFalse(any("GPT" in warning for warning in warnings))
                    self.assertEqual(result["sector_bytes"], sector)
                    self.assertEqual([int(r["offset"]) for r in result["checks"]],
                                     [sector, 2*sector, len(raw)-sector, len(raw)-sector-16384])
                    for r in result["checks"]:
                        self.assertEqual(r["computed"], r["stored"])
                    self.assertEqual(result["checks"][1]["sha256"],
                                     sha256(raw[sector*2:sector*2+16384]).hexdigest())
        for raw in (ntfs(), mbr(ntfs())):
            self.assertEqual(self.inspect(raw), (None, ()))

    def test_crc_independent_per_region_and_no_fallback(self):
        for i, position in enumerate((512+16, 1024+56, -512+16, -512-1)):
            raw = disk(ntfs())
            raw[position] ^= 1
            result, (warning,) = self.inspect(raw)
            self.assertIn("CRC-32 mismatch", warning)
            self.assertEqual(result["status"], "Review required")
            self.assertEqual([j for j, r in enumerate(result["checks"]) if r["status"] == "Mismatch"], [i])
            self.assertEqual(result["entry_arrays"], "Different" if i % 2 else "Matched")
            self.assertEqual(self.source.read_bytes(), raw)
        # A known good backup does not change a primary selection.
        raw = disk(ntfs())
        struct.pack_into("<Q", raw, len(raw)-512-16384+32, 35)
        refresh(raw, len(raw)-512, len(raw)-512-16384)
        self.source.write_bytes(raw)
        with open_image(self.source) as image:
            self.assertEqual(image.select(1).offset, 34*512)
            self.assertTrue(all(r["status"] == "Matched" for r in image.gpt["checks"]))
            self.assertIn("Entry arrays differ", image.warnings[0])
        raw = disk(ntfs())
        raw[-512+56] ^= 1
        refresh(raw, len(raw)-512)
        result, (warning,) = self.inspect(raw)
        self.assertEqual(result["shared_fields"], "Different")
        self.assertIn("Header fields differ", warning)
        self.assertNotIn("CRC-32 mismatch", warning)

    def test_header_size_and_array_padding(self):
        raw = disk(ntfs())
        for offset, start in ((512, 1024), (len(raw)-512, len(raw)-512-16384)):
            raw[offset+92] = raw[start+127*128] = 99
            refresh(raw, offset, start, 127)
        result, warnings = self.inspect(raw)
        self.assertFalse(warnings)
        self.assertEqual(result["checks"][1]["bytes"], str(127*128))
        struct.pack_into("<I", raw, 512+12, 513)
        result, (warning,) = self.inspect(raw)
        self.assertIsNone(result["checks"][0]["computed"])
        self.assertIn("invalid header size", warning)

    def test_missing_unaligned_and_misdirected_headers(self):
        raw = disk(ntfs())
        result, (warning,) = self.inspect(raw+bytes(1))
        self.assertIn("unaligned disk", warning)
        self.assertEqual(result["entry_arrays"], "Not compared")
        result, (warning,) = self.inspect(raw[:-512])
        self.assertIn("signature missing", warning)
        self.assertEqual(result["checks"][3]["status"], "Unavailable")
        struct.pack_into("<Q", raw, 512+32, 2**64-1)
        refresh(raw, 512)
        result, (warning,) = self.inspect(raw)
        self.assertEqual(result["geometry"], [False, True])
        self.assertIn("layout inconsistent", warning)
        self.assertEqual(result["checks"][2]["status"], "Matched")
        struct.pack_into("<I", raw, 454, 2)
        with self.assertRaisesRegex(ValueError, "protective MBR"):
            self.inspect(raw)

    def test_no_seek_to_untrusted_backup_array(self):
        class Trace(io.BytesIO):
            def seek(self, pos):
                seen.append(pos)
                return super().seek(pos)
        for start, count, stride, status in (
                (2**64-1, 128, 128, "Outside array bounds"), (40, 128, 128, "Invalid array location"),
                (2, 0, 128, "Invalid entry dimensions"), (2, 128, 192, "Invalid entry dimensions"),
                (2, 65536, 512, "Check limit exceeded"), (2, 65537, 128, "Check limit exceeded")):
            raw = disk(ntfs())
            seen = []
            struct.pack_into("<QII", raw, len(raw)-512+72, start, count, stride)
            result = gpt.inspect(Trace(raw), len(raw), 512, lambda: None)
            self.assertEqual(result["checks"][3]["status"], status)
            self.assertEqual(seen, [512, 1024, len(raw)-512])
            self.assertEqual(result["status"], "Review required")

    def test_short_read_and_cancellation(self):
        data = disk(ntfs())
        result = gpt.inspect(io.BytesIO(data[:-1]), len(data), 512, lambda: None)
        self.assertEqual(result["checks"][2]["status"], "Short read")
        def stop():
            raise case.ImportCancelled("Stop")
        with patch.object(gpt, "CHUNK", 1024), self.assertRaises(case.ImportCancelled):
            stream = io.BytesIO(data)
            gpt.inspect(stream, len(data), 512, lambda: stop() if stream.tell() == 2048 else None)

    def test_split_ewf_and_vmdk_same_logical_offsets(self):
        raw = disk(ntfs())
        expected, _ = self.inspect(raw)
        first, desc = self.root/"disk.E01", self.root/"disk.vmdk"
        first.write_bytes(ewf_part(1, raw[:32768], len(raw), False))
        (self.root/"disk.E02").write_bytes(ewf_part(2, raw[32768:], len(raw), True))
        (self.root/"disk-flat.vmdk").write_bytes(raw)
        desc.write_bytes(descriptor(f'RW {len(raw)//512} FLAT "disk-flat.vmdk" 0'))
        for source in (first, desc):
            with open_image(source) as image:
                self.assertEqual(image.gpt, expected)
                self.assertEqual(len(image.parts), 2)

    def test_zip_inspection_defers_backup_until_verified(self):
        raw = disk(ntfs())
        raw[-512+16] ^= 1
        archive = self.root / "disk.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("disk.raw", raw)
        with open_image(archive) as image:
            self.assertEqual(image.gpt["status"], "Backup deferred")
            self.assertIsNone(image.gpt["checks"][2]["computed"])
            self.assertFalse(image.warnings)
            metadata = image.metadata(image.select(1), lambda _: None)
        self.assertEqual(metadata["member"]["sha256"], sha256(raw).hexdigest())
        self.assertIn("Backup header", metadata["warnings"][0])
        self.assertEqual(metadata["gpt"]["checks"][2]["status"], "Mismatch")
        saved = case.build(archive, self.root/"case.sqlite")["image"]
        self.assertEqual(saved["gpt"], metadata["gpt"])
        self.assertEqual(saved["warnings"].count(metadata["warnings"][0]), 1)

    def test_cli_and_case_provenance_without_new_events(self):
        raw = disk(sample_ext4.image())
        notes = notebook.Notebook(self.root / "notes")
        args = {"kind": unix_artifacts.AUTH, "q": "Demo"}
        files, csvs = [], []
        for changed in (False, True):
            if changed:
                raw[1024+56:1024+68] = b"OMIT_CONTENT"
            self.source.write_bytes(raw)
            dest = self.root/f"copy{int(changed)}.sqlite"
            files.append(dest)
            summary = case.build(self.source, dest, hash_disk_range=True)
            image = summary["image"]
            self.assertEqual(image["parts"][0]["sha256"], sha256(raw).hexdigest())
            self.assertEqual(image["gpt"]["status"], "Review required" if changed else "Checks passed")
            before = dest.read_bytes()
            with closing(readonly(dest)) as db:
                row, = timeline.page(db, args)["records"]
                self.assertEqual(row["sha256"], sha256(sample_ext4.AUTH).hexdigest())
                self.assertEqual(json.loads(row["details"])["Inode"], 11)
                csvs.append(b"".join(timeline.export(db, args, "csv")))
                exported = json.loads(b"".join(timeline.export(db, args, "json")))
                self.assertEqual(exported["case"]["image"]["gpt"], image["gpt"])
                self.assertEqual(len(exported["records"]), 1)
                self.assertNotIn("OMIT_CONTENT", json.dumps(exported))
            saved = notes.save(dest, row["id"], "Review disk copies")
            request = dict(action="export", format="html", reviewed=finding_export.reviewed(saved)["revision"],
                           selection="all")
            full = finding_export.export(notes, dest, request)
            context = json.loads(finding_export.export(notes, dest, dict(request, format="json")))
            self.assertEqual(context["case"]["image"]["gpt"], image["gpt"])
            self.assertIn(b"ext4 volume", full)
            self.assertIn(b"Review disk copies", full)
            self.assertIn(image["gpt"]["checks"][1]["sha256"].encode(), full)
            self.assertEqual(b"CRC-32 mismatch" in full, changed)
            for fmt in ("html", "csv", "json"):
                subset = finding_export.export(notes, dest, dict(request, selection=[0], format=fmt))
                self.assertNotIn(b"GPT", subset)
                self.assertIn(b"Review disk copies", subset)
            self.assertEqual(dest.read_bytes(), before)
            self.assertEqual(self.source.read_bytes(), raw)
        self.assertEqual(csvs[0], csvs[1])
        self.assertEqual(len(combined.page(files, dict(args, scope="findings"), lambda _: notes)["records"]), 2)
        with patch("sys.argv", ["strata", "inspect", str(self.source)]), redirect_stdout(io.StringIO()) as out:
            main()
        self.assertIn("Primary entry array · Mismatch · byte 1024", out.getvalue())
        self.assertNotIn("OMIT_CONTENT", out.getvalue())
