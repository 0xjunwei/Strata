"""Base disk byte ranges from synthetic images. No original location is used for rechecks."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch
import zipfile

from strata import __main__, case, combined, disk_check, disk_compare, sample_apfs, sample_ext4
from tests.test_images import ewf_part, mbr, ntfs
from tests.test_vmdk import descriptor


class DiskRanges(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def build(self, src, volume=1, **options):
        path = self.root / f"{src.name}-{volume}.sqlite"
        case.build(src, path, volume=volume, hash_disk_range=True, title="OMIT_TITLE", **options)
        return path

    def test_relocated_ext4_range_and_path_free_reports(self):
        data = bytes(sample_ext4.image())
        copy = self.write("OMIT_standalone.dd", data)
        disk = self.write("OMIT_disk.dd", mbr(ntfs(), data, ntfs(7)))
        paths = [self.build(copy), self.build(disk, volume=2)]
        before = [p.read_bytes() for p in paths]
        disk.rename(self.root / "moved.dd")
        report = disk_compare.compare(paths)
        pair, = report["comparisons"]
        self.assertEqual((pair["disk"], pair["range_hash"], pair["selection"]),
                         ("Different", "Matched", "Matching volume metadata"))
        self.assertIn("different disk offsets", pair["range_basis"])
        digest = sha256(data).hexdigest()
        for entry, offset in zip(report["cases"], ("0", "69632")):
            self.assertEqual(entry["range_hash"], dict(offset=offset, bytes=str(len(data)),
                                                        sha256=digest, basis="Base ext4 range"))
        self.assertFalse(combined.page(paths, {"q": "absent-string"}, None)["records"])
        self.assertEqual(disk_compare.compare(paths), report)
        result = disk_check.verify(paths[1], copy, "range", digest)
        self.assertEqual(result["result"], "Matched")
        self.assertEqual(result["offset"], "69632")
        for export, obj in ((disk_compare.export, report), (disk_check.export, result)):
            self.assertEqual(json.loads(export(obj, "json")), obj)
            for fmt in ("csv", "json"):
                payload = export(obj, fmt)
                for value in ("OMIT_", self.root.name, sample_ext4.UUID_TEXT):
                    self.assertNotIn(value.encode(), payload)
        rows = csv.DictReader(io.StringIO(disk_compare.export(report, "csv").decode("utf-8-sig")))
        self.assertEqual([(r["offset"], r["sha256"]) for r in rows if r["row"] == "Selected range"],
                         [("0", digest), ("69632", digest)])
        for wrong, status in ((data[:-1], "Size differs"), (data[:-1]+b"X", "SHA-256 differs")):
            self.assertEqual(disk_check.verify(paths[1], self.write("changed", wrong), "range")["result"], status)
        self.assertEqual(before, [p.read_bytes() for p in paths])

    def test_decoded_bytes_across_formats_include_partition_tail(self):
        data = ntfs()+bytes(512)
        raw = bytes(mbr(data))
        src = self.write("image.E01", ewf_part(1, raw[:32768], len(raw), False))
        self.write("image.E02", ewf_part(2, raw[32768:], len(raw), True))
        vm = self.write("vm.vmdk", descriptor(f'RW {len(raw)//512} FLAT "vm-flat.vmdk" 0'))
        self.write("vm-flat.vmdk", raw)
        archive = self.root / "disk.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("OMIT_member.raw", raw)
        changed = self.write("changed.raw", raw[:-1]+b"X")
        paths = [self.build(s) for s in (src, vm, archive, changed)]
        result = disk_compare.compare(paths)
        for entry in result["cases"][:3]:
            self.assertEqual(entry["range_hash"]["sha256"], sha256(data).hexdigest())
            self.assertEqual(entry["range_hash"]["bytes"], str(len(data)))
        for entry in result["cases"][:2]:
            self.assertIsNone(entry["disk"])
            self.assertEqual(len(entry["inputs"]), 2)
        for row in result["comparisons"]:
            self.assertEqual(row["range_hash"], "Different" if row["right"] == "D" else "Matched")
            self.assertEqual(row["selection"], "Not compared" if row["right"] == "D" else "Matching volume metadata")

    def test_shared_bytes_distinguish_apfs_siblings_and_shadow_views(self):
        container = sample_apfs.image(second=True)
        standalone = self.build(self.write("one.raw", container))
        sibling = self.build(self.write("two.raw", mbr(container)), volume=2)
        pair, = disk_compare.compare([standalone, sibling])["comparisons"]
        self.assertEqual((pair["range_hash"], pair["selection"]), ("Matched", "Different APFS volumes"))
        live = self.build(self.write("live.dd", ntfs()))
        past = self.build(self.write("past.dd", mbr(ntfs())))
        with closing(sqlite3.connect(past)) as db:
            image = disk_check.inventory(db)
            image["shadow"] = dict(id=sample_apfs.UUID_TEXT, size=8192, filetime="116444736000000000",
                                   created="1970-01-01T00:00:00.0000000Z")
            db.execute("UPDATE provenance SET image=?", (json.dumps(image),))
            db.commit()
        pair, = disk_compare.compare([live, past])["comparisons"]
        self.assertEqual((pair["range_hash"], pair["selection"]), ("Matched", "Different views"))

    def test_optional_legacy_and_untrusted_metadata(self):
        src = self.write("disk.dd", mbr(ntfs()))
        legacy = self.root / "legacy.sqlite"
        summary = case.build(src, legacy)
        self.assertNotIn("range_hash", summary["image"])
        current = self.build(src)
        pair, = disk_compare.compare([current, legacy])["comparisons"]
        self.assertEqual((pair["selection"], pair["range_hash"]), ("Same selection", "Unavailable"))
        with closing(sqlite3.connect(current)) as db, patch.object(disk_check, "_local", side_effect=AssertionError):
            with self.assertRaises(ValueError):
                disk_check.verify(legacy, src, "range")
            image = disk_check.inventory(db)
            item = image["range_hash"]
            for bad in (None, {}, dict(item, offset=False), dict(item, offset=0), dict(item, bytes=True),
                        dict(item, bytes=512), dict(item, sha256="x"*64), dict(item, scope="OMIT_SCOPE")):
                db.execute("UPDATE provenance SET image=?", (json.dumps(dict(image, range_hash=bad)),))
                db.commit()
                with self.assertRaises(ValueError):
                    disk_check.verify(current, src, "range")
                self.assertIsNone(case.summary(db)["image"]["range_hash"])
                report = disk_compare.compare([current, legacy])
                self.assertEqual(report["comparisons"][0]["range_hash"], "Invalid range metadata")
                self.assertNotIn("OMIT_SCOPE", str(report))
            big = 2**53 + 1
            span = dict(image, format="VMDK", offset=big, disk_size=big+image["size"],
                        range_hash=dict(item, offset=big))
            self.assertEqual(disk_check.range_hash(span)["offset"], str(big))
            with self.assertRaises(ValueError):
                disk_check.range_hash(dict(span, disk_size=span["disk_size"]-1))

    def test_contradictions_do_not_confirm_a_selection(self):
        src = self.write("disk.dd", mbr(ntfs()))
        a, b = self.build(src), self.build(self.write("copy.dd", src.read_bytes()))
        with closing(sqlite3.connect(b)) as db:
            saved = disk_check.inventory(db)
            saved["range_hash"]["sha256"] = "a"*64
            db.execute("UPDATE provenance SET image=?", (json.dumps(saved),))
            db.commit()
        pair, = disk_compare.compare([a, b])["comparisons"]
        self.assertEqual(pair["disk"], "Matched")
        self.assertEqual(pair["selection"], "Conflicting metadata")
        self.assertEqual(pair["range_hash"], "Conflicting metadata")
        with self.assertRaises(ValueError):
            disk_check.range_hash(dict(saved, size=saved["disk_size"], offset=0,
                                       range_hash=dict(saved["range_hash"], bytes=saved["disk_size"], offset=0)))

    def test_cancel_short_read_and_scope_rejection_leave_no_case(self):
        src = self.write("disk.dd", mbr(ntfs()))
        out = self.root / "out.sqlite"
        cancel = Event()
        with self.assertRaises(case.ImportCancelled):
            case.build(src, out, hash_disk_range=True, cancel=cancel,
                       progress=lambda message: cancel.set() if message.startswith("Hashing selected") else None)
        with patch("strata.images.RangeStream", return_value=io.BytesIO(b"short")), self.assertRaises(ValueError):
            case.build(src, out, hash_disk_range=True)
        for path, fmt, value in ((src, "auto", 1), (self.root, "auto", True), (src, "memory", True)):
            with self.assertRaisesRegex(ValueError, "Range hashing"):
                case.build(path, out, fmt=fmt, hash_disk_range=value)
        self.assertFalse(out.exists())

    def test_cli_ingest_and_verify_range(self):
        data = ntfs()
        src = self.write("disk.dd", mbr(data))
        out = self.root / "cli.sqlite"
        copy = self.write("range.dd", data)
        with patch("sys.argv", ["strata", "ingest", str(src), str(out), "--hash-disk-range"]), patch("sys.stdout"):
            __main__.main()
        with patch("sys.argv", ["strata", "verify-disk", str(out), str(copy), "--range"]), patch("sys.stdout") as log:
            __main__.main()
            result = json.loads(log.buffer.write.call_args.args[0])
            self.assertEqual(result["expected_sha256"], sha256(data).hexdigest())
            self.assertEqual(result["scope"], "Selected disk range")
