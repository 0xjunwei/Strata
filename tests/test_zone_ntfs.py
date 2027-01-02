"""Synthetic NTFS records with live, stale and malformed named $DATA streams."""
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dissect.ntfs import NTFS

from strata import case, readers, sample, zone, zone_ntfs
from tests.test_images import ewf_part, ntfs
from tests.test_vmdk import descriptor


VALUE = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.invalid/notes.txt\r\n"
LONG_VALUE = VALUE + b"ReferrerUrl=https://portal.invalid/" + b"x" * 523 + b"\r\n"


def resident(value, name="Zone.Identifier", instance=4):
    number = len(sample.wide(name)) // 2
    start = sample.align(24 + number * 2)
    length = sample.align(start + len(value))
    header = struct.pack("<IIBBHHHIHBB", 128, length, 0, number, 24 if name else 0, 0, instance,
                         len(value), start, 0, 0)
    return ((header + sample.wide(name)).ljust(start, b"\0") + value).ljust(length, b"\0")


def nonresident(mapping=b"\x11\x01\x50\x11\x01\xd8\0", size=len(LONG_VALUE), valid=None):
    # Two clusters. The second is at LCN 40, a negative delta from LCN 80.
    length = sample.align(96 + len(mapping))
    header = struct.pack("<IIBBHHHQQHHIQQQ", 128, length, 1, 15, 64, 0, 4, 0, 1,
                         96, 0, 0, 1024, size, size if valid is None else valid)
    return ((header + sample.wide("Zone.Identifier")).ljust(96, b"\0") + mapping).ljust(length, b"\0")


def zone_record(*attributes, index=6, target="notes.txt", seq=2):
    block = sample.file_record(index, target, "09:00", seq=seq)
    used, = struct.unpack_from("<I", block, 24)
    payload = b"".join(attributes)
    used += len(payload)
    assert used < 1022
    block[used-8-len(payload):used-8] = payload
    struct.pack_into("<II", block, used-8, 0xffffffff, 0)
    struct.pack_into("<I", block, 24, used)
    # Preserve FILE fixup words when the value crosses a sector boundary.
    if used > 510:
        block[50:52] = block[510:512]
        block[510:512] = block[48:50]
    return block


def zone_disk(record=None):
    disk = bytearray(ntfs())
    if record is None:
        record = zone_record(resident(b"unrelated default data", "", 3), nonresident())
    start = 4096 + 6 * 1024
    disk[start:start + 1024] = record
    disk[80 * 512:81 * 512] = LONG_VALUE[:512]
    disk[40 * 512:41 * 512] = LONG_VALUE[512:].ljust(512, b"!")
    return bytes(disk)


def changed(data, offset, fmt, value):
    result = bytearray(data)
    struct.pack_into("<" + fmt, result, offset, value)
    return bytes(result)


class ZoneNtfsTests(unittest.TestCase):
    def collect(self, block, index=6, expected=()):
        warnings = []
        candidates, rows = [], []
        raw = sample.file_record(0, "$MFT", "09:00") + bytes((index-1) * 1024) + block
        readers.mft(BytesIO(raw), lambda *a, **kw: rows.append((a, kw)), warnings.append,
                    zone_sink=candidates.append)
        self.assertEqual(warnings, list(expected))
        self.assertEqual(rows[0][0][0], "$MFT")
        return rows[1:], candidates

    def candidate(self, *attrs, record=None, expected=()):
        rows, candidates = self.collect(record if record is not None else zone_record(*attrs), expected=expected)
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(candidates), 1)
        return candidates[0]

    def test_resident_value_uses_sector_fixups_and_stream_name(self):
        value = VALUE + b"ReferrerUrl=https://example.invalid/" + b"q" * 124
        candidate = self.candidate(resident(b"other", "", 2), resident(value, "ZONE.IDENTIFIER"))
        self.assertEqual(candidate.name, "notes.txt")
        self.assertEqual(candidate.identity, "6:2")
        self.assertIn("FILE 6 · offset 6144", candidate.locator)
        self.assertIn("$DATA:ZONE.IDENTIFIER", candidate.locator)
        self.assertIn("instance 4", candidate.locator)
        self.assertIsNone(candidate.error)
        self.assertEqual(candidate.size, len(value))
        self.assertEqual(zone_ntfs.read_bytes(candidate), value)

    def test_unnamed_and_similarly_named_streams_do_not_match(self):
        block = zone_record(resident(VALUE, "", 2), resident(VALUE, "Zone.Identifier2"),
                            resident(VALUE, "Zone_Identifier", 5))
        rows, candidates = self.collect(block)
        self.assertEqual(rows[0][0][0], "notes.txt")
        self.assertEqual(candidates, [])

    def test_multiple_names_do_not_duplicate_stream(self):
        second = sample.file_record(6, "alias.txt", "09:00")
        end = struct.unpack_from("<I", second, 24)[0] - 8
        rows, candidates = self.collect(zone_record(second[152:end], resident(VALUE)))
        self.assertEqual([r[0][0] for r in rows], ["notes.txt", "alias.txt"])
        self.assertEqual([zone_ntfs.read_bytes(c) for c in candidates], [VALUE])

    def test_deleted_directory_extension_reparse_and_duplicate_fail_closed(self):
        block = zone_record(resident(VALUE))
        reparse = struct.pack("<IHHHHHHI", 0xA000000C, 12, 0, 0, 0, 0, 0, 1)
        reparse_attr = changed(resident(reparse, "", 5), 0, "I", 0xC0)
        for reason, record in [
            ("allocated", changed(block, 22, "H", 0)),
            ("allocated", changed(block, 22, "H", 3)),
            ("extension", changed(block, 32, "Q", (3 << 48) | 5)),
            ("reference", changed(block, 16, "H", 0)),
            ("reparse", changed(block, 56+24+32, "I", 0x400)),
            ("reparse", zone_record(resident(VALUE), reparse_attr)),
            ("attribute list", zone_record(changed(resident(bytes(32), "", 6), 0, "I", 32), resident(VALUE))),
            ("Duplicate", zone_record(resident(VALUE), resident(VALUE, "Zone.IDENTIFIER", 5))),
            ("instance", zone_record(resident(b"body", "", 4), resident(VALUE))),
        ]:
            with self.subTest(reason=reason):
                expected = ("FILE 6 · Missing reparse flag · target omitted",) if reparse_attr in record else ()
                candidate = self.candidate(record=record, expected=expected)
                self.assertIn(reason, candidate.error)
                with self.assertRaisesRegex(ValueError, reason):
                    zone_ntfs.read_bytes(candidate)

    def test_resident_value_must_stay_inside_live_attribute(self):
        attr = resident(VALUE)
        block = zone_record(attr)
        for reason, record in [
            ("end marker", changed(block, 24, "I", 280)),
            ("bounds", changed(block, 6, "H", 2)),
            ("bounds", changed(block, 56+16, "I", 100)),
            ("information", changed(block, 56+16, "I", 32)),
            ("bounds", zone_record(changed(attr, 16, "I", len(attr)))),
            ("bounds", zone_record(changed(attr, 20, "H", 48))),
            ("flags", zone_record(changed(attr, 12, "H", 0x4000))),
            ("Empty", zone_record(resident(b""))),
            ("oversized", zone_record(nonresident(size=65537))),
            ("uninitialized", zone_record(nonresident(valid=12))),
        ]:
            with self.subTest(reason=reason):
                self.assertIn(reason, self.candidate(record=record).error)

    def test_nonresident_stream_requires_an_image_and_exact_file_reference(self):
        candidate = self.candidate(nonresident())
        self.assertIsNone(candidate.error)
        with self.assertRaisesRegex(ValueError, "requires a disk image"):
            zone_ntfs.read_bytes(candidate)
        for block in [zone_record(nonresident(), seq=3), zone_record(nonresident(), target="renamed.txt")]:
            with self.assertRaisesRegex(ValueError, "Stale or changed"):
                zone_ntfs.read_bytes(candidate, NTFS(BytesIO(zone_disk(block))))

    def test_nonresident_negative_run_delta_exact_size_and_no_default_stream(self):
        record = zone_record(nonresident())
        fs = NTFS(BytesIO(zone_disk(record)))
        candidate = self.candidate(record=record)
        with patch("dissect.ntfs.mft.MftRecord.open", side_effect=AssertionError("Opened file stream")):
            self.assertEqual(zone_ntfs.read_bytes(candidate, fs), LONG_VALUE)
        with self.assertRaisesRegex(ValueError, "geometry"):
            zone_ntfs.read_bytes(replace(candidate, allocated=512), fs)

    def test_mapping_must_be_complete_non_sparse_and_in_bounds(self):
        for mapping in (b"\x11\x01\x50\0", b"\x01\x02\0", b"\x11\x02\0\0",
                        b"\x11\x01\x50\x11\x01\0\0", b"\x11\x02\x50\x11\x01\x01\0",
                        b"\x11\x01\x50\x41\x01\x26\x11\x11", b"\x11\x02\xff\0"):
            with self.subTest(mapping=mapping):
                self.assertIsNotNone(self.candidate(nonresident(mapping)).error)
        record = zone_record(nonresident(b"\x11\x02\x7e\0"))
        with self.assertRaisesRegex(ValueError, "outside"):
            zone_ntfs.read_bytes(self.candidate(record=record), NTFS(BytesIO(zone_disk(record))))

    def test_zone_sink_is_optional_and_propagates_failure(self):
        stream = BytesIO(zone_record(resident(VALUE), index=0))
        rows = []
        readers.mft(stream, lambda *a, **kw: rows.append(a), self.fail)
        self.assertEqual(len(rows), 1)
        stream.seek(0)

        def stop(_):
            raise ValueError("stop")

        with self.assertRaisesRegex(ValueError, "stop"):
            readers.mft(stream, lambda *a, **kw: None, self.fail, zone_sink=stop)


class ImageZoneTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def write(self, name, value):
        path = self.root / name
        path.write_bytes(value)
        return path

    def check_case(self, source, expected):
        output = self.root / (source.name + ".sqlite")
        summary = case.build(source, output)
        stream, = [s for s in summary["sources"] if s["kind"] == zone.KIND]
        self.assertFalse(stream["issues"], stream)
        self.assertEqual(stream["bytes"], len(expected))
        self.assertEqual(stream["sha256"], sha256(expected).hexdigest())
        with closing(sqlite3.connect(output)) as db:
            row, = db.execute("SELECT entity,name,action,time,locator,details FROM events WHERE source_id=?",
                              (stream["id"],))
            self.assertEqual(row[:4], ("ntfs:6:2", "notes.txt", zone.ACTION, None))
            self.assertIn("FILE 6 · offset 6144", row[4])
            self.assertIn("$DATA:Zone.Identifier", row[4])
            details = json.loads(row[5])
            self.assertEqual(details["ZoneId"], 3)
            self.assertEqual(details["HostUrl"], "https://example.invalid/notes.txt")
            self.assertEqual(details["Target path"], r"\notes.txt")
            self.assertEqual(details["NTFS reference"], "6:2")
            self.assertEqual(details["Hash scope"], "Zone.Identifier stream")
            mft, = [s for s in summary["sources"] if s["kind"] == "MFT"]
            self.assertEqual(details["MFT SHA-256"], mft["sha256"])
            if expected == LONG_VALUE:
                self.assertEqual(details["Stream storage"], "Nonresident")
                self.assertEqual(details["ReferrerUrl"], "https://portal.invalid/" + "x" * 523)
            else:
                self.assertEqual(details["Stream storage"], "Resident")

    def test_nonresident_across_raw_segmented_e01_and_flat_vmdk(self):
        disk = zone_disk()
        raw = self.write("disk.dd", disk)
        first = self.write("disk.E01", ewf_part(1, disk[:32768], len(disk), False))
        second = self.write("disk.E02", ewf_part(2, disk[32768:], len(disk), True))
        flat = self.write("disk-flat.vmdk", disk)
        vmdk = self.write("disk.vmdk", descriptor(f'RW {len(disk)//512} FLAT "disk-flat.vmdk" 0'))
        originals = {p: p.read_bytes() for p in (raw, first, second, flat, vmdk)}
        for source in (raw, first, vmdk):
            with self.subTest(source=source):
                self.check_case(source, LONG_VALUE)
        self.assertEqual({p: p.read_bytes() for p in originals}, originals)

    def test_resident_stream_identical_from_mft_alone_and_image(self):
        disk = zone_disk(zone_record(resident(VALUE)))
        folder = self.root / "extracted"
        folder.mkdir()
        (folder / "$MFT").write_bytes(disk[4096:12288])
        self.check_case(folder, VALUE)
        self.check_case(self.write("resident.dd", disk), VALUE)

    def test_nonresident_without_image_has_no_claimed_evidence(self):
        folder = self.root / "extracted"
        folder.mkdir()
        (folder / "$MFT").write_bytes(zone_disk()[4096:12288])
        summary = case.build(folder, self.root / "case.sqlite")
        stream, = [s for s in summary["sources"] if s["kind"] == zone.KIND]
        self.assertTrue(stream["issues"])
        self.assertIn("requires a disk image", str(stream["warnings"]))
        self.assertIsNone(stream["sha256"])
