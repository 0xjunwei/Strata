"""Synthetic attribute lists with Zone.Identifier in the base or an extension."""
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import struct
import unittest
from unittest.mock import patch

from dissect.ntfs import NTFS
from dissect.ntfs.mft import MftRecord

from strata import sample, zone_list, zone_ntfs
from tests.test_zone_ntfs import LONG_VALUE, VALUE, changed, nonresident, resident, zone_disk


def _entry(code, instance, slot=6, name="", *, vcn=0):
    encoded = sample.wide(name)
    size = sample.align(26 + len(encoded))
    ref = slot | (2 if slot == 6 else 3) << 48
    header = struct.pack("<IHBBQQH", code, size, len(encoded)//2, 26, vcn, ref, instance)
    return (header + encoded).ljust(size, b"\0")


def _record(index, attributes):
    block = sample.file_record(index, "notes.txt", "09:00", seq=2 if index == 6 else 3)
    payload = b"".join(attributes) + b"\xff" * 4 + bytes(4)
    assert 56 + len(payload) < 1022
    block[56:1022] = payload.ljust(966, b"\0")
    struct.pack_into("<I", block, 24, 56 + len(payload))
    if index != 6:
        struct.pack_into("<Q", block, 32, 6 | (2 << 48))
        struct.pack_into("<H", block, 18, 0)
    block[50:52] = block[510:512]
    block[510:512] = block[48:50]
    return bytes(block)


def listed_files(*, on_extension=True, external_data=False, change=None):
    sample_file = sample.file_record(6, "notes.txt", "09:00", seq=2)
    end, = struct.unpack_from("<I", sample_file, 24)
    standard = bytes(sample_file[56:152])
    name = changed(sample_file[152:end-8], 14, "H", 1)
    ordinary = resident(b"not the requested stream", "", 3)
    mark = nonresident() if external_data else resident(VALUE)
    entries = [_entry(16, 0), _entry(48, 1), _entry(128, 3, 6 if on_extension else 7),
               _entry(128, 4, 7 if on_extension else 6, "Zone.Identifier")]
    if change:
        change(entries)
    attr_list = changed(resident(b"".join(entries), "", 2), 0, "I", 32)
    base_attributes = [standard, attr_list, name, ordinary if on_extension else mark]
    return {6: _record(6, base_attributes), 7: _record(7, [mark if on_extension else ordinary])}


def _records(blocks):
    return {f"{index}:{2 if index == 6 else 3}": MftRecord.from_bytes(raw) for index, raw in blocks.items()}


def _candidate(records, slot=7):
    return zone_ntfs.find(records["7:3" if slot == 7 else "6:2"], slot, "6:2")


def _fs(blocks):
    raw = bytearray(zone_disk())
    for index, block in blocks.items():
        start = 4096 + index * 1024
        raw[start:start+1024] = block
    return NTFS(BytesIO(raw))


class ZoneListTests(unittest.TestCase):
    def test_resident_zone_on_either_file_uses_base_identity(self):
        for extension in (False, True):
            with self.subTest(extension=extension):
                blocks = listed_files(on_extension=extension)
                records = _records(blocks)
                slot = 7 if extension else 6
                candidate = _candidate(records, slot)
                self.assertEqual(candidate.listed_ref, "7:3" if extension else "6:2")
                with self.assertRaises(ValueError):
                    zone_ntfs.read_bytes(candidate)
                resolved, meta = zone_list.resolve(candidate, records)
                self.assertEqual(zone_ntfs.read_bytes(resolved), VALUE)
                self.assertEqual(resolved.identity, "6:2")
                self.assertEqual(resolved.name, "notes.txt")
                self.assertIn(f"FILE {slot} · offset {slot * 1024}", resolved.locator)
                self.assertIn("$ATTRIBUTE_LIST 6:2 entry +96", resolved.locator)
                self.assertEqual(meta["Attribute list base"], "6:2")
                self.assertEqual(meta["Attribute list FILEs"], ["6:2", "7:3"])
                self.assertEqual(meta["Stream FILE reference"], resolved.listed_ref)
                self.assertEqual(meta["Stream attribute instance"], 4)
                self.assertEqual(meta["Attribute list names"], 1)
                self.assertEqual(meta["Attribute list entry offset"], 96)
                self.assertEqual(meta["Attribute list SHA-256"], sha256(blocks[6][176:328]).hexdigest())

    def test_nonresident_stream_requires_complete_image_on_either_file(self):
        for extension in (False, True):
            with self.subTest(extension=extension):
                blocks = listed_files(on_extension=extension, external_data=True)
                records = _records(blocks)
                candidate = _candidate(records, 7 if extension else 6)
                incomplete, _ = zone_list.resolve(candidate, records)
                with self.assertRaisesRegex(ValueError, "requires a disk image"):
                    zone_ntfs.read_bytes(incomplete)
                fs = _fs(blocks)
                fs.mft.fh.seek(129)
                with patch.object(MftRecord, "open", side_effect=AssertionError("Opened target")):
                    resolved, _ = zone_list.resolve(candidate, records, fs)
                    self.assertEqual(fs.mft.fh.tell(), 129)
                    self.assertEqual(zone_ntfs.read_bytes(resolved, fs), LONG_VALUE)

    def test_nonresident_list_and_nonresident_target_are_separate(self):
        blocks = listed_files(external_data=True)
        old = blocks[6]
        value = old[176:328]
        header = struct.pack("<IIBBHHHQQHHIQQQ", 32, 72, 1, 0, 0, 0, 2, 0, 0, 64, 0, 0,
                             512, len(value), len(value))
        end = struct.unpack_from("<I", old, 24)[0] - 8
        blocks[6] = _record(6, [old[56:152], header + b"\x11\x01\x20\0\0\0\0\0", old[328:end]])
        records = _records(blocks)
        candidate = _candidate(records)
        with self.assertRaisesRegex(ValueError, "requires a disk image"):
            zone_list.resolve(candidate, records)
        fs = _fs(blocks)
        fs.fh.seek(32 * 512)
        fs.fh.write(value)
        resolved, meta = zone_list.resolve(candidate, records, fs)
        self.assertEqual(meta["Attribute list storage"], "Nonresident")
        self.assertEqual(meta["Attribute list SHA-256"], sha256(value).hexdigest())
        self.assertEqual(zone_ntfs.read_bytes(resolved, fs), LONG_VALUE)

    def test_file_reference_both_directions_and_segment_identity(self):
        blocks = listed_files()
        candidate = _candidate(_records(blocks))
        for slot, pos, width, value in (
                (7, 22, "H", 0), (7, 22, "H", 3), (6, 22, "H", 0),
                (7, 16, "H", 4), (6, 16, "H", 3),
                (7, 32, "Q", 0), (7, 32, "Q", (4 << 48) | 6),
                (7, 32, "Q", (2 << 48) | 9), (6, 32, "Q", (3 << 48) | 7),
                (6, 44, "I", 9), (7, 44, "I", 12), (6, 28, "I", 2048),
                (6, 56 + 24 + 32, "I", 0x400), (7, 56 + 12, "H", 1)):
            with self.subTest(slot=slot, offset=pos, value=value), self.assertRaises(ValueError):
                modified = changed(blocks[slot], pos, width, value)
                zone_list.resolve(candidate, _records({**blocks, slot: modified}))

    def test_disagreeing_list_or_unrelated_attributes(self):
        for index, substitute in (
                (3, _entry(128, 4, 6, "Zone.Identifier")), (3, _entry(128, 4, 7, "zone.identifier")),
                (3, _entry(128, 9, 7, "Zone.Identifier")), (3, _entry(128, 4, 7, "Zone.Identifier", vcn=1)),
                (3, _entry(128, 4, 7, "Zone.Identifier") + _entry(128, 5, 6, "Zone.Identifier")),
                (3, _entry(128, 4, 7, "Zone.Identifier") + _entry(128, 0, 7, "Zone.Identifier", vcn=1)),
                (2, b""), (2, _entry(128, 3, 7)), (1, _entry(48, 8)),
                (1, _entry(48, 1) + _entry(48, 4, 7)), (0, _entry(16, 8))):
            with self.subTest(index=index, substitute=substitute), self.assertRaises(ValueError):
                blocks = listed_files(change=lambda entries: entries.__setitem__(index, substitute))
                records = _records(blocks)
                zone_list.resolve(_candidate(records), records)

    def test_duplicate_or_undeclared_stream_cannot_be_attributed(self):
        for extra in (resident(VALUE, "ZONE.IDENTIFIER", 5), resident(VALUE, "another", 5),
                      resident(VALUE, "another", 4)):
            blocks = listed_files()
            blocks[7] = _record(7, [resident(VALUE), extra])
            records = _records(blocks)
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                zone_list.resolve(_candidate(records), records)

    def test_no_list_lookup_on_attached_or_oversize_groups(self):
        blocks = listed_files()
        records = _records(blocks)
        candidate = _candidate(records)
        for group in ({"7:3": records["7:3"]}, {"6:2": records["6:2"]},
                      {**records, **{f"{n}:1": None for n in range(128)}}):
            with self.assertRaises(ValueError):
                zone_list.resolve(candidate, group)
        fs = _fs(blocks)
        records["6:2"] = fs.mft.get(6)
        with patch("dissect.ntfs.attr.AttributeList.attributes", side_effect=AssertionError("Followed reference")):
            with self.assertRaises(ValueError):
                zone_list.resolve(candidate, records, fs)

    def test_stale_staging_or_image_records_fail_closed(self):
        blocks = listed_files()
        records = _records(blocks)
        candidate = _candidate(records)
        for field, value in (("size", candidate.size + 1), ("record_hash", bytes(32)),
                             ("listed_ref", "6:2"), ("locator", "FILE 9"), ("identity", "6:3")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                zone_list.resolve(replace(candidate, **{field: value}), records)
        for slot in blocks:
            # Prewarm Dissect's cache so using .get() alone would miss this mismatch.
            fs = _fs(blocks)
            fs.mft.get(slot)
            fs.mft.fh.seek(slot * 1024 + 8)
            with self.subTest(slot=slot):
                fs.fh.seek(4096 + slot * 1024 + 8)
                fs.fh.write(b"changed!")
                with self.assertRaisesRegex(ValueError, "Stale or changed"):
                    zone_list.resolve(candidate, records, fs)
