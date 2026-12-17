"""Low-level list decoding with synthetic, sector-fixed MFT records."""
from hashlib import sha256
from io import BytesIO
from types import SimpleNamespace
import struct
import unittest
from unittest.mock import PropertyMock, patch

from dissect.ntfs import NTFS
from dissect.ntfs.mft import MftRecord

from strata import attribute_list as al, sample
from tests.test_images import ntfs


def entry(kind, instance, name="", vcn=0, segment=41, sequence=3):
    text = sample.wide(name)
    size = sample.align(26 + len(text))
    header = struct.pack("<IHBBqQH", kind, size, len(text)//2, 26, vcn,
                         segment | sequence << 48, instance)
    return (header + text).ljust(size, b"\0")


def changed(data, offset, fmt, value):
    buf = bytearray(data)
    struct.pack_into("<" + fmt, buf, offset, value)
    return bytes(buf)


def resident(data):
    size = sample.align(24 + len(data))
    header = struct.pack("<IIBBHHHIHBB", 32, size, 0, 0, 0, 0, 19, len(data), 24, 0, 0)
    return (header + data).ljust(size, b"\0")


def nonresident(n, mapping=b"\x11\x01\x50\x11\x01\xd8\x00"):
    size = sample.align(64 + len(mapping))
    header = struct.pack("<IIBBHHHqqHHIqqq", 32, size, 1, 0, 0, 0, 19, 0, 1,
                         64, 0, 0, 1024, n, n)
    return (header + mapping).ljust(size, b"\0")


def record(*attrs):
    block = sample.file_record(41, "test.bin", "12:00")
    end, = struct.unpack_from("<I", block, 24)
    name = changed(block[152:end-8], 14, "H", 1)
    after_info = b"".join(attrs) + name + b"\xff"*4 + bytes(4)
    assert 152 + len(after_info) < 1022
    block[152:1022] = after_info.ljust(870, b"\0")
    struct.pack_into("<I", block, 24, 152 + len(after_info))
    block[50:52] = block[510:512]
    block[510:512] = block[48:50]
    return MftRecord.from_bytes(bytes(block))


BASIC = entry(16, 0) + entry(48, 1)
LONG = BASIC + entry(128, 7, "x"*250)  # cross a FILE sector boundary and a 512-byte cluster


class AttributeListTests(unittest.TestCase):
    def test_resident_bytes_and_evidence(self):
        r = record(resident(LONG))
        with patch.object(MftRecord, "attributes", new_callable=PropertyMock,
                          side_effect=AssertionError("Unexpected attribute resolution")):
            entries, meta = al.read(r)
        self.assertEqual(entries[2], al.Entry(128, "x"*250, 0, 41, 3, 7, 64))
        self.assertEqual(meta, {"Attribute list storage": "Resident", "Attribute list bytes": len(LONG),
                                "Attribute list entries": 3, "Attribute list instance": 19,
                                "Attribute list offset": 152, "Attribute list SHA-256": sha256(LONG).hexdigest()})

    def test_distinct_hardlinks_and_multisegment_attributes(self):
        raw = (BASIC + entry(48, 2) + entry(128, 4) + entry(128, 0, vcn=8, segment=47)
               + entry(128, 16, "𐐀", segment=1 << 43, sequence=65535))
        entries, _ = al.read(record(resident(raw)))
        self.assertEqual(entries[2].instance, 2)
        self.assertEqual(entries[4].lowest_vcn, 8)
        self.assertEqual(entries[-1], al.Entry(128, "𐐀", 0, 1 << 43, 65535, 16, 160))
        self.assertEqual(al.read(record(resident(changed(BASIC, 7, "B", 0))))[0][0].name, "")

    def test_untrusted_entries_are_never_partially_returned(self):
        stream = entry(128, 7, "mark")
        for bad in (b"", BASIC[:-1], BASIC + bytes(8), BASIC + entry(32, 8), BASIC + entry(0, 8),
                    BASIC + entry(16, 4), BASIC + entry(48, 1), BASIC + entry(48, 7, sequence=4),
                    BASIC + entry(128, 0), BASIC + entry(128, 2, sequence=0),
                    BASIC + entry(128, 1, vcn=-1), BASIC + entry(128, 0, vcn=1),
                    BASIC + stream + entry(128, 8, "mark"), BASIC + stream + entry(128, 9),
                    BASIC + stream + entry(128, 7, "mark", vcn=8), BASIC + entry(128, 8, "\0"),
                    BASIC + stream + entry(128, 0, "mark", vcn=8) + entry(128, 0, "mark", vcn=3),
                    BASIC + changed(stream, 4, "H", 32), BASIC + changed(stream, 4, "H", 48),
                    BASIC + changed(stream, 6, "B", 255), BASIC + changed(stream, 7, "B", 24),
                    BASIC + changed(stream, 26, "H", 0xd800), changed(BASIC, 7, "B", 45)):
            with self.subTest(raw=bad), self.assertRaises(ValueError):
                al.read(record(resident(bad)))

    def test_rejects_malformed_and_repeated_attributes(self):
        good = resident(BASIC)
        for bad in ((), (good, good), (resident(b""),), (changed(good, 4, "I", 0),),
                    (changed(good, 8, "B", 3),), (changed(good, 9, "B", 1),),
                    (changed(good, 12, "H", 1),), (changed(good, 20, "H", 20),),
                    (changed(good, 16, "I", 200),), (changed(good, 4, "I", len(good)+1),)):
            with self.subTest(attrs=bad), self.assertRaises(ValueError):
                al.read(record(*bad))

    def test_nonresident_fragmented_list_hashes_logical_bytes_only(self):
        image = bytearray(ntfs())
        image[80*512:81*512] = LONG[:512]
        image[40*512:41*512] = LONG[512:].ljust(512, b"\xff")
        fs = NTFS(BytesIO(image))
        old = fs.fh.tell()
        r = record(nonresident(len(LONG)))
        with self.assertRaisesRegex(ValueError, "disk image"):
            al.read(r)
        entries, meta = al.read(r, fs)
        self.assertEqual(fs.fh.tell(), old)
        resident_entries, resident_meta = al.read(record(resident(LONG)))
        self.assertEqual(entries, resident_entries)
        self.assertEqual(meta, resident_meta | {"Attribute list storage": "Nonresident"})

    def test_nonresident_invalid_mappings_fail_before_reading(self):
        fs = NTFS(BytesIO(ntfs()))
        data = nonresident(len(LONG))
        invalid = [changed(data, offset, fmt, val) for offset, fmt, val in
                   ((16, "q", 1), (24, "q", 2), (32, "H", 62), (32, "H", 65),
                    (34, "H", 1), (40, "q", 2048), (48, "q", al.LIMIT+8), (56, "q", 112))]
        invalid.extend(nonresident(len(LONG), mapping) for mapping in (
            b"\x01\x02", b"\x11\x02\x00", b"\x11\x01\x40\x11\x01\x00",
            b"\x11\x01\x40\x11\x01\x3f", b"\x11\x01\x40", b"\x11\x03\x40",
            b"\x11\x02\x40\x55\x33\x44\x55\x66", b"\x19\x01\x03"))
        with patch.object(fs.fh, "read", side_effect=AssertionError("Unexpected read")):
            for bad in invalid:
                with self.subTest(raw=bad), self.assertRaises(ValueError):
                    al.read(record(bad), fs)

    def test_short_reads_and_invalid_geometry(self):
        fs = SimpleNamespace(fh=BytesIO(bytes(128*512)), sector_size=512, cluster_size=512,
                             boot_sector=SimpleNamespace(NumberSectors=127))
        fs.fh.seek(4096)
        attr = record(nonresident(len(LONG)))
        with patch.object(fs.fh, "read", return_value=LONG[:32]), self.assertRaisesRegex(ValueError, "read"):
            al.read(attr, fs)
        self.assertEqual(fs.fh.tell(), 4096)
        fs.cluster_size = 768
        with self.assertRaisesRegex(ValueError, "geometry"):
            al.read(attr, fs)

    def test_entry_budget(self):
        data = b"".join(entry(48, i) for i in range(al.MAX_ENTRIES))
        self.assertEqual(len(al._entries(data)), al.MAX_ENTRIES)
        with self.assertRaises(ValueError):
            al._entries(data + entry(48, al.MAX_ENTRIES))
