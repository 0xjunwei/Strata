"""Build small binary disks locally. No live system drives or network access."""
import hashlib
import sqlite3
import struct
import unittest
import zlib
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, sample
from strata.images import open_image
from tests.test_vmdk import descriptor


def ntfs(serial=42):
    """Minimal NTFS geometry, a nonresident MFT and a resident shortcut."""
    data = bytearray(128 * 512)
    data[3:11] = b"NTFS    "
    struct.pack_into("<HB", data, 11, 512, 1)
    struct.pack_into("<QQQb3xb3xQ", data, 40, 127, 8, 64, -10, -12, serial)
    data[510:512] = b"\x55\xaa"

    def record(index, name, attribute=b""):
        block = sample.file_record(index, name, "12:00", seq=1, directory=index == 5)
        used, = struct.unpack_from("<I", block, 24)
        block[used-8:used-8+len(attribute)] = attribute
        struct.pack_into("<I", block, used-8+len(attribute), 0xffffffff)
        struct.pack_into("<I", block, 24, used+len(attribute))
        start = 4096 + index * 1024
        data[start:start+1024] = block

    attr = struct.pack("<IIBBHHHQQHHIQQQ", 128, 72, 1, 0, 0, 0, 2, 0, 15, 64, 0, 0, 8192, 8192, 8192)
    record(0, "$MFT", attr + b"\x11\x10\x08" + bytes(5))
    record(5, ".")
    record(6, "notes.txt")
    lnk = sample.link(r"C:\notes.txt")
    length = sample.align(len(lnk)+24)
    header = struct.pack("<IIBBHHHIHBB", 128, length, 0, 0, 0, 0, 2, len(lnk), 24, 0, 0)
    record(7, "notes.lnk", (header + lnk).ljust(length, b"\0"))
    return bytes(data)


def mbr(*parts):
    disk = bytearray(4096)
    disk[510:512] = b"\x55\xaa"
    for idx, data in enumerate(parts):
        struct.pack_into("<B3xII", disk, 450+idx*16, 7, len(disk)//512, len(data)//512)
        disk.extend(data)
    return bytes(disk)


def gpt(part):
    disk = bytearray(4096)
    disk[510:512] = b"\x55\xaa"
    end = 8 + len(part)//512 - 1
    struct.pack_into("<B3xII", disk, 450, 0xee, 1, end)
    struct.pack_into("<8sII", disk, 512, b"EFI PART", 0x10000, 92)
    struct.pack_into("<QII", disk, 512+72, 2, 4, 128)
    struct.pack_into("<16s16sQQ", disk, 1024, b"T"*16, b"U"*16, 8, end)
    return disk + part


def ewf_part(number, data, total, final):
    """EWF1 with one table per part, 32 KiB compressed chunks and a partial final chunk."""
    chunk = 32768
    content = bytearray(struct.pack("<8sBHH", b"EVF\t\r\n\xff\0", 1, number, 0))

    def section(name, payload=b"", terminal=False):
        n = 0 if terminal else 76 + len(payload)
        head = struct.pack("<16sQQ40x", name, len(content)+n, n)
        content.extend(head + struct.pack("<I", zlib.adler32(head)) + payload)

    if number == 1:
        section(b"header", zlib.compress(b"1\n"))
        section(b"volume", struct.pack("<4I Q", 1, (total+chunk-1)//chunk, 64, 512, total//512).ljust(1052, b"\0"))
    offsets = []
    packed = bytearray()
    for i in range(0, len(data), chunk):
        offsets.append(0x80000000 | (len(content) + 76 + len(packed)))
        packed.extend(zlib.compress(data[i:i+chunk]))
    section(b"sectors", packed)
    section(b"table", struct.pack("<I20x", len(offsets)) + struct.pack(f"<{len(offsets)}I", *offsets))
    section(b"done" if final else b"next", terminal=True)
    return content


class ImageTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def write(self, name, data):
        path = self.folder / name
        path.write_bytes(data)
        return path

    def test_stop_during_partition_inspection(self):
        class Stop:
            def check(self):
                raise case.ImportCancelled("Stop")

        path = self.write("mixed.raw", mbr(ntfs(), bytes(4096)))
        with self.assertRaises(case.ImportCancelled), open_image(path, progress=Stop()):
            self.fail("Inspection should have stopped")

    def test_raw_ewf_vmdk_same_disk(self):
        disk = mbr(ntfs())
        raw = self.write("evidence.dd", disk)
        first = self.write("evidence.E01", ewf_part(1, disk[:32768], len(disk), False))
        self.write("evidence.E02", ewf_part(2, disk[32768:], len(disk), True))
        self.write("disk-flat.vmdk", disk)
        vmdk = self.write("disk.vmdk", descriptor(f'RW {len(disk)//512} FLAT "disk-flat.vmdk" 0'))
        for source, kind in [(raw, "Raw"), (first, "E01"), (vmdk, "VMDK")]:
            with self.subTest(kind=kind):
                with open_image(source) as image:
                    image.stream.seek(-512, 2)
                    self.assertEqual(image.stream.read(512), disk[-512:])
                    image.stream.seek(0)
                    self.assertEqual(image.stream.read(), disk)
                out = self.folder / (kind + ".sqlite")
                result = case.build(source, out)
                self.assertEqual(result["image"]["format"], kind)
                self.assertEqual(result["image"]["offset"], 4096)
                self.assertEqual(result["image"]["parts"][0]["sha256"],
                                 hashlib.sha256(source.read_bytes()).hexdigest())
                self.assertEqual({s["kind"]:s["n"] for s in result["sources"]}, {"MFT": 4, "Shortcuts": 1})
                db = sqlite3.connect(out)
                self.addCleanup(db.close)
                f, = case.search(db, r"C:\notes")
                self.assertEqual(f["name"], "notes.txt")

    def test_standalone_and_gpt_sizes(self):
        for name, data, offset in [("single.img", ntfs(), 0), ("gpt.raw", gpt(ntfs()), 4096)]:
            with open_image(self.write(name, data)) as image:
                volume = image.select(None)
                self.assertEqual(volume.offset, offset)
                self.assertEqual(volume.size, len(ntfs()))
                self.assertEqual(image.filesystem(volume).serial, 42)

    def test_volume_selection_and_failed_import_cleanup(self):
        source = self.write("two.raw", mbr(ntfs(), ntfs(99)))
        out = self.folder / "multi.sqlite"
        for number in (None, 3):
            with self.assertRaisesRegex(ValueError, "--volume"):
                case.build(source, out, volume=number)
            self.assertFalse(out.exists())
        summary = case.build(source, out, volume=2)
        self.assertEqual(summary["image"]["serial"], "0000000000000063")

    def test_missing_misnumbered_and_bad_segments(self):
        source = self.write("test.e01", ewf_part(1, ntfs()[:32768], len(ntfs()), False))
        with self.assertRaisesRegex(ValueError, "Missing"):
            with open_image(source):
                self.fail()
        self.write("test.e02", ewf_part(3, ntfs()[32768:], len(ntfs()), True))
        with self.assertRaisesRegex(ValueError, "out-of-order"):
            with open_image(source):
                self.fail()
        for name, data in [("bad.e01", b"broken"), ("unknown.raw", bytes(1024)),
                           ("short.img", ntfs()[:4096])]:
            with self.assertRaises(ValueError):
                with open_image(self.write(name, data)):
                    self.fail()
