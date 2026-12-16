"""Small, real binary VMDK layouts built independently of the Dissect reader."""
import os
import struct
import tempfile
import unittest
import zlib
from hashlib import sha256
from contextlib import ExitStack
from pathlib import Path

from strata.images import open_image
from strata.vmdk import open_vmdk


def descriptor(*extents, parent="ffffffff"):
    return ("\n".join(["# Disk DescriptorFile", "version=1", "CID=12345678",
                       f"parentCID={parent}", *extents]) + "\n").encode()


def sparse(sector, embedded=b"", stream=False):
    """A sparse extent with two 8-sector grains. Only the first is allocated."""
    raw = bytearray(16 * 512)

    def header(directory):
        return struct.pack("<4sII4QI3QB4sH", b"KDMV", 3 if stream else 1,
                           0x30001 if stream else 1, 16, 8, int(bool(embedded)),
                           int(bool(embedded)), 512, 0, directory, 8, 0, b"\n \r\n", int(stream))

    raw[:79] = header(2**64 - 1 if stream else 2)
    raw[512:512+len(embedded)] = embedded
    struct.pack_into("<I", raw, 2*512, 3)
    struct.pack_into("<I", raw, 3*512, 8)
    if stream:
        data = zlib.compress(sector * 8)
        struct.pack_into("<QI", raw, 4096, 0, len(data))
        raw[4108:4108+len(data)] = data
        raw[-1024:-1024+79] = header(2)
    else:
        raw[4096:] = sector * 8
    return raw


class VmdkTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.folder = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.primary = self.folder / "disk.vmdk"

    def test_standalone_flat_ntfs_and_partitions(self):
        from strata.case import build
        from tests.test_images import gpt, mbr, ntfs

        path = self.folder / "disk-FLAT.VMDK"
        for data, offset in [(ntfs(), 0), (gpt(ntfs()), 4096), (mbr(ntfs()), 4096)]:
            path.write_bytes(data)
            for fmt in ("auto", "vmdk"):
                with open_image(path, fmt) as disk:
                    self.assertEqual(disk.format, "VMDK (flat, inferred)")
                    self.assertEqual(disk.select(None).offset, offset)
                    self.assertEqual(disk.filesystem(disk.select(None)).serial, 42)
        result = build(path, self.folder / "case.sqlite")
        image = result["image"]
        self.assertIn("logical sector 0 at byte 0", image["warnings"][0])
        self.assertEqual(image["parts"], [{"name": path.name, "bytes": len(data), "sha256": sha256(data).hexdigest()}])
        self.assertEqual({s["kind"]: s["n"] for s in result["sources"]}, {"MFT": 4, "Shortcuts": 1})

    def test_standalone_flat_requires_unambiguous_complete_input(self):
        from tests.test_images import ntfs

        for name in ("disk-f001.vmdk", "disk-s002.vmdk", "diskflat.vmdk", "disk-flat-1.vmdk", "disk.vmdk"):
            p = self.folder / name
            p.write_bytes(ntfs())
            with self.subTest(name=name), self.assertRaises(ValueError), open_image(p):
                pass
        p = self.folder / "orphan-flat.vmdk"
        for data in [bytes(1024), ntfs()[:-1], ntfs()[:-1024], ntfs()[:510] + b"\0\0" + ntfs()[512:]]:
            p.write_bytes(data)
            with self.assertRaises(ValueError), open_image(p):
                pass
        p.write_bytes(ntfs())
        (self.folder / "ORPHAN.vmdk").write_bytes(descriptor('RW 128 FLAT "orphan-flat.vmdk" 0'))
        with self.assertRaisesRegex(ValueError, "descriptor present"), open_image(p):
            pass

    def test_flat_suffix_cannot_override_descriptor_or_sparse_header(self):
        from tests.test_images import ntfs

        path = self.folder / "unusual-flat.vmdk"
        (self.folder / "actual.vmdk").write_bytes(ntfs())
        path.write_bytes(descriptor('RW 128 FLAT "actual.vmdk" 0'))
        with open_image(path) as disk:
            self.assertEqual((disk.format, disk.warnings, len(disk.parts)), ("VMDK", (), 2))
        path.write_bytes(sparse(bytes(512)))
        with self.assertRaisesRegex(ValueError, "Sparse extent"), open_image(path):
            pass

    def test_flat_descriptor_offset_and_split_boundary(self):
        a = self.folder / "1 flat.vmdk"
        b = self.folder / "disk-f002.vmdk"
        a.write_bytes(bytes(512) + b"a"*512)
        b.write_bytes(b"b"*512)
        self.primary.write_bytes(descriptor('RW 1 FLAT "1 flat.vmdk" 1', 'RDONLY 1 VMFS "disk-f002.vmdk"'))
        stream, paths = open_vmdk(self.primary, self.stack)
        self.assertEqual(paths, [self.primary, a, b])
        stream.seek(510)
        self.assertEqual(stream.read(4), b"aabb")
        stream.seek(-1, os.SEEK_END)
        self.assertEqual(stream.read(6), b"b")
        self.assertFalse(stream.writable())

    def test_monolithic_sparse_and_stream_optimized(self):
        for stream in [False, True]:
            with self.subTest(stream=stream):
                path = self.folder / ("compressed.vmdk" if stream else "sparse.vmdk")
                desc = descriptor(f'RW 16 SPARSE "{path.name}"')
                path.write_bytes(sparse(b"A"*512, desc, stream))
                disk, paths = open_vmdk(path, self.stack)
                self.assertEqual(paths, [path])
                self.assertEqual(disk.read(), b"A"*4096 + bytes(4096))
                disk.seek(4095)
                self.assertEqual(disk.read(2), b"A\0")

    def test_split_sparse(self):
        a = self.folder / "disk-s001.vmdk"
        b = self.folder / "disk-s002.vmdk"
        a.write_bytes(sparse(b"A"*512))
        b.write_bytes(sparse(b"B"*512))
        self.primary.write_bytes(descriptor('RW 16 SPARSE "disk-s001.vmdk"', 'RW 16 SPARSE "disk-s002.vmdk"'))
        disk, paths = open_vmdk(self.primary, self.stack)
        self.assertEqual(paths, [self.primary, a, b])
        disk.seek(8191)
        self.assertEqual(disk.read(3), b"\0BB")
        with self.assertRaisesRegex(ValueError, "descriptor"):
            open_vmdk(a, self.stack)

    def test_rejects_external_paths_and_snapshot_hints(self):
        for name in ["../other.vmdk", "/tmp/a.vmdk", r"C:\test.vmdk", r"\\share\test.vmdk",
                     "reserved:stream.vmdk", "CON.vmdk", "notes.txt", "disk.vmdk"]:
            with self.subTest(name=name), ExitStack() as stack:
                self.primary.write_bytes(descriptor(f'RW 1 FLAT "{name}"'))
                with self.assertRaises(ValueError):
                    open_vmdk(self.primary, stack)
        for data in [descriptor('RW 1 FLAT "other.vmdk"', parent="abcd1234"),
                     descriptor('parentFileNameHint="a.vmdk"', 'RW 1 FLAT "other.vmdk"'),
                     sparse(bytes(512), descriptor('RW 16 SPARSE "disk.vmdk"', parent="abcd1234"))]:
            with ExitStack() as stack:
                self.primary.write_bytes(data)
                with self.assertRaisesRegex(ValueError, "snapshot"):
                    open_vmdk(self.primary, stack)

    def test_rejects_linked_files(self):
        target = self.folder / "data.vmdk"
        target.write_bytes(bytes(512))
        self.primary.write_bytes(descriptor('RW 1 FLAT "symlink.vmdk"'))
        try:
            (self.folder / "symlink.vmdk").symlink_to(target)
        except OSError:
            self.skipTest("Symbolic links unavailable")
        with self.assertRaisesRegex(ValueError, "symlinks"):
            open_vmdk(self.primary, self.stack)

    def test_rejects_truncated_or_unsupported_extent(self):
        a = self.folder / "data.vmdk"
        a.write_bytes(bytes(512))
        for line in ['RW 2 FLAT "data.vmdk"', 'RW 1 VMFSSPARSE "data.vmdk"', 'RW 1 SPARSE "data.vmdk"']:
            self.primary.write_bytes(descriptor(line))
            with ExitStack() as stack, self.assertRaises(ValueError):
                open_vmdk(self.primary, stack)
        a.write_bytes(sparse(bytes(512))[:4096])
        self.primary.write_bytes(descriptor('RW 16 SPARSE "data.vmdk"'))
        stream, _ = open_vmdk(self.primary, self.stack)
        with self.assertRaisesRegex(ValueError, "Short"):
            stream.read(512)
