"""Synthetic ZIP fixtures. No filesystem extraction or network access."""
import hashlib
import io
import random
import stat
import struct
import tempfile
import threading
import unittest
import zipfile
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch

from strata import case, report, zipdisk
from strata.images import open_image
from strata.manager import Manager, readonly
from tests.test_images import mbr, ntfs


class ZipDiskTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.folder = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.path = self.folder / "one.zip"

    def write(self, data, name="one.raw", method=zipfile.ZIP_DEFLATED):
        with zipfile.ZipFile(self.path, "w", method) as archive:
            archive.writestr(name, data)

    def test_stored_and_deflated_zip64(self):
        raw = mbr(ntfs())
        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(method=method), ExitStack() as stack:
                name = "VM/disk-FLAT.VMDK"
                with zipfile.ZipFile(self.path, "w", method) as archive:
                    archive.mkdir("VM/")
                    with archive.open(name, "w", force_zip64=True) as member:
                        member.write(raw)
                stream, filename = zipdisk.open_zip(self.path, stack)
                self.assertEqual(filename, name)
                self.assertEqual(stream.size, len(raw))
                self.assertTrue(stream.seekable())
                self.assertFalse(stream.writable())
                stream.seek(-3, 2)
                updates = []
                self.assertEqual(stream.verify(progress=updates.append), hashlib.sha256(raw).hexdigest())
                self.assertTrue(updates)
                self.assertEqual(stream.read(5), raw[-3:])
                self.assertEqual(stream.read(), b"")
                self.assertEqual(stream.seek(3, 1), len(raw) + 3)
                self.assertEqual(stream.read(2), b"")
                self.assertEqual(stream.seek(8), 8)
                dest = bytearray(70)
                self.assertEqual(stream.readinto(dest), 70)
                self.assertEqual(dest, raw[8:78])
                with self.assertRaises(ValueError):
                    stream.seek(-1)
                self.assertEqual(list(self.folder.iterdir()), [self.path])
            self.assertTrue(stream.closed)

    def test_streaming_zip_with_data_descriptor(self):
        class NonSeekable(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation
        buf = NonSeekable()
        raw = ntfs()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("one.dd", raw)
        self.path.write_bytes(buf.getvalue())
        stream, _ = zipdisk.open_zip(self.path, self.stack)
        self.assertEqual(stream.read(), raw)
        self.assertEqual(stream.verify(), hashlib.sha256(raw).hexdigest())

    def test_gui_import_nested_disk_with_finder_entries_and_one_verification(self):
        source = mbr(ntfs(), ntfs(99))
        member = "Evidence/my disk-flat.vmdk"
        with zipfile.ZipFile(self.path, "w", zipfile.ZIP_DEFLATED) as z:
            z.mkdir("Evidence/")
            z.mkdir("__MACOSX/")
            z.writestr("__MACOSX/Evidence/._my disk-flat.vmdk", bytes(300))
            z.writestr("Evidence/.DS_Store", b"metadata")
            z.writestr("._Evidence", b"sidecar")
            z.writestr(member, source)
        manager = Manager(self.folder / "cases")
        self.addCleanup(manager.close)
        verify = zipdisk.ZipDisk.verify
        with patch.object(zipdisk.ZipDisk, "verify", autospec=True, side_effect=verify) as spy:
            data = manager.inspect(str(self.path), "image")
            self.assertEqual([v["number"] for v in data["volumes"]], [1, 2])
            self.assertEqual(data["member"], member)
            self.assertIn("logical sector 0", data["warnings"][0])
            self.assertEqual(spy.call_count, 0)
            manager.start(data["key"], "ZipCase", str(manager.library), volume=2)
            manager.worker.join(5)
            job = manager.state()["job"]
            self.assertEqual(job["state"], "done", job)
            self.assertEqual(spy.call_count, 1)
        with closing(readonly(Path(job["path"]))) as db:
            info = case.summary(db)
        image = info["image"]
        self.assertEqual(image["serial"], "0000000000000063")
        self.assertEqual(image["parts"][0]["sha256"], hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(image["member"], {"name": member, "bytes": len(source),
                                         "crc32": f"{zipfile.crc32(source):08x}",
                                         "sha256": hashlib.sha256(source).hexdigest()})
        self.assertIn(image["member"]["sha256"], report._image(image))
        self.assertFalse((self.folder / "Evidence").exists())

    def test_explicit_zip_raw_and_bad_crc(self):
        self.write(ntfs(), method=zipfile.ZIP_STORED)
        with open_image(self.path, "zip") as image:
            self.assertEqual(image.format, "ZIP (raw)")
            self.assertEqual(image.select(None).serial, "000000000000002A")
        data = bytearray(self.path.read_bytes())
        data[4096] ^= 1
        self.path.write_bytes(data)
        target = self.folder / "case.sqlite"
        with self.assertRaisesRegex(ValueError, "CRC"):
            case.build(self.path, target)
        self.assertFalse(target.exists())

    def test_cancel_during_verification(self):
        self.write(ntfs())
        target = self.folder / "case.sqlite"
        cancel = threading.Event()

        def stop_on_zip(message):
            if message.startswith("Verifying ZIP"):
                cancel.set()
        with self.assertRaises(case.ImportCancelled):
            case.build(self.path, target, progress=stop_on_zip, cancel=cancel)
        self.assertFalse(target.exists())

    @patch.object(zipdisk, "_MAX_POINTS", 5)
    @patch.object(zipdisk, "_CACHE_PAGES", 2)
    @patch.object(zipdisk, "_PAGE", 65536)
    def test_indexed_random_reads_and_cache_eviction(self):
        rng = random.Random(380)
        data = (bytes(1024 * 1024) + rng.randbytes(2 * 1024 * 1024)
                + b"abcdefgh" * 200000 + bytes(512))
        self.write(data)
        stream, _ = zipdisk.open_zip(self.path, self.stack)
        stream.seek(0, 2)
        self.assertEqual(len(stream._points), 1)  # seek is lazy
        for i in [0, len(data) - 1, 1, 65535, *[rng.randrange(len(data)) for _ in range(150)]]:
            stream.seek(i)
            self.assertEqual(stream.read(5123), data[i:i+5123])
        self.assertEqual(stream.verify(), hashlib.sha256(data).hexdigest())
        self.assertEqual(len(stream._points), 5)
        self.assertLessEqual(len(stream._cache), 2)
        self.assertTrue(all(len(state.unconsumed_tail) == 0 for _, state, _ in stream._points))

    def test_crc_failure_and_cancel(self):
        self.write(ntfs(), method=zipfile.ZIP_STORED)
        data = bytearray(self.path.read_bytes())
        data[1024] ^= 1
        self.path.write_bytes(data)
        stream, _ = zipdisk.open_zip(self.path, self.stack)
        def cancel():
            raise InterruptedError
        with self.assertRaises(InterruptedError):
            stream.verify(check=cancel)
        with self.assertRaisesRegex(ValueError, "CRC"):
            stream.verify()

    def test_reject_false_uncompressed_length(self):
        for length in (512, 131072):
            self.write(ntfs())
            data = bytearray(self.path.read_bytes())
            struct.pack_into("<I", data, 22, length)
            struct.pack_into("<I", data, data.index(b"PK\x01\x02") + 24, length)
            self.path.write_bytes(data)
            with ExitStack() as stack, self.assertRaisesRegex(ValueError, "size"):
                stream, _ = zipdisk.open_zip(self.path, stack)
                stream.verify()

    def test_reject_unsafe_entries(self):
        link = zipfile.ZipInfo("link.img")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        for name in ("../one.raw", "one/../../a.raw", r"..\one.img", "/abs.raw",
                     "C:/abs.img", "one.vmdk", "one-s001.vmdk", "one-f001.vmdk", "a.E01", link):
            self.write(ntfs(), name)
            with self.subTest(name=name), ExitStack() as stack, self.assertRaises(ValueError):
                zipdisk.open_zip(self.path, stack)
        with zipfile.ZipFile(self.path, "w") as archive:
            archive.writestr("one.dd", bytes(512))
            archive.writestr("two.dd", bytes(512))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            zipdisk.open_zip(self.path, self.stack)

    def test_reject_encryption_unsupported_compression_and_containers(self):
        self.write(ntfs())
        data = bytearray(self.path.read_bytes())
        data[6] |= 1
        data[data.index(b"PK\x01\x02") + 8] |= 1
        self.path.write_bytes(data)
        with ExitStack() as stack, self.assertRaisesRegex(ValueError, "Encrypted"):
            zipdisk.open_zip(self.path, stack)
        self.write(ntfs(), method=zipfile.ZIP_BZIP2)
        with ExitStack() as stack, self.assertRaisesRegex(ValueError, "deflated"):
            zipdisk.open_zip(self.path, stack)
        for prefix in (b"KDMV", b"COWD", b"# Disk DescriptorFile", b"EVF\x09\r\n\xff\0"):
            self.write(prefix.ljust(512, b"\0"), "one-flat.vmdk")
            with ExitStack() as stack, self.assertRaisesRegex(ValueError, "raw sectors"):
                zipdisk.open_zip(self.path, stack)
