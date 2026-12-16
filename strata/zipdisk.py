"""Seekable, read-only access to a single raw disk in a ZIP/ZIP64 container."""
from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import struct
import zipfile
import zlib
from collections import OrderedDict
from contextlib import ExitStack
from pathlib import Path

_PAGE = 1024 * 1024
_MAX_POINTS = 4096
_CACHE_PAGES = 16


def _member(fh):
    # ZipFile loads the complete central directory. Bound that allocation first,
    # including ZIP64's extended sizes, without restricting logical disk size.
    end = zipfile._EndRecData(fh)
    if not end or end[zipfile._ECD_DISK_NUMBER] or end[zipfile._ECD_DISK_START]:
        raise ValueError("Expected a single, complete ZIP archive")
    if end[zipfile._ECD_SIZE] > 4 * _PAGE or end[zipfile._ECD_ENTRIES_TOTAL] > 1024:
        raise ValueError("ZIP directory is too large for a single-disk archive")
    with zipfile.ZipFile(fh) as archive:
        images = []
        for entry in archive.infolist():
            name = entry.orig_filename
            if ("\0" in name or "\\" in name or ":" in name
                    or any(p in ("", ".", "..") for p in name.removesuffix("/").split("/"))):
                raise ValueError("Unsafe ZIP member path")
            if entry.flag_bits & (1 | 0x40 | 0x2000):
                raise ValueError("Encrypted ZIP members are unsupported")
            if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise ValueError("Only stored and deflated ZIP members are supported")
            kind = stat.S_IFMT(entry.external_attr >> 16)
            if entry.is_dir() and kind in (0, stat.S_IFDIR) and not entry.file_size:
                continue
            if kind not in (0, stat.S_IFREG) or entry.external_attr & 0x10:
                raise ValueError("Expected a regular ZIP member")
            # Finder creates these directory indexes and AppleDouble sidecars.
            # Keep rejecting additional data files, even inside __MACOSX.
            leaf = name.rsplit("/", 1)[-1]
            if leaf == ".DS_Store" or leaf.startswith("._"):
                continue
            images.append(entry)
        if len(images) != 1:
            raise ValueError("ZIP must contain exactly one disk image")
        info = images[0]
        if not re.fullmatch(r".+(?:\.(?:raw|img|dd|ima|bin)|-flat\.vmdk)", Path(info.filename).name, re.I):
            raise ValueError("Expected a raw disk or standalone *-flat.vmdk in ZIP")
        if info.file_size < 512 or info.file_size % 512:
            raise ValueError("ZIP disk size must be a whole number of sectors")
        if info.compress_type == zipfile.ZIP_STORED and info.compress_size != info.file_size:
            raise ValueError("Stored ZIP member size mismatch")
        # Use the standard reader to check local filename, flags and overlap.
        with archive.open(info):
            pass
        fh.seek(info.header_offset)
        _, _, flags, method, _, _, crc, compressed, size, n, extra = struct.unpack(
            "<4s5H3I2H", fh.read(30))
        if flags != info.flag_bits or method != info.compress_type:
            raise ValueError("ZIP local header disagrees with its directory")
        if not flags & 8 and (crc != info.CRC or compressed not in (0xffffffff, info.compress_size)
                              or size not in (0xffffffff, info.file_size)):
            raise ValueError("ZIP local size or CRC disagrees with its directory")
        return info, info.header_offset + 30 + n + extra


class ZipDisk(io.RawIOBase):
    """One cursor plus a bounded index of DEFLATE restart states, built on demand."""

    def __init__(self, fh, info, start):
        self.size = info.file_size
        self.crc32 = f"{info.CRC:08x}"
        self._info = info
        self._fh = fh
        self._start = start
        self._end = start + info.compress_size
        self._pos = 0
        self._cache = OrderedDict()
        self._pages = (self.size + _PAGE - 1) // _PAGE
        self._stride = max(4, (self._pages + _MAX_POINTS - 1) // _MAX_POINTS)
        self._points = []
        if info.compress_type == zipfile.ZIP_DEFLATED:
            self._points.append((start, zlib.decompressobj(-15), b""))
            self._restore(0)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=os.SEEK_SET):
        if self.closed:
            raise ValueError("Closed ZIP stream")
        if whence not in (os.SEEK_SET, os.SEEK_CUR, os.SEEK_END):
            raise ValueError("Invalid ZIP seek mode")
        pos = (0, self._pos, self.size)[whence] + offset
        if pos < 0:
            raise ValueError("Negative ZIP seek")
        self._pos = pos
        return pos

    def _restore(self, index):
        self._input, state, self._pending = self._points[index]
        self._decoder = state.copy()
        self._next_page = index * self._stride

    def _inflate(self):
        """Advance one page. Require exact EOF, including the DEFLATE end marker."""
        last = self._next_page == self._pages - 1
        length = min(_PAGE, self.size - self._next_page * _PAGE)
        decoder = self._decoder
        result = bytearray(self._pending)
        self._pending = b""
        while not decoder.eof and (len(result) < length or last):
            data = decoder.unconsumed_tail
            if not data and self._input < self._end:
                self._fh.seek(self._input)
                data = self._fh.read(min(65536, self._end - self._input))
                self._input += len(data)
            output = decoder.decompress(data, length - len(result) + int(last))
            if not output and not data and not decoder.eof:
                raise ValueError("Truncated ZIP DEFLATE stream")
            result.extend(output)
            if len(result) > length:
                raise ValueError("ZIP member expands beyond its declared size")
        if (len(result) != length or decoder.eof != last
                or (last and (decoder.unused_data or self._input != self._end))):
            raise ValueError("ZIP DEFLATE stream size mismatch")
        self._next_page += 1
        if not last and self._next_page == len(self._points) * self._stride:
            # Do not retain a compressed input buffer per point. Re-read that
            # tail on restore and preserve any pending bytes from zlib's window.
            state = decoder.copy()
            offset = self._input - len(state.unconsumed_tail)
            pending = state.decompress(b"", 512)
            self._points.append((offset, state, pending))
        return bytes(result)

    def _page(self, index):
        if index in self._cache:
            self._cache.move_to_end(index)
            return self._cache[index]
        if self._info.compress_type == zipfile.ZIP_STORED:
            offset = index * _PAGE
            self._fh.seek(self._start + offset)
            length = min(self.size - offset, _PAGE)
            data = self._fh.read(length)
            if len(data) != length:
                raise ValueError("Truncated stored ZIP member")
        else:
            point = min(index // self._stride, len(self._points) - 1)
            if self._next_page > index or self._next_page < point * self._stride:
                self._restore(point)
            try:
                while self._next_page <= index:
                    data = self._inflate()
            except zlib.error as exc:
                raise ValueError("Invalid ZIP DEFLATE data") from exc
        self._cache[index] = data
        if len(self._cache) > _CACHE_PAGES:
            self._cache.popitem(last=False)
        return data

    def read(self, size=-1):
        if self.closed:
            raise ValueError("Closed ZIP stream")
        end = self.size if size is None or size < 0 else min(self.size, self._pos + size)
        parts = []
        while self._pos < end:
            index, pos = divmod(self._pos, _PAGE)
            count = min(_PAGE - pos, end - self._pos)
            parts.append(self._page(index)[pos:pos + count])
            self._pos += count
        return b"".join(parts)

    def readinto(self, buffer):
        view = memoryview(buffer).cast("B")
        data = self.read(len(view))
        view[:len(data)] = data
        return len(data)

    def verify(self, check=lambda: None, progress=lambda text: None):
        """Check uncompressed size and CRC, returning SHA-256 without moving tell()."""
        digest = hashlib.sha256()
        crc = 0
        for index in range(self._pages):
            check()
            if index % 256 == 0:
                progress(f"Verifying ZIP disk · {index * _PAGE:,} / {self.size:,} bytes")
            data = self._page(index)
            digest.update(data)
            crc = zlib.crc32(data, crc)
        if crc != self._info.CRC:
            raise ValueError("ZIP member CRC mismatch")
        progress(f"Verified ZIP disk · {self.size:,} bytes")
        return digest.hexdigest()

    def close(self):
        self._points.clear()
        self._cache.clear()
        self._decoder = None
        super().close()


def open_zip(path: Path, stack: ExitStack) -> tuple[ZipDisk, str]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular ZIP archive")
    fh = stack.enter_context(path.open("rb"))
    try:
        info, offset = _member(fh)
    except (zipfile.BadZipFile, struct.error, NotImplementedError, EOFError) as exc:
        raise ValueError(f"Invalid ZIP image: {exc}") from exc
    stream = stack.enter_context(ZipDisk(fh, info, offset))
    header = stream.read(512)
    stream.seek(0)
    if (header.startswith((b"KDMV", b"COWD", b"\xbe\xba\xfe\xca", b"EVF", b"PK\x03\x04"))
            or re.match(rb"(?:#\s*Disk DescriptorFile|version\s*=|(?:RW|RDONLY|NOACCESS)\s+\d+)",
                        header.removeprefix(b"\xef\xbb\xbf").lstrip(), re.I)):
        raise ValueError("ZIP must hold raw sectors, not a descriptor or another container")
    return stream, info.filename
