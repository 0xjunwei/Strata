"""Read a standalone base VMDK without following paths supplied by a VM."""
from __future__ import annotations

import ntpath
import os
import re
import stat
import struct
import zlib
from contextlib import ExitStack
from pathlib import Path, PureWindowsPath
from typing import BinaryIO

from dissect.hypervisor.disk.vmdk import SECTOR_SIZE, VMDK_MAGIC, SparseDisk, SparseExtentHeader, c_vmdk
from dissect.util.stream import AlignedStream, MappingStream

MAX_DESCRIPTOR = 1024 * 1024
EXTENT = re.compile(r'(?:RW|RDONLY)\s+(\d+)\s+(FLAT|VMFS|SPARSE)\s+"([^"]+)"(?:\s+(\d+))?', re.I)


def _open(path: Path, stack: ExitStack) -> BinaryIO:
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or getattr(before, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f"VMDK requires regular files without hard links or symlinks: {path.name}")
    fh = stack.enter_context(path.open("rb"))
    if not os.path.samestat(before, os.fstat(fh.fileno())):
        raise ValueError(f"VMDK component changed during open: {path.name}")
    return fh


def _descriptor(data: bytes):
    if len(data) > MAX_DESCRIPTOR:
        raise ValueError("VMDK descriptor exceeds 1 MiB")
    extents = []
    for line in data.decode("utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if match := EXTENT.fullmatch(line):
            count, kind, name, start = match.groups()
            reserved = ntpath.isreserved(name) if hasattr(ntpath, "isreserved") else PureWindowsPath(name).is_reserved()
            if ("/" in name or "\\" in name or ":" in name or "\0" in name
                    or not name.lower().endswith(".vmdk") or reserved):
                raise ValueError("VMDK extent must be a local .vmdk filename without directory components")
            if not int(count) or (kind.upper() == "SPARSE" and int(start or 0)):
                raise ValueError("Invalid VMDK extent size or sparse offset")
            extents.append((int(count), kind.upper(), name, int(start or 0)))
            continue
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[\w.-]+", key.strip()):
            raise ValueError("Unsupported VMDK descriptor or extent type")
        key, value = key.strip().lower(), value.strip().strip('"').lower()
        if (key == "parentcid" and value != "ffffffff") or key == "parentfilenamehint":
            raise ValueError("VMDK snapshots require a parent disk. Supply a consolidated base image")
        if key == "createtype" and value not in {
            "monolithicflat", "monolithicsparse", "twogbmaxextentflat",
            "twogbmaxextentsparse", "vmfs", "streamoptimized",
        }:
            raise ValueError("Unsupported VMDK createType")
    if not extents:
        raise ValueError("Missing VMDK extent description")
    return extents


class _SparseDisk(SparseDisk):
    """Bound the amount read and inflated for a streamOptimized grain."""

    def _read_compressed_grain(self, sector: int) -> bytes:
        size = self.header.grain_size * SECTOR_SIZE
        prefix = 8 if self.header.flags & c_vmdk.SPARSEFLAG_EMBEDDED_LBA else 0
        self.fh.seek(sector * SECTOR_SIZE + prefix)
        length, = struct.unpack("<I", self.fh.read(4))
        if length > size * 2:
            raise ValueError("Invalid VMDK compressed grain length")
        decoder = zlib.decompressobj()
        data = decoder.decompress(self.fh.read(length), size + 1)
        if not decoder.eof or len(data) > size:
            raise ValueError("Truncated or oversized VMDK compressed grain")
        return data


class _SparseStream(AlignedStream):
    def __init__(self, fh: BinaryIO, standalone: bool):
        size = os.fstat(fh.fileno()).st_size
        fh.seek(0)
        if fh.read(4) != VMDK_MAGIC:
            raise ValueError("Expected a KDMV sparse VMDK extent")
        fh.seek(0)
        header = SparseExtentHeader(fh)
        if header.descriptor_size:
            length = header.descriptor_size * SECTOR_SIZE
            if length > MAX_DESCRIPTOR or header.descriptor_offset * SECTOR_SIZE + length > size:
                raise ValueError("Invalid VMDK descriptor bounds")
            fh.seek(header.descriptor_offset * SECTOR_SIZE)
            extents = _descriptor(fh.read(length).split(b"\0", 1)[0])
            if len(extents) != 1 or extents[0][:2] != (header.capacity, "SPARSE"):
                raise ValueError("Inconsistent embedded VMDK extent")
        elif standalone:
            raise ValueError("Sparse extent alone is incomplete. Select the VMDK descriptor")
        if header.primary_grain_directory_offset == 2**64 - 1:
            # streamOptimized images put the final directory location in the footer.
            fh.seek(-2 * SECTOR_SIZE, os.SEEK_END)
            footer = SparseExtentHeader(fh)
            for field in ("magic", "capacity", "grain_size", "descriptor_offset", "descriptor_size"):
                if getattr(footer, field) != getattr(header, field):
                    raise ValueError("Inconsistent VMDK footer")
            header = footer
        grain = header.grain_size
        entries = header.num_grain_table_entries
        if (header.version not in (1, 2, 3) or not 0 < grain <= 4096 or grain & (grain-1)
                or not 0 < entries <= 4096 or not header.capacity or header.compress_algorithm not in (0, 1)):
            raise ValueError("Unsupported VMDK sparse geometry or compression")
        directory = header.primary_grain_directory_offset * SECTOR_SIZE
        length = 4 * ((header.capacity - 1) // (grain * entries) + 1)
        if not directory or length > 4 * 1024**2 or directory + length > size:
            raise ValueError("Invalid VMDK grain directory")
        self.disk = _SparseDisk(fh)
        super().__init__(self.disk.size, align=SECTOR_SIZE)

    def _read(self, offset: int, length: int) -> bytes:
        try:
            data = self.disk.read_sectors(offset // SECTOR_SIZE, length // SECTOR_SIZE)
        except (EOFError, zlib.error, struct.error, IndexError) as exc:
            raise ValueError(f"Invalid VMDK grain at logical byte {offset}") from exc
        if len(data) != length:
            raise ValueError(f"Short VMDK grain read at logical byte {offset}")
        return data


def open_vmdk(path: Path, stack: ExitStack) -> tuple[BinaryIO, list[Path]]:
    """Map sparse/flat extents in descriptor order. All handles belong to stack."""
    primary = _open(path, stack)
    try:
        if primary.read(4) == VMDK_MAGIC:
            return _SparseStream(primary, standalone=True), [path]
        primary.seek(0)
        extents = _descriptor(primary.read(MAX_DESCRIPTOR + 1))
        # VMDK() follows parent hints and opens extents by name itself. Keep file
        # access here so only explicitly checked sibling files are ever read.
        stream = MappingStream(align=SECTOR_SIZE)
        components = {path: primary}
        for count, kind, filename, start in extents:
            component = path.with_name(filename)
            if component == path:
                raise ValueError("VMDK descriptor cannot reference itself")
            if component not in components:
                components[component] = _open(component, stack)
            fh = components[component]
            length = count * SECTOR_SIZE
            if kind == "SPARSE":
                fh = _SparseStream(fh, standalone=False)
                if fh.size != length:
                    raise ValueError("VMDK sparse extent capacity disagrees with descriptor")
            elif (start + count) * SECTOR_SIZE > os.fstat(fh.fileno()).st_size:
                raise ValueError(f"Truncated flat VMDK extent: {filename}")
            stream.add(stream.size or 0, length, fh, start * SECTOR_SIZE)
        return stream, list(components)
    except (EOFError, NotImplementedError, struct.error) as exc:
        raise ValueError(f"Invalid or truncated VMDK: {path.name}") from exc
