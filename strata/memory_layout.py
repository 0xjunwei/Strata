"""File-backed ranges for Windows memory dumps, Linux LiME v1, ELF and Mach-O cores."""
import csv
import hashlib
from dataclasses import dataclass
from io import StringIO
import json
import re
import sqlite3
import struct

from . import core_file, dump_file, dump_header, lime_file, mach_file, minidump_file, windows_bitmap as bitmap
from .review import unique_metadata

LIMIT = 4096
MAX_COMMAND_BYTES = 16 << 20
PAGE = 25
LIME = struct.Struct("<IIQQ8s")
ELF32 = struct.Struct("<16sHHIIIIIHHHHHH")
PROGRAM32 = struct.Struct("<8I")
ELF64 = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM64 = struct.Struct("<II6Q")
ELF_ARCH = {32: {3: "i386", 40: "ARM"}, 64: {62: "x86_64", 183: "AArch64"}}
ELF_LAYOUTS = {f"ELF{bits} core · {arch}": bits for bits, names in ELF_ARCH.items() for arch in names.values()}
MACH = struct.Struct("<8I")
SEGMENT = struct.Struct("<II16s4Q4I")
_MACH_FIELDS = ("initprot", "maxprot", "initial_rwx", "maximum_rwx", "protection_warning")
_MACH_SCOPE = "LC_SEGMENT_64 · initial and maximum"
UNSUPPORTED = (b"PMDM", b"LiME", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
               b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca")


@dataclass(frozen=True)
class Range:
    index: int
    header: int
    file: int
    length: int
    base: int
    size: int
    high: bool = False
    paddr: int | None = None
    permissions: str | None = None
    protections: tuple[int, int] | None = None

    @property
    def address(self):
        return self.base + (self.size - self.length if self.high else 0)

    def mach_fields(self):
        if self.protections is None:
            return {}
        initial, maximum = self.protections

        def label(bits):
            # XNU vm_prot_t has a different bit order from ELF p_flags.
            if bits & ~7:
                return None
            return "".join(c if bits & bit else "-" for bit, c in ((1, "r"), (2, "w"), (4, "x")))

        warning = None
        if (initial | maximum) & ~7:
            warning = "Additional protection bits. Check raw values."
        elif initial & ~maximum:
            warning = "Initial permissions exceed maximum. Verify the segment header."
        return dict(initprot=f"0x{initial:08x}", maxprot=f"0x{maximum:08x}",
                    initial_rwx=label(initial), maximum_rwx=label(maximum), protection_warning=warning)

    def row(self):
        # Keep potentially large values exact in JavaScript and JSON exports.
        return {"segment": self.index, "header_offset": str(self.header),
                "address_start": hex(self.base), "address_end": hex(self.base + self.size - 1),
                "file_offset": str(self.file) if self.length else None, "file_bytes": str(self.length),
                "mapped_start": hex(self.address) if self.length else None,
                "missing_bytes": str(self.size - self.length), "high_vm": self.high,
                **({"p_paddr": hex(self.paddr), "permissions": self.permissions} if self.paddr is not None else {}),
                **self.mach_fields()}


@dataclass(frozen=True)
class Layout:
    system: str
    name: str
    role: str
    ranges: tuple
    size: int

    def summary(self):
        ordered = sorted(self.ranges, key=lambda r: r.base)
        covered = sum(r.length for r in ordered)
        gaps = sum(a.base + a.size < b.base for a, b in zip(ordered, ordered[1:]))
        summary = {"Layout": self.name, "Address role": self.role, "Segments": len(ordered),
                   "File-backed bytes": str(covered), "Outside segments (bytes)": str(self.size - covered),
                   "Unbacked segment bytes": str(sum(r.size - r.length for r in ordered)),
                   "Address gaps between segments": gaps}
        if ordered and ordered[0].protections is not None:
            summary["Mach-O protections"] = _MACH_SCOPE
            summary["Segments with protection warnings"] = sum(
                bool(r.mach_fields()["protection_warning"]) for r in ordered)
        return summary

    def locate(self, region, offset):
        mach = region.mach_fields()
        fields = {}
        if mach:
            fields = {"Mach-O initprot": mach["initprot"], "Mach-O maxprot": mach["maxprot"],
                      "Initial permissions": mach["initial_rwx"] or "Unresolved",
                      "Maximum permissions": mach["maximum_rwx"] or "Unresolved"}
            if mach["protection_warning"]:
                fields["Protection warning"] = mach["protection_warning"]
        return {"Layout": self.name, "Segment": str(region.index), "Header offset": str(region.header),
                "Segment file offset": str(region.file), "Segment file bytes": str(region.length),
                "Address role": self.role, "Recorded address": hex(region.address + offset - region.file),
                **({"ELF p_paddr": hex(region.paddr), "ELF flags": region.permissions}
                   if region.paddr is not None else {}), **fields}


_ELF_LOAD_FIELDS = ("program_header_index", "p_offset", "p_align")
_ELF_TABLE_FIELDS = ("ELF table offset", "ELF entry bytes", "ELF program headers", "PT_NOTE headers", "PT_NULL headers")


@dataclass(frozen=True, kw_only=True)
class ELFLoad(Range):
    slot: int
    alignment: int

    def row(self):
        # p_offset is a header value even if no byte in this segment is stored.
        return {**super().row(), "program_header_index": self.slot,
                "p_offset": str(self.file), "p_align": str(self.alignment)}


def _note_summary(notes):
    # The map checksum includes this canonical sequence of program header coordinates.
    digest = hashlib.sha256()
    for slot, offset, length in notes:
        digest.update(struct.pack("<IQQ", slot, offset, length))
    return {"PT_NOTE file bytes": str(sum(n for _, _, n in notes)),
            "Empty PT_NOTE headers": sum(n == 0 for _, _, n in notes),
            "PT_NOTE index SHA-256": digest.hexdigest()}


@dataclass(frozen=True)
class ELFCore(Layout):
    table: int
    width: int
    notes: tuple[tuple[int, int, int], ...]
    nulls: int

    def summary(self):
        return {**super().summary(), "ELF table offset": str(self.table), "ELF entry bytes": self.width,
                "ELF program headers": len(self.ranges) + len(self.notes) + self.nulls,
                "PT_NOTE headers": len(self.notes), "PT_NULL headers": self.nulls, **_note_summary(self.notes)}

    def locate(self, region, offset):
        return {**super().locate(region, offset), "ELF program header index": str(region.slot),
                "ELF table offset": str(self.table), "ELF entry bytes": str(self.width),
                "ELF p_offset": str(region.file), "ELF p_align": str(region.alignment)}


def _read(stream, offset, length):
    stream.seek(offset)
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("Short memory layout read. Verify file size and completeness.")
    return data


def _lime(stream, size, check):
    pos = prior = 0
    regions = []
    while pos < size:
        check()
        if len(regions) >= LIMIT or size - pos < LIME.size:
            raise ValueError("Incomplete or excessive LiME headers. Expected LiME v1 or flat RAM.")
        magic, version, first, last, reserved = LIME.unpack(_read(stream, pos, LIME.size))
        if magic != 0x4C694D45 or version != 1 or any(reserved):
            raise ValueError("Unsupported LiME header. Expected uncompressed little-endian LiME v1.")
        length = last - first + 1  # LiME ends are inclusive.
        payload = pos + LIME.size
        if first < prior or first > last or length > size - payload:
            raise ValueError("Unordered, overlapping, inverted or truncated LiME range.")
        regions.append(Range(len(regions)+1, pos, payload, length, first, length))
        pos = payload + length
        prior = last + 1
    return Layout("linux", "LiME v1", "Physical address", tuple(regions), size)


def _disjoint(spans):
    end = 0
    for start, length in sorted(spans):
        if start < end:
            raise ValueError("Overlapping regions. Verify address and file ranges.")
        end = start + length


def _elf(stream, size, check):
    """Accept sectionless Linux core layouts. Never parse note contents."""
    if size < ELF32.size:
        raise ValueError("Incomplete ELF header. Expected an ELF32 or ELF64 core or flat RAM.")
    ident = _read(stream, 0, 16)
    if ident[4] not in (1, 2) or ident[5:7] != b"\x01\x01" or ident[7] not in (0, 3):
        raise ValueError("Expected a little-endian ELF32 or ELF64 core with System V or Linux ABI.")
    narrow = ident[4] == 1
    bits, elf, program = (32, ELF32, PROGRAM32) if narrow else (64, ELF64, PROGRAM64)
    if size < elf.size:
        raise ValueError("Incomplete ELF64 header. Expected an ELF64 core or flat RAM.")
    _, kind, machine, version, _, table, sections, _, header, width, count, _, shnum, names = (
        elf.unpack(ident + _read(stream, 16, elf.size - 16)))
    arch = ELF_ARCH[bits].get(machine)
    if kind != 4 or not arch or version != 1 or header != elf.size:
        raise ValueError(f"Unsupported ELF{bits} core architecture or header.")
    address_limit = 1 << bits
    if sections or shnum or names:
        raise ValueError("ELF section tables and extended numbering are unsupported.")
    if (width != program.size or not 1 <= count <= LIMIT or table < header or table % (bits // 8)
            or table + count * width > min(size, address_limit)):
        raise ValueError("Invalid, truncated or excessive ELF program header table.")
    spans = [(0, table + count * width)]
    ranges = []
    notes = []
    nulls = 0
    for i in range(count):
        check()
        pos = table + i * width
        fields = program.unpack(_read(stream, pos, width))
        # Elf32_Phdr puts p_flags after p_memsz, Elf64_Phdr immediately after p_type.
        if narrow:
            tag, file, base, physical, backed, extent, flags, align = fields
        else:
            tag, flags, file, base, physical, backed, extent, align = fields
        if tag == 0:  # PT_NULL
            nulls += 1
            continue
        if tag not in (1, 4) or file + backed > min(size, address_limit):
            raise ValueError("Unsupported ELF program header or truncated data.")
        if backed:
            spans.append((file, backed))
        if tag == 4:  # PT_NOTE can contain registers and arguments.
            notes.append((i, file, backed))
            continue
        if not extent or backed > extent or base + extent > address_limit or flags & ~7:
            raise ValueError("Invalid ELF load range or unsupported permissions.")
        if align > 1 and (align & (align - 1) or (base - file) % align):
            raise ValueError("Invalid ELF load alignment.")
        if ranges and base < ranges[-1].base + ranges[-1].size:
            raise ValueError("Unordered or overlapping ELF virtual ranges.")
        perms = "".join(letter if flags & bit else "-" for bit, letter in ((4, "r"), (2, "w"), (1, "x")))
        # The Linux process core writer sets p_paddr to zero. Preserve it as
        # a segment field and never use it for physical address translation.
        ranges.append(ELFLoad(len(ranges)+1, pos, file, backed, base, extent, paddr=physical,
                              permissions=perms, slot=i, alignment=align))
    if not any(r.length for r in ranges):
        raise ValueError("No file-backed ELF load ranges.")
    _disjoint(spans)
    return ELFCore("linux", f"ELF{bits} core · {arch}", "Virtual address", tuple(ranges), size,
                   table, width, tuple(notes), nulls)


@dataclass(frozen=True, kw_only=True)
class MachSegment(Range):
    slot: int
    flags: int


@dataclass(frozen=True)
class MachCore(Layout):
    commands: tuple[mach_file.Command, ...]

    def summary(self):
        return {**super().summary(), **mach_file.summary(self.commands)}

    def locate(self, region, offset):
        return {**super().locate(region, offset), "Mach-O command index": str(region.slot),
                "Mach-O segment flags": f"0x{region.flags:08x}"}


def _mach(stream, size, check):
    if size < MACH.size:
        raise ValueError("Incomplete Mach-O header. Expected a 64-bit core or flat RAM.")
    magic, cpu, _, kind, count, length, _, _ = MACH.unpack(_read(stream, 0, MACH.size))
    arch = {0x01000007: "x86_64", 0x0100000C: "arm64"}.get(cpu)
    if magic != 0xFEEDFACF or kind != 4 or not arch:
        raise ValueError("Expected a little-endian x86_64 or arm64 Mach-O MH_CORE file.")
    pos = MACH.size
    limit = pos + length
    if not 0 < count <= LIMIT or length > MAX_COMMAND_BYTES or limit > size:
        raise ValueError("Truncated or excessive Mach-O command table.")
    ranges, spans, commands = [], [(0, limit)], []
    for slot in range(count):
        check()
        if limit - pos < 8:
            raise ValueError("Missing Mach-O load command.")
        cmd, width = struct.unpack("<II", _read(stream, pos, 8))
        if width < 8 or width > limit - pos:
            raise ValueError("Invalid Mach-O command size or alignment.")
        if width % 8:
            if not mach_file.packed_thread(arch, cmd, width):
                raise ValueError("Invalid Mach-O command size or alignment.")
            mach_file.check_packed_headers(lambda start, n: _read(stream, start, n), pos)
        file = backed = flags = 0
        if cmd == mach_file.SEGMENT:  # LC_SEGMENT_64
            if width != SEGMENT.size:
                raise ValueError("Expected a 72-byte Mach-O segment without sections.")
            # Skip the opaque 16-byte segment name.
            base, extent, file, backed, maximum, initial, sections, flags = struct.unpack(
                "<4Q4I", _read(stream, pos + 24, width - 24))
            if sections or flags & ~5:
                raise ValueError("Unsupported Mach-O segment sections, flags or protection.")
            if not extent or base + extent > 1 << 64 or backed > extent or file + backed > size:
                raise ValueError("Invalid or truncated Mach-O segment range.")
            if backed:
                spans.append((file, backed))
            ranges.append(MachSegment(len(ranges)+1, pos, file, backed, base, extent, bool(flags & 1),
                                      protections=(initial, maximum), slot=slot, flags=flags))
        elif cmd == mach_file.NOTE and width == 40:  # LC_NOTE, never interpret the payload
            file, backed = struct.unpack("<QQ", _read(stream, pos+24, 16))
            if file + backed > size:
                raise ValueError("Truncated Mach-O note.")
            if backed:
                spans.append((file, backed))
        elif cmd not in (4, 5) or width < 16:  # Thread states remain opaque.
            raise ValueError("Unsupported Mach-O core load command.")
        commands.append(mach_file.Command(cmd, width, file, backed, flags))
        pos += width
    if pos != limit or not any(r.length for r in ranges):
        raise ValueError("Inconsistent Mach-O command table or no file-backed segments.")
    _disjoint(spans)
    _disjoint((r.base, r.size) for r in ranges)
    return MachCore("macos", "Mach-O core · " + arch, "Virtual address", tuple(ranges), size, tuple(commands))


_SYSTEM_INFO = struct.Struct("<H4xBB4I")
_SYSTEM_FIELDS = ("architecture_code", "processors", "product_type", "major", "minor", "build", "platform_id")
_ARCHITECTURES = {0: "x86", 5: "ARM", 6: "IA64", 9: "x64", 12: "ARM64"}


def _system_info(count, entry=None, pos=None, width=None, values=None):
    if count != 1:
        return dict(count=count, status="Multiple streams" if count else "Absent")
    citation = dict(count=count, directory_offset=str(entry), stream_offset=str(pos), stream_bytes=str(width))
    if width < 56:
        return dict(citation, status="Short stream")
    return dict(citation, status="Recorded", architecture=_ARCHITECTURES.get(values[0], "Unknown"),
                **dict(zip(_SYSTEM_FIELDS, values, strict=True)))


@dataclass(frozen=True)
class Minidump(Layout):
    directory_entry: int
    stream_offset: int
    stream_count: int
    version: int
    timestamp: int
    flags: int
    directory_start: int
    system_info: dict
    exception: dict
    misc: dict | None
    streams: tuple[minidump_file.Stream, ...]

    def summary(self):
        return {**super().summary(), "Directory entries": self.stream_count,
                "Directory start": str(self.directory_start),
                "Directory entry offset": str(self.directory_entry), "List offset": str(self.stream_offset),
                "Version field": hex(self.version), "Flags": hex(self.flags),
                "TimeDateStamp / Reserved (raw)": str(self.timestamp), "SystemInfoStream": self.system_info,
                "ExceptionStream": self.exception, **({"MiscInfoStream": self.misc} if self.misc else {}),
                **minidump_file.summary(self.streams)}


def _minidump(stream, size, check):
    """Read one memory list and optional numeric system, process and exception fields. Never follow nested references."""
    _, version, count, table, _, timestamp, flags = struct.unpack("<6IQ", _read(stream, 0, 32))
    if version & 0xffff != 42899 or not 1 <= count <= LIMIT or table < 32 or table + count * 12 > size:
        raise ValueError("Unsupported minidump version or invalid stream directory.")
    spans = [(0, 32), (table, count * 12)]
    lists = []
    systems = []
    streams = []
    for i in range(count):
        check()
        entry = table + i * 12
        item = minidump_file.Stream(*minidump_file.ENTRY.unpack(_read(stream, entry, 12)))
        streams.append(item)
        tag, width, pos = item
        if pos + width > size:
            raise ValueError("Truncated minidump stream.")
        if width:
            spans.append((pos, width))
        if tag in (5, 9):
            lists.append((entry, tag, width, pos))
        elif tag == 7:
            systems.append((entry, pos, width))
    _disjoint(spans)
    if len(lists) != 1:
        raise ValueError("Expected exactly one MemoryListStream or Memory64ListStream in the minidump.")
    entry, tag, width, pos = lists[0]
    prefix = 4 if tag == 5 else 16
    if width < prefix:
        raise ValueError("Short minidump memory list.")
    if tag == 5:
        name = "MemoryListStream"
        total, = struct.unpack("<I", _read(stream, pos, prefix))
    else:
        name = "Memory64ListStream"
        total, cursor = struct.unpack("<QQ", _read(stream, pos, prefix))
    if not 1 <= total <= LIMIT or width != prefix + 16 * total:
        raise ValueError("Invalid or excessive minidump memory descriptors.")
    ranges = []
    for i in range(total):
        check()
        header = pos + prefix + 16 * i
        descriptor = _read(stream, header, 16)
        if tag == 5:
            base, length, file = struct.unpack("<QII", descriptor)
        else:
            # BaseRva advances by each payload size in descriptor order, never by address order.
            base, length = struct.unpack("<QQ", descriptor)
            file = cursor
            cursor += length
        if not length or file + length > size or base + length > 1 << 64:
            raise ValueError("Empty, truncated or overflowing minidump memory range.")
        spans.append((file, length))
        ranges.append(Range(i+1, header, file, length, base, length))
    _disjoint(spans)
    _disjoint((r.base, r.size) for r in ranges)
    # Validate all spans first. Only the first 24 bytes of a complete MINIDUMP_SYSTEM_INFO
    # are needed. Ignore the service pack string RVA, CPU details and any extensions.
    if len(systems) == 1:
        directory, start, length = systems[0]
        values = _SYSTEM_INFO.unpack(_read(stream, start, _SYSTEM_INFO.size)) if length >= 56 else None
        info = _system_info(1, directory, start, length, values)
    else:
        info = _system_info(len(systems))
    exception = minidump_file.exception_info(streams, table, ranges, lambda start, n: _read(stream, start, n))
    misc = minidump_file.misc_info(streams, table, lambda _, pos: struct.unpack("<I", _read(stream, pos, 4))[0])
    return Minidump("windows", "Minidump · " + name, "Virtual address", tuple(ranges), size,
                    entry, pos, count, version, timestamp, flags, table, info, exception, misc, tuple(streams))


# Conventional AMD64 DUMP_HEADER64. Match the descriptor bounds in
# QEMU include/qemu/win_dump_defs.h and the type 1 run order in Volatility 3.
DUMP_NAME = "Windows complete dump · x64"
_DUMP_HEADER = bitmap.HEADER
_PAGE_BYTES = bitmap.PAGE
_RUNS = 0x98
_RUN_SIZE = 16
_MAX_RUNS = (0x348 - _RUNS) // _RUN_SIZE  # ContextRecord begins at 0x348.
_RUN_FIELDS = ("base_page", "page_count")


@dataclass(frozen=True)
class PhysicalRun(Range):
    def row(self):
        return {**super().row(), "base_page": str(self.base // _PAGE_BYTES),
                "page_count": str(self.size // _PAGE_BYTES)}


@dataclass(frozen=True)
class BitmapRun(PhysicalRun):
    def row(self):
        return {**super().row(), "bitmap_bit": str(self.base // _PAGE_BYTES % 8)}


@dataclass(frozen=True)
class BitmapDump(Layout):
    kind: int
    header: tuple | None = None

    def summary(self):
        return {**super().summary(), **bitmap.summary(self.kind, self.ranges, self.size),
                **dump_header.summary(self.header)}


@dataclass(frozen=True)
class CompleteDump(Layout):
    header: tuple | None = None

    def summary(self):
        return {**super().summary(), "Dump signature": "PAGEDU64", "Machine type": "0x8664",
                "Dump type": 1, "Header bytes": _DUMP_HEADER, "Page bytes": _PAGE_BYTES,
                "Physical pages": str((self.size - _DUMP_HEADER) // _PAGE_BYTES),
                "Required dump space": str(self.size), "Run table offset": str(_RUNS),
                "Run descriptor bytes": _RUN_SIZE, "Writer status": "0x00000000",
                **dump_header.summary(self.header)}


def _check_dump(ranges, size):
    cursor = _DUMP_HEADER
    end = 0
    if not 1 <= len(ranges) <= _MAX_RUNS:
        raise ValueError("Invalid Windows crash dump run count.")
    for index, r in enumerate(ranges):
        if (r.header != _RUNS + _RUN_SIZE * index or r.file != cursor or r.base < end
                or not r.length or r.length != r.size or r.length % _PAGE_BYTES or r.base % _PAGE_BYTES
                or r.base + r.size > 1 << 64):
            raise ValueError("Inconsistent Windows crash dump physical range or descriptor.")
        end = r.base + r.size
        cursor += r.length
    if cursor != size:
        raise ValueError("Windows crash dump runs disagree with the captured page count.")


def _windows_dump(stream, size, check):
    # Read numeric metadata only. Skip the register context, comments, pointers and page contents.
    check()
    if size < _DUMP_HEADER:
        raise ValueError("Incomplete Windows crash dump header. Expected 8192 bytes for x64.")
    machine, = struct.unpack("<I", _read(stream, 0x30, 4))
    kind, required = struct.unpack("<I4xQ", _read(stream, 0xf98, 16))
    if machine != 0x8664 or kind not in (1, *bitmap.SIGNATURES):
        raise ValueError("Unsupported Windows crash dump. Expected x64 type 1, 5 or 6.")
    if _read(stream, 0x1048, 4) != bytes(4):
        raise ValueError("Windows crash dump writer status is nonzero. Verify the original capture.")
    if required != size:
        raise ValueError("Windows crash dump required space differs from the file size.")
    if kind in bitmap.SIGNATURES:
        runs = bitmap.decode(lambda at, n: _read(stream, at, n), kind, size, LIMIT, check)
        ranges = tuple(BitmapRun(i, bitmap.START + page // 8, pos or 0,
                                 count * _PAGE_BYTES if pos is not None else 0,
                                 page * _PAGE_BYTES, count * _PAGE_BYTES)
                       for i, (page, count, pos) in enumerate(runs, 1))
        return BitmapDump("windows", bitmap.NAME, "Physical address", ranges, size, kind,
                          dump_header.read(stream, _read))
    count, pages = struct.unpack("<I4xQ", _read(stream, 0x88, 16))
    if not 1 <= count <= _MAX_RUNS or not pages:
        raise ValueError("Invalid Windows crash dump run or page count.")
    if size != _DUMP_HEADER + pages * _PAGE_BYTES:
        raise ValueError("Windows crash dump size mismatch. Truncated or extended dumps are unsupported.")
    regions = []
    cursor = _DUMP_HEADER
    for i in range(count):
        check()
        pos = _RUNS + _RUN_SIZE * i
        page, length = struct.unpack("<QQ", _read(stream, pos, _RUN_SIZE))
        length *= _PAGE_BYTES
        regions.append(PhysicalRun(i+1, pos, cursor, length, page * _PAGE_BYTES, length))
        cursor += length
    _check_dump(regions, size)
    return CompleteDump("windows", DUMP_NAME, "Physical address", tuple(regions), size,
                        dump_header.read(stream, _read))


# Input signatures, independent of the platform selected by the examiner.
# Matching one prevents a flat scan. Failing to match does not prove flat RAM.
_ARCHIVES = (b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"PK\x03\x04", b"PK\x05\x06",
             b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18", b"7z\xbc\xaf\x27\x1c")
_IMAGES = (b"EVF\x09", b"EVF2\r\n\x81\0", b"vhdxfile", b"QFI\xfb")


def check_local(path):
    if str(path).startswith(("//", "\\\\")):
        raise ValueError("Select a local memory capture or firewall log.")


def inspect(stream, check=lambda: None):
    """Never fall back to a flat scan on a recognized malformed layout."""
    stream.seek(0)
    header = stream.read(8)
    if not header:
        raise ValueError("Choose a nonempty flat RAM file, supported memory capture or firewall log.")
    if header == b"PAGEDU64":
        return _windows_dump(stream, stream.seek(0, 2), check)
    if header == b"PAGEDUMP":
        raise ValueError("Windows crash dump signature detected. This layout is unsupported. "
                         "Choose a supported minidump or uncompressed flat RAM.")
    if header.startswith(_ARCHIVES):
        raise ValueError("Archive or compression signature detected. Select an uncompressed copy of "
                         "the flat RAM file, supported capture or firewall log.")
    if header.startswith(_IMAGES):
        raise ValueError("Disk image signature detected. Check the format and use Disk image for supported disks. "
                         "Memory capture requires flat RAM, a supported capture or a firewall log.")
    magic = header[:4]
    if magic in UNSUPPORTED:
        raise ValueError("Unsupported byte order or memory container. Check the original capture format.")
    reader = {b"MDMP": _minidump, b"EMiL": _lime, b"\xcf\xfa\xed\xfe": _mach, b"\x7fELF": _elf}.get(magic)
    if reader:
        return reader(stream, stream.seek(0, 2), check)


def _map_digest(sid, source, digest, size, coverage, regions):
    """Version 1 binds the capture citation and the complete ordered map. No payload reads."""
    checksum = hashlib.sha256()

    def add(value):
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        checksum.update(text.encode("ascii") + b"\n")

    add(["STRATA memory map", 1, sid, source, digest, size, coverage])
    for region in regions:
        add(region.row())
    return checksum.hexdigest()


def save(db, sid, layout, report):
    source, digest, size = db.execute("SELECT path,sha256,bytes FROM sources WHERE id=?", (sid,)).fetchone()
    if isinstance(layout, Minidump):
        minidump_file.save(db, sid, layout.streams)
    if isinstance(layout, MachCore):
        mach_file.save(db, sid, layout.commands)
    if isinstance(layout, ELFCore):
        db.execute("""CREATE TABLE memory_elf_notes (
                   slot INTEGER PRIMARY KEY, source_id INTEGER, file_offset INTEGER, file_bytes INTEGER)""")
        db.executemany("INSERT INTO memory_elf_notes VALUES (?,?,?,?)",
                       ((slot, sid, start, length) for slot, start, length in layout.notes))
    report["Map checksum version"] = 1
    checksum = _map_digest(sid, source, digest, size, report, layout.ranges)
    db.execute("CREATE TABLE memory_map_checks (source_id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL)")
    db.execute("INSERT INTO memory_map_checks VALUES (?,?)", (sid, checksum))
    db.execute("CREATE TABLE memory_segments (id INTEGER PRIMARY KEY, source_id INTEGER, fields TEXT)")
    db.executemany("INSERT INTO memory_segments VALUES (?,?,?)",
                   ((r.index, sid, json.dumps(r.row())) for r in layout.ranges))


def _number(raw):
    if not isinstance(raw, str) or not re.fullmatch(r"(?:0[xX][a-fA-F0-9]{1,16}|[0-9]{1,20})", raw):
        raise ValueError("Enter an unsigned decimal or 0x hexadecimal integer.")
    value = int(raw, 16 if raw[:2].lower() == "0x" else 10)
    if value >= 1 << 64:
        raise ValueError("Value exceeds 64 bits.")
    return value


def _stored_range(raw, index, size, name, *, mach=False):
    """Validate the indexed coordinates before using them in either direction."""
    row = unique_metadata(raw) or {}
    base, last = (_number(row.get(k)) for k in ("address_start", "address_end"))
    length, header = (_number(row.get(k)) for k in ("file_bytes", "header_offset"))
    file = _number(row.get("file_offset")) if length else 0
    high = row.get("high_vm")
    if (type(row.get("segment")) is not int or type(high) is not bool or header >= size or last < base
            or file + length > size or length > last - base + 1
            or high and not name.startswith("Mach-O core")
            or (name == "LiME v1" or name.startswith("Minidump")) and length != last - base + 1):
        raise ValueError("Inconsistent segment bounds. Verify the case.")
    physical = permissions = None
    if name in ELF_LAYOUTS:
        physical = _number(row.get("p_paddr"))
        permissions = row.get("permissions")
        if not isinstance(permissions, str) or not re.fullmatch("[r-][w-][x-]", permissions):
            raise ValueError("Invalid ELF permissions in segment map.")
    protections = None
    if mach:
        protections = _number(row.get("initprot")), _number(row.get("maxprot"))
        if max(protections) >= 1 << 32:
            raise ValueError("Invalid Mach-O protection value in segment map.")
    region = Range(index, header, file, length, base, last - base + 1, high, physical, permissions, protections)
    if name in (DUMP_NAME, bitmap.NAME):
        run = BitmapRun if name == bitmap.NAME else PhysicalRun
        region = run(index, header, file, length, base, last - base + 1)
    if name in ELF_LAYOUTS and any(k in row for k in _ELF_LOAD_FIELDS):
        slot = row.get("program_header_index")
        if type(slot) is not int or not 0 <= slot < LIMIT:
            raise ValueError("Invalid ELF program header index.")
        region = ELFLoad(index, header, _number(row.get("p_offset")), length, base, last - base + 1,
                         paddr=physical, permissions=permissions, slot=slot, alignment=_number(row.get("p_align")))
    if row != region.row():
        raise ValueError("Inconsistent segment map. Verify the case.")
    return region


def _validate_system_info(coverage, regions, size):
    """Check the saved citation without reopening the capture. Older indexes omit this key."""
    if "SystemInfoStream" not in coverage and "Directory start" not in coverage:
        return
    info = coverage.get("SystemInfoStream")
    entries = coverage.get("Directory entries")
    if (not coverage["Layout"].startswith("Minidump") or not isinstance(info, dict)
            or type(entries) is not int or not 1 <= entries <= LIMIT
            or type(info.get("count")) is not int or not 0 <= info["count"] < entries):
        raise ValueError("Invalid minidump system stream count.")
    table = _number(coverage.get("Directory start"))
    directory = range(table, table + 12 * entries, 12)
    other = _number(coverage.get("Directory entry offset"))
    start = _number(coverage.get("List offset"))
    prefix = 16 if coverage["Layout"].endswith("Memory64ListStream") else 4
    list_size = prefix + 16 * len(regions)
    if (table < 32 or directory.stop > size or max(table, start) >= 1 << 32 or other not in directory
            or start + list_size > size or any(r.header != start + prefix + 16 * i for i, r in enumerate(regions))):
        raise ValueError("Invalid minidump directory or descriptor offset.")
    spans = [(0, 32), (table, entries * 12), (start, list_size)]
    count = info["count"]
    if count == 1:
        entry, pos, width = (_number(info.get(k)) for k in ("directory_offset", "stream_offset", "stream_bytes"))
        if entry == other or entry not in directory or max(pos, width) >= 1 << 32 or pos + width > size:
            raise ValueError("Invalid minidump system stream bounds.")
        if width:
            spans.append((pos, width))
        values = None
        if width >= 56:
            values = tuple(info.get(k) for k in _SYSTEM_FIELDS)
            for value, bits in zip(values, (16, 8, 8, 32, 32, 32, 32), strict=True):
                if type(value) is not int or not 0 <= value < 1 << bits:
                    raise ValueError("Invalid minidump system field.")
        expected = _system_info(count, entry, pos, width, values)
    else:
        expected = _system_info(count)
    _disjoint(spans + [(r.file, r.length) for r in regions])
    if info != expected:
        raise ValueError("Inconsistent minidump system information.")


def _check_elf_map(regions, bits, size, coverage):
    """Validate persisted ELF load order, field widths and program header positions."""
    elf, program = (ELF32, PROGRAM32) if bits == 32 else (ELF64, PROGRAM64)
    limit = 1 << bits
    # Older maps retained only the load header offsets. Never guess where
    # the table started or how many non-load headers were present.
    indexed = any(k in coverage for k in _ELF_TABLE_FIELDS)
    if indexed:
        first = _number(coverage.get("ELF table offset"))
        width, count, notes, nulls = (coverage.get(k) for k in _ELF_TABLE_FIELDS[1:])
        if (any(type(n) is not int or n < 0 for n in (width, count, notes, nulls))
                or width != program.size or count != len(regions) + notes + nulls or count > LIMIT
                or str(first) != coverage["ELF table offset"]):
            raise ValueError("Inconsistent ELF program header inventory.")
        end = first + count * width
    else:
        first = regions[0].header
        end = regions[-1].header + program.size
    if (first < elf.size or first % (bits // 8) or end > min(size, limit)
            or end - first > LIMIT * program.size or not any(r.length for r in regions)):
        raise ValueError("Inconsistent ELF program headers. Verify the case.")
    previous = -1
    address = 0
    for r in regions:
        if indexed != isinstance(r, ELFLoad):
            raise ValueError("Incomplete ELF load citations.")
        if indexed:
            a = r.alignment
            if (r.slot >= count or first + r.slot * width != r.header or r.file >= limit or r.file > size
                    or a >= limit or a > 1 and (a & (a - 1) or (r.base - r.file) % a)):
                raise ValueError("Inconsistent ELF load citation. Verify the case.")
        # PT_NOTE and PT_NULL may occupy slots between load headers.
        if (r.header <= previous or (r.header - first) % program.size or r.base < address
                or r.size >= limit or r.base + r.size > limit or r.paddr >= limit
                or r.length and (r.file < end or r.file + r.length > limit)):
            raise ValueError("Inconsistent ELF segment coordinates. Verify the case.")
        previous, address = r.header, r.base + r.size


def _elf_notes(db, sid, regions, size, coverage):
    """Validate the complete PT_NOTE inventory independently of its page or filter."""
    table = db.execute("SELECT type FROM sqlite_master WHERE name='memory_elf_notes' COLLATE NOCASE").fetchone()
    if not table and not any(key in coverage for key in _note_summary(())):
        return None  # Older indexes retained at most the header count.
    if (not table or table[0] != "table" or coverage["Layout"] not in ELF_LAYOUTS
            or "ELF table offset" not in coverage or coverage.get("Map checksum version") != 1):
        raise ValueError("Incomplete or unexpected ELF note index.")
    count = coverage["ELF program headers"]
    end = int(coverage["ELF table offset"]) + count * coverage["ELF entry bytes"]
    limit = 1 << ELF_LAYOUTS[coverage["Layout"]]
    spans = [(0, end)] + [(r.file, r.length) for r in regions if r.length]
    occupied = {r.slot for r in regions}
    notes = []
    columns = ("slot", "source_id", "file_offset", "file_bytes")
    fields = ",".join(f"CASE WHEN typeof({key})='integer' THEN {key} END" for key in columns)
    try:
        rows = db.execute(f"SELECT {fields} FROM memory_elf_notes LIMIT ?", (coverage["PT_NOTE headers"] + 1,))
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
            raise
        raise ValueError("Unreadable ELF note index.") from exc
    for slot, source, start, length in rows:
        if (any(type(n) is not int for n in (slot, source, start, length)) or source != sid
                or not 0 <= slot < count or slot in occupied
                or not 0 <= start < limit or not 0 <= length < limit or start + length > min(size, limit)):
            raise ValueError("Invalid ELF note coordinates.")
        occupied.add(slot)
        notes.append((slot, start, length))
        if length:
            spans.append((start, length))
    _disjoint(spans)
    notes.sort()
    if len(notes) != coverage["PT_NOTE headers"] or any(
            type(coverage.get(k)) is not type(v) or coverage[k] != v for k, v in _note_summary(notes).items()):
        raise ValueError("Inconsistent ELF note inventory.")
    return notes


def _check_minidump(regions, coverage, size):
    """Even older maps identify the list and its own directory entry."""
    wide = coverage["Layout"].endswith("Memory64ListStream")
    prefix = 16 if wide else 4
    entry = _number(coverage.get("Directory entry offset"))
    start = _number(coverage.get("List offset"))
    entries = coverage.get("Directory entries")
    length = prefix + 16 * len(regions)
    if (type(entries) is not int or not 1 <= entries <= LIMIT or 32 + entries * 12 > size
            or entry < 32 or entry + 12 > size or start >= 1 << 32 or start + length > size):
        raise ValueError("Invalid minidump list or directory bounds.")
    spans = [(0, 32), (entry, 12), (start, length)]
    cursor = regions[0].file
    for i, r in enumerate(regions):
        if (r.header != start + prefix + i * 16 or wide and r.file != cursor
                or not wide and max(r.file, r.length) >= 1 << 32):
            raise ValueError("Inconsistent minidump descriptor or payload position.")
        spans.append((r.file, r.length))
        cursor += r.length
    _disjoint(spans)


def _check_coordinates(regions, coverage, size):
    name = coverage["Layout"]
    if name == "LiME v1":
        pos = prior = 0
        for r in regions:
            if r.header != pos or r.file != pos + LIME.size or r.base < prior:
                raise ValueError("Inconsistent LiME header or physical range order.")
            pos, prior = r.file + r.length, r.base + r.size
        if pos != size:
            raise ValueError("Incomplete LiME file coverage.")
    elif name.startswith("Mach-O core"):
        # Baseline checks for older maps without a complete command inventory.
        end = MACH.size
        commands = len(regions)
        for r in regions:
            gap = r.header - end
            # Only a complete inventory can justify packed x86 LC_THREAD gaps.
            # mach_file.validate reconstructs the exact intervening commands below.
            packed = (name == "Mach-O core · x86_64" and mach_file.MARKER in coverage
                      and gap >= mach_file.X86_PACKED_BYTES and gap % 8 == 4)
            if gap < 0 or (gap % 8 and not packed) or gap == 8 or r.size >= 1 << 64:
                raise ValueError("Inconsistent Mach-O command positions.")
            commands += int(gap > 0)
            end = r.header + SEGMENT.size
        if (commands > LIMIT or end > min(size, MACH.size + MAX_COMMAND_BYTES)
                or not any(r.length for r in regions) or any(r.length and r.file < end for r in regions)):
            raise ValueError("Inconsistent Mach-O command table or data bounds.")
    elif name.startswith("Minidump"):
        _check_minidump(regions, coverage, size)


def _check_index(db, sid, source, digest, size, coverage, regions):
    if "Map check" in coverage or "Map SHA-256" in coverage:
        raise ValueError("Unexpected stored validation result.")
    table = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_map_checks'").fetchone()
    if not table and "Map checksum version" not in coverage:
        return {"Map check": "Structure only"}
    version = coverage.get("Map checksum version")
    if not table or type(version) is not int or version != 1:
        raise ValueError("Missing or unsupported memory map checksum.")
    rows = db.execute("""SELECT source_id, CASE WHEN length(CAST(sha256 AS BLOB))=64 THEN sha256 END
                         FROM memory_map_checks LIMIT 2""").fetchall()
    if len(rows) != 1 or type(rows[0][0]) is not int or rows[0][0] != sid or not isinstance(rows[0][1], str):
        raise ValueError("Invalid memory map checksum inventory.")
    expected = _map_digest(sid, source, digest, size, coverage, regions)
    if rows[0][1] != expected:
        raise ValueError("Memory map checksum mismatch. Verify the case.")
    return {"Map check": "Checksum matched", "Map SHA-256": expected}


def page(db, offset=0, limit=PAGE, *, expected_source=None, file_regions=False):
    if not 0 <= offset < LIMIT or not 1 <= limit <= LIMIT:
        raise ValueError("Invalid memory map page.")
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_segments'").fetchone():
        raise ValueError("No segmented memory map in this case.")
    sid, total, linked, last = db.execute(
        "SELECT min(source_id),count(*),count(source_id),max(source_id) FROM memory_segments").fetchone()
    if not 1 <= total <= LIMIT or total != linked or type(sid) is not int or sid <= 0 or sid != last:
        raise ValueError("Invalid segment inventory.")
    if expected_source is not None and sid != expected_source:
        raise ValueError("Conflicting memory map source.")
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_runs'").fetchone():
        raise ValueError("Missing memory map report.")
    source_row = db.execute(
        """SELECT s.path,s.sha256,s.bytes,m.report FROM sources s JOIN memory_runs m ON m.source_id=s.id
           WHERE s.id=? AND s.kind='Memory observations' AND length(CAST(m.report AS BLOB))<=65536
           AND length(CAST(s.path AS BLOB)) BETWEEN 1 AND 4096 AND length(s.sha256)=64""",
        (sid,)).fetchone()
    if not source_row:
        raise ValueError("Missing memory map source.")
    source, digest, size, report = source_row
    coverage = unique_metadata(report) or {}
    name = coverage.get("Layout")
    role = "Physical address" if name in ("LiME v1", DUMP_NAME, bitmap.NAME) else "Virtual address"
    if (name not in ("LiME v1", DUMP_NAME, bitmap.NAME, "Mach-O core · arm64", "Mach-O core · x86_64",
                     *ELF_LAYOUTS,
                     "Minidump · MemoryListStream", "Minidump · Memory64ListStream")
            or not isinstance(source, str) or coverage.get("Address role") != role
            or type(size) is not int or size <= 0 or type(coverage.get("Segments")) is not int
            or coverage["Segments"] != total or not isinstance(digest, str)
            or not re.fullmatch("[0-9a-fA-F]{64}", digest)):
        raise ValueError("Incomplete memory map.")
    # Older maps omitted both words. Never infer zero permissions from missing fields.
    mach = "Mach-O protections" in coverage
    if (mach != ("Segments with protection warnings" in coverage)
            or mach and (not name.startswith("Mach-O core") or coverage["Mach-O protections"] != _MACH_SCOPE
                         or type(coverage["Segments with protection warnings"]) is not int)):
        raise ValueError("Inconsistent Mach-O protection coverage.")
    # Check the complete bounded inventory before presenting even one page.
    # A conflicting mapping can occur on a different page or in a different order.
    rows = db.execute("""SELECT id,CASE WHEN length(CAST(fields AS BLOB))<=2048 THEN fields END
                         FROM memory_segments WHERE source_id=? ORDER BY id LIMIT ?""", (sid, LIMIT))
    regions = []
    for i, (key, raw) in enumerate(rows, 1):
        if type(key) is not int or key != i:
            raise ValueError("Incomplete segment inventory.")
        regions.append(_stored_range(raw, i, size, name, mach=mach))
    if name in ELF_LAYOUTS:
        _check_elf_map(regions, ELF_LAYOUTS[name], size, coverage)
    elif any(k in coverage for k in _ELF_TABLE_FIELDS):
        raise ValueError("Unexpected ELF program header inventory.")
    if len(regions) != total:
        raise ValueError("Incomplete segment inventory.")
    _check_coordinates(regions, coverage, size)
    _disjoint((r.base, r.size) for r in regions)
    _disjoint((r.file, r.length) for r in regions if r.length)
    _validate_system_info(coverage, regions, size)
    dump_header.validate(coverage, name in (DUMP_NAME, bitmap.NAME))
    if name in (DUMP_NAME, bitmap.NAME):
        if coverage.get("Platform selected") != "Windows" or coverage.get("Map checksum version") != 1:
            raise ValueError("Incomplete Windows crash dump metadata.")
        if name == bitmap.NAME:
            summary = BitmapDump("windows", name, role, tuple(regions), size, coverage.get("Dump type")).summary()
        else:
            _check_dump(regions, size)
            summary = CompleteDump("windows", name, role, tuple(regions), size).summary()
    else:
        summary = Layout("", name, role, tuple(regions), size).summary()
    if any(type(coverage.get(k)) is not type(v) or coverage[k] != v for k, v in summary.items()):
        raise ValueError("Inconsistent memory coverage. Verify the case.")
    coverage.update(_check_index(db, sid, source, digest, size, coverage, regions))
    notes = _elf_notes(db, sid, regions, size, coverage)
    streams = minidump_file.validate(db, sid, coverage, size, regions)
    commands = mach_file.validate(db, sid, coverage, size, regions)
    result = dict(source=source, sha256=digest, file_size=str(size), coverage=coverage, offset=offset, total=total,
                  segments=[r.row() for r in regions[offset:offset+limit]])
    if commands is not None:
        # Keep derived command citations out of the saved v1 map and its digest.
        mach_file.cite_segments(result["segments"], commands)
    if file_regions and name in (DUMP_NAME, bitmap.NAME):
        result["file_regions"] = dump_file.partition(coverage, regions)
    if file_regions and name == "LiME v1":
        result["file_regions"] = lime_file.partition(regions)
        result["lime_fields"] = lime_file.FIELDS
    if file_regions and streams is not None:
        result["file_regions"] = minidump_file.partition(coverage, size, regions, streams)
    if file_regions and commands is not None:
        result["file_regions"] = mach_file.partition(MACH.size, size, regions, commands)
    if file_regions and name in ELF_LAYOUTS and notes is not None:
        from .elf_file import partition
        header = ELF32 if ELF_LAYOUTS[name] == 32 else ELF64
        result["file_regions"] = partition(header.size, coverage, size, regions, notes)
    return result


WINDOWS_INPUT = {"Parser platform": "Windows", "Mode": "Unmapped input · firewall scan"}


def flat_input(db):
    """Identify a single original input, never a plugin CSV or a failed segment map."""
    tables = {tuple(row) for row in db.execute(
        "SELECT lower(name), type FROM sqlite_master WHERE lower(name) IN "
        "('memory_runs','memory_segments','memory_map_checks','memory_elf_notes','memory_mach_commands','memory_minidump_streams') AND type IN ('table','view')")}
    if tables != {("memory_runs", "table")}:
        return None
    # A native scan may be followed by a bounded set of offline plugin reports.
    # Read no paths and require every companion to refer to this same capture.
    rows = db.execute("""
        SELECT s.id, CASE WHEN length(CAST(s.kind AS BLOB))<=64 THEN s.kind END,
               CASE WHEN typeof(s.bytes)='integer' THEN s.bytes END,
               CASE WHEN length(CAST(s.sha256 AS BLOB))=64 THEN s.sha256 END,
               CASE WHEN length(CAST(r.report AS BLOB))<=4096 THEN r.report END
        FROM memory_runs r LEFT JOIN sources s ON s.id=r.source_id LIMIT 65""")
    target = None
    plugins = []
    seen = set()
    for sid, kind, size, digest, raw in rows:
        if type(sid) is not int or not 1 <= sid < 2**53 or sid in seen or len(seen) >= 64:
            return None
        seen.add(sid)
        report = unique_metadata(raw) or {}
        if (kind == "Memory observations" and isinstance(report.get("Plugin"), str)
                and report.get("Status") in ("Failed", "Parsed", "Check warnings")
                and report.get("Mode") in (None, "Offline")
                and not {"Layout", "Segments", "Map checksum version"}.intersection(report)):
            plugins.append(report.get("Capture SHA-256"))
            continue
        if (target or type(size) is not int or size <= 0
                or not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest)):
            return None
        if kind == "Firewall records" and report == WINDOWS_INPUT:
            platform, mode = "Windows", WINDOWS_INPUT["Mode"]
        elif (kind == "Memory observations" and set(report) == {"Platform selected", "Mode", "Scope"}
              and report["Mode"] == "Flat RAM · kernel banners"
              and report["Platform selected"] in ("Linux", "macOS") and isinstance(report["Scope"], str)):
            platform, mode = report["Platform selected"], report["Mode"]
        else:
            return None
        target = dict(source_id=sid, platform=platform, mode=mode, file_size=str(size), sha256=digest.lower())
    if target and all(digest == target["sha256"] for digest in plugins):
        return target
    return None


def attach_reports(db, sources):
    """Keep unrelated observations accessible if map review fails."""
    tables = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('memory_runs','memory_segments','memory_map_checks','memory_elf_notes','memory_mach_commands','memory_minidump_streams')")}
    if not tables:
        return
    flat = flat_input(db) if tables == {"memory_runs"} else None
    runs = {}
    if "memory_runs" in tables:
        runs = dict(db.execute("""SELECT source_id, CASE WHEN length(CAST(report AS BLOB))<=65536 THEN report END
                                  FROM memory_runs"""))
    indexed = set()
    # Optional format-specific rows belong to a checked map. Read them inside
    # page() so a damaged optional table cannot hide unrelated coverage.
    for table in ("memory_segments", "memory_map_checks"):
        if table in tables:
            indexed.update(row[0] for row in db.execute(f"SELECT source_id FROM {table} LIMIT ?", (LIMIT + 1,)))
    for source in sources:
        sid = source["id"]
        if sid not in runs and sid not in indexed:
            continue
        report = unique_metadata(runs.get(sid))
        if flat and sid == flat["source_id"]:
            source["flat_input"] = flat["mode"]
        if report == WINDOWS_INPUT and source["kind"] == "Firewall records" and sid not in indexed:
            # Preserve firewall clock coverage, separate from plugin run details.
            continue
        if sid not in indexed and report and not any(k in report for k in ("Layout", "Segments", "Map checksum version")):
            source["memory_run"] = report
            continue
        try:
            if not report:
                raise ValueError("Unreadable memory report.")
            source["memory_run"] = page(db, limit=1, expected_source=sid)["coverage"]
        except (ValueError, sqlite3.Error, RecursionError):
            source["memory_map_error"] = True


def export(db, fmt):
    """Export the complete indexed map. Never include bytes from the capture."""
    from .timeline import _spreadsheet

    data = page(db, limit=LIMIT)
    if len(data["segments"]) != data["total"]:
        raise ValueError("Incomplete memory map.")
    if fmt == "json":
        return json.dumps(data, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    out = StringIO(newline="")
    writer = csv.writer(out)
    fields = ("segment", "header_offset", "address_start", "address_end", "file_offset", "file_bytes",
              "mapped_start", "missing_bytes", "high_vm", "p_paddr", "permissions")
    if "Mach-O protections" in data["coverage"]:
        fields += _MACH_FIELDS
    if mach_file.MARKER in data["coverage"]:
        fields += mach_file.SEGMENT_FIELDS
    if "program_header_index" in data["segments"][0]:
        fields += _ELF_LOAD_FIELDS
    if "base_page" in data["segments"][0]:
        fields += _RUN_FIELDS
    if "bitmap_bit" in data["segments"][0]:
        fields += ("bitmap_bit",)
    writer.writerow(["source", "sha256", "file_size", "layout", "address_role", *fields, "coverage_json"])
    report = data["coverage"]
    context = [data["source"], data["sha256"], data["file_size"], report["Layout"], report["Address role"]]
    coverage = json.dumps(report, ensure_ascii=False)
    for row in data["segments"]:
        writer.writerow(_spreadsheet(v) for v in (*context, *(row.get(k) for k in fields), coverage))
    return out.getvalue().encode("utf-8-sig")


def _intervals(rows, address, size):
    """Generate disjoint half-open intervals on the requested axis, in query order."""
    for row in sorted(rows, key=lambda r: int(r["address_start"], 16) if address else int(r["file_offset"] or 0)):
        length = int(row["file_bytes"])
        if not address:
            if length:
                start = int(row["file_offset"])
                yield start, start + length, "File-backed", row
            continue
        start, stop = int(row["address_start"], 16), int(row["address_end"], 16) + 1
        backed = int(row["mapped_start"], 16) if length else start
        if backed > start:
            yield start, backed, "Unbacked", row
        if length:
            yield backed, backed + length, "File-backed", row
        if backed + length < stop:
            yield backed + length, stop, "Unbacked", row
    if not address:
        yield size, 1 << 64, "Outside capture", None


def _parts(rows, address, size, start, stop):
    gap = "Outside declared ranges" if address else "Outside file-backed segments"
    keys = _CITATION + (_MACH_FIELDS if "initprot" in rows[0] else ())

    if "command_index" in rows[0]:
        keys += mach_file.SEGMENT_FIELDS
    if "program_header_index" in rows[0]:
        keys += _ELF_LOAD_FIELDS
    if "base_page" in rows[0]:
        keys += _RUN_FIELDS
    if "bitmap_bit" in rows[0]:
        keys += ("bitmap_bit",)

    def part(lo, hi, status, row=None):
        count = hi - lo
        addr, file = (lo, None) if address else (None, lo)
        if status == "File-backed":
            base, pos = int(row["mapped_start"], 16), int(row["file_offset"])
            delta = lo - (base if address else pos)
            addr, file = base + delta, pos + delta
        return dict(status=status, bytes=str(count),
                    address_start=hex(addr) if addr is not None else None,
                    address_end=hex(addr + count - 1) if addr is not None else None,
                    file_offset=str(file) if file is not None else None,
                    file_end=str(file + count - 1) if file is not None else None,
                    **{k: row.get(k) if row else None for k in keys})

    cursor = start
    for low, high, status, row in _intervals(rows, address, size):
        if high <= start:
            continue
        if low >= stop:
            break
        if cursor < low:
            yield part(cursor, low, gap)
        cursor = min(high, stop)
        yield part(max(start, low), cursor, status, row)
        if cursor == stop:
            return
    if cursor < stop:
        yield part(cursor, stop, gap)


_CITATION = ("segment", "header_offset", "high_vm", "p_paddr", "permissions")


def lookup(db, *, address=None, file_offset=None, length=None):
    """Translate an indexed byte or partition a range. Never open the capture."""
    data = page(db, limit=LIMIT, file_regions=file_offset is not None)
    return select(data, address=address, file_offset=file_offset, length=length)


def select(data, *, address=None, file_offset=None, length=None):
    """Use a single validated, complete map for lookup and capture verification."""
    result = data.copy()
    if (address is None) == (file_offset is None):
        raise ValueError("Choose one address or file offset.")
    by_address = address is not None
    start = _number(address if by_address else file_offset)
    count = 1 if length is None else _number(length)
    stop = start + count
    if not count or stop > 1 << 64:
        raise ValueError("Enter a positive byte count that stays within 64 bits.")
    if by_address and ELF_LAYOUTS.get(result["coverage"]["Layout"]) == 32 and stop > 1 << 32:
        raise ValueError("ELF32 virtual addresses must stay within 0x0–0xffffffff.")
    regions = result.pop("file_regions", ())
    result.pop("lime_fields", None)
    segments = result.pop("segments")
    result.pop("offset")
    parts = list(_parts(segments, by_address, int(result["file_size"]), start, stop))
    if length is None:
        # Preserve the original single-byte JSON contract.
        item, = parts
        match = dict(status=item["status"], address=item["address_start"], file_offset=item["file_offset"])
        if not by_address and regions and (item["status"] == "Outside file-backed segments"
                or item["status"] == "File-backed" and (mach_file.MARKER in data["coverage"]
                                                       or data["coverage"]["Layout"] in
                                                       ("LiME v1", DUMP_NAME, bitmap.NAME))):
            result["file_region"] = next(r for r in regions if int(r["file_offset"]) <= start <= int(r["file_end"]))
            if result["file_region"]["kind"] == dump_file.BITS:
                result["bitmap_pages"] = dump_file.bitmap_pages(segments, start)
            if result["file_region"]["kind"] == lime_file.HEADER:
                result["header_field"] = lime_file.field_at(result["file_region"], start)
        return dict(result, lookup=match, segment=segments[item["segment"]-1] if item["segment"] else None)
    if regions and not by_address:
        parts = list(core_file.split_selection(parts, regions))
    fmt = hex if by_address else str
    stored = sum(int(p["bytes"]) for p in parts if p["status"] == "File-backed")
    selection = dict(axis="address" if by_address else "file_offset", start=fmt(start), end=fmt(stop-1),
                     requested_bytes=str(count), file_backed_bytes=str(stored))
    return dict(result, selection=selection, continuity=_continuity(parts), parts=parts)


def _continuity(parts):
    """Summarize translations in query order. Never join across a gap on either axis."""
    omitted = {"Unbacked": 0, "Outside declared ranges": 0,
               "Outside file-backed segments": 0, "Outside capture": 0}
    runs = length = longest = 0
    previous = first_gap = first_jump = longest_start = longest_end = None
    for number, part in enumerate(parts, 1):
        size = int(part["bytes"])
        if part["status"] != "File-backed":
            omitted[part["status"]] += size
            first_gap = first_gap or number
            previous = None
            continue
        if previous is None or (int(previous["address_end"], 16) + 1 != int(part["address_start"], 16)
                                or int(previous["file_end"]) + 1 != int(part["file_offset"])):
            if previous is not None and first_jump is None:
                first_jump = number
            runs += 1
            run_start = number
            length = 0
        length += size
        if length > longest:
            longest, longest_start, longest_end = length, run_start, number
        previous = part

    mapping = ("Unmapped" if not runs else "Partial" if first_gap else
               "Split" if runs > 1 else "Contiguous")
    return dict(mapping=mapping, mapped_runs=runs, longest_run_bytes=str(longest),
                longest_start_part=longest_start, longest_end_part=longest_end,
                first_unmapped_part=first_gap, first_jump_part=first_jump,
                unbacked_bytes=str(omitted["Unbacked"]),
                outside_declared_bytes=str(omitted["Outside declared ranges"]),
                outside_segments_bytes=str(omitted["Outside file-backed segments"]),
                outside_capture_bytes=str(omitted["Outside capture"]))


def export_range(result, fmt):
    """Export only the selected intervals, including holes, with the source citation."""
    from .timeline import _spreadsheet

    if fmt == "json":
        return json.dumps(result, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    coverage = result["coverage"]
    common = {k: result[k] for k in ("source", "sha256", "file_size")}
    common.update(layout=coverage["Layout"], address_role=coverage["Address role"], **result["selection"], **result["continuity"])
    common.update(map_check=coverage["Map check"], map_sha256=coverage.get("Map SHA-256"))
    if mach_file.MARKER in coverage:
        common["command_index_sha256"] = coverage[mach_file.MARKER]
    if minidump_file.MARKER in coverage:
        common["directory_sha256"] = coverage[minidump_file.MARKER]
    if "SystemInfoStream" in coverage:
        common["system_info_json"] = json.dumps(coverage["SystemInfoStream"], separators=(",", ":"))
    if "MiscInfoStream" in coverage:
        common["misc_info_json"] = json.dumps(coverage["MiscInfoStream"], separators=(",", ":"))
    if "ExceptionStream" in coverage:
        common["exception_json"] = json.dumps(coverage["ExceptionStream"], separators=(",", ":"))
    out = StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow([*common, "part_number", *result["parts"][0]])
    for number, row in enumerate(result["parts"], 1):
        writer.writerow(_spreadsheet(str(v).lower() if isinstance(v, bool) else v)
                        for v in (*common.values(), number, *row.values()))
    return out.getvalue().encode("utf-8-sig")


GAP_PAGE = 10
GAP_SCOPES = ("all", "between", "unbacked")
_GAP_FIELDS = ("kind", "address_start", "address_end", "bytes", "segment", "header_offset",
               "previous_segment", "previous_header_offset", "next_segment", "next_header_offset")


def _gaps(rows):
    """Cite an omitted interval by its owner, or a hole by both bounding headers."""
    previous = None
    end = None
    for lo, hi, status, row in _intervals(rows, True, None):
        if previous is not None and end < lo:
            yield dict(kind="between", address_start=hex(end), address_end=hex(lo-1), bytes=str(lo-end),
                       previous_segment=previous["segment"], previous_header_offset=previous["header_offset"],
                       next_segment=row["segment"], next_header_offset=row["header_offset"],
                       **(dict(previous_command_index=previous["command_index"], next_command_index=row["command_index"])
                          if "command_index" in row else {}))
        if status == "Unbacked":
            yield dict(kind="unbacked", address_start=hex(lo), address_end=hex(hi-1), bytes=str(hi-lo),
                       segment=row["segment"], header_offset=row["header_offset"],
                       **({k: row[k] for k in mach_file.SEGMENT_FIELDS} if "command_index" in row else {}),
                       **({k: row[k] for k in (*_RUN_FIELDS, "bitmap_bit")} if "bitmap_bit" in row else {}))
        previous, end = row, hi


def offset_kind(coverage):
    name = coverage["Layout"]
    if name == bitmap.NAME:
        return "bitmap byte"
    return "descriptor" if name == DUMP_NAME or name.startswith("Minidump") else "header"


def gaps(db, args, *, full=False):
    """Review only the span of declared addresses, without reading capture bytes."""
    scope = args.get("scope")
    if scope not in GAP_SCOPES or set(args) - ({"scope"} if full else {"scope", "offset"}):
        raise ValueError("Choose all, between or unbacked. Gap exports include all matching pages.")
    offset = args.get("offset", "0")
    if not isinstance(offset, str) or not re.fullmatch(r"0|[1-9][0-9]{0,3}", offset):
        raise ValueError("Invalid gap page.")
    offset = int(offset)
    data = page(db, limit=LIMIT)
    coverage = data["coverage"]
    if len(data["segments"]) != data["total"]:
        raise ValueError("Incomplete memory map.")
    matched = [r for r in _gaps(data["segments"]) if scope == "all" or r["kind"] == scope]
    if offset and (offset % GAP_PAGE or offset >= len(matched)):
        raise ValueError("Invalid gap page.")
    return dict(source=data["source"], sha256=data["sha256"], file_size=data["file_size"],
                coverage=coverage, offset_kind=offset_kind(coverage),
                scope=scope, total=len(matched), total_bytes=str(sum(int(r["bytes"]) for r in matched)),
                offset=offset, intervals=matched if full else matched[offset:offset+GAP_PAGE])


def export_gaps(db, args, fmt):
    """Export a complete filtered inventory. No implied file offsets or payload."""
    from .timeline import _spreadsheet

    result = gaps(db, args, full=True)
    if fmt == "json":
        return json.dumps(result, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    coverage = result["coverage"]
    common = {k: result[k] for k in ("source", "sha256", "file_size", "scope", "total", "total_bytes", "offset_kind")}
    common.update(layout=coverage["Layout"], address_role=coverage["Address role"],
                  map_check=coverage.get("Map check"), map_sha256=coverage.get("Map SHA-256"))
    out = StringIO(newline="")
    writer = csv.writer(out)
    fields = _GAP_FIELDS
    if mach_file.MARKER in coverage:
        common["command_index_sha256"] = coverage[mach_file.MARKER]
        fields += (*mach_file.SEGMENT_FIELDS, "previous_command_index", "next_command_index")
    if coverage["Layout"] == bitmap.NAME:
        fields += (*_RUN_FIELDS, "bitmap_bit")
    writer.writerow([*common, *fields])
    for row in result["intervals"]:
        writer.writerow(_spreadsheet(v) for v in (*common.values(), *(row.get(k) for k in fields)))
    return out.getvalue().encode("utf-8-sig")
