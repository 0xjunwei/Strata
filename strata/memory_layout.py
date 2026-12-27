"""File-backed ranges for Linux LiME v1, ELF64 and 64-bit Mach-O cores."""
from dataclasses import dataclass
import json
import re
import struct

LIMIT = 4096
MAX_COMMAND_BYTES = 16 << 20
PAGE = 25
LIME = struct.Struct("<IIQQ8s")
ELF = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM = struct.Struct("<II6Q")
MACH = struct.Struct("<8I")
SEGMENT = struct.Struct("<II16s4Q4I")
UNSUPPORTED = (b"LiME", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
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

    @property
    def address(self):
        return self.base + (self.size - self.length if self.high else 0)

    def row(self):
        # Keep potentially large values exact in JavaScript and JSON exports.
        return {"segment": self.index, "header_offset": str(self.header),
                "address_start": hex(self.base), "address_end": hex(self.base + self.size - 1),
                "file_offset": str(self.file) if self.length else None, "file_bytes": str(self.length),
                "mapped_start": hex(self.address) if self.length else None,
                "missing_bytes": str(self.size - self.length), "high_vm": self.high,
                **({"p_paddr": hex(self.paddr), "permissions": self.permissions} if self.paddr is not None else {})}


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
        return {"Layout": self.name, "Address role": self.role, "Segments": len(ordered),
                "File-backed bytes": str(covered), "Outside segments (bytes)": str(self.size - covered),
                "Unbacked segment bytes": str(sum(r.size - r.length for r in ordered)),
                "Address gaps between segments": gaps}

    def locate(self, region, offset):
        return {"Layout": self.name, "Segment": str(region.index), "Header offset": str(region.header),
                "Segment file offset": str(region.file), "Segment file bytes": str(region.length),
                "Address role": self.role, "Recorded address": hex(region.address + offset - region.file),
                **({"ELF p_paddr": hex(region.paddr), "ELF flags": region.permissions}
                   if region.paddr is not None else {})}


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
    if size < ELF.size:
        raise ValueError("Incomplete ELF header. Expected ELF64 core or flat RAM.")
    ident, kind, machine, version, _, table, sections, _, header, width, count, _, shnum, names = (
        ELF.unpack(_read(stream, 0, ELF.size)))
    arch = {62: "x86_64", 183: "AArch64"}.get(machine)
    if (ident[:7] != b"\x7fELF\x02\x01\x01" or ident[7] not in (0, 3)
            or kind != 4 or not arch or version != 1 or header != ELF.size):
        raise ValueError("Expected a little-endian x86_64 or AArch64 ELF64 core.")
    if sections or shnum or names:
        raise ValueError("ELF section tables and extended numbering are unsupported.")
    if (width != PROGRAM.size or not 1 <= count <= LIMIT or table < header or table % 8
            or table + count * width > size):
        raise ValueError("Invalid, truncated or excessive ELF program header table.")
    spans = [(0, table + count * width)]
    ranges = []
    for i in range(count):
        check()
        pos = table + i * width
        tag, flags, file, base, physical, backed, extent, align = PROGRAM.unpack(_read(stream, pos, width))
        if tag == 0:  # PT_NULL
            continue
        if tag not in (1, 4) or file + backed > size:
            raise ValueError("Unsupported ELF program header or truncated data.")
        if backed:
            spans.append((file, backed))
        if tag == 4:  # PT_NOTE can contain registers and arguments.
            continue
        if not extent or backed > extent or base + extent > 1 << 64 or flags & ~7:
            raise ValueError("Invalid ELF load range or unsupported permissions.")
        if align > 1 and (align & (align - 1) or (base - file) % align):
            raise ValueError("Invalid ELF load alignment.")
        if ranges and base < ranges[-1].base + ranges[-1].size:
            raise ValueError("Unordered or overlapping ELF virtual ranges.")
        perms = "".join(letter if flags & bit else "-" for bit, letter in ((4, "r"), (2, "w"), (1, "x")))
        # The Linux process core writer sets p_paddr to zero. Preserve it as
        # a segment field and never use it for physical address translation.
        ranges.append(Range(len(ranges)+1, pos, file, backed, base, extent, paddr=physical, permissions=perms))
    if not any(r.length for r in ranges):
        raise ValueError("No file-backed ELF load ranges.")
    _disjoint(spans)
    return Layout("linux", "ELF64 core · " + arch, "Virtual address", tuple(ranges), size)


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
    ranges, spans = [], [(0, limit)]
    for _ in range(count):
        check()
        if limit - pos < 8:
            raise ValueError("Missing Mach-O load command.")
        cmd, width = struct.unpack("<II", _read(stream, pos, 8))
        if width < 8 or width % 8 or width > limit - pos:
            raise ValueError("Invalid Mach-O command size or alignment.")
        if cmd == 0x19:  # LC_SEGMENT_64
            if width != SEGMENT.size:
                raise ValueError("Expected a 72-byte Mach-O segment without sections.")
            _, _, _, base, extent, file, backed, _, _, sections, flags = SEGMENT.unpack(_read(stream, pos, width))
            if sections or flags & ~5:
                raise ValueError("Unsupported Mach-O segment sections, flags or protection.")
            if not extent or base + extent > 1 << 64 or backed > extent or file + backed > size:
                raise ValueError("Invalid or truncated Mach-O segment range.")
            if backed:
                spans.append((file, backed))
            ranges.append(Range(len(ranges)+1, pos, file, backed, base, extent, bool(flags & 1)))
        elif cmd == 0x31 and width == 40:  # LC_NOTE, never interpret the payload
            file, backed = struct.unpack("<QQ", _read(stream, pos+24, 16))
            if file + backed > size:
                raise ValueError("Truncated Mach-O note.")
            if backed:
                spans.append((file, backed))
        elif cmd not in (4, 5) or width < 16:  # Thread states remain opaque.
            raise ValueError("Unsupported Mach-O core load command.")
        pos += width
    if pos != limit or not any(r.length for r in ranges):
        raise ValueError("Inconsistent Mach-O command table or no file-backed segments.")
    _disjoint(spans)
    _disjoint((r.base, r.size) for r in ranges)
    return Layout("macos", "Mach-O core · " + arch, "Virtual address", tuple(ranges), size)


def inspect(stream, check=lambda: None):
    """Never fall back to a flat scan on a recognized malformed layout."""
    stream.seek(0)
    magic = stream.read(4)
    if magic in UNSUPPORTED:
        raise ValueError("Unsupported byte order or memory container. Check the original capture format.")
    reader = {b"EMiL": _lime, b"\xcf\xfa\xed\xfe": _mach, b"\x7fELF": _elf}.get(magic)
    if reader:
        return reader(stream, stream.seek(0, 2), check)


def save(db, sid, layout):
    db.execute("CREATE TABLE memory_segments (id INTEGER PRIMARY KEY, source_id INTEGER, fields TEXT)")
    db.executemany("INSERT INTO memory_segments VALUES (?,?,?)",
                   ((r.index, sid, json.dumps(r.row())) for r in layout.ranges))


def page(db, offset=0, limit=PAGE):
    if not 0 <= offset < LIMIT or not 1 <= limit <= LIMIT:
        raise ValueError("Invalid memory map page.")
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_segments'").fetchone():
        raise ValueError("No segmented memory map in this case.")
    sid, total = db.execute("SELECT min(source_id),count(*) FROM memory_segments").fetchone()
    if not 1 <= total <= LIMIT:
        raise ValueError("Invalid segment inventory.")
    source, digest, size, report = db.execute(
        "SELECT s.path,s.sha256,s.bytes,m.report FROM sources s JOIN memory_runs m ON m.source_id=s.id WHERE s.id=?",
        (sid,)).fetchone()
    rows = db.execute("SELECT fields FROM memory_segments WHERE source_id=? ORDER BY id LIMIT ? OFFSET ?",
                      (sid, limit, offset))
    return dict(source=source, sha256=digest, file_size=str(size), coverage=json.loads(report), offset=offset, total=total,
                segments=[json.loads(row[0]) for row in rows])


def lookup(db, *, address=None, file_offset=None):
    """Translate a byte using the indexed map only. Never open the capture."""
    if (address is None) == (file_offset is None):
        raise ValueError("Choose one address or file offset.")
    raw = address if address is not None else file_offset
    if not isinstance(raw, str) or not re.fullmatch(r"(?:0[xX][a-fA-F0-9]{1,16}|[0-9]{1,20})", raw):
        raise ValueError("Enter an unsigned decimal or 0x hexadecimal integer.")
    value = int(raw, 16 if raw[:2].lower() == "0x" else 10)
    if value >= 1 << 64:
        raise ValueError("Value exceeds 64 bits.")
    result = page(db, limit=LIMIT)
    segments = result.pop("segments")
    result.pop("offset")
    by_address = address is not None
    match = dict(address=hex(value) if by_address else None, file_offset=None if by_address else str(value),
                 status="Outside declared ranges" if by_address else "Outside file-backed segments")
    if not by_address and value >= int(result["file_size"]):
        match["status"] = "Outside capture"
    found = []
    for r in segments:
        if by_address and not int(r["address_start"], 16) <= value <= int(r["address_end"], 16):
            continue
        length = int(r["file_bytes"])
        if length:
            start, offset = int(r["mapped_start"], 16), int(r["file_offset"])
            delta = value - (start if by_address else offset)
            if 0 <= delta < length:
                match.update(status="File-backed", address=hex(start + delta), file_offset=str(offset + delta))
                found.append(r)
                continue
        if by_address:
            match["status"] = "Unbacked"
            found.append(r)
    if len(found) > 1:
        raise ValueError("Ambiguous segment map. Verify the case.")
    return dict(result, lookup=match, segment=found[0] if found else None)
