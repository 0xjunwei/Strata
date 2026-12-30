"""Mach-O core command provenance. Keep names, thread states and note contents opaque."""
from hashlib import sha256
import sqlite3
import struct
from typing import NamedTuple

from . import core_file

SEGMENT, NOTE = 0x19, 0x31
COMMANDS = {SEGMENT: "LC_SEGMENT_64", NOTE: "LC_NOTE", 4: "LC_THREAD", 5: "LC_UNIXTHREAD"}
MARKER = "Mach-O command index SHA-256"
# XNU bsd/kern/kern_core.c writes the three x86 wrappers consecutively,
# with no alignment gap after the floating-point state. Counts are 32-bit words.
X86_WRAPPERS = {7: ("x86_THREAD_STATE", 44), 8: ("x86_FLOAT_STATE", 133), 9: ("x86_EXCEPTION_STATE", 6)}
X86_PACKED_BYTES = 8 + sum(8 + count * 4 for _, count in X86_WRAPPERS.values())
_KINDS = ("Mach-O header", *COMMANDS.values(), "Note data", "Segment data", "Unclassified")
_FILTERS = {"all": _KINDS, "outside": tuple(k for k in _KINDS if k != "Segment data"),
            "commands": tuple(COMMANDS.values()), "notes": ("Note data",),
            "loads": ("Segment data",), "unclassified": ("Unclassified",)}
SCOPES = tuple(_FILTERS)
SEGMENT_FIELDS = ("command_index", "segment_flags", "declared_file_offset", "declared_file_bytes")
COLUMNS = ("kind", "file_offset", "file_end", "bytes", "command_index", "command_offset", "command_bytes",
           "declared_file_offset", "declared_file_bytes", "segment", "segment_flags", "high_vm",
           "mapped_start", "mapped_end")
SCOPE = ("File and virtual ends are inclusive. Only segment data has a virtual mapping. "
         "Thread state and note contents are excluded. Unclassified bytes have no established purpose.")


def packed_thread(arch, code, width):
    return arch == "x86_64" and code == 4 and width == X86_PACKED_BYTES


def check_packed_headers(read, pos):
    """Admit the 4-byte aligned XNU exception only for this exact header sequence."""
    cursor = pos + 8
    for flavor, (_, count) in X86_WRAPPERS.items():
        if struct.unpack("<II", read(cursor, 8)) != (flavor, count):
            raise ValueError("Unexpected packed Mach-O thread framing.")
        cursor += 8 + count * 4


class Command(NamedTuple):
    code: int
    width: int
    file: int = 0
    length: int = 0
    flags: int = 0


def summary(commands):
    digest = sha256()
    for c in commands:
        digest.update(struct.pack("<IIQQI", *c))
    notes = [c for c in commands if c.code == NOTE]
    return {"Mach-O commands": len(commands), "Mach-O command bytes": sum(c.width for c in commands),
            "Thread commands": sum(c.code in (4, 5) for c in commands), "LC_NOTE commands": len(notes),
            "LC_NOTE file bytes": str(sum(c.length for c in notes)),
            "Empty LC_NOTE commands": sum(c.length == 0 for c in notes), MARKER: digest.hexdigest()}


def save(db, sid, commands):
    db.execute("""CREATE TABLE memory_mach_commands (
               slot INTEGER PRIMARY KEY, source_id INTEGER, code INTEGER, width INTEGER,
               file_offset INTEGER, file_bytes INTEGER, flags INTEGER)""")
    db.executemany("INSERT INTO memory_mach_commands VALUES (?,?,?,?,?,?,?)",
                   ((i, sid, *cmd) for i, cmd in enumerate(commands)))


def _stored(db, sid, count):
    columns = ("slot", "source_id", "code", "width", "file_offset", "file_bytes", "flags")
    select = ",".join(f"CASE WHEN typeof({k})='integer' THEN {k} END" for k in columns)
    try:
        rows = db.execute(f"SELECT {select} FROM memory_mach_commands LIMIT ?", (count + 1,)).fetchall()
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
            raise
        raise ValueError("Unreadable Mach-O command inventory.") from exc
    if len(rows) != count or any(any(type(n) is not int for n in row) for row in rows):
        raise ValueError("Incomplete Mach-O command inventory.")
    result = []
    for slot, source, *fields in sorted(rows):
        if slot != len(result) or source != sid:
            raise ValueError("Invalid Mach-O command reference.")
        result.append(Command(*fields))
    return result


def validate(db, sid, coverage, size, ranges):
    """Reconstruct every command position and verify all referenced extents before filtering."""
    from .memory_layout import LIMIT, MACH, MAX_COMMAND_BYTES, SEGMENT as segment_struct, _disjoint

    table = db.execute("SELECT type FROM sqlite_master WHERE name='memory_mach_commands' COLLATE NOCASE").fetchone()
    if not table and not any(key in coverage for key in summary(())):
        return None
    count = coverage.get("Mach-O commands")
    if (not table or table[0] != "table" or not coverage["Layout"].startswith("Mach-O core")
            or "Mach-O protections" not in coverage or coverage.get("Map checksum version") != 1
            or type(count) is not int or not 1 <= count <= LIMIT):
        raise ValueError("Incomplete or unexpected Mach-O command index.")
    commands = _stored(db, sid, count)
    pos = MACH.size
    segments = iter(ranges)
    spans = []
    arch = coverage["Layout"].split(" · ")[-1]
    for c in commands:
        if (c.code not in COMMANDS or c.width < 16
                or (c.width % 8 and not packed_thread(arch, c.code, c.width))
                or pos + c.width > min(size, MACH.size + MAX_COMMAND_BYTES)
                or min(c.file, c.length, c.flags) < 0 or c.file + c.length > size):
            raise ValueError("Invalid Mach-O command bounds.")
        if c.code == SEGMENT:
            r = next(segments, None)
            if (not r or r.header != pos or c.width != segment_struct.size or c.flags & ~5
                    or bool(c.flags & 1) != r.high or c.length != r.length or c.length and c.file != r.file):
                raise ValueError("Conflicting Mach-O segment command.")
        elif c.code == NOTE:
            if c.width != 40 or c.flags:
                raise ValueError("Invalid LC_NOTE command.")
        elif c.file or c.length or c.flags:
            raise ValueError("Unexpected thread command fields.")
        if c.length:
            spans.append((c.file, c.length))
        pos += c.width
    _disjoint([(0, pos), *spans])
    if next(segments, None) is not None or any(
            type(coverage.get(k)) is not type(v) or coverage[k] != v for k, v in summary(commands).items()):
        raise ValueError("Inconsistent Mach-O command inventory.")
    return commands


def cite_segments(rows, commands):
    """Join validated commands to one-based segment numbers, even on a partial page."""
    loads = [(i, c) for i, c in enumerate(commands) if c.code == SEGMENT]
    for row in rows:
        index, cmd = loads[row["segment"] - 1]
        row.update(command_index=index, segment_flags=f"0x{cmd.flags:08x}",
                   declared_file_offset=str(cmd.file), declared_file_bytes=str(cmd.length))


def partition(header_bytes, size, ranges, commands):
    def row(start, length, kind="Unclassified", slot=None, offset=None, cmd=None, segment=None):
        data = kind == "Segment data"
        declared = cmd and cmd.code in (SEGMENT, NOTE)
        return dict(kind=kind, file_offset=str(start), file_end=str(start + length - 1), bytes=str(length),
                    command_index=slot, command_offset=str(offset) if cmd else None,
                    command_bytes=str(cmd.width) if cmd else None,
                    declared_file_offset=str(cmd.file) if declared else None,
                    declared_file_bytes=str(cmd.length) if declared else None,
                    segment=segment.index if segment else None,
                    segment_flags=f"0x{cmd.flags:08x}" if segment else None,
                    high_vm=segment.high if segment else None,
                    mapped_start=hex(segment.address) if data else None,
                    mapped_end=hex(segment.address + length - 1) if data else None)

    pos = header_bytes
    spans = [row(0, pos, "Mach-O header")]
    segments = iter(ranges)
    for i, cmd in enumerate(commands):
        segment = next(segments) if cmd.code == SEGMENT else None
        spans.append(row(pos, cmd.width, COMMANDS[cmd.code], i, pos, cmd, segment))
        if cmd.length:
            kind = "Segment data" if segment else "Note data"
            spans.append(row(cmd.file, cmd.length, kind, i, pos, cmd, segment))
        pos += cmd.width
    return core_file.partition(size, spans, row)


def review(db, args, *, full=False):
    return core_file.review(db, args, full=full, name="Mach-O", marker=MARKER,
                            filters=_FILTERS, interpretation=SCOPE)


def export(db, args, fmt):
    data = review(db, args, full=True)
    report = data["coverage"]
    return core_file.export(data, fmt, COLUMNS, command_count=report["Mach-O commands"],
                            command_table_bytes=report["Mach-O command bytes"], command_index_sha256=report[MARKER])
