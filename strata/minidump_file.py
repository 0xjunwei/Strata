"""Windows minidump file coverage from bounded, top-level stream descriptors only."""
from datetime import datetime, timedelta
from hashlib import sha256
import json
import sqlite3
import struct
from typing import NamedTuple

from . import core_file

MARKER = "Minidump directory SHA-256"
ENTRY = struct.Struct("<III")
# Microsoft MINIDUMP_STREAM_TYPE. A declared type says nothing about the validity of the payload.
_TYPES = dict(enumerate((
    "UnusedStream", "ReservedStream0", "ReservedStream1", "ThreadListStream", "ModuleListStream",
    "MemoryListStream", "ExceptionStream", "SystemInfoStream", "ThreadExListStream", "Memory64ListStream",
    "CommentStreamA", "CommentStreamW", "HandleDataStream", "FunctionTableStream", "UnloadedModuleListStream",
    "MiscInfoStream", "MemoryInfoListStream", "ThreadInfoListStream", "HandleOperationListStream", "TokenStream",
    "JavaScriptDataStream", "SystemMemoryInfoStream", "ProcessVmCountersStream", "IptTraceStream",
    "ThreadNamesStream", "CompressedMemoryStream", "CompressedMemoryStreamSQL",
)))
_STREAMS = ("Memory list", "System info", "Exception stream", "Other stream")
_KINDS = ("Minidump header", "Directory entry", *_STREAMS, "Memory data", "Unclassified")
_FILTERS = {"all": _KINDS, "outside": tuple(k for k in _KINDS if k != "Memory data"),
            "directory": ("Directory entry",), "streams": _STREAMS,
            "memory": ("Memory data",), "unclassified": ("Unclassified",)}
SCOPES = tuple(_FILTERS)
COLUMNS = ("kind", "file_offset", "file_end", "bytes", "directory_index", "directory_offset",
           "stream_type", "stream_name", "stream_offset", "stream_bytes", "segment", "descriptor_offset",
           "mapped_start", "mapped_end")
SCOPE = ("File and virtual ends are inclusive. Directory indexes start at zero. Only memory data maps "
         "to virtual addresses. Stream names label declared types only. Nested references are not "
         "followed. Unclassified bytes have no established purpose.")


class Stream(NamedTuple):
    tag: int
    width: int
    pos: int


# MINIDUMP_EXCEPTION_STREAM has a 152-byte MINIDUMP_EXCEPTION at +8 and
# an 8-byte context descriptor at +160. Do not dereference either pointer.
_EXCEPTION_SIZE = 168
_MAX_PARAMETERS = 15
_STATUS = {
    0x80000001: "STATUS_GUARD_PAGE_VIOLATION", 0x80000002: "STATUS_DATATYPE_MISALIGNMENT",
    0x80000003: "STATUS_BREAKPOINT", 0x80000004: "STATUS_SINGLE_STEP",
    0xC0000005: "STATUS_ACCESS_VIOLATION", 0xC0000006: "STATUS_IN_PAGE_ERROR",
    0xC000001D: "STATUS_ILLEGAL_INSTRUCTION", 0xC000008C: "STATUS_ARRAY_BOUNDS_EXCEEDED",
    0xC0000094: "STATUS_INTEGER_DIVIDE_BY_ZERO", 0xC0000095: "STATUS_INTEGER_OVERFLOW",
    0xC0000096: "STATUS_PRIVILEGED_INSTRUCTION",
}


def _exception(streams, table, ranges, fields):
    matches = [(i, s) for i, s in enumerate(streams) if s.tag == 6]
    if len(matches) != 1:
        return dict(count=len(matches), status="Multiple streams" if matches else "Absent")
    index, stream = matches[0]
    pos = stream.pos
    info = dict(count=1, directory_index=index, directory_offset=str(table + index * ENTRY.size),
                stream_offset=str(pos), stream_bytes=str(stream.width))
    if stream.width < _EXCEPTION_SIZE:
        return dict(info, status="Short stream")
    thread, code, flags, address, count = fields(pos)
    info.update(parameter_count=count)
    if count > _MAX_PARAMETERS:
        return dict(info, status="Invalid parameter count")
    info.update(status="Recorded", thread_id=thread, code=f"0x{code:08x}", flags=f"0x{flags:08x}",
                address=hex(address), code_offset=str(pos + 8), address_offset=str(pos + 24))
    if code in _STATUS:
        info["status_name"] = _STATUS[code]
    # Use the exception location only. It is distinct from addresses in the parameters.
    for region in ranges:
        if region.base <= address < region.base + region.length:
            return dict(info, mapping="File-backed", segment=region.index, descriptor_offset=str(region.header),
                        file_offset=str(region.file + address - region.base))
    return dict(info, mapping="Outside declared ranges")


def exception_info(streams, table, ranges, read):
    """Called after validating all top-level spans and virtual ranges."""
    def fields(pos):
        thread, code, flags = struct.unpack("<I4xII", read(pos, 16))
        address, count = struct.unpack("<QI", read(pos + 24, 12))
        return thread, code, flags, address, count

    return _exception(streams, table, ranges, fields)


def _validate_exception(info, streams, table, ranges):
    def number(key, bits=32, *, hexadecimal=False):
        value = info.get(key)
        if hexadecimal:
            if not isinstance(value, str) or len(value) > 18:
                raise ValueError("Invalid exception field.")
            value = int(value, 16)
        if type(value) is not int or not 0 <= value < 1 << bits:
            raise ValueError("Invalid exception field.")
        return value

    def fields(_):
        count = number("parameter_count")
        if count > _MAX_PARAMETERS:
            return None, None, None, None, count
        return (number("thread_id"), number("code", hexadecimal=True), number("flags", hexadecimal=True),
                number("address", 64, hexadecimal=True), count)

    if not isinstance(info, dict):
        raise ValueError("Invalid exception summary.")
    expected = _exception(streams, table, ranges, fields)
    if info != expected or any(type(info[k]) is not type(v) for k, v in expected.items()):
        raise ValueError("Inconsistent minidump exception citation.")


def misc_info(streams, table, read):
    """MINIDUMP_MISC_INFO. Read only the declared parts of the 24-byte prefix."""
    matches = [(i, s) for i, s in enumerate(streams) if s.tag == 15]
    if not matches:
        return None
    if len(matches) != 1:
        return dict(count=len(matches), status="Multiple streams")
    index, stream = matches[0]
    pos = stream.pos
    info = dict(count=1, directory_index=index, directory_offset=str(table + index * ENTRY.size),
                stream_offset=str(pos), stream_bytes=str(stream.width))
    if stream.width < 24:
        return dict(info, status="Short stream")
    size = read("size", pos)
    info.update(size=size)
    if size != stream.width:
        return dict(info, status="Size mismatch")
    flags = read("flags", pos + 4)
    info.update(flags=flags, status="Recorded" if flags & 3 else "Process fields absent")
    if flags & 1:
        pid = read("pid", pos + 8)
        info.update(pid=pid, pid_offset=str(pos + 8))
    if flags & 2:
        seconds = read("creation_seconds", pos + 12)
        # The other two counters are CPU durations, never timestamps.
        utc = (datetime(1970, 1, 1) + timedelta(seconds=seconds)).isoformat() + "Z" if seconds else None
        info.update(creation_seconds=seconds, creation_offset=str(pos + 12), creation_utc=utc,
                    user_seconds=read("user_seconds", pos + 16), kernel_seconds=read("kernel_seconds", pos + 20))
    return info


def _validate_misc(info, streams, table):
    def read(key, _):
        value = info.get(key)
        if type(value) is not int or not 0 <= value < 1 << 32:
            raise ValueError("Invalid minidump process field.")
        return value

    if not isinstance(info, dict):
        raise ValueError("Invalid minidump process summary.")
    expected = misc_info(streams, table, read)
    if info != expected or any(type(info[k]) is not type(v) for k, v in expected.items()):
        raise ValueError("Inconsistent minidump process citation.")


def summary(streams):
    digest = sha256()
    for stream in streams:
        digest.update(ENTRY.pack(*stream))
    return {MARKER: digest.hexdigest(), "Empty minidump streams": sum(s.width == 0 for s in streams)}


def save(db, sid, streams):
    db.execute("""CREATE TABLE memory_minidump_streams (
               slot INTEGER PRIMARY KEY, source_id INTEGER, tag INTEGER, width INTEGER, pos INTEGER)""")
    db.executemany("INSERT INTO memory_minidump_streams VALUES (?,?,?,?,?)",
                   ((slot, sid, *stream) for slot, stream in enumerate(streams)))


def _stored(db, sid, count):
    columns = ("slot", "source_id", "tag", "width", "pos")
    select = ",".join(f"CASE WHEN typeof({k})='integer' THEN {k} END" for k in columns)
    try:
        rows = db.execute(f"SELECT {select} FROM memory_minidump_streams LIMIT ?", (count + 1,)).fetchall()
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
            raise
        raise ValueError("Unreadable minidump directory.") from exc
    if len(rows) != count or any(any(type(n) is not int for n in row) for row in rows):
        raise ValueError("Incomplete minidump directory.")
    streams = []
    for slot, source, *fields in sorted(rows):
        if slot != len(streams) or source != sid or not all(0 <= n < 1 << 32 for n in fields):
            raise ValueError("Invalid minidump directory entry.")
        streams.append(Stream(*fields))
    return streams


def validate(db, sid, coverage, size, ranges):
    """Check the entire directory against the validated memory and system citations."""
    from .memory_layout import _disjoint

    table = db.execute("SELECT type FROM sqlite_master WHERE name='memory_minidump_streams' COLLATE NOCASE").fetchone()
    if not table and "MiscInfoStream" not in coverage and "ExceptionStream" not in coverage and not any(k in coverage for k in summary(())):
        return None
    if (not table or table[0] != "table" or not coverage["Layout"].startswith("Minidump")
            or coverage.get("Map checksum version") != 1 or "SystemInfoStream" not in coverage):
        raise ValueError("Incomplete or unexpected minidump directory.")
    raw = coverage.get("TimeDateStamp / Reserved (raw)")
    if not isinstance(raw, str) or not raw.isascii() or not raw.isdecimal() or len(raw) > 10 or int(raw) >= 1 << 32:
        raise ValueError("Invalid minidump timestamp field.")
    count = coverage["Directory entries"]
    table_start = int(coverage["Directory start"])
    streams = _stored(db, sid, count)
    spans = [(0, 32), (table_start, ENTRY.size * count)]
    lists, systems = [], []
    for i, stream in enumerate(streams):
        if stream.pos + stream.width > size:
            raise ValueError("Truncated minidump stream.")
        if stream.width:
            spans.append((stream.pos, stream.width))
        offset = table_start + i * ENTRY.size
        if stream.tag in (5, 9):
            lists.append((offset, stream))
        elif stream.tag == 7:
            systems.append((offset, stream))
    _disjoint(spans + [(r.file, r.length) for r in ranges])
    wide = coverage["Layout"].endswith("Memory64ListStream")
    memory = Stream(9 if wide else 5, (16 if wide else 4) + 16 * len(ranges), int(coverage["List offset"]))
    info = coverage["SystemInfoStream"]
    if (lists != [(int(coverage["Directory entry offset"]), memory)] or len(systems) != info["count"]
            or len(systems) == 1 and systems[0] != (int(info["directory_offset"]),
                                                   Stream(7, int(info["stream_bytes"]), int(info["stream_offset"])))
            or any(type(coverage.get(k)) is not type(v) or coverage[k] != v for k, v in summary(streams).items())):
        raise ValueError("Inconsistent minidump directory.")
    if "ExceptionStream" in coverage:
        _validate_exception(coverage["ExceptionStream"], streams, table_start, ranges)
    if "MiscInfoStream" in coverage:
        _validate_misc(coverage["MiscInfoStream"], streams, table_start)
    return streams


def partition(coverage, size, ranges, streams):
    table = int(coverage["Directory start"])

    def row(start, length, kind="Unclassified", index=None, segment=None):
        s = streams[index] if index is not None else None
        return dict(kind=kind, file_offset=str(start), file_end=str(start + length - 1), bytes=str(length),
                    directory_index=index, directory_offset=str(table + index * ENTRY.size) if s else None,
                    stream_type=s.tag if s else None, stream_name=_TYPES.get(s.tag) if s else None,
                    stream_offset=str(s.pos) if s else None,
                    stream_bytes=str(s.width) if s else None, segment=segment.index if segment else None,
                    descriptor_offset=str(segment.header) if segment else None,
                    mapped_start=hex(segment.address) if segment else None,
                    mapped_end=hex(segment.address + length - 1) if segment else None)

    spans = [row(0, 32, "Minidump header")]
    for i, s in enumerate(streams):
        spans.append(row(table + i * ENTRY.size, ENTRY.size, "Directory entry", i))
        if s.width:
            kind = {5: "Memory list", 6: "Exception stream", 7: "System info", 9: "Memory list"}.get(s.tag, "Other stream")
            spans.append(row(s.pos, s.width, kind, i))
    slot = (int(coverage["Directory entry offset"]) - table) // ENTRY.size
    spans.extend(row(r.file, r.length, "Memory data", slot, r) for r in ranges)
    return core_file.partition(size, spans, row)


def review(db, args, *, full=False):
    return core_file.review(db, args, full=full, name="minidump", marker=MARKER,
                            filters=_FILTERS, interpretation=SCOPE)


def export(db, args, fmt):
    data = review(db, args, full=True)
    report = data["coverage"]
    extra = {}
    if "MiscInfoStream" in report:
        extra["misc_info_json"] = json.dumps(report["MiscInfoStream"], separators=(",", ":"))
    if "ExceptionStream" in report:
        extra["exception_json"] = json.dumps(report["ExceptionStream"], separators=(",", ":"))
    return core_file.export(data, fmt, COLUMNS, directory_start=report["Directory start"],
                            directory_entries=report["Directory entries"], directory_sha256=report[MARKER],
                            timestamp_or_reserved_raw=report["TimeDateStamp / Reserved (raw)"], **extra)
