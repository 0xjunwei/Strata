"""Read framed entries of an Automatic Destinations OLE DestList stream.

Layout: libyal/dtformats, Jump lists format, sections 2.1 and 2.2.
EricZimmerman/JumpList, Automatic/DestList.cs and DestListEntry.cs describe
the additional size-prefixed property store and the two possible host encodings.
Only the declared entries are indexed. Never carve a new boundary from a path,
a stream name or unreferenced bytes.
"""
import math
import re
import struct
from uuid import UUID


LIMIT = 8 * 1024 * 1024
MAX_ENTRIES = 10_000
_HEADER = 32
_DROIDS = ("volume droid", "file droid", "birth volume droid", "birth file droid")
_INVALID_TEXT = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]")


def _host(raw):
    # A fixed-width field with NUL padding. Do not truncate malformed strings
    # into apparently trustworthy hostnames, or infer a system from the path.
    encoding = "utf-16-le" if raw[0] and not raw[1] else "ascii"
    try:
        name = raw.decode(encoding).rstrip("\0")
    except UnicodeDecodeError:
        return None
    return name if name.isprintable() and not any(c.isspace() or c in "/\\:" for c in name) else None


def _metadata(data, version, start, number, path, pin, warn):
    from .readers import utc

    result = {"DestList version": version, "DestList offset": start,
              "DestList entry": number, "DestList path": path}
    where = f"DestList entry {number} at offset {start}"
    for i, key in enumerate(_DROIDS):
        pos = start + 8 + i * 16
        value = data[pos:pos + 16]
        if value not in (b"\0" * 16, b"\xff" * 16):
            result["DestList " + key] = str(UUID(bytes_le=value))
    raw_host = data[start + 72:start + 88]
    if any(raw_host):
        host = _host(raw_host)
        if host:
            result["DestList host"] = host
        else:
            warn(f"{where}: invalid host field omitted")
    score, ticks = struct.unpack_from("<fQ", data, start + 96)
    if math.isfinite(score):
        result["DestList score (raw float)"] = score
    else:
        warn(f"{where}: nonfinite score omitted")
    if ticks and ticks != 0xffffffffffffffff:
        try:
            result["DestList last modified"] = utc(ticks)
        except OverflowError:
            warn(f"{where}: out-of-range FILETIME omitted")
    if pin == -1:
        result["DestList pin status"] = "Unpinned"
    elif pin >= 0:
        result["DestList pin status"] = "Pinned"
        result["DestList pin index"] = pin
    else:
        warn(f"{where}: invalid pin status omitted")
    if version != 1:
        count, = struct.unpack_from("<i", data, start + 116)
        if count >= 0:
            result["DestList interaction count"] = count
        else:
            warn(f"{where}: invalid interaction count omitted")
    return result


def parse(data: bytes, warn) -> dict[int, dict]:
    """Index by entry number, which corresponds to a hexadecimal OLE stream.

    Return only uniquely identified entries with usable paths. Preserve good
    earlier records on truncation. Suppress *both* sides of a duplicate, even
    when the later row is malformed. Entry numbers need not be consecutive.
    """
    if not data:
        return {}
    if len(data) > LIMIT:
        warn("DestList exceeds the 8 MiB limit")
        return {}
    if len(data) < _HEADER:
        warn("Truncated DestList header")
        return {}
    version, total, pinned = struct.unpack_from("<III", data)
    if version not in (1, 3, 4, 6):
        warn(f"Unsupported DestList version {version}")
        return {}
    if total > MAX_ENTRIES:
        warn(f"DestList declares more than {MAX_ENTRIES:,} entries. No entries paired.")
        return {}

    entries = {}
    seen = set()
    pos = _HEADER
    fixed = 114 if version == 1 else 130
    pinned_seen = 0
    for _ in range(total):
        start = pos
        where = f"DestList at offset {start}"
        # A truncated duplicate may still carry an entry number.
        if start + 92 > len(data):
            warn(f"{where}: truncated entry header")
            break
        number, = struct.unpack_from("<I", data, start + 88)
        duplicate = number in seen
        if not number:
            warn(f"{where}: zero entry number skipped")
        elif duplicate:
            entries.pop(number, None)
            warn(f"{where}: duplicate entry {number}. All matches for that number withheld.")
        seen.add(number)
        if start + fixed > len(data):
            warn(f"{where}: truncated entry header")
            break
        pin, = struct.unpack_from("<i", data, start + 108)
        pinned_seen += pin >= 0
        units, = struct.unpack_from("<H", data, start + fixed - 2)
        first = start + fixed
        end = first + units * 2
        if end > len(data):
            warn(f"{where}: truncated path")
            break
        pos = end
        if version != 1:
            if end + 4 > len(data):
                warn(f"{where}: missing property store size")
                break
            size, = struct.unpack_from("<I", data, end)
            pos = end + 4 + size
            if pos > len(data):
                warn(f"{where}: truncated property store")
                break
        if not number or duplicate:
            continue
        try:
            path = data[first:end].decode("utf-16-le")
        except UnicodeDecodeError:
            warn(f"{where}: invalid UTF-16 path skipped")
            continue
        if not path or _INVALID_TEXT.search(path):
            warn(f"{where}: empty or unsafe path skipped")
            continue
        entries[number] = _metadata(data, version, start, number, path, pin, warn)
    else:
        if pinned != pinned_seen:
            warn(f"DestList declares {pinned} pinned entries. Found {pinned_seen}.")
        if pos < len(data):
            warn(f"DestList has {len(data) - pos:,} trailing bytes beyond the declared entries. Ignored.")
    return entries
