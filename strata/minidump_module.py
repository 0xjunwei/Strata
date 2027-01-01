"""Compare one verified minidump address with numeric ModuleListStream records."""
import struct

from . import minidump_file
from .memory_layout import _number, _read

MAX_MODULES = 4096
# MINIDUMP_MODULE uses four-byte packing. Stop before ModuleNameRva.
RECORD_BYTES = 108
PREFIX = struct.Struct("<QIII")


def review(stream, layout, check, region):
    """Use the requested address independently of the optional memory info list."""
    lists = [(i, s) for i, s in enumerate(layout.streams) if s.tag == 4]
    result = dict(basis=region["basis"], directory_sha256=region["directory_sha256"], list_streams=len(lists))
    if "address" not in region:
        return dict(result, status="No resolved exception location")
    address = _number(region["address"])
    result["address"] = hex(address)
    if len(lists) != 1:
        return dict(result, status="Multiple module lists" if lists else "No module list")
    (index, item), = lists
    result.update(directory_index=index, directory_offset=str(layout.directory_start + index * minidump_file.ENTRY.size),
                  stream_offset=str(item.pos), stream_bytes=str(item.width))
    if item.width < 4:
        return dict(result, status="Short module list header")
    check()
    count, = struct.unpack("<I", _read(stream, item.pos, 4))
    result.update(declared_modules=count, entry_bytes=RECORD_BYTES)
    if count > MAX_MODULES:
        return dict(result, status="Module limit exceeded")
    if 4 + count * RECORD_BYTES != item.width:
        return dict(result, status="Module list size mismatch")

    # Check the entire list before attributing an address to a single range.
    spans = []
    selected = None
    for i in range(count):
        check()
        pos = item.pos + 4 + i * RECORD_BYTES
        base, size, checksum, stamp = PREFIX.unpack(_read(stream, pos, PREFIX.size))
        if not size or base + size > 1 << 64:
            return dict(result, status="Invalid module extent", stopped_offset=str(pos))
        spans.append((base, base + size))
        if base <= address < base + size:
            selected = i, pos, base, size, checksum, stamp
    check()
    spans.sort()
    if any(a[1] > b[0] for a, b in zip(spans, spans[1:])):
        return dict(result, status="Overlapping module ranges")
    if not selected:
        return dict(result, status="No recorded module")

    i, pos, base, size, checksum, stamp = selected
    stored = 0
    for span in layout.ranges:
        check()
        lo, hi = max(span.base, base), min(span.base + span.length, base + size)
        stored += max(0, hi - lo)
    result.update(status="Recorded", module_index=i, entry_offset=str(pos), size_offset=str(pos+8),
                  checksum_offset=str(pos+12), timestamp_offset=str(pos+16),
                  start=hex(base), end_inclusive=hex(base+size-1), image_bytes=str(size),
                  image_relative_offset=hex(address-base), checksum_raw=hex(checksum), timestamp_raw=str(stamp),
                  captured_bytes=str(stored), omitted_bytes=str(size-stored))
    if region.get("state") in ("MEM_FREE", "MEM_RESERVE"):
        result["review"] = "Module range intersects a free or reserved region"
    elif region.get("state") == "MEM_COMMIT":
        if region.get("region_type") != "MEM_IMAGE":
            result["review"] = "The committed region does not report MEM_IMAGE"
        elif region.get("allocation_base") != result["start"]:
            result["review"] = "The region allocation base differs from the module base"
    return result
