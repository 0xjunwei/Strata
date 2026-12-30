"""One Windows MemoryInfoListStream lookup after capture and map verification."""
import struct

from . import minidump_file
from .memory_layout import _number, _read

HEADER = struct.Struct("<IIQ")
ENTRY = struct.Struct("<QQI4xQIII4x")
MAX_REGIONS = 65536
STATES = {0x1000: "MEM_COMMIT", 0x2000: "MEM_RESERVE", 0x10000: "MEM_FREE"}
TYPES = {0x20000: "MEM_PRIVATE", 0x40000: "MEM_MAPPED", 0x1000000: "MEM_IMAGE"}


def review(stream, layout, check, target):
    """Keep the memory list authoritative for stored bytes, even for malformed region lists."""
    lists = [(i, s) for i, s in enumerate(layout.streams) if s.tag == 16]
    result = dict(directory_sha256=minidump_file.summary(layout.streams)[minidump_file.MARKER],
                  list_streams=len(lists), basis="ExceptionStream" if target == "exception" else "Analyst")
    if target == "exception":
        exception = layout.exception
        result.update(exception_status=exception["status"])
        if exception["status"] != "Recorded":
            return dict(result, status="No resolved exception location")
        result.update(exception_address_offset=exception["address_offset"],
                      exception_directory_offset=exception["directory_offset"])
        target = exception["address"]
    address = _number(target)
    result.update(address=hex(address), address_stored=False)
    for span in layout.ranges:
        if span.base <= address < span.base + span.length:
            result.update(address_stored=True, segment=span.index, descriptor_offset=str(span.header),
                          capture_offset=str(span.file + address - span.base))
            break
    if len(lists) != 1:
        return dict(result, status="Multiple region lists" if lists else "No region list")
    (index, item), = lists
    result.update(directory_index=index, directory_offset=str(layout.directory_start + index * minidump_file.ENTRY.size),
                  stream_offset=str(item.pos), stream_bytes=str(item.width))
    if item.width < HEADER.size:
        return dict(result, status="Short region list header")
    check()
    header, width, count = HEADER.unpack(_read(stream, item.pos, HEADER.size))
    result.update(header_bytes=header, entry_bytes=width, declared_regions=str(count))
    if header != HEADER.size or width != ENTRY.size:
        return dict(result, status="Unsupported region layout")
    if count > MAX_REGIONS:
        return dict(result, status="Region limit exceeded")
    if header + count * width != item.width:
        return dict(result, status="Region list size mismatch")

    # Validate all entries, including those after a possible match. Do not
    # assume descriptor order follows virtual addresses. Never follow pointers.
    selected = None
    spans = []
    for i in range(count):
        check()
        pos = item.pos + header + i * width
        fields = ENTRY.unpack(_read(stream, pos, width))
        base, size = fields[0], fields[3]
        if not size or base + size > 1 << 64:
            return dict(result, status="Invalid region extent", stopped_offset=str(pos))
        spans.append((base, base + size))
        if base <= address < base + size:
            selected = i, pos, fields
    check()
    spans.sort()
    if any(a[1] > b[0] for a, b in zip(spans, spans[1:])):
        return dict(result, status="Overlapping regions")
    if selected is None:
        return dict(result, status="No recorded region")

    row, pos, (base, allocation, initial, size, state, protection, kind) = selected
    stored = 0
    for span in layout.ranges:
        check()
        lo, hi = max(span.base, base), min(span.base + span.length, base + size)
        stored += max(0, hi - lo)
    result.update(status="Recorded", region_index=row, entry_offset=str(pos), state_offset=str(pos + 32),
                  start=hex(base), end_inclusive=hex(base + size - 1), extent_bytes=str(size),
                  captured_bytes=str(stored), omitted_bytes=str(size - stored),
                  state_code=hex(state), state=STATES.get(state, "Unknown"))
    # MINIDUMP_MEMORY_INFO leaves these fields undefined for free pages,
    # and leaves current protection undefined for reserved pages.
    if state in (0x1000, 0x2000):
        result.update(allocation_base=hex(allocation), allocation_protect=hex(initial),
                      type_code=hex(kind), region_type=TYPES.get(kind, "Unknown"))
    if state == 0x1000:
        result["protect"] = hex(protection)
    if stored and state in (0x2000, 0x10000):
        result["review"] = "Stored bytes intersect a reserved or free region"
    elif state not in STATES:
        result["review"] = "Unrecognized region state"
    return result
