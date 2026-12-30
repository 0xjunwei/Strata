"""One virtual address against Linux CORE/NT_FILE on a verified capture handle."""
from hashlib import sha256
import struct

from . import elf_signal
from .memory_layout import _read

NT_FILE = 0x46494C45
MAX_DESCRIPTOR = 4 << 20
MAX_MAPPINGS = 65536


def review(stream, layout, check, address, basis):
    """Validate the complete table and parallel path list before citing any row."""
    result, matches = elf_signal.scan(stream, layout, check, NT_FILE)
    result.update(address=hex(address), basis=basis)
    if "status" in result:
        return result
    if address >= 1 << result["address_bits"]:
        return dict(result, status="Address exceeds core width")
    # PT_LOAD describes the capture independently, even when NT_FILE is absent.
    load = elf_signal.describe_address(layout, address)
    if "file_offset" in load:
        load["capture_offset"] = load.pop("file_offset")
    result.update(load)
    if len(matches) != 1:
        return dict(result, status="Multiple matching notes" if matches else "No matching note")
    result.update(matches[0])
    pos, size = int(result["descriptor_offset"]), result["descriptor_bytes"]
    word = "I" if result["address_bits"] == 32 else "Q"
    header, triple = struct.Struct("<" + word * 2), struct.Struct("<" + word * 3)
    if size > MAX_DESCRIPTOR:
        return dict(result, status="Descriptor limit exceeded")
    if size < header.size:
        return dict(result, status="Incomplete mapping header")
    check()
    count, unit = header.unpack(_read(stream, pos, header.size))
    # Even rejected 64-bit fields must survive the browser's JSON decoder.
    result.update(declared_mappings=str(count), page_bytes=str(unit))
    if count > MAX_MAPPINGS:
        return dict(result, status="Mapping limit exceeded")
    if not unit or unit > 65536 or unit & (unit - 1):
        return dict(result, status="Unsupported page unit")
    names = header.size + count * triple.size
    if names > size:
        return dict(result, status="Incomplete mapping table")

    # Linux fs/binfmt_elf.c fill_files_note stores offset in units, followed
    # by count NUL-terminated byte strings. Never decode or open those names.
    data = _read(stream, pos + header.size, size - header.size)
    cursor = names - header.size
    selected = None
    intervals = []
    for index in range(count):
        check()
        entry = triple.size * index
        start, end, pages = triple.unpack_from(data, entry)
        stop = data.find(b"\0", cursor)
        if stop <= cursor:
            return dict(result, status="Invalid pathname table", stopped_offset=str(pos + header.size + cursor))
        offset = pages * unit
        if start >= end or offset + end - start > 1 << 64:
            return dict(result, status="Invalid mapping extent", stopped_offset=str(pos + header.size + entry))
        intervals.append((start, end))
        if start <= address < end:
            selected = dict(mapping_index=index, entry_offset=str(pos + header.size + entry),
                            start=hex(start), end_exclusive=hex(end), page_offset=str(pages),
                            mapped_file_offset=str(offset + address - start),
                            name_offset=str(pos + header.size + cursor), name_bytes=stop - cursor,
                            name_sha256=sha256(memoryview(data)[cursor:stop]).hexdigest())
        cursor = stop + 1
    if cursor != len(data):
        return dict(result, status="Extra pathname bytes", stopped_offset=str(pos + header.size + cursor))
    # The order of the original rows determines which name belongs to each.
    # Sort a separate index to reject overlaps without changing those pairs.
    check()
    intervals.sort()
    if any(left[1] > right[0] for left, right in zip(intervals, intervals[1:])):
        return dict(result, status="Overlapping file mappings")
    if selected is None:
        return dict(result, status="No recorded mapping")
    return dict(result, status="Recorded", **selected)
