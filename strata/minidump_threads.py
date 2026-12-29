"""Bounded Windows thread-list metadata on a verified minidump. No nested reads."""
from bisect import bisect_left, bisect_right
from collections import Counter
import struct

from . import minidump_file
from .memory_layout import _read

MAX_THREADS = 4096
# MINIDUMP_THREAD_EX appends BackingStore to the 48-byte MINIDUMP_THREAD.
LISTS = {3: ("ThreadListStream", 48), 8: ("ThreadExListStream", 64)}


class _StackMap:
    """Index disjoint spans once so repeated stack claims cannot force a quadratic scan."""

    def __init__(self, layout):
        metadata = [(0, 32), (layout.directory_start, minidump_file.ENTRY.size * layout.stream_count)]
        metadata.extend((s.pos, s.width) for s in layout.streams if s.width)
        self.metadata = sorted((start, start + size) for start, size in metadata)
        self.size = layout.size
        self.regions = sorted(layout.ranges, key=lambda r: r.base)
        self.starts = [r.base for r in self.regions]
        # Last segment in each run contiguous in BOTH virtual and file order.
        self.last = list(range(len(self.regions)))
        self.virtual_last = self.last.copy()
        for i in range(len(self.regions) - 2, -1, -1):
            a, b = self.regions[i:i+2]
            if a.base + a.length == b.base:
                self.virtual_last[i] = self.virtual_last[i+1]
                if a.file + a.length == b.file:
                    self.last[i] = self.last[i+1]

    def compare(self, row, base, length, rva):
        if not length:
            return "Empty"
        end = base + length
        if end > 1 << 64:
            return "Address overflow"
        if rva + length > self.size:
            return "Outside file"
        before = bisect_left(self.metadata, (rva + length,))
        if before and self.metadata[before-1][1] > rva:
            return "Overlaps metadata"
        i = bisect_right(self.starts, base) - 1
        if i < 0 or base >= self.regions[i].base + self.regions[i].length:
            return "Partial" if i+1 < len(self.starts) and self.starts[i+1] < end else "Outside map"
        first = self.regions[i]
        offset = first.file + base - first.base
        row.update(start_segment=first.index, start_descriptor_offset=str(first.header),
                   mapped_start_offset=str(offset))
        last = bisect_left(self.starts, end) - 1
        if last > self.virtual_last[i] or end > self.regions[last].base + self.regions[last].length:
            return "Partial"
        if last > self.last[i]:
            return "Split file"
        row.update(end_segment=self.regions[last].index, end_descriptor_offset=str(self.regions[last].header))
        return "Aligned" if rva == offset else "Different RVA"


def review(stream, layout, check):
    """Compare a single complete list to the validated memory and exception directories."""
    matches = [(i, s) for i, s in enumerate(layout.streams) if s.tag in LISTS]
    result = dict(directory_sha256=minidump_file.summary(layout.streams)[minidump_file.MARKER],
                  list_streams=len(matches), exception_status=layout.exception["status"])
    if len(matches) != 1:
        return dict(result, status="Multiple thread lists" if matches else "No thread list")
    (index, item), = matches
    name, width = LISTS[item.tag]
    result.update(stream_name=name, directory_index=index,
                  directory_offset=str(layout.directory_start + index * minidump_file.ENTRY.size),
                  stream_offset=str(item.pos), stream_bytes=str(item.width), record_bytes=width)
    if item.width < 4:
        return dict(result, status="Short list header")
    check()
    count, = struct.unpack("<I", _read(stream, item.pos, 4))
    result["declared_count"] = count
    if count > MAX_THREADS:
        return dict(result, status="Thread limit exceeded")
    if item.width != 4 + count * width:
        return dict(result, status="List size differs")
    if not count:
        return dict(result, status="Empty thread list")
    reference = layout.exception.get("thread_id") or None
    if reference is not None:
        result.update(exception_tid=reference, exception_tid_offset=layout.exception["stream_offset"])
    stack_map = _StackMap(layout)
    counts = Counter()
    records = []
    for slot in range(count):
        check()
        pos = item.pos + 4 + width * slot
        tid, = struct.unpack("<I", _read(stream, pos, 4))
        base, length, rva = struct.unpack("<QII", _read(stream, pos + 24, 16))
        row = dict(record_index=slot, tid_offset=str(pos), tid=tid,
                   exception_tid_match=tid == reference if reference is not None else None,
                   stack_descriptor_offset=str(pos + 24), stack_address=hex(base), stack_bytes=str(length),
                   stack_rva=str(rva))
        row["stack_check"] = stack_map.compare(row, base, length, rva)
        if tid:
            counts[tid] += 1
        records.append(row)
    for row in records:
        flags = []
        if not row["tid"]:
            flags.append("Zero TID")
        elif counts[row["tid"]] > 1:
            flags.append("Repeated TID")
        status = row["stack_check"]
        if status == "Different RVA":
            flags.append(f"Stack RVA {row['stack_rva']} · Mapped offset {row['mapped_start_offset']}")
        elif status != "Aligned":
            flags.append({
                "Empty": "No stack bytes declared",
                "Address overflow": "End exceeds 64 bits",
                "Outside file": "Stack extends past the file",
                "Overlaps metadata": "Stack intersects the header, directory or stream",
                "Partial": "Some addresses lack coverage",
                "Outside map": "No addresses in the memory list",
                "Split file": "Mapped bytes are discontinuous in the file",
            }[status])
        row["review"] = " · ".join(flags) or None
    flagged = sum(bool(r["review"]) for r in records)
    hits = counts[reference] if reference is not None else None
    return dict(result, status="Review required" if flagged or hits == 0 else "Recorded",
                exception_matches=hits, distinct_tids=len(counts), flagged_records=flagged, records=records)
