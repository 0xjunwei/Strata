"""Read indexed ENTRY metadata from the systemd on-disk Journal File Format."""
import struct

from . import core_report, journal_export as journal

KIND = "Linux native journal"
BASIS = "ENTRY realtime · journal reception · Unix microseconds UTC"
MAX_BYTES = 128 << 20
MAX_OBJECTS = 2_000_000
MAX_LINKS = 4_000_000
MIN_HEADER = 208
DATA, ENTRY, ARRAY = 1, 3, 6
FIELDS = ("Layout", "File ID", "Sequence ID", "Sequence number", "Index slot offset", "Journal state",
          "Entry bytes", "Data references", "Compressed fields", "Unit data offset", "Transport data offset",
          "Source data offset", "Source timestamp status", "Source timestamp fields")


class Invalid(ValueError):
    """Framing failures describe only structural fields and numeric coordinates."""


def _u64(raw, at):
    return struct.unpack_from("<Q", raw, at)[0]


def _directory(raw, check):
    """Mark object starts before following links. A header inside a payload is never a target."""
    size = len(raw)
    if size < MIN_HEADER or raw[:8] != b"LPKSHHRH":
        raise Invalid("Invalid native journal header")
    flags = struct.unpack_from("<I", raw, 12)[0]
    if flags & ~31 or raw[16] > 2:
        raise Invalid("Unsupported journal features or state")
    header, arena = struct.unpack_from("<QQ", raw, 88)
    tail, objects, count = struct.unpack_from("<QQQ", raw, 136)
    end = header + arena
    if header < MIN_HEADER or header % 8 or end > size or not header <= tail < end:
        raise Invalid("Invalid journal arena or tail offset")
    if objects > MAX_OBJECTS or count > objects or count > journal.MAX_ENTRIES:
        raise Invalid("Invalid object count or journal import limit exceeded")
    starts = bytearray((end + 7) // 8)
    pos = header
    entries = 0
    for i in range(objects):
        if i % 1024 == 0:
            check()
        if pos > tail or pos + 16 > end:
            raise Invalid("Object count exceeds the journal arena")
        kind, compression, length = struct.unpack_from("<BB6xQ", raw, pos)
        if not 1 <= kind <= 7 or length < 16 or pos + length > end:
            raise Invalid(f"Invalid object boundary at byte {pos}")
        if compression and (kind != DATA or compression not in (1, 2, 4)
                            or not flags & (8 if compression == 4 else compression)):
            raise Invalid(f"Invalid object compression at byte {pos}")
        starts[pos // 8] = kind
        entries += kind == ENTRY
        if i == objects - 1 and pos != tail:
            raise Invalid("Journal object tail does not match the directory")
        pos += (length + 7) & ~7
    if not objects or entries < count:
        raise Invalid("Inconsistent journal object or entry count")
    return starts, bool(flags & 16), entries, count


def _points(starts, at, kind):
    return at % 8 == 0 and at // 8 < len(starts) and starts[at // 8] == kind


def _index(raw, starts, compact, count, check):
    """Only the header's global array chain establishes membership and order."""
    width, code = (4, "<I") if compact else (8, "<Q")
    array = _u64(raw, 176)
    last = previous = 0
    slots = []
    while array:
        check()
        if array <= last or not _points(starts, array, ARRAY):
            raise Invalid("Invalid or repeated journal index array")
        length = _u64(raw, array + 8)
        if length <= 24 or (length - 24) % width or len(slots) == count:
            raise Invalid(f"Invalid entry array at byte {array}")
        for at in range(array + 24, array + length, width):
            if len(slots) % 1024 == 0:
                check()
            if len(slots) == count:
                # Capacity can greatly exceed the number of populated slots.
                end = array + length
                for start in range(at, end, 65536):
                    check()
                    stop = min(start + 65536, end)
                    if raw.count(b"\0", start, stop) != stop - start:
                        raise Invalid("Extra data beyond declared entry count")
                break
            entry = struct.unpack_from(code, raw, at)[0]
            if entry <= previous or not _points(starts, entry, ENTRY):
                raise Invalid(f"Invalid or unordered journal entry link at byte {at}")
            slots.append((at, entry))
            previous = entry
        last, array = array, _u64(raw, array + 16)
    if len(slots) != count:
        raise Invalid("Incomplete journal entry index")
    return slots


def locator(number, offset, slot):
    return f"Entry {number} · byte offset {offset} · index slot {slot}"


def _metadata(raw, starts, compact, pos, length, meta, check):
    """Read selected small plain fields only. Never interpret message or argument values."""
    width, code, prefix = (4, "<I", 72) if compact else (16, "<Q", 64)
    if length <= 64 or (length - 64) % width or (length - 64) // width > journal.MAX_FIELDS:
        raise Invalid("Invalid or oversized entry item list")
    labels = {b"_SYSTEMD_UNIT": "Unit data offset", b"_TRANSPORT": "Transport data offset",
              b"_SOURCE_REALTIME_TIMESTAMP": "Source data offset"}
    counts, values, report = {}, {}, core_report.Fields()
    compressed = 0
    for item in range(pos + 64, pos + length, width):
        check()
        at = struct.unpack_from(code, raw, item)[0]
        if at >= pos or not _points(starts, at, DATA):
            raise Invalid(f"Invalid data link at byte {item}")
        size = _u64(raw, at + 8)
        if size <= prefix:
            raise Invalid(f"Short data object at byte {at}")
        if raw[at+1]:
            compressed += 1
            continue
        start, end = at + prefix, at + size
        delimiter = raw.find(b"=", start, min(end, start + 32))
        if delimiter < 0:
            continue
        key = raw[start:delimiter]
        if key in core_report.KEYS:
            report.note(key, raw[delimiter+1:end] if end - delimiter <= 33 else None, at)
            continue
        if key not in labels:
            continue
        counts[key] = counts.get(key, 0) + 1
        if counts[key] == 1:
            meta[labels[key]] = at
        else:
            meta.pop(labels[key], None)
        if counts[key] <= 2:
            value = raw[delimiter+1:end] if end - delimiter <= 256 else None
            values.setdefault(key, []).append(value)
    meta.update({"Data references": (length-64)//width, "Compressed fields": compressed})
    return values, counts, report


def read(stream, emit, warn, *, check):
    """Keep reception, source and monotonic clocks separate. No carving or seal verification."""
    size = stream.seek(0, 2)
    if size > MAX_BYTES:
        warn("Native journal exceeds 128 MiB. No entries indexed.")
        return
    stream.seek(0)
    check()
    raw = stream.read(size)
    if len(raw) != size:
        warn("Incomplete native journal read. No entries indexed.")
        return
    try:
        starts, compact, entries, count = _directory(raw, check)
        slots = _index(raw, starts, compact, count, check)
    except Invalid as exc:
        warn(f"{exc}. No entries indexed.")
        return
    if entries != count:
        warn(f"Excluded {entries-count} ENTRY objects outside the global index.")
    if raw[16] == 1:
        warn("Journal state is ONLINE. The file may be incomplete.")
    if not count:
        warn("No entries in the journal index.")
    common = {"Time basis": BASIS, "Precision": "Microseconds", "Layout": "Compact" if compact else "Regular",
              "File ID": raw[24:40].hex(), "Sequence ID": raw[72:88].hex(),
              "Journal state": ("Offline", "Online", "Archived")[raw[16]], "Context": journal.CONTEXT}
    links = 0
    for number, (slot, pos) in enumerate(slots, 1):
        check()
        loc = locator(number, pos, slot)
        length = _u64(raw, pos + 8)
        links += max(0, length - 64) // (4 if compact else 16)
        if links > MAX_LINKS:
            warn(f"{loc} · data reference limit reached. Remaining entries omitted.")
            return
        meta = dict(common)
        try:
            values, counts, report = _metadata(raw, starts, compact, pos, length, meta, check)
        except Invalid as exc:
            warn(f"{loc} · {exc}. Entry omitted.")
            continue
        sequence, wall, mono, boot = struct.unpack_from("<QQQ16s", raw, pos + 16)
        meta.update({"Record number": number, "Byte offset": pos, "Index slot offset": slot,
                     "Entry bytes": length, "Sequence number": str(sequence), "Reception fields": 1,
                     "Recorded timestamp": str(wall)})
        if any(boot):
            meta["Boot ID"] = boot.hex()
        if mono != (1 << 64)-1:
            meta["Monotonic microseconds"] = str(mono)
        when, status = journal.unix_utc(str(wall)) if wall else (None, "Invalid")
        meta["Time status"] = status
        if not when:
            warn(f"{loc} · {status} reception time. Entry undated.")
        action = journal.ACTION
        if meta["Compressed fields"]:
            # A compressed field can conceal a duplicate of a selected key.
            meta["Source timestamp status"] = "Compressed fields"
            for key in ("Unit data offset", "Transport data offset", "Source data offset"):
                meta.pop(key, None)
            warn(f"{loc} · compressed field present. Only ENTRY metadata indexed.")
        else:
            journal.add_fields(meta, values, counts, loc, warn)
            if report.selected(loc, warn):
                report.apply(meta, when, loc, warn, native=True)
                action = core_report.ACTION
        emit(meta.get("System unit", f"Journal entry {number}"), action, loc, meta, time=when)
