"""Read-only checks of GPT metadata on the logical disk selected by the partition reader.

UEFI 2.11 §5.3. Check the fixed header locations, never follow a claimed
alternate LBA or use a backup to silently change the selected volume.
"""
from hashlib import sha256
import re
import struct
import zlib

HEADER = struct.Struct("<8sIIIIQQQQ16sQIII")
ENTRY = struct.Struct("<16s16sQQ")
MAX_ARRAY = 16 << 20
CHUNK = 64 << 10
LIMITS = ("Offsets are logical disk bytes. CRC-32 checks cover the declared header and entry array only. "
          "Slot numbers identify table entries. Volume selectors can differ. A match cannot establish valid partitions "
          "or acquisition integrity. No backup was substituted.")


def _crc(value):
    return f"{value:08x}"


def _region(copy, region, offset, length=None, stored=None):
    return dict(copy=copy, region=region, offset=str(offset) if offset is not None else None,
                bytes=str(length) if length is not None else None,
                stored=_crc(stored) if stored is not None else None, computed=None, sha256=None,
                status="Unavailable")


def _layout(entries, begin, count, stride, first, last, check):
    """Count affected slots once per issue, with one example from this copy only."""
    seen, ranges, affected, examples = {}, [], {}, {}

    def flag(reason, *slots):
        affected.setdefault(reason, set()).update(slots)
        examples.setdefault(reason, slots)

    def cite(slot):
        start, end, _ = entries[slot]
        return dict(slot=slot, offset=str(begin+(slot-1)*stride), first=str(start), last=str(end))

    for index, (slot, (start, end, uid)) in enumerate(entries.items()):
        if index % 1024 == 0:
            check()
        if uid == bytes(16):
            flag("Missing partition GUID", slot)
        elif uid in seen:
            flag("Repeated partition GUID", seen[uid], slot)
        else:
            seen[uid] = slot
        if not (first <= start <= last and first <= end <= last):
            flag("Outside usable range", slot)
        if end < start:
            flag("Reversed range", slot)
        else:
            ranges.append((start, end, slot))

    # GPT end LBAs are inclusive. Keep the furthest-reaching prior interval
    # so contained entries cannot hide an overlap with a later one.
    furthest, owner = -1, None
    for index, (start, end, slot) in enumerate(sorted(ranges)):
        if index % 1024 == 0:
            check()
        if start <= furthest:
            flag("Overlapping ranges", owner, slot)
        if end > furthest:
            furthest, owner = end, slot
    issues = []
    for reason, slots in affected.items():
        sample = examples[reason]
        issue = dict(reason=reason, affected=len(slots), example=[cite(s) for s in sample])
        if reason == "Overlapping ranges":
            issue.update(shared_first=str(max(entries[s][0] for s in sample)),
                         shared_last=str(min(entries[s][1] for s in sample)))
        issues.append(issue)
    return dict(slots=count, entry_bytes=stride, used=len(entries), first_usable=str(first),
                last_usable=str(last), issues=issues)


def _check_copy(stream, size, sector, copy, check, defer):
    last = size // sector - 1
    primary = copy == "Primary"
    here, other = (1, last) if primary else (last, 1)
    offset = here * sector
    header = _region(copy, "Header", offset)
    array = _region(copy, "Entry array", None)
    if defer:
        if size % sector:
            header["offset"] = None
        header["status"] = array["status"] = "Deferred until import"
        return header, array, None, None
    if last <= 1 or (not primary and size % sector):
        header.update(offset=None, status="Unaligned disk")
        return header, array, None, None
    check()
    try:
        stream.seek(offset)
        data = stream.read(sector)
    except (OSError, EOFError):
        header["status"] = "Read error"
        return header, array, None, None
    if len(data) != sector or data[:8] != b"EFI PART":
        header["status"] = "Short read" if len(data) != sector else "Signature missing"
        return header, array, None, None
    (_, revision, length, stored, reserved, current, alternate, first_usable, last_usable,
     disk_id, start, count, stride, array_crc) = HEADER.unpack_from(data)
    header = _region(copy, "Header", offset, length, stored)
    header_size_ok = HEADER.size <= length <= sector
    if header_size_ok:
        calculated = zlib.crc32(data[:16] + bytes(4) + data[20:length])
        header.update(computed=_crc(calculated), status="Matched" if stored == calculated else "Mismatch")
    else:
        header["status"] = "Invalid header size"

    # Compare the shared fields only. Header CRCs and local array LBAs normally differ.
    shared = (revision, length, first_usable, last_usable, disk_id, count, stride)
    length = count * stride
    begin = start * sector
    array = _region(copy, "Entry array", begin, length, array_crc)
    location_ok = (start >= 2 and begin+length <= first_usable*sector if primary
                   else start > last_usable and begin+length <= offset)
    geometry_ok = (revision == 0x10000 and not reserved and current == here and alternate == other
                   and 1 < first_usable <= last_usable < last and disk_id != bytes(16)
                   and location_ok and (first_usable-2)*sector >= 16384
                   and (last-last_usable-1)*sector >= 16384)
    if not count or stride < 128 or stride & (stride-1):
        array["status"] = "Invalid entry dimensions"
    elif count > 65536 or length > MAX_ARRAY:
        array["status"] = "Check limit exceeded"
    elif start < 2 or begin+length > last*sector:
        array["status"] = "Outside array bounds"
    elif not header_size_ok:
        array["status"] = "Invalid header size"
    elif not location_ok or not (1 < first_usable <= last_usable < last):
        array["status"] = "Invalid array location"
    else:
        digest = sha256()
        entries = {}
        remaining, crc = length, 0
        while remaining:
            check()
            # Keep the 48-byte prefix together even when a slot spans chunks.
            n = min(remaining, max(128, CHUNK//128*128))
            try:
                if remaining == length:
                    stream.seek(begin)
                block = stream.read(n)
            except (OSError, EOFError):
                array["status"] = "Read error"
                break
            if len(block) != n:
                array["status"] = "Short read"
                break
            consumed = length-remaining
            for pos in range(-consumed % stride, n, stride):
                kind, uid, start_lba, end_lba = ENTRY.unpack_from(block, pos)
                if kind != bytes(16):
                    entries[(consumed+pos)//stride + 1] = start_lba, end_lba, uid
            digest.update(block)
            crc = zlib.crc32(block, crc)
            remaining -= n
        else:
            array["layout"] = _layout(entries, begin, count, stride, first_usable, last_usable, check)
            array.update(computed=_crc(crc), sha256=digest.hexdigest(),
                         status="Matched" if crc == array_crc else "Mismatch")
    return header, array, shared, geometry_ok


def inspect(stream, size, sector, check, *, defer_backup=False):
    results = [_check_copy(stream, size, sector, copy, check, copy == "Backup" and defer_backup)
               for copy in ("Primary", "Backup")]
    rows = [row for header, array, _, _ in results for row in (header, array)]

    def compare(a, b):
        if a is None or b is None:
            return "Not compared"
        return "Matched" if a == b else "Different"

    fields = compare(results[0][2], results[1][2])
    arrays = compare(rows[1]["sha256"], rows[3]["sha256"])
    geometry = [copy[3] for copy in results]

    def passed(row):
        return row["status"] == "Matched" and not row.get("layout", {}).get("issues")

    complete = all(map(passed, rows)) and all(geometry)
    status = "Review required"
    if complete and fields == arrays == "Matched":
        status = "Checks passed"
    elif defer_backup and geometry[0] and all(map(passed, rows[:2])):
        status = "Backup deferred"
    return dict(sector_bytes=sector, disk_bytes=str(size), status=status, shared_fields=fields,
                entry_arrays=arrays, geometry=geometry, checks=rows, limits=LIMITS)


def warning(report):
    if report["status"] != "Review required":
        return None
    problems = []
    for row in report["checks"]:
        if row["status"] not in ("Matched", "Deferred until import", "Unavailable"):
            reason = "CRC-32 mismatch" if row["status"] == "Mismatch" else row["status"].lower()
            problems.append(f'{row["copy"]} {row["region"].lower()} · {reason}')
        if issues := row.get("layout", {}).get("issues"):
            problems.append(row["copy"]+" slots · "+", ".join(item["reason"] for item in issues))
    for name, ok in zip(("Primary", "Backup"), report["geometry"]):
        if ok is False:
            problems.append(name+" header fields or layout inconsistent")
    if report["shared_fields"] == "Different":
        problems.append("Header fields differ")
    if report["entry_arrays"] == "Different":
        problems.append("Entry arrays differ")
    return "GPT · " + ". ".join(problems) + ". Verify the partition layout independently."


def _saved_layout(layout, length, label):
    slots, stride, used = layout["slots"], layout["entry_bytes"], layout["used"]
    issues = layout["issues"]
    if (any(type(n) is not int for n in (slots, stride, used)) or not 1 <= slots <= 65536
            or not 0 <= used <= slots or stride < 128 or stride & (stride-1) or slots*stride != length
            or not isinstance(issues, list) or len(issues) > 5):
        raise ValueError
    if (not all(re.fullmatch("[1-9][0-9]{0,19}", layout[k]) for k in ("first_usable", "last_usable"))
            or not 1 < int(layout["first_usable"]) <= int(layout["last_usable"]) < 2**64):
        raise ValueError
    notes = []
    for issue in issues:
        reason, affected = issue["reason"], issue["affected"]
        if (reason not in ("Overlapping ranges", "Reversed range", "Outside usable range",
                           "Missing partition GUID", "Repeated partition GUID")
                or type(affected) is not int or not 1 <= affected <= used):
            raise ValueError
        notes.append(f"{label} · {reason} · {affected} {'slot' if affected == 1 else 'slots'} affected")
    return notes


def _saved_checks(report, size):
    sector, checks, geometry = report["sector_bytes"], report["checks"], report["geometry"]
    if (type(size) is not int or not 0 < size < 2**63 or report["disk_bytes"] != str(size)
            or type(sector) is not int or sector not in (512, 4096)
            or not isinstance(checks, list) or len(checks) != 4
            or not isinstance(geometry, list) or len(geometry) != 2):
        raise ValueError
    notes, digests = [], []
    missing_layout = False
    for i, row in enumerate(checks):
        copy = "Backup" if i >= 2 else "Primary"
        region = "Entry array" if i % 2 else "Header"
        if row["copy"] != copy or row["region"] != region:
            raise ValueError
        label = f"{copy} {region.lower()}"
        status = row["status"]
        if status not in ("Matched", "Mismatch"):
            if status not in ("Unavailable", "Deferred until import", "Unaligned disk", "Read error",
                              "Short read", "Signature missing", "Invalid header size", "Invalid entry dimensions",
                              "Check limit exceeded", "Outside array bounds", "Invalid array location"):
                raise ValueError
            notes.append(f"{label} · {status}")
            continue
        if not all(re.fullmatch("[0-9a-f]{8}", row[k]) for k in ("stored", "computed")):
            raise ValueError
        if (row["stored"] == row["computed"]) != (status == "Matched"):
            raise ValueError
        if not all(re.fullmatch("[1-9][0-9]{0,18}", row[k]) for k in ("offset", "bytes")):
            raise ValueError
        offset, length = int(row["offset"]), int(row["bytes"])
        if offset % sector or offset + length > size:
            raise ValueError
        label += f" at byte {offset}"
        if status == "Mismatch":
            notes.append(f"{label} · CRC-32 mismatch")
        if i % 2:
            if (not re.fullmatch("[0-9a-f]{64}", row["sha256"]) or length > MAX_ARRAY
                    or offset < 2*sector or offset + length > size - sector):
                raise ValueError
            digests.append(row["sha256"])
            if "layout" in row:
                notes.extend(_saved_layout(row["layout"], length, label))
            else:
                missing_layout = True
        elif offset != (sector if i == 0 else size - sector) or not HEADER.size <= length <= sector:
            raise ValueError
    for name, ok in zip(("Primary", "Backup"), geometry):
        if ok is False:
            notes.append(name+" header fields or layout inconsistent")
        elif ok is not True and ok is not None:
            raise ValueError
    arrays = "Not compared" if len(digests) != 2 else "Matched" if digests[0] == digests[1] else "Different"
    if report["entry_arrays"] != arrays or report["shared_fields"] not in ("Matched", "Different", "Not compared"):
        raise ValueError
    if report["shared_fields"] == "Different":
        notes.append("Shared header fields differ")
    if arrays == "Different":
        notes.append("Entry arrays differ")
    if report["status"] == "Review required":
        return "Review required", notes
    if report["status"] == "Backup deferred" and checks[2]["status"] == checks[3]["status"] == "Deferred until import":
        return "Backup deferred", notes
    if (report["status"] != "Checks passed" or notes or geometry != [True, True]
            or arrays != "Matched" or report["shared_fields"] != "Matched" or size % sector):
        raise ValueError
    if missing_layout:
        return "Partition checks unavailable", ["One or both saved entry arrays lack partition layout checks."]
    primary, backup = checks[1]["layout"], checks[3]["layout"]
    if any(primary[k] != backup[k] for k in ("first_usable", "last_usable", "slots", "used", "entry_bytes")):
        raise ValueError
    first, last = int(primary["first_usable"]), int(primary["last_usable"])
    if (int(checks[1]["offset"]) + int(checks[1]["bytes"]) > first * sector
            or int(checks[3]["offset"]) <= last * sector):
        raise ValueError
    return "Checks passed", []


def saved_summary(image):
    """Project bounded, known checks only. Do not copy free text from a saved inventory."""
    if "gpt" not in image:
        return "Not recorded", []
    try:
        return _saved_checks(image["gpt"], image["disk_size"])
    except (KeyError, TypeError, ValueError):
        return "Invalid GPT metadata", ["Saved GPT checks are incomplete or inconsistent."]


def lines(report):
    if not isinstance(report["checks"], list) or len(report["checks"]) != 4:
        raise ValueError("Unexpected GPT check count")
    yield (f'GPT · {report["status"]} · {report["sector_bytes"]} bytes per sector · '
           f'Shared header fields {report["shared_fields"]} · Entry arrays {report["entry_arrays"]}')
    for row in report["checks"]:
        where = f' · byte {row["offset"]}' if row["offset"] is not None else ""
        length = f' · {row["bytes"]} bytes' if row["bytes"] is not None else ""
        crc = f' · CRC-32 stored {row["stored"]} · computed {row["computed"] or "unavailable"}' if row["stored"] else ""
        yield f'{row["copy"]} {row["region"].lower()} · {row["status"]}{where}{length}{crc}'
        if row["sha256"]:
            yield f'{row["copy"]} entry array SHA-256 · {row["sha256"]}'
        if row["region"] != "Entry array":
            continue
        layout = row.get("layout")
        if layout is None:
            yield f'{row["copy"]} partition checks unavailable'
            continue
        yield (f'{row["copy"]} · {layout["used"]} of {layout["slots"]} slots used · '
               f'{layout["entry_bytes"]} bytes per slot · usable LBAs {layout["first_usable"]}–{layout["last_usable"]}')
        if len(layout["issues"]) > 5:
            raise ValueError("Unexpected GPT issue count")
        for issue in layout["issues"]:
            if not 1 <= len(issue["example"]) <= 2:
                raise ValueError("Unexpected GPT example count")
            example = " / ".join(f'Slot {item["slot"]} at byte {item["offset"]} · LBAs {item["first"]}–{item["last"]}'
                                 for item in issue["example"])
            if issue["reason"] == "Overlapping ranges":
                example += f' · shared LBAs {issue["shared_first"]}–{issue["shared_last"]}'
            yield (f'{row["copy"]} · {issue["reason"]} · affected slots {issue["affected"]} · '
                   f'example · {example}')
    yield LIMITS
