"""Read-only checks of GPT metadata on the logical disk selected by the partition reader.

UEFI 2.11 §5.3. Check the fixed header locations, never follow a claimed
alternate LBA or use a backup to silently change the selected volume.
"""
from hashlib import sha256
import struct
import zlib

HEADER = struct.Struct("<8sIIIIQQQQ16sQIII")
MAX_ARRAY = 16 << 20
CHUNK = 64 << 10
LIMITS = ("Offsets are logical disk bytes. CRC-32 checks cover the declared header and entry array only. "
          "A match cannot establish valid partitions or acquisition integrity. No backup was substituted.")


def _crc(value):
    return f"{value:08x}"


def _region(copy, region, offset, length=None, stored=None):
    return dict(copy=copy, region=region, offset=str(offset) if offset is not None else None,
                bytes=str(length) if length is not None else None,
                stored=_crc(stored) if stored is not None else None, computed=None, sha256=None,
                status="Unavailable")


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
        remaining, crc = length, 0
        while remaining:
            check()
            n = min(remaining, CHUNK)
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
            digest.update(block)
            crc = zlib.crc32(block, crc)
            remaining -= n
        else:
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
    complete = all(r["status"] == "Matched" for r in rows) and all(geometry)
    status = "Review required"
    if complete and fields == arrays == "Matched":
        status = "Checks passed"
    elif defer_backup and geometry[0] and all(r["status"] == "Matched" for r in rows[:2]):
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
    for name, ok in zip(("Primary", "Backup"), report["geometry"]):
        if ok is False:
            problems.append(name+" header fields or layout inconsistent")
    if report["shared_fields"] == "Different":
        problems.append("Header fields differ")
    if report["entry_arrays"] == "Different":
        problems.append("Entry arrays differ")
    return "GPT · " + ". ".join(problems) + ". Verify the partition layout independently."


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
    yield LIMITS
