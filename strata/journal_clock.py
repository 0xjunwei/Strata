"""Compare reception with source or monotonic readings in one journal file."""
import re

from . import core_report, journal_export as journal, native_journal as native
from .review import unique_metadata

LIMITATION = ("Difference = elapsed reception time minus elapsed monotonic time, in native index or export order. "
              "Only adjacent entries in one file with the same recorded boot ID and increasing monotonic "
              "readings are compared. Suspend time, clock adjustments or an incomplete file can affect "
              "interpretation. Verify the host and boot independently. Timeline timestamps are unchanged.")
DIRECTIONS = ("negative", "positive", "equal", "unknown")
_SIDE = ("id", "boot_id", "sequence_id", "sequence", "sequence_status", "locator", "entry_bytes", "status", "realtime_us", "monotonic_us")
FIELDS = ("source_id", "source", "sha256", "boot_id", "pairing", "reason", "direction", "delta_seconds",
          "realtime_elapsed_us", "monotonic_elapsed_us",
          *(side + "_" + key if key else side for side in ("previous", "current") for key in ("", *_SIDE)))


def direction(micros):
    return ("unknown" if micros is None else "negative" if micros < 0 else "positive" if micros > 0 else "equal")


def valid_boot(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-fA-F]{32}", value)) and int(value, 16) != 0


def same_boot(first, second):
    """Compare only valid hexadecimal IDs. Preserve each original spelling in citations."""
    return valid_boot(first) and valid_boot(second) and first.lower() == second.lower()


def _unsigned(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9]{1,20}", value)) and int(value) < 1 << 64


SOURCE_LIMITATION = ("Difference = journal reception minus source timestamp within one entry, in seconds. "
                     "Clock differences, buffering and forwarding can affect the result. It cannot establish "
                     "transit time, a clock change or execution. Only reception time orders the timeline.")
SOURCE_FIELDS = ("id", "source_id", "source", "sha256", "locator", "entry_bytes", "boot_id",
                 "source_us", "source_utc", "source_status", "source_fields",
                 "reception_us", "reception_utc", "reception_status", "reception_fields",
                 "direction", "delta_seconds")


def _origin(fields):
    raw = fields.get("Source Unix microseconds")
    if "Source Unix microseconds" in fields and not _unsigned(raw):
        return None
    # Older imports retained a valid single counter but omitted the field count and
    # status. An absent counter there cannot distinguish a missing field from a bad one.
    count = fields.get("Source timestamp fields")
    legacy = "Source timestamp fields" not in fields and "Source timestamp status" not in fields
    if "Source timestamp samples" in fields and (type(count) is not int or count < 2):
        return None
    if not legacy and (type(count) is not int or not 0 <= count <= journal.MAX_FIELDS):
        return None
    if raw is not None:
        if not legacy and count != 1:
            return None
        stamp, status = journal.unix_utc(raw)
    else:
        stamp = None
        status = ("Not indexed" if legacy else "Missing" if count == 0 else
                  "Repeated" if count > 1 else "Invalid")
    if not legacy and status != fields.get("Source timestamp status"):
        return None
    return dict(source_us=raw, source_utc=stamp, source_status=status, source_fields=count)


def _entry(key, sid, stamp, raw, source, sha, locator, size, action_matches, kind, *, source_clock=False):
    # Investigation has already decoded this row with duplicate-field rejection.
    fields = raw if isinstance(raw, dict) else unique_metadata(raw)
    binary = kind == native.KIND
    basis = native.BASIS if binary else journal.BASIS
    if (not fields or fields.get("Time basis") != basis or fields.get("Precision") != "Microseconds"
            or not action_matches or not isinstance(source, str) or not source
            or not isinstance(sha, str) or not re.fullmatch("[0-9a-fA-F]{64}", sha)
            or any(type(n) is not int or not 0 < n < 2**53 for n in (key, sid))):
        return None
    number, offset, length, count = (fields.get(k) for k in
        ("Record number", "Byte offset", "Entry bytes", "Reception fields"))
    if (any(type(n) is not int for n in (number, offset, length, size, count))
            or not 1 <= number <= journal.MAX_ENTRIES or not 0 <= count <= journal.MAX_FIELDS
            or not 0 < length <= journal.MAX_ENTRY or offset < 0 or offset + length > min(size, journal.MAX_BYTES)):
        return None
    sequence = identity = None
    if binary:
        identity = (fields.get("File ID"), fields.get("Sequence ID"), fields.get("Layout"))
        slot = fields.get("Index slot offset")
        sequence = fields.get("Sequence number")
        width = {"Compact": 4, "Regular": 16}.get(str(fields.get("Layout")))
        links, compressed = fields.get("Data references"), fields.get("Compressed fields")
        if (not width or count != 1 or size > native.MAX_BYTES or not _unsigned(sequence)
                or not all(isinstance(v, str) and re.fullmatch("[0-9a-f]{32}", v) for v in identity[:2])
                or type(slot) is not int or not native.MIN_HEADER+24 <= slot <= size-min(width, 8)
                or slot % min(width, 8) or offset < native.MIN_HEADER or offset % 8
                or not (slot + min(width, 8) <= offset or slot >= offset + length)
                or type(links) is not int or not 1 <= links <= journal.MAX_FIELDS
                or type(compressed) is not int or not 0 <= compressed <= links or length != 64 + width*links
                or locator != native.locator(number, offset, slot) or not _unsigned(fields.get("Recorded timestamp"))):
            return None
        sequence_id = identity[1]
        sequence_status = "Recorded" if valid_boot(sequence_id) and int(sequence) else "Invalid"
    elif locator != f"Entry {number} · byte offset {offset}":
        return None
    else:
        sequence_status = journal.sequence_status(fields)
        if sequence_status == "Inconsistent" or fields.get("Sequence status", "Unavailable") != sequence_status:
            return None
        sequence_id, sequence = fields.get("Sequence ID"), fields.get("Sequence number")
    boot = fields.get("Boot ID")
    mono = fields.get("Monotonic microseconds")
    wall = fields.get("Recorded timestamp")
    if (boot is not None and not valid_boot(boot)) or (mono is not None and not _unsigned(mono)):
        return None
    if wall is not None:
        if count != 1 or not _unsigned(wall):
            return None
        expected, status = (None, "Invalid") if binary and not int(wall) else journal.unix_utc(wall)
    else:
        expected = None
        status = "Missing" if count == 0 else "Repeated" if count > 1 else "Invalid"
    if stamp != expected or fields.get("Time status") != status:
        return None
    if binary and compressed:
        if (fields.get("Source timestamp status") != "Compressed fields"
                or any(k in fields for k in ("Source Unix microseconds", "Source timestamp fields", "Source data offset"))):
            return None
        origin = dict(source_us=None, source_utc=None, source_status="Compressed fields", source_fields=None)
    else:
        origin = _origin(fields) if source_clock else {}
    if origin is None:
        return None
    if binary and source_clock and not compressed:
        # Native imports always record field counts and the unique DATA locator.
        at = fields.get("Source data offset")
        if origin["source_fields"] is None or origin["source_fields"] > links:
            return None
        if origin["source_fields"] == 1:
            if type(at) is not int or at % 8 or not native.MIN_HEADER <= at < offset:
                return None
        elif "Source data offset" in fields:
            return None
    return dict(id=key, source_id=sid, source=source, sha256=sha, boot_id=boot, locator=locator, number=number,
                offset=offset, entry_bytes=length, status=status, time=stamp, realtime_us=wall, monotonic_us=mono,
                reception_fields=count, sequence=sequence, sequence_id=sequence_id,
                sequence_status=sequence_status, identity=identity, **origin)


def linux_rows(db, kinds=None):
    """Validate core report citations in both the dedicated and general Linux investigations."""
    sources = kinds or (journal.KIND, native.KIND)
    marks = ",".join("?" for _ in sources)
    scope = "" if kinds else " AND e.action=?"
    params = sources if kinds else (*sources, core_report.ACTION)
    rows = db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                          CASE WHEN e.action!=? OR length(CAST(e.details AS BLOB))<=8192 THEN e.details END,
                          NULL,NULL,s.path,s.sha256,e.entity,s.id,s.bytes
                          FROM sources s CROSS JOIN events e ON e.source_id=s.id
                          WHERE s.kind IN ({marks}){scope} ORDER BY s.id,e.id""",
                      (core_report.ACTION, *params))
    for row in rows:
        if row[4] != core_report.ACTION or _entry(
                row[0], row[13], row[5], row[7], row[10], row[11], row[6], row[14], True, row[1], source_clock=True):
            yield row[:13]
        else:
            # Keep rejected rows in the investigation's ambiguity count.
            yield (*row[:7], None, *row[8:13])


def _comparison(first, second=None):
    row = {k: first[k] for k in ("source_id", "source", "sha256", "boot_id")}
    for side, entry in (("previous", first), ("current", second)):
        row[side] = entry["time"] if entry else None
        for key in _SIDE:
            row[side + "_" + key] = entry[key] if entry else None
    row.update(pairing="Adjacent entries" if second else "Single entry", reason=None,
               realtime_elapsed_us=None, monotonic_elapsed_us=None)
    difference = None
    if not second:
        row["reason"] = "No adjacent match" if first["boot_id"] else "Boot ID unavailable"
    elif not first["time"] or not second["time"]:
        row["reason"] = "Unresolved reception time"
    elif first["monotonic_us"] is None or second["monotonic_us"] is None:
        row["reason"] = "Missing monotonic reading"
    else:
        elapsed = int(second["monotonic_us"]) - int(first["monotonic_us"])
        if elapsed <= 0:
            row["reason"] = "Monotonic time did not increase"
        else:
            wall = int(second["realtime_us"]) - int(first["realtime_us"])
            row.update(realtime_elapsed_us=str(wall), monotonic_elapsed_us=str(elapsed))
            difference = wall - elapsed
    return row, difference


def entries(db, columns, notices, max_rows, max_bytes, *, source_clock=False, pairing=False):
    # Use the existing source index. No migration or full timeline sort is required.
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='by_source'").fetchone():
        notices.append("Journal review requires the source index. Verify the case.")
        return
    kinds = (journal.KIND, native.KIND)
    if db.execute("SELECT 1 FROM sources WHERE kind IN (?,?) AND issues>0 LIMIT 1", kinds).fetchone():
        notices.append("Journal imports have warnings. Check Evidence coverage for unresolved or skipped entries.")
    query = columns + """,CASE WHEN typeof(s.bytes)='integer' THEN s.bytes END,e.action IN (?,?),s.kind
                         FROM events e INDEXED BY by_source
                         JOIN sources s ON s.id=e.source_id WHERE e.source_id IN (SELECT id FROM sources WHERE kind IN (?,?))
                         ORDER BY e.source_id,e.id LIMIT ?"""
    size = skipped = 0
    for index, values in enumerate(db.execute(query, (journal.ACTION, core_report.ACTION, *kinds, max_rows+1))):
        size += sum(len(v.encode()) for v in values if isinstance(v, str))
        if index >= max_rows or size > max_bytes:
            notices.append("Partial journal review and exports. The scan limit precedes filters" +
                           (" and may split a pair." if pairing else "."))
            break
        item = _entry(*values, source_clock=source_clock)
        if not item:
            skipped += 1
        yield item
    if skipped:
        notices.append(f"Skipped {skipped:,} inconsistent or oversized journal entries. Verify the original journal file.")


def source_comparisons(db, columns, notices, max_rows, max_bytes):
    for item in entries(db, columns, notices, max_rows, max_bytes, source_clock=True):
        if item is None:
            continue
        row = {k: item[k] for k in ("id", "source_id", "source", "sha256", "locator", "entry_bytes", "boot_id",
                                   "source_us", "source_utc", "source_status", "source_fields", "reception_fields")}
        row.update(reception_us=item["realtime_us"], reception_utc=item["time"], reception_status=item["status"])
        difference = None
        if row["source_utc"] and row["reception_utc"]:
            difference = int(row["reception_us"]) - int(row["source_us"])
        yield row, difference


def _successive(previous, item):
    end = previous["offset"] + previous["entry_bytes"]
    if previous["identity"] is None:
        if end != item["offset"]:
            return False
        # Legacy exports have no addressing fields. If present, require compatible order.
        if previous["sequence_status"] == item["sequence_status"] == "Unavailable":
            return True
        return (previous["sequence_status"] == item["sequence_status"] == "Recorded"
                and previous["sequence_id"].lower() == item["sequence_id"].lower()
                and int(previous["sequence"]) < int(item["sequence"]))
    # DATA, FIELD and other objects can intervene between two native entries.
    return (previous["sequence_status"] == item["sequence_status"] == "Recorded"
            and previous["identity"] == item["identity"] and end <= item["offset"]
            and 0 < int(previous["sequence"]) < int(item["sequence"]))


def comparisons(db, columns, notices, max_rows, max_bytes):
    previous = None
    paired = False
    for item in entries(db, columns, notices, max_rows, max_bytes, pairing=True):
        adjacent = bool(previous and item and previous["source_id"] == item["source_id"]
                        and same_boot(previous["boot_id"], item["boot_id"])
                        and previous["number"] + 1 == item["number"]
                        and _successive(previous, item))
        if adjacent:
            yield _comparison(previous, item)
        elif previous and not paired:
            yield _comparison(previous)
        paired, previous = adjacent, item
    if previous and not paired:
        yield _comparison(previous)
