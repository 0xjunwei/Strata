"""Compare adjacent reception and monotonic readings in one journal export."""
import re

from . import journal_export as journal
from .review import unique_metadata

LIMITATION = ("Difference = elapsed reception time minus elapsed monotonic time, in export order. "
              "Only adjacent entries in one file with the same recorded boot ID and increasing monotonic "
              "readings are compared. Suspend time, clock adjustments or an incomplete export can affect "
              "interpretation. Verify the host and boot independently. Timeline timestamps are unchanged.")
DIRECTIONS = ("negative", "positive", "equal", "unknown")
_SIDE = ("id", "locator", "entry_bytes", "status", "realtime_us", "monotonic_us")
FIELDS = ("source_id", "source", "sha256", "boot_id", "pairing", "reason", "direction", "delta_seconds",
          "realtime_elapsed_us", "monotonic_elapsed_us",
          *(side + "_" + key if key else side for side in ("previous", "current") for key in ("", *_SIDE)))


def direction(micros):
    return ("unknown" if micros is None else "negative" if micros < 0 else "positive" if micros > 0 else "equal")


def valid_boot(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-fA-F]{32}", value)) and int(value, 16) != 0


def _unsigned(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9]{1,20}", value)) and int(value) < 1 << 64


def _entry(key, sid, stamp, raw, source, sha, locator, size, action_matches):
    fields = unique_metadata(raw)
    if (not fields or fields.get("Time basis") != journal.BASIS or fields.get("Precision") != "Microseconds"
            or not action_matches or not isinstance(source, str) or not source
            or not isinstance(sha, str) or not re.fullmatch("[0-9a-fA-F]{64}", sha)
            or any(type(n) is not int or not 0 < n < 2**53 for n in (key, sid))):
        return None
    number, offset, length, count = (fields.get(k) for k in
        ("Record number", "Byte offset", "Entry bytes", "Reception fields"))
    if (any(type(n) is not int for n in (number, offset, length, size, count))
            or not 1 <= number <= journal.MAX_ENTRIES or not 0 <= count <= journal.MAX_FIELDS
            or not 0 < length <= journal.MAX_ENTRY or offset < 0 or offset + length > min(size, journal.MAX_BYTES)
            or locator != f"Entry {number} · byte offset {offset}"):
        return None
    boot = fields.get("Boot ID")
    mono = fields.get("Monotonic microseconds")
    wall = fields.get("Recorded timestamp")
    if (boot is not None and not valid_boot(boot)) or (mono is not None and not _unsigned(mono)):
        return None
    if wall is not None:
        if count != 1 or not _unsigned(wall):
            return None
        expected, status = journal.reception_utc(wall)
    else:
        expected = None
        status = "Missing" if count == 0 else "Repeated" if count > 1 else "Invalid"
    if stamp != expected or fields.get("Time status") != status:
        return None
    return dict(id=key, source_id=sid, source=source, sha256=sha, boot_id=boot, locator=locator, number=number,
                offset=offset, entry_bytes=length, status=status, time=stamp, realtime_us=wall, monotonic_us=mono)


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


def comparisons(db, columns, notices, max_rows, max_bytes):
    # Use the existing source index. No migration or full timeline sort is required.
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='by_source'").fetchone():
        notices.append("Journal review requires the source index. Verify the case.")
        return
    if db.execute("SELECT 1 FROM sources WHERE kind=? AND issues>0 LIMIT 1", (journal.KIND,)).fetchone():
        notices.append("Journal imports have warnings. Check Evidence coverage for unresolved or skipped entries.")
    query = columns + """,CASE WHEN typeof(s.bytes)='integer' THEN s.bytes END,e.action=?
                         FROM events e INDEXED BY by_source
                         JOIN sources s ON s.id=e.source_id WHERE e.source_id IN (SELECT id FROM sources WHERE kind=?)
                         ORDER BY e.source_id,e.id LIMIT ?"""
    previous = None
    paired = False
    size = skipped = 0
    for index, values in enumerate(db.execute(query, (journal.ACTION, journal.KIND, max_rows+1))):
        size += sum(len(v.encode()) for v in values if isinstance(v, str))
        if index >= max_rows or size > max_bytes:
            notices.append("Partial journal review and exports. The scan limit precedes filters and may split a pair.")
            break
        item = _entry(*values)
        if not item:
            skipped += 1
        adjacent = bool(previous and item and previous["source_id"] == item["source_id"]
                        and previous["boot_id"] and previous["boot_id"] == item["boot_id"]
                        and previous["number"] + 1 == item["number"]
                        and previous["offset"] + previous["entry_bytes"] == item["offset"])
        if adjacent:
            yield _comparison(previous, item)
        elif previous and not paired:
            yield _comparison(previous)
        paired, previous = adjacent, item
    if previous and not paired:
        yield _comparison(previous)
    if skipped:
        notices.append(f"Skipped {skipped:,} inconsistent or oversized journal entries. Verify the original export.")
