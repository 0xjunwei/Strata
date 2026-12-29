"""Review adjacent wtmp markers in physical order, independently of timeline order."""
import json
import re

from . import gzip_logs, unix_artifacts as unix
from .review import distinct_fields


LIMITATION = ("Each comparison uses one OLD_TIME immediately followed by NEW_TIME in the same wtmp file. "
              "Unpaired markers remain separate. A difference cannot establish intent, true time or "
              "the offset between hosts. Timeline timestamps are unchanged.")
FIELDS = ("source_id", "source", "sha256", "pairing", "direction", "delta_seconds",
          *(side + suffix for side in ("previous", "current")
            for suffix in ("", "_id", "_locator", "_seconds", "_microseconds")))


def _marker(key, sid, when, raw, path, digest, locator):
    if (not isinstance(raw, str) or not isinstance(path, str) or not path
            or not (0 < key < 2**53 and 0 < sid < 2**53)):
        raise ValueError
    data = json.loads(raw, object_pairs_hook=distinct_fields)
    if not isinstance(data, dict):
        raise ValueError
    compressed = path.endswith(".gz")
    if (compressed and data.get("Compression") != "gzip") or (not compressed and "Compression" in data):
        raise ValueError
    prefix = gzip_logs.PREFIX if compressed else ""
    number, offset, kind, seconds, micros = (data.get(k) for k in
        ("Record number", "Byte offset", "Record type", "Unix seconds", "Microseconds"))
    if (any(type(v) is not int for v in (number, offset, kind, seconds, micros))
            or kind not in unix.CLOCK_TYPES or unix.CLOCK_TYPES[kind] != data.get("Clock marker")
            or not 1 <= number <= 250_000 or offset != (number-1)*384
            or locator != prefix + f"Record {number} · byte offset {offset}"
            or not (-2**31 <= seconds < 2**31 and -2**31 <= micros < 2**31)
            or when != unix.utmp_time(seconds, micros)):
        raise ValueError
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-fA-F]{64}", digest):
        digest = None
    return dict(id=key, source_id=sid, source=path, sha256=digest, locator=locator, number=number,
                marker=unix.CLOCK_TYPES[kind], time=when, seconds=seconds, microseconds=micros)


def _comparison(old, new):
    first = old or new
    row = {k: first[k] for k in ("source_id", "source", "sha256")}
    row["pairing"] = "Adjacent markers" if old and new else "Unpaired " + first["marker"]
    for label, item in (("previous", old), ("current", new)):
        row[label] = item["time"] if item else None
        for key in ("id", "locator", "seconds", "microseconds"):
            row[label + "_" + key] = item[key] if item else None
    delta = None
    if row["previous"] and row["current"]:
        delta = ((new["seconds"] - old["seconds"]) * 1_000_000
                 + new["microseconds"] - old["microseconds"])
    return row, delta


def comparisons(db, columns, notices, max_rows, max_bytes):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='wtmp_clocks'").fetchone():
        notices.append("This case predates wtmp clock review. Import the files into a new case to check for markers.")
        return
    issues, = db.execute("SELECT SUM(issues) FROM sources WHERE kind=?", (unix.SESSIONS,)).fetchone()
    if issues:
        notices.append("Linux login accounting has import warnings. Check Evidence coverage.")
    query = columns + """ WHERE e.action='Linux clock reading recorded' AND s.kind=?
                          ORDER BY e.source_id, e.id LIMIT ?"""
    pending = None
    size = skipped = 0
    for index, values in enumerate(db.execute(query, (unix.SESSIONS, max_rows+1))):
        size += sum(len(v.encode()) for v in values if isinstance(v, str))
        if index >= max_rows or size > max_bytes:
            notices.append("Partial wtmp review and exports. The scan limit may split a marker pair.")
            break
        try:
            marker = _marker(*values)
        except (ValueError, RecursionError):
            skipped += 1
            marker = None
        if pending:
            if (marker and marker["marker"] == "NEW_TIME" and marker["source_id"] == pending["source_id"]
                    and marker["number"] == pending["number"] + 1):
                yield _comparison(pending, marker)
                pending = None
                continue
            yield _comparison(pending, None)
            pending = None
        if marker:
            if marker["marker"] == "OLD_TIME":
                pending = marker
            else:
                yield _comparison(None, marker)
    if pending:
        yield _comparison(pending, None)
    if skipped:
        notices.append(f"Skipped {skipped:,} inconsistent or oversized wtmp markers. Check the original files.")
