"""Read-only, per-source counts for a whole-second UTC investigation window."""
import csv
from hashlib import sha256
import io
import json
import re

from . import __version__, case, instants, timeline

MAX_SOURCES = 16_384
LIMITS = ("Counts include indexed records in both endpoint seconds. First and last times cover the entire "
          "source. Undated records are excluded. A blank count means unavailable. "
          "Gaps can reflect collection, retention or parsing limits. Zero records cannot show inactivity.")


def _inventory(db):
    # Old cases may lack cached bounds or undated totals. Never rescan all events to populate them.
    cols = {row[1] for row in db.execute("PRAGMA table_info(source_totals)")}
    join = ""
    totals = "NULL, NULL, NULL, NULL"
    if {"source_id", "n", "first", "last"} <= cols:
        join = "LEFT JOIN source_totals t ON t.source_id=s.id"
        undated = "CASE WHEN t.source_id IS NULL THEN 0 ELSE t.undated END" if "undated" in cols else "NULL"
        totals = f"""CASE WHEN t.source_id IS NULL THEN 0 ELSE t.n END,
                     CASE WHEN length(CAST(t.first AS BLOB))>35 THEN '' ELSE t.first END,
                     CASE WHEN length(CAST(t.last AS BLOB))>35 THEN '' ELSE t.last END, {undated}"""
    sql = f"""SELECT s.id, CASE WHEN length(CAST(s.kind AS BLOB))<=128 THEN s.kind END,
                     CASE WHEN length(CAST(s.sha256 AS BLOB))=64 THEN s.sha256 END, s.issues, {totals}
              FROM sources s {join} LIMIT ?"""
    result = {}
    for sid, kind, digest, issues, total, first, last, undated in db.execute(sql, (MAX_SOURCES+1,)):
        if type(sid) is not int or sid <= 0 or sid in result or len(result) >= MAX_SOURCES:
            raise ValueError("Invalid or oversized source inventory.")
        if not isinstance(kind, str) or kind not in case.READERS:
            kind = "Unknown"
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-fA-F]{64}", digest):
            digest = None
        if type(total) is not int or total < 0:
            total = None
        if total is None or type(undated) is not int or not 0 <= undated <= total:
            undated = None
        result[sid] = dict(source_id=str(sid), kind=kind, sha256=digest, issues=bool(issues),
                           indexed=total, undated=undated, first=first, last=last, count=0)
    return result


def _status(row, start, end):
    first, last = row["first"], row["last"]
    left, right = instants._coverage_key(first), instants._coverage_key(last)
    total, undated, count = row["indexed"], row["undated"], row["count"]
    if total is None or (first is None and last is None and not count and undated is None and total):
        row["first"] = row["last"] = None
        return "Bounds unavailable"
    if first is None and last is None and not count:
        if total == 0:
            return "No indexed records"
        if total == undated:
            return "Undated only"
    dated_limit = total - (undated or 0)
    if (not left or not right or left > right or dated_limit < max(count, 1 if left == right else 2)
            or (count and (left > end or right < start))
            or (not count and (start <= left <= end or start <= right <= end))):
        row["first"] = row["last"] = None
        return "Unverified bounds"
    if count:
        return "Records in window"
    return "Outside range" if left > end or right < start else "Gap between observations"


def review(db, args):
    if set(args) != {"start", "end"} or any(not isinstance(v, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(?::[0-9]{2})?", v) for v in args.values()):
        raise ValueError("Enter both UTC bounds to whole seconds.")
    # Share the indexed predicate with the timeline. Avoid reading payloads, paths or notes.
    _, tables, params, filters = timeline._filter(db, args, times_only=True)
    start, end = filters["start"], filters["end"]
    sources = _inventory(db)
    for sid, count in db.execute("SELECT e.source_id, COUNT(*)" + tables + " GROUP BY e.source_id", params):
        if type(sid) is not int or sid not in sources:
            raise ValueError("Unknown source in the selected window.")
        sources[sid]["count"] = count
    for row in sources.values():
        row["status"] = _status(row, start+".000000000", end+".999999999")
    rows = sorted(sources.values(), key=lambda r: (-r["count"], r["kind"], int(r["source_id"])))
    result = dict(version=__version__, start=start, end=end, total=sum(r["count"] for r in rows),
                  matching_sources=sum(bool(r["count"]) for r in rows), sources=rows, limits=LIMITS)
    result["fingerprint"] = sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
    return result


def export(db, args, fmt):
    filters = dict(args)
    reviewed = filters.pop("reviewed", None)
    if not reviewed:
        raise ValueError("Review the window first.")
    data = review(db, filters)
    if reviewed != data["fingerprint"]:
        raise ValueError("The reviewed window changed.")
    if fmt == "json":
        return json.dumps(data, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, ("start", "end", "source_id", "kind", "count", "status", "indexed",
                                 "undated", "first", "last", "issues", "sha256", "limits"))
    writer.writeheader()
    for row in data["sources"]:
        writer.writerow(dict(row, start=data["start"], end=data["end"], limits=data["limits"]))
    return out.getvalue().encode("utf-8-sig")
