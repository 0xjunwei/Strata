"""Review two Windows module CSVs as sets of recorded values, never as a capture identity."""
from collections import defaultdict
from contextlib import closing
import json
import re
import sqlite3

from . import case, jobs, memory, review
from .manager import readonly

MODE = "windows-modules"
CONTEXT = ("Compare reported image bases within each case. Verify that the list and pool scan cover the "
           "same capture, filters and symbols. CSV hashes identify exports only. Offsets can use different "
           "address spaces. Scan hits can be stale. A difference cannot establish concealment or execution.")
MAX_ROWS = 20_000
HEX = re.compile(r"0[xX][0-9a-fA-F]{1,16}")


def query(value, start, end):
    if start or end:
        raise ValueError("Clear UTC bounds to review undated module exports.")
    if value.startswith("base:") and HEX.fullmatch(value[5:]):
        return int(value[5:], 16)
    if value != ":review" and (":" in value or len(value) > 256 or value and not value.isprintable()):
        raise ValueError("Use an exact module name, base:0x… or :review for rows needing review.")
    return value


def _pair(sources):
    if not sources:
        return "No Windows module CSVs"
    if len(sources) != 2 or {s[1] for s in sources.values()} != {"modules", "modscan"}:
        return "Need one list and one scan"
    a, b = sources.values()
    if a[0] != b[0]:
        return "Different folders or prefixes"
    if a[2] == b[2]:
        return "Identical CSV hashes"
    return "Paired exports"


def _complete(report, size, issues, count):
    return (not issues and report and report.get("status") == "End of file"
            and report.get("next_byte") == str(size) and count > 0
            and type(report.get("indexed")) is int and report["indexed"] == count
            and all(type(report.get(k)) is int and report[k] == 0 for k in ("excluded", "invalid", "oversized")))


def _read(db, stats, index, progress, stopped):
    has_reports = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_csv'").fetchone()
    sources, records = {}, []
    checked = 0
    incomplete = False
    for sid, label, length, digest, issues in db.execute(
            "SELECT id,path,bytes,sha256,issues FROM sources WHERE kind=? ORDER BY id", (case.MEMORY,)):
        if stopped():
            raise jobs.Cancelled
        source = memory.windows_module_source(label)
        if source is None:
            continue
        prefix, method = source
        if len(sources) >= 128:
            raise ValueError("Over 128 module exports in one case. Select a smaller collection.")
        if not (isinstance(digest, str) and re.fullmatch("[0-9a-fA-F]{64}", digest)
                and type(length) is int and 0 < length <= memory._UNIX_BYTES):
            incomplete = True
            continue
        sources[sid] = (prefix, method, digest.lower(), label)
        report = None
        if has_reports:
            report_row = db.execute("SELECT report FROM memory_csv WHERE source_id=?", (sid,)).fetchone()
            if report_row:
                report = review.unique_metadata(report_row[0])
        count, last_line, end = 0, 1, 0
        for eid, name, path, action, stamp, locator, raw in db.execute("""
                SELECT id,name,path,action,time,locator,
                       CASE WHEN length(CAST(details AS BLOB)) <= 8192 THEN details END
                  FROM events WHERE source_id=? ORDER BY id""", (sid,)):
            checked += 1
            if checked > MAX_ROWS:
                raise ValueError("Over 20,000 module rows in one case. Select a smaller collection.")
            if checked % 256 == 1:
                if stopped():
                    raise jobs.Cancelled
                progress(index+1, "Checking module CSV citations", checked)
            data = review.unique_metadata(raw) or {}
            span = memory.csv_citation(data)
            if (action != memory.KERNEL or stamp is not None or not span
                    or locator != f"CSV row {span['CSV first line']}" or span["CSV first line"] <= last_line
                    or int(span["CSV byte offset"]) < end
                    or int(span["CSV byte offset"])+span["CSV row bytes"] > length
                    or data.get("Platform") != "Windows" or data.get("CSV method") != method
                    or not isinstance(name, str) or name != data.get("Kernel module") or name != path
                    or not 1 <= len(name) <= 256 or not name.isprintable() or re.search(r'[\\/:*?"<>|]', name)
                    or any(k in data for k in ("PID", "Code size", "Size (bytes)"))
                    or "Module name basis" in data and data["Module name basis"] != memory.NAME_BASIS
                    or any(not isinstance(data.get(k), str) or not HEX.fullmatch(data[k])
                           for k in ("Offset", "Module base", "Module size") if k == "Offset" or data.get(k) is not None)):
                stats["ambiguous"] += 1
                incomplete = True
                continue
            last_line = span["CSV last line"]
            end = int(span["CSV byte offset"]) + span["CSV row bytes"]
            count += 1
            base = int(data.get("Module base") or "0", 16)
            size = int(data.get("Module size") or "0", 16)
            if not base or not size or base+size > 1 << 64 or data.get("Module name basis") != memory.NAME_BASIS:
                incomplete = True
            row = (eid, case.MEMORY, name, path, action, None, locator, None, None, None, label, digest, None)
            fields = {k: data[k] for k in (*memory.CSV_FIELDS, *memory.KERNEL_FIELDS) if k in data and data[k] is not None}
            records.append((base, method, size, row, fields))
        if not _complete(report, length, issues, count):
            incomplete = True
    state = "Incomplete or older export" if incomplete else _pair(sources)
    stats["module_pair"] = state
    return records, sources, state


def _status(group, state):
    if state != "Paired exports":
        return state
    methods = [item[1] for item in group]
    if len(methods) != len(set(methods)):
        return "Repeated base"
    if len(group) == 1:
        return "List only" if methods[0] == "modules" else "Scan only"
    a, b = group
    if a[3][3] != b[3][3]:
        return "Names differ" if a[2] == b[2] else "Names and sizes differ"
    return "Sizes differ" if a[2] != b[2] else "Fields agree"


def compare(files, cases, key, progress, stopped, make_record, limit, budget):
    results = []
    for index, file in enumerate(files):
        stats = cases[index]
        with closing(readonly(file)) as db:
            db.set_progress_handler(lambda: int(stopped()), 5000)
            db.execute("BEGIN")
            try:
                records, sources, state = _read(db, stats, index, progress, stopped)
            except sqlite3.OperationalError:
                if stopped():
                    raise jobs.Cancelled from None
                raise
        groups = defaultdict(list)
        for item in records:
            groups[item[0]].append(item)
        for base, group in sorted(groups.items()):
            if stopped():
                raise jobs.Cancelled
            group.sort(key=lambda item: item[1] != "modules")
            status = _status(group, state)
            counts = {method: sum(r[1] == method for r in group) for method in ("modules", "modscan")}
            for _, method, _, row, fields in group:
                if key == ":review":
                    if status == "Fields agree":
                        continue
                elif type(key) is int:
                    if base != key or "Module base" not in fields:
                        continue
                elif key and row[3] != key:
                    continue
                if len(results) >= limit:
                    raise ValueError("Over 2,000 rows. Filter by module name or base.")
                record = make_record(index, row, fields, {"CSV method": method}, MODE)
                d = record["details"]
                d["Comparison"] = status
                if state == "Paired exports":
                    d["List rows at base"] = counts["modules"]
                    d["Scan rows at base"] = counts["modscan"]
                    other = next(s for s in sources.values() if s[1] != method)
                    d["Other CSV SHA-256"] = other[2]
                    d["Other CSV"] = other[3]
                    if len(group) == 2 and status != "Repeated base":
                        peer = group[0] if group[1][3] is row else group[1]
                        d.update({"Other case record": peer[3][0], "Other CSV locator": peer[3][6],
                                  "Other module": peer[3][3], "Other size": peer[4]["Module size"]})
                budget -= len(json.dumps(record))
                if budget < 0:
                    raise ValueError("Over 12 MiB. Filter by module name or base.")
                results.append(record)
                stats["direct"] += 1
                stats["undated"] += 1
    return results
