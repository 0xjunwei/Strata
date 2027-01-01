"""Compare Windows pslist and psscan exports. A PID is a grouping key, never an identity."""
from collections import Counter, defaultdict
from contextlib import closing
import json
import ntpath
import re
import sqlite3

from . import case, jobs, memory, review
from .manager import readonly

MODE = "windows-processes"
ACTION = "Memory process observed"
CONTEXT = ("Compare indexed process labels, creation and exit UTC, parent PID and session ID within each case. "
           "CSV hashes identify exports. Verify capture, symbols and plugin filters separately. PIDs can recur. "
           "A pool scan can include exited or stale entries. A one-sided PID cannot establish a hidden or live process. "
           "Offsets may use different address spaces and are not compared.")
MAX_ROWS = 20_000
_EXPORT = re.compile(r"(?:^|[._ -])(pslist|psscan|pstree)(?:\.\1)?\.csv\Z", re.ASCII | re.I)
_PLUGINS = {"pslist": "windows.pslist.PsList", "psscan": "windows.psscan.PsScan"}
_RUN = ("Capture SHA-256", "Plugin", "Mode", "Volatility version", "Plugin version")
_PAIRED = "Paired exports"
_AGREE = "Indexed fields agree"


def query(value, start, end):
    if start or end:
        raise ValueError("Clear UTC bounds to compare full process exports, including undated rows.")
    if value in ("", ":review"):
        return value
    if re.fullmatch("[0-9]{1,10}", value) and int(value) < 2**32:
        return int(value)
    raise ValueError("Enter a decimal PID, :review or leave the field empty.")


def _source(label, *, include_tree=False):
    if not isinstance(label, str) or len(label) > 4096 or not label.isprintable() or memory.pslist_platform(label):
        return
    name = ntpath.basename(label)
    match = _EXPORT.search(name)
    if match and (include_tree or match[1].lower() != "pstree"):
        return label[:len(label)-len(name)+match.start(1)], match[1].lower()


def _report(db, tables, table, sid):
    if table in tables:
        row = db.execute(f"""SELECT CASE WHEN length(CAST(report AS BLOB))<=8192 THEN report END
                             FROM {table} WHERE source_id=?""", (sid,)).fetchone()
        if row:
            return review.unique_metadata(row[0]) or {}


def _pair(sources):
    if not sources:
        return "No process exports"
    if len(sources) != 2 or {s["method"] for s in sources} != set(_PLUGINS):
        return "Need one list and one scan"
    a, b = sources
    if a["prefix"] != b["prefix"]:
        return "Different folders or prefixes"
    if a["digest"] and a["digest"] == b["digest"]:
        return "Identical CSV hashes"
    if a["capture"] != b["capture"]:
        return "Capture provenance differs"
    if not a["complete"] or not b["complete"]:
        return "Incomplete or older export"
    return _PAIRED


def _fields(data, method, name, stamp):
    if not data or data.get("CSV method") != method or data.get("Process") != name:
        return
    try:
        if not isinstance(name, str) or memory._process(name) != name:
            return
    except ValueError:
        return
    fields = {"Process": name, "CSV method": method}
    for key in ("PID", "PPID", "Session ID"):
        if key in data or key == "PID":
            if type(data.get(key)) is not int or not 0 <= data[key] < 2**32:
                return
            fields[key] = data[key]
    for key in ("Offset", "Offset (V)", "Offset (P)"):
        if key in data:
            if not isinstance(data[key], str) or not re.fullmatch("0x[0-9a-f]{1,16}", data[key], re.I):
                return
            fields[key] = data[key]
    for role, key in (("creation", "Created (UTC)"), ("exit", "Exited (UTC)")):
        raw, status = "Recorded " + role, role.capitalize() + " time status"
        if raw in data:
            if not isinstance(data[raw], str):
                return
            try:
                utc = memory._clock(data[raw], role, fields)
            except ValueError:
                return
            if fields.get(raw) != data[raw]:
                return
            if utc:
                fields[key] = utc
        elif data.get(status) == "Invalid clock (value omitted)":
            fields[status] = data[status]
        if fields.get(key) != data.get(key) or fields.get(status) != data.get(status):
            return
    if "Recorded creation" in fields or "Creation time status" in fields:
        fields["Time basis"] = "Process creation"
    if fields.get("Created (UTC)") != stamp or fields.get("Time basis") != data.get("Time basis"):
        return
    exit_time = fields.get("Exited (UTC)")
    if stamp and exit_time and exit_time < stamp:
        fields["Lifetime warning"] = "Exit precedes creation in UTC"
    fields["Exit evidence"] = ("Recorded exit" if exit_time else "Unresolved exit" if "Exit time status" in fields
                               else "No exit recorded")
    if any(fields.get(k) != data.get(k) for k in ("Lifetime warning", "Exit evidence")):
        return
    return fields


def read_exports(db, stats, index, progress, stopped, *, for_clocks=False):
    """Clock reviews include trees and require any claimed offline run to be verifiable."""
    tables = {name for name, in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('memory_csv','memory_runs')")}
    sources, groups = [], defaultdict(list)
    checked = 0
    for sid, label, length, digest, issues in db.execute(
            "SELECT id,path,bytes,sha256,issues FROM sources WHERE kind=? ORDER BY id", (case.MEMORY,)):
        if stopped():
            raise jobs.Cancelled
        source = _source(label, include_tree=for_clocks)
        if not source:
            continue
        if len(sources) >= 128:
            raise ValueError("Over 128 process exports in one case. Select a smaller collection.")
        prefix, method = source
        report = _report(db, tables, "memory_csv", sid)
        run = _report(db, tables, "memory_runs", sid)
        provenance = memory.run_citation(run or {})
        info = dict(prefix=prefix, method=method, digest=None, label=label, complete=False,
                    capture=provenance.get("Capture SHA-256"))
        sources.append(info)
        if (type(length) is not int or length <= 0 or not isinstance(digest, str)
                or not re.fullmatch("[0-9a-f]{64}", digest) or not 0 < sid < 2**53):
            stats["ambiguous"] += 1
            continue
        info["digest"] = digest
        plugin = "windows.pstree.PsTree" if method == "pstree" else _PLUGINS[method]
        valid = run is None or (run.get("Status") == "Parsed" and provenance.get("Plugin") == plugin
                                and all(k in provenance for k in _RUN))
        if for_clocks and not valid:
            stats["ambiguous"] += 1
            continue
        count, last, end = 0, 1, 0
        for eid, name, path, action, stamp, locator, raw in db.execute("""
                SELECT id,name,path,action,time,locator,
                    CASE WHEN typeof(details)='text' AND length(CAST(details AS BLOB))<=8192 THEN details END
                FROM events WHERE source_id=? ORDER BY id""", (sid,)):
            checked += 1
            if checked > MAX_ROWS:
                raise ValueError("Over 20,000 process rows in one case. Select a smaller collection.")
            if checked % 256 == 1:
                if stopped():
                    raise jobs.Cancelled
                progress(index+1, "Checking process CSV citations", checked)
            data = review.unique_metadata(raw) or {}
            span = memory.csv_citation(data)
            fields = _fields(data, method, name, stamp)
            if (not fields or not span or action != ACTION or name != path or not 0 < eid < 2**53
                    or locator != f"CSV row {span['CSV first line']}" or span["CSV first line"] <= last
                    or int(span["CSV byte offset"]) < end or int(span["CSV byte offset"])+span["CSV row bytes"] > length
                    or any(data.get(k) != provenance.get(k) for k in _RUN)):
                stats["ambiguous"] += 1
                valid = False
                continue
            last = span["CSV last line"]
            end = int(span["CSV byte offset"]) + span["CSV row bytes"]
            count += 1
            fields.update(span)
            fields.update(provenance)
            fields["Source ID"] = sid
            row = (eid, case.MEMORY, name, path, action, stamp, locator, None, None, None, label, digest, None)
            groups[fields["PID"]].append((row, fields))
        info["complete"] = (valid and issues == 0 and memory.complete_csv(report, length, issues, count)
                            and type(report.get("next_line")) is int and report["next_line"] > last)
    return sources, groups


def _compare(pid, group, state):
    if state != _PAIRED:
        return {"Comparison": state}
    counts = Counter(d["CSV method"] for _, d in group)
    result = {"List rows at PID": counts["pslist"], "Scan rows at PID": counts["psscan"]}
    if not pid:
        status = "PID zero"
    elif max(counts.values()) > 1:
        status = "Repeated PID"
    elif any(not r[5] or "Lifetime warning" in d or "Exit time status" in d for r, d in group):
        status = "Unresolved lifetime"
    elif len(group) == 1:
        status = "List only" if counts["pslist"] else "Scan only"
    else:
        (_, a), (_, b) = group
        keys = ("Created (UTC)", "Process", "PPID", "Session ID", "Exited (UTC)")
        differences = [k for k in keys if a.get(k) != b.get(k)]
        status = _AGREE
        if differences:
            result["Differing fields"] = ", ".join(differences)
            status = "Creation times differ" if "Created (UTC)" in differences else "Fields differ"
    result["Comparison"] = status
    return result


def compare(files, cases, key, progress, stopped, make_record, limit, budget):
    results = []
    for index, file in enumerate(files):
        stats = cases[index]
        with closing(readonly(file)) as db:
            db.set_progress_handler(lambda: int(stopped()), 5000)
            db.execute("BEGIN")
            try:
                sources, groups = read_exports(db, stats, index, progress, stopped)
            except sqlite3.OperationalError:
                if stopped():
                    raise jobs.Cancelled from None
                raise
        state = stats["process_pair"] = _pair(sources)
        if state == _PAIRED:
            stats["process_basis"] = "Shared capture hash" if sources[0]["capture"] else "CSV labels only"
        for pid, group in sorted(groups.items()):
            if stopped():
                raise jobs.Cancelled
            if type(key) is int and key != pid:
                continue
            group.sort(key=lambda item: item[1]["CSV method"] != "pslist")
            comparison = _compare(pid, group, state)
            if key == ":review" and comparison["Comparison"] == _AGREE:
                continue
            for row, fields in group:
                if len(results) >= limit:
                    raise ValueError("Over 2,000 rows. Filter by PID or use the timeline.")
                method = fields["CSV method"]
                record = make_record(index, row, fields, {"CSV method": method}, MODE)
                d = record["details"] = {**fields, **comparison}
                if state == _PAIRED:
                    other = next(s for s in sources if s["method"] != method)
                    d.update({"Pair basis": stats["process_basis"], "Other CSV": other["label"],
                              "Other CSV SHA-256": other["digest"]})
                    if len(group) == 2 and pid and comparison["Comparison"] not in ("Repeated PID", "Unresolved lifetime"):
                        peer, _ = group[0] if group[1][0] is row else group[1]
                        d.update({"Other record at PID": peer[0], "Other CSV locator": peer[6]})
                budget -= len(json.dumps(record))
                if budget < 0:
                    raise ValueError("Over 12 MiB. Filter by PID or use the timeline.")
                results.append(record)
                stats["direct"] += 1
                stats["undated"] += row[5] is None
    return results
