"""Compare macOS IPS launch clocks with pslist Start Time, never process identity."""
from collections import defaultdict
from contextlib import closing
from itertools import groupby, islice
import json
import re
import sqlite3

from . import case, instants, jobs, mac_crashes as ips, memory, review
from .manager import readonly

MODE = "macos-process-starts"
CONTEXT = ("Compare one PID across selected cases. Only procLaunch and mac.pslist Start Time supply start clocks. "
           "Shared digits means the UTC readings agree through the shorter recorded precision. "
           "A dash means a start is unavailable. Labels are compared exactly as indexed. "
           "Check host, capture, boot and clock independently. PIDs can recur, exports can repeat, "
           "and matching fields cannot establish process identity.")
MAX_RECORDS = 256
_MAC = memory.UNIX_ACTIONS["mac"]
_DISK = ("Inode", "Inode byte offset", "Filesystem UUID", "Container UUID", "Checkpoint XID", "Volume XID")
_COMMON = (*_DISK, "PID", "Process", "Platform", "Incident", "Report byte offset", "Tracking timestamp", "Clock review")


def query(value, start, end):
    if start or end:
        raise ValueError("Clear UTC bounds to include unresolved and repeated process starts.")
    if not re.fullmatch("[1-9][0-9]{0,9}", value) or int(value) >= 2**31:
        raise ValueError("Enter a positive decimal PID from 1 to 2147483647.")
    return int(value)


def _ips(rows):
    """Use the crash row only as context. Recheck the launch/crash ordering."""
    if len(rows) not in (1, 2) or rows[-1][4] != ips.CRASH or len(rows) == 2 and rows[0][4] != ips.LAUNCH:
        return
    data = []
    for r in rows:
        fields = review.unique_metadata(r[7])
        if (not fields or r[2] != r[3] or not ips.verified(r[4], r[5], r[6], r[3], fields)
                or fields["Report byte offset"] >= r[14] or r[14] > ips.MAX_FILE):
            return
        data.append(fields)
    if any(data[0].get(k) != data[-1].get(k) for k in _COMMON):
        return
    launch, crash = rows[0], rows[-1]
    conflict = bool(launch[5] and crash[5] and instants.key(launch[5]) > instants.key(crash[5]))
    if conflict != ("Clock review" in data[0]):
        return
    fields = {k: data[0][k] for k in ips.FIELDS if k in data[0]}
    for k in _DISK:
        if k not in data[0]:
            continue
        v = data[0][k]
        if k.endswith("UUID"):
            if not isinstance(v, str) or not ips.UUID.fullmatch(v):
                return
        elif type(v) not in (str, int) or not re.fullmatch("[0-9]{1,20}", str(v)) or int(v) >= 2**64:
            return
        fields[k] = str(v)
    fields["Start field"] = "IPS procLaunch" if len(rows) == 2 else "No procLaunch"
    fields["Crash record"] = crash[0]
    fields["Crash locator"] = crash[6]
    if crash[5]:
        fields["Crash UTC"] = crash[5]
    if len(rows) == 1:
        fields["Start issue"] = "No procLaunch"
    elif conflict:
        fields["Start issue"] = "Crash precedes launch"
    elif not launch[5]:
        fields["Start issue"] = fields["Time basis"]
    else:
        fields["Start UTC"] = launch[5]
        fields["Start fraction digits"] = fields["Fraction digits"]
    return fields


def _pslist(row, data):
    pid = data.get("PID")
    if (data.get("Platform") != "macOS" or data.get("CSV method") != "pslist"
            or row[2] != row[3] or row[3] != f"macOS PID {pid}" or memory.pslist_platform(row[10]) != "mac"):
        return
    span = memory.csv_citation(data)
    if (not span or row[6] != f"CSV row {span['CSV first line']}"
            or int(span["CSV byte offset"]) + span["CSV row bytes"] > row[14]):
        return
    fields = memory.task_clock(data, row[5], "macOS process start")
    if fields is None:
        return
    for key in ("PID", "PPID", "UID", "GID"):
        if key in data:
            if type(data[key]) is not int or not 0 <= data[key] < 2**32:
                return
            fields[key] = data[key]
    if "Task name" in data:
        name = data["Task name"]
        if not isinstance(name, str) or not 0 < len(name) <= 256 or not name.isprintable():
            return
        fields["Task name"] = name
    if "Offset" in data:
        if not isinstance(data["Offset"], str) or not re.fullmatch("0x[0-9a-f]{1,16}", data["Offset"], re.I):
            return
        fields["Offset"] = data["Offset"]
    keys = ("Capture SHA-256", "Plugin", "Plugin version", "Volatility version", "Mode")
    if any(k in data for k in keys):
        run = memory.run_citation(data)
        if run.get("Plugin") != "mac.pslist.PsList" or not all(k in run for k in keys):
            return
        fields.update(run)
    fields.update(span)
    fields.update({"Start field": "pslist Start Time", "Platform": "macOS", "CSV method": "pslist"})
    raw = fields.get("Recorded creation", "")
    if not row[5]:
        fields["Start issue"] = fields.get("Creation time status", "Missing start")
    elif raw.endswith(("-0000", "-00:00")):
        # Preserve existing indexed time but withhold this ambiguous source offset from comparison.
        fields["Start issue"] = "Negative zero offset"
    else:
        fraction = re.search(r"\.([0-9]+)", raw)
        fields["Start UTC"] = row[5]
        fields["Start fraction digits"] = len(fraction[1]) if fraction else 0
    return fields


def _observations(db, stats, pid, check):
    rows = db.execute("""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
        CASE WHEN typeof(e.details)='text' AND length(CAST(e.details AS BLOB))<=8192 THEN e.details END,
        NULL,NULL,s.path,s.sha256,NULL,s.id,s.bytes
        FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind=? OR (s.kind=? AND e.action=?) ORDER BY s.id,e.id""", (ips.KIND, case.MEMORY, _MAC))
    for sid, entries in groupby(rows, key=lambda r: r[13]):
        for row in entries:
            check()
            report = row[1] == ips.KIND
            group = [row, *islice(entries, 2)] if report else [row]
            if (not isinstance(row[10], str) or not 0 < len(row[10]) <= 4096
                    or not isinstance(row[11], str) or not re.fullmatch("[0-9a-f]{64}", row[11])
                    or type(row[14]) is not int or row[14] <= 0 or not 0 < sid < 2**53
                    or any(not 0 < r[0] < 2**53 for r in group)):
                stats["ambiguous"] += 1
            else:
                data = review.unique_metadata(row[7])
                if report and data and "PID" not in data:
                    stats["no_pid"] += 1
                elif not data or type(data.get("PID")) is not int:
                    stats["ambiguous"] += 1
                elif data["PID"] == pid:
                    fields = _ips(group) if report else _pslist(row, data)
                    if fields:
                        fields["Source ID"] = sid
                        yield row[:13], fields
                    else:
                        stats["ambiguous"] += 1
            if report:
                break


def _clocks(a, b):
    if "Start UTC" not in a or "Start UTC" not in b:
        return "Unresolved"
    x, y = a["Start fraction digits"], b["Start fraction digits"]
    # Compare only the digits actually recorded. Canonical UTC can trim trailing zeroes.
    width = 20 + min(x, y)
    keys = [instants.key(d["Start UTC"]).ljust(29, "0")[:width] for d in (a, b)]
    if keys[0] != keys[1]:
        return "Different UTC"
    return "Same UTC" if x == y else "Shared digits"


def _annotate(record, peers):
    fields = record["details"]
    clocks, labels = defaultdict(list), set()
    for peer in peers:
        other = peer["details"]
        clock = _clocks(fields, other)
        label = "Label unavailable"
        a, b = (d.get("Process") or d.get("Task name") for d in (fields, other))
        if a and b:
            label = "Same label" if a == b else "Different label"
        labels.add(label)
        clocks[clock].append(f"{chr(65+peer['case_index'])} R{peer['id']} · {label}")
    if not peers:
        fields["Comparison"] = "No pslist row" if record["kind"] == ips.KIND else "No IPS row"
        return
    fields["Comparison"] = next(iter(clocks)) if len(clocks) == 1 else "Mixed readings"
    fields["Label comparison"] = next(iter(labels)) if len(labels) == 1 else "Mixed labels"
    fields["Other rows at PID"] = len(peers)
    for label, refs in clocks.items():
        fields[label + " · case records"] = ", ".join(refs)


def compare(files, cases, key, progress, stopped, make_record, limit, budget):
    reports, tasks = [], []
    for index, file in enumerate(files):
        stats = cases[index]
        stats.update(ips_rows=0, task_rows=0, unresolved_starts=0, no_pid=0)
        checked = 0

        def check():
            nonlocal checked
            if checked % 256 == 0:
                if stopped():
                    raise jobs.Cancelled
                progress(index+1, "Checking macOS process starts", checked)
            checked += 1

        with closing(readonly(file)) as db:
            db.set_progress_handler(lambda: int(stopped()), 5000)
            db.execute("BEGIN")
            try:
                for row, fields in _observations(db, stats, key, check):
                    if len(reports)+len(tasks) >= min(limit, MAX_RECORDS):
                        raise ValueError("Too many observations at this PID. Select fewer cases.")
                    record = make_record(index, row, fields, {"PID": str(key)}, MODE)
                    record["details"] = fields
                    report = row[1] == ips.KIND
                    (reports if report else tasks).append(record)
                    stats["ips_rows" if report else "task_rows"] += 1
                    stats["direct"] += 1
                    stats["undated"] += row[5] is None
                    stats["unresolved_starts"] += "Start issue" in fields
            except sqlite3.OperationalError:
                if stopped():
                    raise jobs.Cancelled from None
                raise
    results = reports + tasks
    for r in results:
        if stopped():
            raise jobs.Cancelled
        _annotate(r, tasks if r["kind"] == ips.KIND else reports)
        budget -= len(json.dumps(r))
        if budget < 0:
            raise ValueError("Comparison exceeds report limit. Select fewer cases.")
    return results
