"""Review Windows process clocks across event logs and memory without joining identities."""
from contextlib import closing
import json
import ntpath
import sqlite3

from . import case, clock, evtx, jobs, pids, process_review, timeline_pid
from .manager import readonly

MODE = "windows-process-clocks"
MAX_RECORDS = 256
CONTEXT = ("Seconds = event clock minus memory creation. Positive means the event clock is later. "
           "Security 4688 uses the logged time. Sysmon 1 uses only UtcTime. Expand for every comparison. "
           "Check precision, logging delay, computer, boot and capture independently. "
           "PIDs recur, scans can be stale and repeated exports can describe the same capture. "
           "Different event computer labels require separate verification. Clock agreement cannot establish identity.")
_START = "Process created"


def query(value, start, end):
    if start or end:
        raise ValueError("Clear UTC bounds to include repeated PIDs and unresolved process clocks.")
    return timeline_pid.number(value)


def _events(db, pid, stats, check):
    total = 0
    rows = db.execute(pids._BASE + "e.action=? ORDER BY e.id LIMIT ?", (case.EVENTS, _START, pids.MAX_SCAN+1))
    for i, values in enumerate(rows):
        if i % 256 == 0:
            check(i)
        raw = values[3]
        if isinstance(raw, str):
            total += len(raw.encode("utf-8"))
        if i >= pids.MAX_SCAN or total > pids.MAX_BYTES:
            raise ValueError("Too many process creation events. Select a smaller case.")
        item = pids._record(values)
        if not item or item["kind"] != "start":
            stats["ambiguous"] += 1
            continue
        if item["pid"] != pid:
            continue
        code, logged = item["event_id"], item["time"]
        locator = f"EVTX record {item['record_id']} · event {code}"
        original = item["system_time_raw"]
        if (not item["sha256"] or item["locator"] != locator or values[1] is not None and not logged
                or original and evtx._creation_time(original)[0] != logged
                or logged and (item["creation_status"] or item["creation_filetime"])):
            stats["ambiguous"] += 1
            continue
        fields = {"PID": pid, item["field"]: item["pid_raw"], "Computer": item["computer"],
                  "Provider": item["provider"], "Channel": item["channel"], "Event ID": code,
                  "Record ID": item["record_id"], "Source ID": item["source_id"]}
        for key, label in (("system_time_raw", "Event creation SystemTime"), ("creation_filetime", "Event creation FILETIME"),
                           ("creation_status", "Event creation status"), ("guid", "Process GUID"),
                           ("event_time_raw", "UtcTime"), ("time", "Logged UTC"), ("image", "Image")):
            if item[key]:
                fields[label] = item[key]
        if code == 1:
            fields["Clock source"] = "Sysmon 1"
            fields["Clock field"] = "UtcTime"
            stamp = item["event_time"]
            if not stamp:
                fields["Clock issue"] = item["event_time_status"] or "Missing UtcTime"
            elif logged:
                fields["Logged minus UtcTime (s)"] = clock._format(clock._ticks(logged) - clock._ticks(stamp))
        else:
            fields["Clock source"] = "Security 4688"
            fields["Clock field"] = "SystemTime"
            stamp = logged
            if not stamp:
                fields["Clock issue"] = "Unresolved SystemTime"
        if stamp:
            fields["Comparison UTC"] = stamp
        name = ntpath.basename(item["image"]) or "Unnamed"
        fields["Process"] = name
        row = (item["id"], case.EVENTS, name, item["image"] or name, _START, logged, locator, None, None,
               None, item["source"], item["sha256"], None)
        yield row, fields


def _memory(db, pid, stats, index, progress, stopped):
    sources, groups = process_review.read_exports(db, stats, index, progress, stopped, for_clocks=True)
    stats["incomplete_exports"] = sum(not s["complete"] for s in sources)
    for row, fields in groups.get(pid, []):
        fields["Clock source"] = fields["CSV method"]
        fields["Clock field"] = "CreateTime"
        if fields.get("Lifetime warning"):
            fields["Clock issue"] = fields["Lifetime warning"]
        elif not row[5]:
            fields["Clock issue"] = fields.get("Creation time status", "Missing CreateTime")
        elif fields["Recorded creation"].endswith(("-0000", "-00:00")):
            fields["Clock issue"] = "Negative zero offset"
        else:
            fields["Comparison UTC"] = row[5]
        yield row, fields


def _annotate(record, peers):
    fields = record["details"]
    event = record["kind"] == case.EVENTS
    if not peers:
        fields["Comparison"] = "No memory row" if event else "No event row"
        return
    deltas = set()
    for peer in peers:
        other = peer["details"]
        a, b = (fields, other) if event else (other, fields)
        delta = "Unresolved"
        if "Comparison UTC" in a and "Comparison UTC" in b:
            delta = clock._format(clock._ticks(a["Comparison UTC"]) - clock._ticks(b["Comparison UTC"]))
        ref = f"{chr(65+peer['case_index'])} R{peer['id']} · {other['Clock source']}"
        fields[ref + " · event minus creation (s)"] = delta
        deltas.add(delta)
    fields["Compared rows"] = len(peers)
    fields["Comparison"] = next(iter(deltas)) if len(deltas) == 1 else "Mixed readings"


def compare(files, cases, key, progress, stopped, make_record, limit, budget):
    events, memory = [], []
    for index, file in enumerate(files):
        stats = cases[index]
        stats.update(start_events=0, memory_rows=0, unresolved_clocks=0)

        def check(n):
            if stopped():
                raise jobs.Cancelled
            progress(index+1, "Checking Windows creation events", n)

        with closing(readonly(file)) as db:
            db.set_progress_handler(lambda: int(stopped()), 5000)
            db.execute("BEGIN")
            try:
                for target, counter, entries in (
                        (events, "start_events", _events(db, key, stats, check)),
                        (memory, "memory_rows", _memory(db, key, stats, index, progress, stopped))):
                    for row, fields in entries:
                        if len(events)+len(memory) >= min(limit, MAX_RECORDS):
                            raise ValueError("Too many readings at this PID. Select fewer cases.")
                        record = make_record(index, row, fields, {"PID": str(key)}, MODE)
                        record["details"] = fields
                        if record["host"]:
                            stats["hosts"][record["host"]] += 1
                        target.append(record)
                        stats[counter] += 1
                        stats["direct"] += 1
                        stats["undated"] += row[5] is None
                        stats["unresolved_clocks"] += "Clock issue" in fields
            except sqlite3.OperationalError:
                if stopped():
                    raise jobs.Cancelled from None
                raise
    results = events + memory
    labels = {r["host"] for r in events}
    for record in results:
        record["details"]["Distinct event computer labels"] = len(labels)
        if stopped():
            raise jobs.Cancelled
        _annotate(record, memory if record["kind"] == case.EVENTS else events)
        budget -= len(json.dumps(record))
        if budget < 0:
            raise ValueError("Comparison exceeds report limit. Select fewer cases.")
    return results
