"""Check one Scheduler 129 against nearby process creation records in this case."""
import json
import re
from bisect import insort
from datetime import datetime, timedelta

from . import boots, case, clock, evtx, pid_events
from .log_coverage import computer_key, correlation_computer_key
from .observables import windows_key
from .review import distinct_fields


WINDOW = 3
TICKS = clock.TICKS
MAX_ROWS = 50_000
MAX_BYTES = 16 * 1024 * 1024
MAX_RESULTS = 50
STARTUPS = {action: (provider, code, channel)
            for (provider, code), (channel, kind, action) in evtx.BOOT_EVENTS.items() if kind == "start"}
ACTIONS = ("Process created", "Process terminated", "Process exited", *STARTUPS)
LIMITATION = ("Candidates share a computer name and child PID within ±3 seconds. "
              "Check for startup, process exit or a different Sysmon process using that PID. "
              "Paths are compared as recorded, ignoring case. PID reuse, duplicate logs and clock "
              "differences can mislead. A matching path does not establish task attribution. "
              "Missing records do not rule out execution.")

# Bound the time-index walk itself, even if the window holds mostly unrelated
# filesystem events. Keep an extra sentinel row to detect an incomplete scan.
_NEAR = """SELECT id FROM events WHERE time>=? AND time<? ORDER BY time,id LIMIT ?"""
_FIELDS = """e.id,CASE WHEN length(CAST(e.time AS BLOB))<=35 THEN e.time END,
             CASE WHEN length(CAST(e.details AS BLOB))<=131072 THEN e.details END,
             substr(s.path,1,4097),substr(s.sha256,1,65),substr(e.locator,1,1025),e.action"""


def _utc(stamp):
    # Use the same UTC rules as PID history, including older explicit UTC
    # offsets. Keep the case's original spelling on the returned citation.
    canonical = boots.logged_utc(stamp)
    if not canonical:
        raise ValueError
    return datetime.fromisoformat(canonical), clock._ticks(canonical)


def _record(row, *, task=False):
    key, stamp, raw, source, sha, locator, action = row
    if (not 0 < key < 2**53 or not isinstance(raw, str) or
            not isinstance(source, str) or not 0 < len(source) <= 4096 or
            sha is not None and (not isinstance(sha, str) or len(sha) > 64) or
            locator is not None and (not isinstance(locator, str) or len(locator) > 1024)):
        raise ValueError
    data = json.loads(raw, object_pairs_hook=distinct_fields)
    if not isinstance(data, dict) or not correlation_computer_key(data.get("Computer"), exact=True):
        raise ValueError
    moment, ticks = _utc(stamp)
    pid_raw = pid_field = guid_raw = ""
    event_time = None
    if action in STARTUPS:
        provider, code, channel = STARTUPS[action]
        if (task or data.get("Category") != "Boot" or data.get("Event ID") != code
                or str(data.get("Provider")).lower() != provider or str(data.get("Channel")).lower() != channel):
            raise ValueError
        kind, pid, image, guid = "startup", None, None, ""
    else:
        process = pid_events.project(action, data)
        if not process or (process["kind"] == "task") != task:
            raise ValueError
        kind, pid = process["kind"], process["pid"]
        image, guid = process["image"] or None, process["guid"]
        pid_raw, pid_field = process["pid_raw"], process["field"]
        if guid:
            guid_raw = data["ProcessGuid"]
            event_time = process["event_time"] or None
    return dict(id=key, provider=data["Provider"], event_id=data["Event ID"], computer=data["Computer"],
                channel=data["Channel"], pid_raw=pid_raw, pid_field=pid_field, guid_raw=guid_raw,
                pid=pid, time=stamp, image=image, source=source, sha256=sha, locator=locator,
                kind=kind, guid=guid, event_time=event_time, **evtx.clock_citation(data)), moment, ticks


def _conflict(item, markers):
    """Separate lifetime conflicts and unresolved ties. No marker proves a match."""
    tie = None
    first, last = sorted((0, item["delta_ticks"]))
    for delta, marker in markers:
        kind = marker["kind"]
        # A GUID-specific exit can contradict the creation itself even if
        # it falls outside the two endpoints. The scan already limits both
        # records to the same host, child PID and logged search window.
        if kind == "exit" and item["guid"] and item["guid"] == marker["guid"]:
            if delta < item["delta_ticks"]:
                return "Logged UTC · exit for this process GUID predates creation", marker
            if item["event_time"] and marker["event_time"] and marker["event_time"] < item["event_time"]:
                return "Sysmon UtcTime · exit for this process GUID predates creation", marker
        if not first <= delta <= last:
            continue
        if kind == "startup":
            return "Startup at or between the records", marker
        if kind == "exit":
            if first < delta < last:
                return "Process exit between the records", marker
            tie = "Process exit at the same logged time. Order unresolved.", marker
        # Security and Sysmon can describe the same start at different
        # times. Only distinct, nonzero Sysmon GUIDs demonstrate reuse.
        if kind == "start" and item["guid"] and marker["guid"] and item["guid"] != marker["guid"]:
            if first < delta < last:
                return "Different Sysmon process GUID for the same PID", marker
            tie = "Different Sysmon process GUID at the same logged time. Order unresolved.", marker
    return tie


def _path_status(left, right):
    if not left or not right:
        return "missing"
    for image in (left, right):
        if (not re.match(r"(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+\\|\\Device\\[^\\]+\\)", image, re.I)
                or any(part in (".", "..") for part in image.split("\\"))):
            return "unresolved"
    # Expanding a character into multiple letters can conflate distinct paths.
    return "match" if windows_key(left) == windows_key(right) else "mismatch"


def page(db, args):
    """The caller selects a case row only. All correlation keys come from its EVTX metadata."""
    if (set(args) != {"id"} or not re.fullmatch(r"[1-9][0-9]{0,15}", str(args["id"]))
            or int(args["id"]) >= 2**53):
        raise ValueError("Select a task process record.")
    row = db.execute(f"""SELECT {_FIELDS} FROM events e JOIN sources s ON s.id=e.source_id
                       WHERE e.id=? AND s.kind=? AND e.action='Task process created'""",
                     (int(args["id"]), case.EVENTS)).fetchone()
    if not row:
        raise ValueError("Select a Scheduler process creation record.")
    try:
        anchor, when, start = _record(row, task=True)
        bounds = [(when + timedelta(seconds=n)).isoformat()[:19] for n in (-WINDOW, WINDOW + 1)]
    except (ValueError, OverflowError, RecursionError):
        raise ValueError("Scheduler 129 needs a valid computer, UTC time and child PID.") from None

    # Seek by whole seconds to include older cases with shorter UTC fractions.
    # Check the inclusive ±3 second interval below at the stored precision.
    n, = db.execute(f"SELECT count(*) FROM ({_NEAR})", (*bounds, MAX_ROWS + 1)).fetchone()
    notices = []
    if n > MAX_ROWS:
        notices.append(f"Only the first {MAX_ROWS:,} timeline rows in the search window were checked.")
    query = f"""SELECT {_FIELDS} FROM ({_NEAR}) t
                CROSS JOIN events e ON e.id=t.id CROSS JOIN sources s ON s.id=e.source_id
                WHERE s.kind=? AND e.action IN ({','.join('?' for _ in ACTIONS)})"""
    nearby, markers = [], []
    size = skipped = starts = 0
    for row in db.execute(query, (*bounds, MAX_ROWS, case.EVENTS, *ACTIONS)):
        if isinstance(row[2], str):
            size += len(row[2].encode("utf-8"))
        if size > MAX_BYTES:
            notices.append("The process metadata scan reached its size limit.")
            break
        try:
            item, _, ticks = _record(row)
        except (ValueError, RecursionError):
            skipped += 1
            continue
        delta = ticks - start
        if (abs(delta) > WINDOW * TICKS or computer_key(item["computer"]) != computer_key(anchor["computer"])
                or item["kind"] != "startup" and item["pid"] != anchor["pid"]):
            continue
        # Finish checking the bounded window even after filling the result
        # list. A later record can contradict an earlier candidate.
        if item["kind"] != "start" or item["guid"]:
            markers.append((delta, item))
        if item["kind"] != "start":
            continue
        starts += 1
        # Keep the nearest rows, not the earliest rows in the index walk.
        # The case row ID breaks display ties only, never lifetime ties.
        insort(nearby, (abs(delta), delta, item["id"], item))
        if len(nearby) > MAX_RESULTS:
            nearby.pop()
    if starts > MAX_RESULTS:
        notices.append(f"Showing the nearest {MAX_RESULTS} of {starts:,} creations checked by logged time.")
    matches, conflicts = [], []
    for _, delta, _, item in nearby:
        seconds, fraction = divmod(abs(delta), TICKS)
        item.update(delta_ticks=delta, delta_seconds=f"{'-' if delta < 0 else '+'}{seconds}.{fraction:07d}",
                    path_status=_path_status(anchor["image"], item["image"]))
        if conflict := _conflict(item, markers):
            reason, marker = conflict
            conflicts.append(dict(record=item, reason=reason, boundary=marker))
        else:
            matches.append(item)
    if skipped:
        notices.append(f"Skipped {skipped} incomplete or invalid comparison records in the search window.")
    return dict(anchor=anchor, candidates=matches, conflicts=conflicts, window_seconds=WINDOW, truncated=bool(notices),
                notice=" ".join(notices), limitation=LIMITATION)
