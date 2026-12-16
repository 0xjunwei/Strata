"""Check one Scheduler 129 against nearby process creation records in this case."""
import json
import re
from datetime import datetime, timedelta

from . import case, evtx


WINDOW = 3
TICKS = 10_000_000
MAX_ROWS = 50_000
MAX_BYTES = 16 * 1024 * 1024
MAX_RESULTS = 50
SCHEDULER = "microsoft-windows-taskscheduler"
PROCESSES = {
    ("microsoft-windows-sysmon", "1"): ("ProcessId", "Image"),
    ("microsoft-windows-security-auditing", "4688"): ("NewProcessId", "NewProcessName"),
}
LIMITATION = ("Candidates share a computer name and child PID within ±3 seconds. "
              "Paths are compared as recorded, ignoring case. PID reuse, duplicate logs and clock "
              "differences can mislead. A matching path does not establish task attribution. "
              "Missing records do not rule out execution.")

# Bound the time-index walk itself, even if the window holds mostly unrelated
# filesystem events. Keep an extra sentinel row to detect an incomplete scan.
_NEAR = """SELECT id FROM events WHERE time>=? AND time<? ORDER BY time,id LIMIT ?"""
_FIELDS = """e.id,CASE WHEN length(CAST(e.time AS BLOB))<=28 THEN e.time END,
             CASE WHEN length(CAST(e.details AS BLOB))<=131072 THEN e.details END,
             substr(s.path,1,4097),substr(s.sha256,1,65),substr(e.locator,1,1025)"""


def _pid(value, *, decimal=False):
    if not decimal and isinstance(value, str) and re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", value):
        value = int(value, 16)
    if evtx.scheduler_pid(value) is not None:
        return int(value)


def _utc(stamp):
    # Use an integer epoch throughout so neither boundary loses its last tick.
    if not isinstance(stamp, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z", stamp):
        raise ValueError
    moment = datetime.fromisoformat(stamp)
    seventh = int(stamp[26]) if len(stamp) == 28 else 0
    ticks = ((moment - evtx.EPOCH) // timedelta(microseconds=1)) * 10 + seventh
    return moment, ticks


def _record(row, *, task=False):
    key, stamp, raw, source, sha, locator = row
    if (not 0 < key < 2**53 or not isinstance(raw, str) or
            not isinstance(source, str) or not 0 < len(source) <= 4096 or
            sha is not None and (not isinstance(sha, str) or len(sha) > 64) or
            locator is not None and (not isinstance(locator, str) or len(locator) > 1024)):
        raise ValueError
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError
    host, provider = data.get("Computer"), data.get("Provider")
    if (not isinstance(provider, str) or not isinstance(host, str) or not 0 < len(host) <= 255
            or host == "-" or not host.isprintable() or re.search(r"\s", host)):
        raise ValueError
    code = str(data.get("Event ID"))
    if task:
        channel = data.get("Channel")
        if (provider.casefold() != SCHEDULER or code != "129" or data.get("Category") != "Task"
                or not isinstance(channel, str) or channel.casefold() != SCHEDULER + "/operational"):
            raise ValueError
        pid_field, image_field = "ProcessID", "Path"
    else:
        fields = PROCESSES.get((provider.casefold(), code))
        if not fields or data.get("Category") != "Process":
            raise ValueError
        pid_field, image_field = fields
    pid = _pid(data.get(pid_field), decimal=task)
    if not pid:
        raise ValueError
    moment, ticks = _utc(stamp)
    image = evtx._image_name(data.get(image_field))
    if image and not image.isprintable():
        image = None
    return dict(id=key, provider=provider, event_id=int(code), computer=host, pid=pid,
                time=stamp, image=image, source=source, sha256=sha, locator=locator), moment, ticks


def _path_status(left, right):
    if not left or not right:
        return "missing"
    for image in (left, right):
        if (not re.match(r"(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+\\|\\Device\\[^\\]+\\)", image, re.I)
                or any(part in (".", "..") for part in image.split("\\"))):
            return "unresolved"
    return "match" if left.casefold() == right.casefold() else "mismatch"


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
                WHERE s.kind=? AND e.action='Process created'"""
    matches = []
    size = skipped = 0
    for row in db.execute(query, (*bounds, MAX_ROWS, case.EVENTS)):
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
        if (abs(delta) > WINDOW * TICKS or item["pid"] != anchor["pid"]
                or item["computer"].casefold() != anchor["computer"].casefold()):
            continue
        seconds, fraction = divmod(abs(delta), TICKS)
        item.update(delta_ticks=delta, delta_seconds=f"{'-' if delta < 0 else '+'}{seconds}.{fraction:07d}",
                    path_status=_path_status(anchor["image"], item["image"]))
        matches.append(item)
        if len(matches) > MAX_RESULTS:
            notices.append(f"More than {MAX_RESULTS} candidates. Only the first {MAX_RESULTS} are shown.")
            matches.pop()
            break
    if skipped:
        notices.append(f"Skipped {skipped} incomplete or invalid process records in the search window.")
    matches.sort(key=lambda item: (abs(item["delta_ticks"]), item["delta_ticks"], item["id"]))
    return dict(anchor=anchor, candidates=matches, window_seconds=WINDOW, truncated=bool(notices),
                notice=" ".join(notices), limitation=LIMITATION)
