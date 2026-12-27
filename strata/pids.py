"""Read-only comparison of recorded process IDs. No inferred process ownership."""
from collections import Counter
import csv
from datetime import datetime, timezone
import io
import json
import re

from . import __version__, boots, case, clock, evtx, timeline
from .log_coverage import computer_key, correlation_computer_key
from .pid_events import ACTIONS, pid_number, project
from .review import distinct_fields, json_rows

PAGE_SIZE = 40
MAX_SCAN = 500_000
MAX_BYTES = 512 * 1024 * 1024
MAX_MATCHES = 20_000
MAX_RESULT_BYTES = 32 * 1024 * 1024
KINDS = ("start", "exit", "network", "task", "shell")
LIMITATION = ("A PID can be reused. Compare the source field, computer, process GUID, startup markers "
              "and both timestamps before attributing activity. Missing logs and clock changes can "
              "obscure ordering. A WinRM writer PID alone cannot identify the account running a process.")
_COLUMNS = ("id", "computer", "time", "event_time", "delta_seconds", "selected", "relation", "boot_id",
            "kind", "action", "event_id", "record_id", "pid", "pid_raw", "field", "role", "image", "guid",
            "account", "account_role", "logon_id", "provider", "channel", "source", "source_id", "sha256",
            "locator", "system_time_raw", "creation_filetime", "creation_status",
            "event_time_raw", "event_time_status")
_BASE = """SELECT e.id,e.time,e.action,
           CASE WHEN length(CAST(e.details AS BLOB))<=131072 THEN e.details END,
           s.id,CASE WHEN length(CAST(s.path AS BLOB))<=16384 THEN s.path END,
           CASE WHEN length(CAST(s.sha256 AS BLOB))=64 THEN s.sha256 END,
           CASE WHEN length(CAST(e.locator AS BLOB))<=16384 THEN e.locator END
           FROM sources s JOIN events e ON e.source_id=s.id WHERE s.kind=? AND """
_SCAN = _BASE + "e.action IN (" + ",".join("?" for _ in ACTIONS) + ") LIMIT ?"


def _record(values):
    eid, when, action, raw, source_id, source, sha, locator = values
    if (not isinstance(raw, str) or not isinstance(source, str) or not source
            or any(type(n) is not int or not 0 < n < 2**53 for n in (eid, source_id))):
        return None
    try:
        fields = json.loads(raw, object_pairs_hook=distinct_fields)
    except (ValueError, RecursionError):
        return None
    if not isinstance(fields, dict) or not computer_key(fields.get("Computer")):
        return None
    record = fields.get("Record ID")
    if type(record) is not int or not 0 < record < 2**64:
        return None
    role = project(action, fields)
    if not role:
        return None
    return dict(role, **evtx.clock_citation(fields),
                locator=locator if isinstance(locator, str) else None,
                id=eid, computer=fields["Computer"], time=boots.logged_utc(when), action=action,
                provider=fields["Provider"], channel=fields["Channel"], event_id=fields["Event ID"],
                record_id=str(record), source_id=source_id, source=source,
                sha256=sha if isinstance(sha, str) and re.fullmatch("[0-9a-fA-F]{64}", sha) else None)


def _read(db, notices):
    """Read only supported candidate actions. Disallow partial exports on a limit."""
    total = omitted = 0
    for i, values in enumerate(db.execute(_SCAN, (case.EVENTS, *ACTIONS, MAX_SCAN + 1))):
        if isinstance(values[3], str):
            total += len(values[3].encode("utf-8"))
        if i >= MAX_SCAN or total > MAX_BYTES:
            raise ValueError("Too many process observations. Review a smaller collection of logs.")
        row = _record(values)
        if row:
            yield row
        else:
            omitted += 1
    if omitted:
        notices.append(f"Skipped {omitted:,} candidate records across the case with unsupported or invalid fields.")


def _request(db, args):
    offset = args.get("offset", 0)
    if type(offset) not in (int, str) or not re.fullmatch("[0-9]{1,9}", str(offset)):
        raise ValueError("Invalid PID page.")
    keys = set(args) - {"offset"}
    if keys == {"anchor"}:
        eid = args["anchor"]
        if (type(eid) not in (int, str) or not re.fullmatch("[1-9][0-9]{0,15}", str(eid))
                or int(eid) >= 2**53):
            raise ValueError("Invalid selected event.")
        values = db.execute(_BASE + "e.id=?", (case.EVENTS, int(eid))).fetchone()
        anchor = _record(values) if values else None
        if not anchor:
            raise ValueError("Select an event with a supported PID role.")
        return anchor["computer"], anchor["pid"], anchor, int(offset)
    if keys == {"computer", "pid"} and computer_key(args["computer"]):
        pid = pid_number(args["pid"])
        if pid:
            return args["computer"], pid, None, int(offset)
    raise ValueError("Choose one event or a recorded computer and a positive PID.")


def _compare(rows, starts, anchor):
    """Keep even contradictory observations visible. Never select the nearest PID."""
    def position(row):
        if starts is not None and row["time"]:
            return starts.segment(row["computer"], row["time"])
        return None

    pivot = position(anchor) if anchor else None
    for row in rows:
        segment = position(row)
        row["boot_id"] = starts.preceding_id(row["computer"], segment) if segment else None
        row["selected"] = bool(anchor and row["id"] == anchor["id"])
        row["delta_seconds"] = None
        if anchor and row["time"] and anchor["time"]:
            row["delta_seconds"] = clock._format(clock._ticks(row["time"]) - clock._ticks(anchor["time"]))
        if not anchor:
            relation = ""
        elif row["selected"]:
            relation = "Selected record"
        elif segment is None or pivot is None:
            relation = "Startup context uncertain"
        elif segment != pivot:
            relation = "Different startup interval"
        elif anchor["guid"] and row["guid"]:
            relation = "Same process GUID" if row["guid"] == anchor["guid"] else "Different process GUID"
        else:
            relation = "PID only"
        row["relation"] = relation


def _security_reuse(rows):
    """Cite the first ordered start/exit/start for one host and PID in one Security log."""
    previous = {}
    for row in rows:  # Already sorted by logged time, then case row ID.
        if row["event_id"] not in (4688, 4689) or not row["time"]:
            continue
        source = row["source_id"]
        start, exit_row = previous.get(source, (None, None))
        previous[source] = exit_row, row
        if (start and start["event_id"] == row["event_id"] == 4688 and exit_row["event_id"] == 4689
                and start["time"] < exit_row["time"] < row["time"]
                and int(start["record_id"]) < int(exit_row["record_id"]) < int(row["record_id"])):
            return (f"Possible PID reuse. One Security log records creation (4688, row #{start['id']}), "
                    f"exit (4689, row #{exit_row['id']}) and another creation (4688, row #{row['id']}). "
                    "Check startup markers and clock changes before attributing other events.")


def _review(db, args):
    computer, pid, anchor, offset = _request(db, args)
    host = computer_key(computer)
    scoped = correlation_computer_key(computer, exact=True)
    rows, notices = [], []
    size = 0
    # A literal search can show the recorded spelling. A selected event
    # without a usable host cannot anchor any cross-record comparisons.
    source = (anchor,) if anchor and not scoped else _read(db, notices)
    for row in source:
        if row["pid"] != pid or computer_key(row["computer"]) != host:
            continue
        size += sum(len(v.encode("utf-8")) for v in row.values() if isinstance(v, str))
        if len(rows) >= MAX_MATCHES or size > MAX_RESULT_BYTES:
            raise ValueError("Too many PID matches. Review a smaller collection of logs.")
        rows.append(row)
    rows.sort(key=lambda r: (r["time"] is None, r["time"], r["id"]))
    starts = None
    if scoped:
        try:
            starts = boots.boundaries(db, exact=True)
            if starts.has_undated(scoped):
                notices.append(boots.UNDATED_STARTUP)
        except ValueError:
            notices.append("Startup context unavailable. Verify the original System and Security records.")
    else:
        notices.append("Unusable computer name. " + (
            "Only the selected event is shown." if anchor else
            "These are text and PID matches only. They may come from different computers."))
    _compare(rows, starts, anchor)
    counts = Counter(r["kind"] for r in rows)
    guids = Counter(r["guid"] for r in rows if r["kind"] == "start" and r["guid"])
    if scoped and (warning := _security_reuse(rows)):
        notices.append(warning)
    if scoped and len(guids) > 1:
        notices.append(f"Possible PID reuse. {len(guids):,} distinct process GUIDs appear on Sysmon starts.")
    if scoped and any(n > 1 for n in guids.values()):
        notices.append("Multiple starts share a process GUID. Check for overlapping logs or duplicate records.")
    if any(not r["boot_id"] for r in rows) and starts is not None:
        notices.append("Some records have no unique preceding startup marker.")
    if any(not r["time"] for r in rows):
        notices.append("Rows without a usable logged time appear last.")
    if any(not r["locator"] for r in rows):
        notices.append("Some records lack a usable source locator. Check the event record ID and source log.")
    if any(not r["sha256"] for r in rows):
        notices.append("Some records have no usable source hash. Verify the original logs.")
    if db.execute("SELECT 1 FROM sources WHERE kind=? AND issues>0 LIMIT 1", (case.EVENTS,)).fetchone():
        notices.append("Some event logs have import issues. Check Evidence coverage for gaps.")
    data = dict(computer=computer, pid=pid, anchor=anchor["id"] if anchor else None, total=len(rows),
                counts={k: counts[k] for k in KINDS}, start_guids=len(guids), notices=notices,
                limitation=LIMITATION)
    return data, rows, offset


def page(db, args):
    data, rows, offset = _review(db, args)
    return dict(data, limit=PAGE_SIZE, offset=offset, records=rows[offset:offset + PAGE_SIZE])


def export(db, args, fmt):
    if fmt not in ("csv", "json"):
        raise ValueError("Unsupported PID export format.")
    data, rows, _ = _review(db, args)
    if fmt == "json":
        title, = db.execute("SELECT title FROM info").fetchone()
        return json_rows(dict(data, case=title, strata=__version__,
                              exported_utc=datetime.now(timezone.utc).isoformat()), rows)
    return _csv(data, rows)


def _csv(data, rows):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow((*_COLUMNS, "anchor", "start_guids", "limitation", "notices"))
    yield buf.getvalue().encode("utf-8-sig")
    suffix = [data["anchor"], data["start_guids"], data["limitation"], " ".join(data["notices"])]
    for row in rows:
        buf.seek(0)
        buf.truncate()
        writer.writerow(timeline._spreadsheet(v) for v in [*(row[k] for k in _COLUMNS), *suffix])
        yield buf.getvalue().encode()
