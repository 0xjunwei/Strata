"""Index role-specific logon observations, preserving original event citations."""
from contextlib import closing
import csv
from datetime import datetime, timezone
import io
from itertools import groupby
import json
import re

from . import __version__, boots, case, timeline
from .log_coverage import computer_key
from .review import distinct_fields, json_rows
from .session_events import ACTIONS, project
from .session_groups import summarize

PAGE_SIZE = 40
MAX_EVENTS = 500_000
MAX_BYTES = 512 * 1024 * 1024
SCOPES = ("ended", "no_end", "no_start", "review")
LIMITATION = ("Groups use the recorded computer, local logon ID and available startup markers. "
              "Missing startups can hide ID reuse. Check log coverage and clock changes. "
              "A privilege assignment does not establish use, and a logoff request does not establish an end.")
_GROUP = ("id", "computer", "luid", "account", "sid", "logon_type", "address", "state",
          "first", "last", "start", "end", "observations", "processes", "privileges", "reconnects",
          "disconnects", "starts", "ends", "problems", "boot_id", "first_id", "start_id", "end_id")
_DETAIL = ("id", "time", "computer", "provider", "channel", "event_id", "record_id", "kind",
           "action", "role", "field", "luid", "account", "sid", "logon_type", "address", "image",
           "process_id", "station", "privileges", "auth", "conflict", "source", "source_id", "sha256")
_FROM = (" FROM sources s CROSS JOIN events e ON e.source_id=s.id WHERE s.kind=? AND e.action IN (" +
         ",".join("?" for _ in ACTIONS) + ")")
_QUERY = ("SELECT e.id,e.time,e.action,CASE WHEN length(CAST(e.details AS BLOB))<=65536 "
          "THEN e.details END" + _FROM)
_ROWS = """SELECT e.id,e.time,e.action,e.details,e.source_id,s.path,s.sha256,r.slot,r.stamp
           FROM session_rows r JOIN events e ON e.id=r.eid JOIN sources s ON s.id=e.source_id
           WHERE r.gid=? AND s.kind=? ORDER BY r.stamp,r.eid"""


def _project(action, raw):
    if not isinstance(raw, str):
        return {}, []
    try:
        fields = json.loads(raw, object_pairs_hook=distinct_fields)
    except (ValueError, RecursionError):
        return {}, []
    record = fields.get("Record ID") if isinstance(fields, dict) else None
    if type(record) is not int or not 0 < record < 2**64:
        return {}, []
    return fields, project(action, fields)


def _stage(db, starts, check):
    omitted = unplaced = observations = 0
    for i, (key, when, action, raw) in enumerate(db.execute(_QUERY, (case.EVENTS, *ACTIONS))):
        if i % 256 == 0:
            check()
        fields, roles = _project(action, raw)
        if not roles:
            omitted += 1
            continue
        host = fields.get("Computer")
        name = computer_key(host)
        stamp = boots.logged_utc(when)
        segment = starts.segment(host, stamp) if name and stamp else None
        marker = starts.preceding_id(host, segment)
        for slot, role in enumerate(roles):
            observations += 1
            unplaced += segment is None
            row = dict(role, computer=host if name else "", time=stamp, boot_id=marker,
                       unplaced=segment is None, id=key)
            # Negative segments deliberately isolate missing or tied observations.
            db.execute("INSERT INTO session_work VALUES(?,?,?,?,?,?,?)",
                       (name, row["luid"], segment if segment is not None else -key,
                        stamp, key, slot, json.dumps(row, separators=(",", ":"))))
    return observations, omitted, unplaced


def _members(db, gid, rows, check):
    for i, (_, _, _, stamp, eid, slot, raw) in enumerate(rows):
        if i and i % 256 == 0:
            check()
        row = json.loads(raw)
        needle = "\n".join(row[k] for k in ("computer", "luid", "account", "sid", "address", "image")).casefold()
        db.execute("INSERT INTO session_rows VALUES(?,?,?,?,?)", (eid, slot, gid, stamp, needle))
        yield row


def build_index(db, check=lambda: None):
    """Build once at import. Withhold the review if boundaries or size preclude a complete scan."""
    check()
    db.execute("""CREATE TABLE session_groups(id INTEGER PRIMARY KEY,host_key TEXT,luid TEXT,
                  logon_type TEXT,state TEXT,last TEXT,data_json TEXT)""")
    db.execute("CREATE TABLE session_rows(eid INTEGER,slot INTEGER,gid INTEGER,stamp TEXT,needle TEXT)")
    db.execute("CREATE TABLE session_coverage(events INTEGER,observations INTEGER,omitted INTEGER,"
               "unplaced INTEGER,limited INTEGER,reason TEXT)")
    count, size = db.execute("SELECT count(*),sum(length(CAST(e.details AS BLOB)))" + _FROM,
                             (case.EVENTS, *ACTIONS)).fetchone()
    reason = ""
    if count > MAX_EVENTS or (size or 0) > MAX_BYTES:
        reason = "Session review exceeds the import limit. Reimport a smaller set of logs."
    elif count:
        try:
            starts = boots.boundaries(db, check, exact=True)
        except ValueError:
            reason = "Startup evidence could not be checked reliably. Review the original startup logs."
    coverage = (0, count, 0)
    if count and not reason:
        db.execute("CREATE TEMP TABLE session_work(host,luid,segment,stamp,eid,slot,data)")
        try:
            coverage = _stage(db, starts, check)
            with closing(db.execute("SELECT * FROM session_work ORDER BY host,luid,segment,stamp,eid,slot")) as ordered:
                for gid, ((host, luid, _), rows) in enumerate(groupby(ordered, key=lambda r: r[:3]), 1):
                    if gid % 256 == 0:
                        check()
                    summary = summarize(_members(db, gid, rows, check))
                    summary["id"] = gid
                    db.execute("INSERT INTO session_groups VALUES(?,?,?,?,?,?,?)",
                               (gid, host, luid, summary["logon_type"], summary["state"], summary["last"],
                                json.dumps(summary, separators=(",", ":"))))
        finally:
            db.execute("DROP TABLE session_work")
    check()
    db.execute("CREATE INDEX session_event ON session_rows(eid,gid)")
    db.execute("CREATE INDEX session_detail ON session_rows(gid,stamp,eid)")
    db.execute("CREATE INDEX session_recent ON session_groups(last DESC,id)")
    db.execute("INSERT INTO session_coverage VALUES(?,?,?,?,?,?)", (count, *coverage, int(bool(reason)), reason))


def _number(value, offset=False):
    if type(value) not in (str, int) or not re.fullmatch(r"[0-9]{1,9}" if offset else r"[1-9][0-9]{0,15}", str(value)):
        raise ValueError("Invalid session selection.")
    number = int(value)
    if number >= 2**53:
        raise ValueError("Session selection is out of range.")
    return number


def _filters(args):
    if set(args) - {"group", "anchor", "offset", "scope", "computer", "q", "logon_type"}:
        raise ValueError("Unknown session filter.")
    offset = _number(args.get("offset", 0), True)
    for key in ("group", "anchor"):
        if key in args:
            if set(args) - {key, "offset"}:
                raise ValueError("Select a single session pivot.")
            return {key: _number(args[key])}, offset
    if args.get("scope", "all") not in ("all", *SCOPES):
        raise ValueError("Invalid session scope.")
    if "computer" in args and not computer_key(args["computer"]):
        raise ValueError("Invalid recorded computer.")
    if "q" in args:
        q = args["q"]
        if not isinstance(q, str) or not q.strip() or not q.isprintable() or len(q) > 255:
            raise ValueError("Invalid search text.")
    if "logon_type" in args:
        value = args["logon_type"]
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,3}", value):
            raise ValueError("Invalid logon type.")
    return {k: v for k, v in args.items() if k != "offset"}, offset


def _observations(cursor, group):
    for key, when, action, raw, source_id, path, sha, slot, stamp in cursor:
        data, roles = _project(action, raw)
        if (type(slot) is not int or not 0 <= slot < len(roles) or roles[slot]["luid"] != group["luid"]
                or computer_key(data.get("Computer")) != computer_key(group["computer"])
                or stamp != boots.logged_utc(when)):
            raise ValueError("Session index does not match the event. Reimport the case.")
        yield dict(roles[slot], id=key, time=stamp, action=action, event_id=data["Event ID"],
                   provider=data["Provider"], channel=data["Channel"], record_id=str(data["Record ID"]),
                   computer=data["Computer"] if computer_key(data.get("Computer")) else "",
                   source_id=source_id, source=path, sha256=sha)


def _groups(db, filters, data, window):
    where, params = [], []
    if "anchor" in filters:
        where.append("id IN (SELECT gid FROM session_rows WHERE eid=?)")
        params.append(filters["anchor"])
    if "computer" in filters:
        where.append("host_key=?")
        params.append(computer_key(filters["computer"]))
    if "logon_type" in filters:
        where.append("logon_type=?")
        params.append(filters["logon_type"])
    if "q" in filters:
        where.append("id IN (SELECT gid FROM session_rows WHERE instr(needle,?)>0)")
        params.append(filters["q"].casefold())
    sql = " FROM session_groups" + (" WHERE " + " AND ".join(where) if where else "")
    data["counts"].update(db.execute("SELECT state,count(*)" + sql + " GROUP BY state", params))
    scope = filters.get("scope", "all")
    if scope != "all":
        sql += (" AND " if where else " WHERE ") + "state=?"
        params.append(scope)
        data["total"] = data["counts"][scope]
    else:
        data["total"] = sum(data["counts"].values())
    if "anchor" in filters and not data["total"]:
        data["notices"].append("This record has no supported, usable session role.")
    cursor = db.execute("SELECT data_json" + sql + " ORDER BY last DESC,id LIMIT ? OFFSET ?", (*params, *window))
    return (json.loads(raw) for raw, in cursor)


def _selection(db, args, *, exporting=False):
    filters, offset = _filters(args)
    anchor = filters.get("anchor")
    if anchor is not None and not db.execute("SELECT 1 FROM events WHERE id=?", (anchor,)).fetchone():
        raise ValueError("Unknown event.")
    notices = []
    coverage = dict(events=0, observations=0, omitted=0, unplaced=0, limited=False)
    data = dict(total=0, counts=dict.fromkeys(SCOPES, 0), filters=filters, anchor=anchor, group=None,
                notices=notices, limitation=LIMITATION, coverage=coverage)
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_coverage'").fetchone():
        if "group" in filters:
            raise ValueError("No session index.")
        notices.append("Reimport the evidence into a new case to review logon sessions. This case has no session index.")
        return data, (), offset
    events, observations, omitted, unplaced, limited, reason = db.execute("SELECT * FROM session_coverage").fetchone()
    coverage.update(events=events, observations=observations, omitted=omitted, unplaced=unplaced, limited=bool(limited))
    if reason:
        notices.append(reason)
    elif not events:
        notices.append("No supported session events were indexed. Check Security and Sysmon coverage.")
    elif omitted:
        notices.append(f"{omitted:,} events lacked a usable role or logon ID. Check the original events.")
    if unplaced:
        notices.append(f"{unplaced:,} observations could not be placed reliably and were kept separate.")
    if db.execute("SELECT 1 FROM sources WHERE kind=? AND issues>0 LIMIT 1", (case.EVENTS,)).fetchone():
        notices.append("Some event logs have import issues. Check Evidence coverage for gaps.")
    window = (-1, 0) if exporting else (PAGE_SIZE, offset)
    if "group" in filters:
        gid = filters["group"]
        found = db.execute("SELECT data_json FROM session_groups WHERE id=?", (gid,)).fetchone()
        if not found:
            raise ValueError("Unknown session group.")
        data["group"] = group = json.loads(found[0])
        data["total"] = group["observations"]
        cursor = db.execute(_ROWS + " LIMIT ? OFFSET ?", (gid, case.EVENTS, *window))
        return data, _observations(cursor, group), offset
    return data, _groups(db, filters, data, window), offset


def page(db, args):
    data, rows, offset = _selection(db, args)
    return dict(data, limit=PAGE_SIZE, offset=offset, records=list(rows))


def export(db, args, fmt):
    if fmt not in ("csv", "json"):
        raise ValueError("Unsupported session export format.")
    data, rows, _ = _selection(db, args, exporting=True)
    if fmt == "json":
        title, = db.execute("SELECT title FROM info").fetchone()
        return json_rows(dict(data, case=title, strata=__version__,
                              exported_utc=datetime.now(timezone.utc).isoformat()), rows)
    return _csv(data, rows)


def _csv(data, rows):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    group = data["group"]
    columns = _DETAIL if group else _GROUP
    writer.writerow((*columns, "group_id", "filters", "limitation", "notices"))
    yield buf.getvalue().encode("utf-8-sig")
    suffix = [json.dumps(data["filters"]), data["limitation"], " ".join(data["notices"])]
    for row in rows:
        buf.seek(0)
        buf.truncate()
        values = [" ".join(row[k]) if k == "problems" else row[k] for k in columns]
        writer.writerow(timeline._spreadsheet(v) for v in [*values, (group or row)["id"], *suffix])
        yield buf.getvalue().encode()
