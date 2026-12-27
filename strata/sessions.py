"""Index role-specific logon observations, preserving original event citations."""
from contextlib import closing, contextmanager
import csv
from datetime import datetime, timezone
import io
from itertools import chain, groupby
import json
import re
import sqlite3

from . import __version__, boots, case, evtx, observables, timeline
from .log_coverage import computer_key, correlation_computer_key
from .review import distinct_fields, json_rows
from .session_events import ACTIONS, project, station_account_warning
from .session_groups import summarize

PAGE_SIZE = 40
_ACCOUNT_POLICY = 2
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
           "process_id", "station", "privileges", "auth", "conflict", "source", "source_id", "sha256",
           "locator", "recorded_luid", "system_time_raw", "creation_filetime", "creation_status",
           "event_time_raw", "event_time_status", "omitted_logon_fields", "account_warning",
           "account_name", "account_domain")
_FROM = (" FROM sources s CROSS JOIN events e ON e.source_id=s.id WHERE s.kind=? AND e.action IN (" +
         ",".join("?" for _ in ACTIONS) + ")")
_QUERY = ("SELECT e.id,e.time,e.action,CASE WHEN length(CAST(e.details AS BLOB))<=65536 "
          "THEN e.details END" + _FROM)
_ROWS = """SELECT e.id,e.time,e.action,e.details,e.source_id,s.path,s.sha256,r.slot,r.stamp,e.locator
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
    roles = project(action, fields)
    for role in roles:
        role["account_warning"] = _account_warning(fields, role["field"])
    return fields, roles


def _account_warning(data, field):
    omitted = evtx.omitted_logon_fields(data)
    if data.get("Event ID") in (4778, 4779):
        roles = [("AccountName", "AccountDomain", None)]
    else:
        roles = [(prefix + "UserName", prefix + "DomainName", prefix + "UserSid")
                 for prefix in ("Subject", "Target") if prefix + "LogonId" in field]
    for user_key, domain_key, sid_key in roles:
        if any(key in omitted for key in (user_key, domain_key, sid_key)):
            return "Multiple or ambiguous logon identity fields. Check the source record."
        if user_key == "AccountName" and (warning := station_account_warning(data)):
            return warning
        user, domain = data.get(user_key), data.get(domain_key)
        if (isinstance(user, str) and ("@" in user or "\\" in user) and domain
                and not observables.account_components(user, domain, computer_key(data.get("Computer")))):
            return "The inline account and separate domain cannot be reconciled."
    return ""


def _recorded_luid(data, field):
    # A 4688 can have two spellings of one ID, one per role.
    keys = field.split(" + ")
    values = [str(evtx.session_id(data[key])) for key in keys]
    if len(keys) == 1:
        return values[0]
    return " · ".join(f"{key}={value}" for key, value in zip(keys, values))


def _stage(source, db, starts, check):
    omitted = unplaced = observations = 0
    for i, (key, when, action, raw) in enumerate(source.execute(_QUERY, (case.EVENTS, *ACTIONS))):
        if i % 256 == 0:
            check()
        fields, roles = _project(action, raw)
        if not roles:
            omitted += 1
            continue
        host = fields.get("Computer")
        name = computer_key(host)
        stamp = boots.logged_utc(when)
        usable = correlation_computer_key(host, exact=True)
        segment = starts.segment(host, stamp) if usable and stamp else None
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
        fields = ("computer", "luid", "account", "sid", "address", "image", "account_name", "account_domain")
        needle = "\n".join(row[k] for k in fields).casefold()
        db.execute("INSERT INTO session_rows VALUES(?,?,?,?,?)", (eid, slot, gid, stamp, needle))
        yield row


def build_index(db, check=lambda: None, *, target=None):
    """Write the review index at import, or to a separate scratch database for older cases."""
    check()
    source = db
    if target is not None:
        db = target
    db.execute("""CREATE TABLE session_groups(id INTEGER PRIMARY KEY,host_key TEXT,luid TEXT,
                  logon_type TEXT,state TEXT,last TEXT,data_json TEXT)""")
    db.execute("CREATE TABLE session_rows(eid INTEGER,slot INTEGER,gid INTEGER,stamp TEXT,needle TEXT)")
    db.execute("CREATE TABLE session_coverage(events INTEGER,observations INTEGER,omitted INTEGER,"
               "unplaced INTEGER,limited INTEGER,reason TEXT,host_policy INTEGER,account_policy INTEGER,"
               "startup_policy INTEGER)")
    count, size = source.execute("SELECT count(*),sum(length(CAST(e.details AS BLOB)))" + _FROM,
                                 (case.EVENTS, *ACTIONS)).fetchone()
    reason = ""
    if count > MAX_EVENTS or (size or 0) > MAX_BYTES:
        reason = "Session review exceeds the import limit. Reimport a smaller set of logs."
    elif count:
        try:
            starts = boots.boundaries(source, check, exact=True)
        except ValueError:
            reason = "Startup evidence could not be checked reliably. Review the original startup logs."
    coverage = (0, count, 0)
    if count and not reason:
        db.execute("CREATE TEMP TABLE session_work(host,luid,segment,stamp,eid,slot,data)")
        try:
            coverage = _stage(source, db, starts, check)
            with closing(db.execute("SELECT * FROM session_work ORDER BY host,luid,segment,stamp,eid,slot")) as ordered:
                for gid, ((host, luid, _), rows) in enumerate(groupby(ordered, key=lambda r: r[:3]), 1):
                    if gid % 256 == 0:
                        check()
                    summary = summarize(_members(db, gid, rows, check))
                    # An undated marker is a coverage gap, never an ordering
                    # boundary. Retain both endpoints and the original row IDs.
                    if summary["observations"] > 1 and starts.has_undated(host):
                        summary["state"] = "review"
                        summary["problems"].append(boots.UNDATED_STARTUP)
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
    db.execute("INSERT INTO session_coverage VALUES(?,?,?,?,?,?,1,?,1)",
               (count, *coverage, int(bool(reason)), reason, _ACCOUNT_POLICY))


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
    for key, when, action, raw, source_id, path, sha, slot, stamp, locator in cursor:
        data, roles = _project(action, raw)
        if (type(slot) is not int or not 0 <= slot < len(roles) or roles[slot]["luid"] != group["luid"]
                or computer_key(data.get("Computer")) != computer_key(group["computer"])
                or stamp != boots.logged_utc(when)):
            raise ValueError("Session index does not match the event. Reimport the case.")
        yield dict(roles[slot], id=key, time=stamp, action=action, event_id=data["Event ID"],
                   provider=data["Provider"], channel=data["Channel"], record_id=str(data["Record ID"]),
                   computer=data["Computer"] if computer_key(data.get("Computer")) else "",
                   source_id=source_id, source=path, sha256=sha, locator=locator,
                   recorded_luid=_recorded_luid(data, roles[slot]["field"]),
                   omitted_logon_fields=", ".join(evtx.omitted_logon_fields(data)),
                   **evtx.clock_citation(data))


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


@contextmanager
def _index(db):
    # Preserve existing group IDs on unaffected cases. Old indexes can have
    # complete-looking sessions joined by a repeated placeholder computer.
    columns = {row[1] for row in db.execute("PRAGMA table_info(session_coverage)")}
    unsafe = False
    if columns and "host_policy" not in columns:
        with closing(db.execute("SELECT DISTINCT host_key FROM session_groups WHERE host_key<>''")) as hosts:
            unsafe = any(not correlation_computer_key(host, exact=True) for host, in hosts)
    policy = None
    if "account_policy" in columns and not unsafe:
        row = db.execute("SELECT account_policy FROM session_coverage LIMIT 1").fetchone()
        if row is None:
            unsafe = True
        else:
            policy = row[0]
    if columns and not unsafe and policy != _ACCOUNT_POLICY:
        # Earlier policies could lose a conflicting domain or silently drop an
        # unusable station identity. Check only indexed session members.
        actions = tuple(evtx.PROVIDERS["microsoft-windows-security-auditing"][code][1] for code in (4778, 4779))
        unsafe = db.execute("""SELECT 1 FROM session_rows r CROSS JOIN events e ON e.id=r.eid
                               WHERE e.action IN (?,?) LIMIT 1""", actions).fetchone() is not None
    if columns and not unsafe and "startup_policy" not in columns:
        # Older indexes did not flag groups spanning a possible restart.
        # Inspect only startup clocks using the boot activity index. Recheck
        # the provider, channel and host in the normal bounded builder.
        labels = {label for _, kind, label in evtx.BOOT_EVENTS.values() if kind == "start"}
        query = ("SELECT CASE WHEN length(CAST(time AS BLOB))<=40 THEN time END FROM events WHERE "
                 + case.BOOT_PREDICATE + " AND action IN (" + ",".join("?" * len(labels)) + ") LIMIT ?")
        with closing(db.execute(query, (*labels, boots.MAX_ROWS + 1))) as markers:
            unsafe = any(i >= boots.MAX_ROWS or not boots.logged_utc(t) for i, (t,) in enumerate(markers))
    if unsafe:
        with closing(sqlite3.connect(":memory:")) as scratch:
            scratch.execute("PRAGMA temp_store=MEMORY")
            build_index(db, target=scratch)
            yield scratch
        return
    yield db


def _detail_rows(db, idx, gid, window):
    if idx is db:
        yield from db.execute(_ROWS + " LIMIT ? OFFSET ?", (gid, case.EVENTS, *window))
        return
    # Only the derived membership is in memory. Read each citation by its
    # original case row ID, never by a potentially stale legacy group ID.
    for key, slot, stamp in idx.execute("""SELECT eid,slot,stamp FROM session_rows WHERE gid=?
                                          ORDER BY stamp,eid LIMIT ? OFFSET ?""", (gid, *window)):
        yield from db.execute("""SELECT e.id,e.time,e.action,e.details,e.source_id,s.path,s.sha256,?,?,e.locator
                                 FROM events e JOIN sources s ON s.id=e.source_id WHERE e.id=? AND s.kind=?""",
                              (slot, stamp, key, case.EVENTS))


def _selection(db, idx, filters, offset, *, exporting=False):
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
    if idx is not db:
        notices.append("Rechecked session grouping in memory. Use case row IDs to verify these groups.")
    events, observations, omitted, unplaced, limited, reason = idx.execute(
        "SELECT events,observations,omitted,unplaced,limited,reason FROM session_coverage").fetchone()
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
        found = idx.execute("SELECT data_json FROM session_groups WHERE id=?", (gid,)).fetchone()
        if not found:
            raise ValueError("Unknown session group.")
        data["group"] = group = json.loads(found[0])
        data["total"] = group["observations"]
        return data, _observations(_detail_rows(db, idx, gid, window), group), offset
    return data, _groups(idx, filters, data, window), offset


def page(db, args):
    filters, offset = _filters(args)
    with _index(db) as idx:
        data, rows, offset = _selection(db, idx, filters, offset)
        return dict(data, limit=PAGE_SIZE, offset=offset, records=list(rows))


def export(db, args, fmt):
    if fmt not in ("csv", "json"):
        raise ValueError("Unsupported session export format.")
    # Validate before the web layer sends headers, and retain the scratch
    # index only for the lifetime of the export.
    stream = _download(db, args, fmt)
    return chain((next(stream),), stream)


def _download(db, args, fmt):
    filters, offset = _filters(args)
    with _index(db) as idx:
        data, rows, _ = _selection(db, idx, filters, offset, exporting=True)
        if fmt == "json":
            title, = db.execute("SELECT title FROM info").fetchone()
            yield from json_rows(dict(data, case=title, strata=__version__,
                                      exported_utc=datetime.now(timezone.utc).isoformat()), rows)
        else:
            yield from _csv(data, rows)


def _csv(data, rows):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    group = data["group"]
    columns = _DETAIL if group else _GROUP
    context = ("group_state", "group_problems") if group else ()
    writer.writerow((*columns, "group_id", "filters", "limitation", "notices", *context))
    yield buf.getvalue().encode("utf-8-sig")
    suffix = [json.dumps(data["filters"]), data["limitation"], " ".join(data["notices"])]
    if group:
        suffix.extend([group["state"], " ".join(group["problems"])])
    for row in rows:
        buf.seek(0)
        buf.truncate()
        values = [" ".join(row[k]) if k == "problems" else row[k] for k in columns]
        writer.writerow(timeline._spreadsheet(v) for v in [*values, (group or row)["id"], *suffix])
        yield buf.getvalue().encode()
