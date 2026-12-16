"""Review program observations without joining records into inferred executions."""
import csv
import io
import json
import ntpath
import re
import sqlite3
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone

from . import __version__, case, evtx, task_xml, timeline

PAGE_SIZE = 50
# Each source has a single evidential role. No numeric confidence score.
SOURCES = {
    "Sysmon": (case.EVENTS, "Process creation", "Sysmon recorded a process creation. Check the image, host and process GUID."),
    "Security": (case.EVENTS, "Process creation", "Event 4688 records a new process. The creator and target accounts may differ."),
    "Scheduler 129": (case.EVENTS, "Process creation", "Task Scheduler recorded a process. Verify its host, "
                      "time and PID separately. This event does not establish action completion."),
    "Memory": (case.MEMORY, "Memory", "Process observed in a capture. The time, if present, is the recorded creation time."),
    "Prefetch": (case.PREFETCH, "Launch trace", "Retained run slot. A filename alone cannot locate a unique executable."),
    "PCA": (case.PCA, "Launch trace", "Compatibility Assistant launch entry. Verify user context separately."),
    "BAM": (case.BAM, "Activity", "SID-associated activity may reflect a start or exit. Device paths are preserved."),
    "DAM": (case.BAM, "Activity", "SID-associated activity. Verify the timing against process records."),
    "UserAssist": (case.USERASSIST, "Activity", "Explorer interaction in a profile. Shell activity alone cannot confirm a launch."),
    "Amcache": (case.AMCACHE, "Inventory", "Recorded file presence. The hash can cover only a prefix. Check other sources for a launch."),
    "Startup": (case.STARTUP, "Configuration", "Configured for startup. Check for independent evidence of execution."),
    "Services": (case.SERVICES, "Configuration", "Service configuration. A configured path cannot establish a launch."),
    "Task XML": (case.TASK_XML, "Configuration", "Executable in a task definition. Compare the task instance and process events."),
}
ROLES = {
    (case.EVENTS, evtx.SCHEDULER_EVENTS[129][0]): "Scheduler 129",
    (case.MEMORY, "Memory process observed"): "Memory",
    (case.MEMORY, "Memory session context"): "Memory",
    (case.PREFETCH, "Prefetch run"): "Prefetch",
    (case.PREFETCH, "Prefetch record"): "Prefetch",
    (case.PCA, "PCA application launch"): "PCA",
    (case.BAM, "BAM activity"): "BAM",
    (case.BAM, "DAM activity"): "DAM",
    (case.USERASSIST, "UserAssist activity"): "UserAssist",
    (case.AMCACHE, "Amcache file inventory"): "Amcache",
    (case.STARTUP, "Run entry"): "Startup",
    (case.STARTUP, "RunOnce entry"): "Startup",
    (case.SERVICES, "Service configuration snapshot"): "Services",
    (case.TASK_XML, "Scheduled task definition"): "Task XML",
}
SPECIAL = {
    "Memory session context": "Session environment in memory. A matching PID in another record may be reused.",
    "Prefetch record": "Prefetch metadata without a usable run timestamp. Check file integrity and warnings.",
}
SCHEMA = """
CREATE TABLE program_index (
    id INTEGER NOT NULL, program TEXT, name TEXT, key TEXT, location_type TEXT,
    source TEXT, category TEXT, time TEXT, identity TEXT, role TEXT, host TEXT, pid TEXT,
    view TEXT, sha1 TEXT, action TEXT, target_role TEXT NOT NULL,
    PRIMARY KEY (id,target_role)
) WITHOUT ROWID;
CREATE TABLE program_coverage (omitted INTEGER);
"""
LIMITATION = ("Each row is an observation. Matching names can refer to different programs, files, "
              "hosts or runs. Multiple service or task targets can share a case row ID. "
              "Multiple sources may describe one event. Counts are not launch totals.")


def _text(value):
    if (isinstance(value, str) and value.strip() not in ("", "-")
            and not re.search(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]", value)):
        return value


def _pid(value):
    return str(value) if type(value) is int else _text(value)


def _account(data, prefix):
    user = _text(data.get(prefix + "UserName"))
    domain = _text(data.get(prefix + "DomainName"))
    if user and domain and "\\" not in user and "@" not in user:
        return domain + "\\" + user
    return user or _text(data.get(prefix + "UserSid"))


def _classify(row, *, service_field=None, task_target=None):
    number, kind, action, path, when, raw = row
    source = ROLES.get((kind, action))
    if not source and (kind, action) != (case.EVENTS, "Process created"):
        return None
    try:
        data = raw if isinstance(raw, dict) else json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    program = _text(path)
    target_role = ""
    identity = role = host = pid = sha1 = None
    if kind == case.EVENTS:
        # Never use the fallback event label, parent image, image loaded, or
        # command-line fields to identify a newly created process.
        event = str(data.get("Provider")).casefold(), str(data.get("Event ID"))
        host = _text(data.get("Computer"))
        if source == "Scheduler 129":
            # Event 129 identifies a process, not a task instance or principal.
            # Never substitute the provider execution PID or the task engine PID.
            if event != ("microsoft-windows-taskscheduler", "129") or data.get("Category") != "Task":
                return None
            program = _text(data.get("Path"))
            if not program or evtx._image_name(program) != program:
                return None
            pid = _pid(evtx.scheduler_pid(data.get("ProcessID")))
        elif event == ("microsoft-windows-sysmon", "1"):
            source = "Sysmon"
            program = _text(data.get("Image"))
            identity, role = _text(data.get("User")), "Process user"
            pid = _pid(data.get("ProcessId"))
        elif event == ("microsoft-windows-security-auditing", "4688"):
            source = "Security"
            program = _text(data.get("NewProcessName"))
            identity, role = _account(data, "Target"), "Target"
            if not identity or identity == "S-1-0-0":
                identity, role = _account(data, "Subject"), "Creator"
            pid = _pid(data.get("NewProcessId"))
        else:
            return None
    elif kind == case.MEMORY:
        identity, role = _text(data.get("User name")), "Environment"
        pid = _pid(data.get("PID"))
    elif kind == case.BAM:
        identity, role = _text(data.get("User SID")), "SID"
    elif kind == case.AMCACHE:
        sha1 = _text(data.get("Amcache SHA-1"))
    elif kind == case.TASK_XML:
        if not task_target:
            return None
        program, position = task_target
        target_role = f"Task action {position}"
        identity, role = _text(data.get("Principal")), "Configured principal"
    elif kind in (case.STARTUP, case.SERVICES):
        target_role = service_field or "Image path"
        program = _text(data.get(target_role))
        if kind == case.SERVICES:
            identity, role = _text(data.get("Account")), "Configured account"
    if not program or len(program) > 32767 or not ntpath.basename(program):
        return None
    if source == "Prefetch":
        # The separate candidate path is inferred from file references.
        program = ntpath.basename(program)
    name = ntpath.basename(program)
    location_type = "Path" if name != program else "Name only"
    if ((kind == case.BAM and data.get("Target type") == "Identifier")
            or (kind == case.USERASSIST and name == program and
                not program.casefold().endswith((".exe", ".com", ".lnk", ".bat", ".cmd", ".scr")) and
                ("!" in program or program.startswith(("{", "UEME_", "Microsoft."))))):
        location_type = "Identifier"
    category = SOURCES[source][1]
    if category in ("Configuration", "Inventory"):
        when = None
    view = _text(data.get("Registry view")) if kind in (*case.REGISTRY_SOURCES, case.USERASSIST) else None
    return (number, program, name, name.casefold(), location_type, source, category, when, identity,
            role if identity else None, host, pid, view, sha1, action, target_role)


def _targets(row):
    if row[1] != case.TASK_XML:
        for field in (("Image path", "Service DLL") if row[1] == case.SERVICES else (None,)):
            yield _classify(row, service_field=field)
        return
    try:
        data = json.loads(row[-1])
    except (TypeError, ValueError, RecursionError):
        return
    if not isinstance(data, dict):
        return
    commands = data.get("Executables")
    order = data.get("Executable action numbers", [1])
    if not (isinstance(commands, list) and isinstance(order, list) and len(commands) == len(order) <= 32
            and all(type(n) is int and 1 <= n <= 32 for n in order) and len(set(order)) == len(order)):
        return
    for value, position in zip(commands, order):
        if program := task_xml.command(value):
            yield _classify((*row[:-1], data), task_target=(program, position))


def build_index(db, check=lambda: None, *, target=None):
    """Keep UI filtering off the full timeline. Only read relevant source families."""
    out = db if target is None else target
    out.executescript(SCHEMA)
    omitted = 0
    kinds = sorted({s[0] for s in SOURCES.values()})
    actions = sorted({a for _, a in ROLES} | {"Process created"})
    rows = db.execute(f"""SELECT e.id,s.kind,e.action,e.path,e.time,e.details
        FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind IN ({','.join('?' for _ in kinds)})
        AND e.action IN ({','.join('?' for _ in actions)})""", (*kinds, *actions))
    for raw in rows:
        check()
        matched = False
        for item in _targets(raw):
            if item is not None:
                out.execute("INSERT INTO program_index VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", item)
                matched = True
        if not matched:
            omitted += 1
    out.execute("INSERT INTO program_coverage VALUES (?)", (omitted,))
    out.execute("CREATE INDEX program_name ON program_index(key, time DESC, id)")
    out.execute("CREATE INDEX program_source ON program_index(source)")


@contextmanager
def _index(db):
    if any(col[1] == "target_role" for col in db.execute("PRAGMA table_info(program_index)")):
        yield db
        return
    # Compatibility with old, immutable cases. No work files beside evidence.
    scratch = sqlite3.connect(":memory:")
    try:
        build_index(db, target=scratch)
        yield scratch
    finally:
        scratch.close()


def _coverage(db, idx):
    totals = dict(idx.execute("SELECT source,count(*) FROM program_index GROUP BY source"))
    inputs, issues, partial = Counter(), Counter(), Counter()
    recovery = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='registry_recovery'").fetchone()
    if recovery:
        for kind, n in db.execute("""SELECT s.kind,count(*) FROM registry_recovery r
                JOIN sources s ON s.id=r.source_id WHERE json_extract(r.report,'$.state')='partial' GROUP BY s.kind"""):
            partial[kind] = n
    for kind, count, warnings in db.execute("SELECT kind,count(*),SUM(issues) FROM sources GROUP BY kind"):
        inputs[kind] = count
        issues[kind] = warnings or 0
    return [dict(source=source, category=category, kind=kind, n=totals.get(source, 0),
                 inputs=inputs[kind], issues=issues[kind], partial=partial[kind])
            for source, (kind, category, _) in SOURCES.items()]


def _options(args):
    accepted = {"q", "category", "source", "sort", "start", "end", "offset", "program", "location"}
    if set(args) - accepted:
        raise ValueError("Invalid program filter.")
    filters = {}
    for key, value in args.items():
        if value == "" or value is None:
            continue
        if key == "offset":
            if not str(value).isascii() or not str(value).isdigit() or not 0 <= int(value) < 2**63:
                raise ValueError("Invalid page offset.")
            filters[key] = int(value)
            continue
        if (not isinstance(value, str) or not value.strip() or "\0" in value
                or len(value) > (32767 if key in ("program", "location") else 512)):
            raise ValueError("Invalid program search.")
        if key == "source" and value not in SOURCES:
            raise ValueError("Invalid program source.")
        if key == "category" and value not in {s[1] for s in SOURCES.values()}:
            raise ValueError("Invalid evidence type.")
        if key == "sort" and value not in ("name", "count", "latest"):
            raise ValueError("Invalid order.")
        if key in ("start", "end"):
            value = timeline._second(value)
        if key == "program":
            value = value.casefold()
        if key == "q":
            value = value.strip()
        filters[key] = value
    if filters.get("start", "") > filters.get("end", "9999-12-31T23:59:59"):
        raise ValueError("The end precedes the start.")
    if "location" in filters and "program" not in filters:
        raise ValueError("Select a program before a location.")
    return filters


def _search(*values):
    return "\n".join(str(v).casefold().replace("/", "\\") for v in values if v is not None)


def _where(idx, options, *, locations=False):
    terms, params = [], []
    for key, field in (("category", "category"), ("source", "source"), ("program", "key"),
                       ("location", "program")):
        if key in options and not (locations and key == "location"):
            terms.append(field + "=?")
            params.append(options[key])
    if "q" in options:
        idx.create_function("program_search", 5, _search, deterministic=True)
        terms.append("instr(program_search(program,identity,host,pid,sha1),?) > 0")
        params.append(_search(options["q"]))
    for key, op, suffix in (("start", ">=", ".0000000Z"), ("end", "<=", ".9999999Z")):
        if key in options:
            terms.append("time" + op + "?")
            params.append(options[key] + suffix)
    return (" WHERE " + " AND ".join(terms) if terms else ""), params


def _summary(idx, filters, offset):
    where, params = _where(idx, filters)
    order = {"latest": "latest DESC,key", "name": "key", "count": "n DESC,key"}[filters.get("sort", "latest")]
    total, n = idx.execute("SELECT COUNT(DISTINCT key),COUNT(*) FROM program_index" + where, params).fetchone()
    items = case.rows(idx, """SELECT key,min(name) AS name,count(*) AS n,max(time) AS latest,
        COUNT(DISTINCT CASE WHEN location_type='Path' THEN program END) AS paths,
        SUM(location_type='Name only') AS bare,SUM(location_type='Identifier') AS identifiers
        FROM program_index""" + where + " GROUP BY key ORDER BY " + order + " LIMIT ? OFFSET ?",
        [*params, PAGE_SIZE, offset])
    if items:
        by_key = {item["key"]: {} for item in items}
        selected = " AND " if where else " WHERE "
        selected += "key IN (" + ",".join("?" for _ in items) + ")"
        for key, source, count in idx.execute("SELECT key,source,count(*) FROM program_index" + where +
                                               selected + " GROUP BY key,source", (*params, *by_key)):
            by_key[key][source] = count
        for item in items:
            item["sources"] = by_key[item["key"]]
    return dict(total=total, observations=n, items=items)


def _meaning(record):
    if record["target_role"] == "Service DLL":
        return "DLL configured for a service. Check module-load evidence before reporting that it loaded."
    return SPECIAL.get(record["action"], SOURCES[record["source"]][2])


def _records(idx, filters, offset=None):
    where, params = _where(idx, filters)
    # Sort observations by their own recorded times, not the summary order.
    select = "SELECT * FROM program_index" + where + " ORDER BY time DESC,id,target_role"
    if offset is not None:
        select += " LIMIT ? OFFSET ?"
        params.extend([PAGE_SIZE, offset])
    cursor = idx.execute(select, params)
    keys = [k[0] for k in cursor.description]
    for row in cursor:
        item = dict(zip(keys, row))
        item["meaning"] = _meaning(item)
        yield item


def _detail(db, idx, filters, offset):
    where, params = _where(idx, filters)
    n, = idx.execute("SELECT count(*) FROM program_index" + where, params).fetchone()
    scope, params = _where(idx, filters, locations=True)
    locations = case.rows(idx, "SELECT program AS path, min(location_type) AS location_type, count(*) AS n "
                          "FROM program_index" + scope + " GROUP BY program ORDER BY n DESC,program", params)
    records = list(_records(idx, filters, offset))
    if records:
        # Supply the exact hive or capture for attribution, never derive a
        # username from a profile directory or assume a current user.
        slots = ",".join("?" for _ in records)
        sources = dict(db.execute(f"""SELECT e.id,s.path FROM events e JOIN sources s ON s.id=e.source_id
                                  WHERE e.id IN ({slots})""", [r["id"] for r in records]))
        for r in records:
            r["artifact_path"] = sources.get(r["id"])
    return dict(total=n, observations=n, locations=locations, records=records)


def page(db, args):
    filters = _options(args)
    offset = filters.pop("offset", 0)
    with _index(db) as idx:
        results = (_detail(db, idx, filters, offset) if "program" in filters
                   else _summary(idx, filters, offset))
        omitted, = idx.execute("SELECT omitted FROM program_coverage").fetchone()
        return dict(results, page_size=PAGE_SIZE, offset=offset, coverage=_coverage(db, idx),
                    filters=filters, omitted=omitted, limitation=LIMITATION)


FIELDS = ("id", "name", "program", "location_type", "target_role", "source", "category", "action", "time",
          "identity", "role", "host", "pid", "view", "sha1", "meaning", "artifact_path",
          "locator", "sha256", "details")


def _cited(db, idx, filters):
    from .notebook import records
    from itertools import islice
    observations = _records(idx, filters)
    while batch := list(islice(observations, PAGE_SIZE)):
        evidence = {e["id"]: e for e in records(db, dict.fromkeys(item["id"] for item in batch))}
        for item in batch:
            e = evidence[item["id"]]
            item.update(artifact_path=e["source"], locator=e["locator"], sha256=e["sha256"],
                        details=e["details"])
            yield item


def _download(db, filters, fmt):
    with _index(db) as idx:
        rows = _cited(db, idx, filters)
        output = io.StringIO(newline="")
        if fmt == "csv":
            writer = csv.writer(output)
            output.write("\ufeff")
            writer.writerow(FIELDS)
            for record in rows:
                record["details"] = json.dumps(record["details"], ensure_ascii=False)
                writer.writerow(timeline._spreadsheet(record[k]) for k in FIELDS)
                if output.tell() >= 65536:
                    yield output.getvalue().encode()
                    output.seek(0)
                    output.truncate()
            yield output.getvalue().encode()
        else:
            title, = db.execute("SELECT title FROM info LIMIT 1").fetchone()
            omitted, = idx.execute("SELECT omitted FROM program_coverage").fetchone()
            head = dict(strata=__version__, case=title, exported_utc=datetime.now(timezone.utc).isoformat(),
                        filters=filters, limitation=LIMITATION, coverage=_coverage(db, idx), omitted=omitted)
            yield (json.dumps(head)[:-1] + ', "records": [\n').encode()
            prefix = ""
            for record in rows:
                output.write(prefix + json.dumps(record, ensure_ascii=False))
                prefix = ",\n"
                if output.tell() >= 65536:
                    yield output.getvalue().encode()
                    output.seek(0)
                    output.truncate()
            yield (output.getvalue() + "\n]}\n").encode()


def export(db, args, fmt):
    if fmt not in ("csv", "json"):
        raise ValueError("Unknown Programs export format.")
    filters = _options(args)
    filters.pop("offset", None)
    return _download(db, filters, fmt)
