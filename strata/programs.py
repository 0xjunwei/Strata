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

from . import __version__, case, evtx, memory, task_xml, timeline
from .observables import windows_key
from .report import service_configuration
from .review import distinct_fields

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
CREATE TABLE program_coverage (omitted INTEGER, channel_conflicts INTEGER);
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


def _event_key(data):
    # Older indexes can contain an event number stored as decimal text.
    return str(data.get("Provider")).lower(), str(data.get("Event ID"))


def _channel_conflict(data):
    # A legacy case may lack the channel. An explicitly different channel
    # cannot substantiate this provider's process-creation interpretation.
    event = _event_key(data)
    if event == ("microsoft-windows-sysmon", "1"):
        return not evtx.sysmon_channel(data)
    if event == ("microsoft-windows-security-auditing", "4688"):
        return not evtx.security_channel(data)
    if event == ("microsoft-windows-taskscheduler", "129"):
        return not evtx.scheduler_channel(data)
    return False


def _classify(row, *, service_field=None, task_target=None):
    number, kind, action, path, when, data = row
    source = ROLES.get((kind, action))
    if not source and (kind, action) != (case.EVENTS, "Process created"):
        return None
    program = _text(path)
    target_role = ""
    identity = role = host = pid = sha1 = None
    if kind == case.EVENTS:
        # Never use the fallback event label, parent image, image loaded, or
        # command-line fields to identify a newly created process.
        event = _event_key(data)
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
    category = "Metadata" if action == "Prefetch record" else SOURCES[source][1]
    if category in ("Configuration", "Inventory", "Metadata"):
        when = None
    view = _text(data.get("Registry view")) if kind in (*case.REGISTRY_SOURCES, case.USERASSIST) else None
    return (number, program, name, windows_key(name), location_type, source, category, when, identity,
            role if identity else None, host, pid, view, sha1, action, target_role)


def _targets(row):
    if row[1] != case.TASK_XML:
        for field in (("Image path", "Service DLL") if row[1] == case.SERVICES else (None,)):
            yield _classify(row, service_field=field)
        return
    data = row[-1]
    commands = data.get("Executables")
    order = data.get("Executable action numbers", [1])
    if not (isinstance(commands, list) and isinstance(order, list) and len(commands) == len(order) <= 32
            and all(type(n) is int and 1 <= n <= 32 for n in order) and len(set(order)) == len(order)):
        return
    for value, position in zip(commands, order):
        if program := task_xml.command(value):
            yield _classify(row, task_target=(program, position))


def build_index(db, check=lambda: None, *, target=None):
    """Keep UI filtering off the full timeline. Only read relevant source families."""
    out = db if target is None else target
    out.executescript(SCHEMA)
    omitted = channel_conflicts = 0
    kinds = sorted({s[0] for s in SOURCES.values()})
    actions = sorted({a for _, a in ROLES} | {"Process created"})
    rows = db.execute(f"""SELECT e.id,s.kind,e.action,e.path,e.time,e.details
        FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind IN ({','.join('?' for _ in kinds)})
        AND e.action IN ({','.join('?' for _ in actions)})""", (*kinds, *actions))
    for raw in rows:
        check()
        try:
            data = json.loads(raw[-1], object_pairs_hook=distinct_fields)
        except (TypeError, ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            omitted += 1
            continue
        if raw[1] == case.EVENTS and _channel_conflict(data):
            omitted += 1
            channel_conflicts += 1
            continue
        matched = False
        for item in _targets((*raw[:-1], data)):
            if item is not None:
                out.execute("INSERT INTO program_index VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", item)
                matched = True
        if not matched:
            omitted += 1
    out.execute("INSERT INTO program_coverage VALUES (?,?)", (omitted, channel_conflicts))
    out.execute("CREATE INDEX program_name ON program_index(key, time DESC, id)")
    out.execute("CREATE INDEX program_source ON program_index(source)")


@contextmanager
def _index(db):
    # Earlier indexes used expanding case folds and lacked channel checks.
    if any(col[1] == "channel_conflicts" for col in db.execute("PRAGMA table_info(program_coverage)")):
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
    metadata, = idx.execute("SELECT count(*) FROM program_index WHERE source='Prefetch' AND action='Prefetch record'").fetchone()
    categories = {}
    if metadata:
        categories["Prefetch"] = "Metadata" if metadata == totals["Prefetch"] else "Launch trace and metadata"
    inputs, issues, partial = Counter(), Counter(), Counter()
    recovery = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='registry_recovery'").fetchone()
    if recovery:
        for kind, n in db.execute("""SELECT s.kind,count(*) FROM registry_recovery r
                JOIN sources s ON s.id=r.source_id WHERE json_extract(r.report,'$.state')='partial' GROUP BY s.kind"""):
            partial[kind] = n
    for kind, count, warnings in db.execute("SELECT kind,count(*),SUM(issues) FROM sources GROUP BY kind"):
        inputs[kind] = count
        issues[kind] = warnings or 0
    return [dict(source=source, category=categories.get(source, category), kind=kind, n=totals.get(source, 0),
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
        if key == "category" and value not in {s[1] for s in SOURCES.values()} | {"Metadata"}:
            raise ValueError("Invalid evidence type.")
        if key == "sort" and value not in ("name", "count", "latest"):
            raise ValueError("Invalid order.")
        if key in ("start", "end"):
            value = timeline._second(value)
        if key == "program":
            value = windows_key(value)
        if key == "q":
            value = value.strip()
        filters[key] = value
    if filters.get("start", "") > filters.get("end", "9999-12-31T23:59:59"):
        raise ValueError("The end precedes the start.")
    if "location" in filters and "program" not in filters:
        raise ValueError("Select a program before a location.")
    return filters


def _search(*values):
    return "\n".join(windows_key(str(v)).replace("/", "\\") for v in values if v is not None)


def _where(idx, options, *, locations=False):
    terms, params = [], []
    # Existing immutable indexes classified undated Prefetch metadata as a launch trace.
    if "category" in options:
        terms.append("(CASE WHEN source='Prefetch' AND action='Prefetch record' THEN 'Metadata' ELSE category END)=?")
        params.append(options["category"])
    for key, field in (("source", "source"), ("program", "key"),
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
        if item["source"] == "Prefetch" and item["action"] == "Prefetch record":
            item["category"] = "Metadata"
        item["meaning"] = _meaning(item)
        yield item


def _detail(db, idx, filters, offset):
    where, params = _where(idx, filters)
    n, = idx.execute("SELECT count(*) FROM program_index" + where, params).fetchone()
    scope, params = _where(idx, filters, locations=True)
    locations = case.rows(idx, "SELECT program AS path, min(location_type) AS location_type, count(*) AS n "
                          "FROM program_index" + scope + " GROUP BY program ORDER BY n DESC,program", params)
    records = list(_cited(db, _records(idx, filters, offset)))
    return dict(total=n, observations=n, locations=locations, records=records)


def page(db, args):
    filters = _options(args)
    offset = filters.pop("offset", 0)
    with _index(db) as idx:
        results = (_detail(db, idx, filters, offset) if "program" in filters
                   else _summary(idx, filters, offset))
        omitted, conflicts = idx.execute("SELECT omitted,channel_conflicts FROM program_coverage").fetchone()
        return dict(results, page_size=PAGE_SIZE, offset=offset, coverage=_coverage(db, idx), filters=filters,
                    omitted=omitted, channel_conflicts=conflicts, limitation=LIMITATION)


FIELDS = ("id", "name", "program", "location_type", "target_role", "source", "category", "action", "time",
          "identity", "role", "host", "pid", "view", "sha1", "meaning", "artifact_path",
          "locator", "sha256", "details")


def _event_citation(fields):
    """Keep the source clocks separate. Never expose arguments in a program row."""
    clocks = evtx.clock_citation(fields)
    record = fields.get("Record ID")
    values = {"Provider": _text(fields.get("Provider")), "Channel": _text(fields.get("Channel")),
              "Event ID": fields.get("Event ID"),
              "Record ID": str(record) if type(record) is int else None,
              "Process GUID": evtx.process_citation(fields).get("ProcessGuid"),
              "Recorded SystemTime": clocks["system_time_raw"], "Creation FILETIME": clocks["creation_filetime"],
              "Logged time status": clocks["creation_status"], "Sysmon UtcTime": clocks["event_time_raw"],
              "Sysmon time status": clocks["event_time_status"]}
    return {key: value for key, value in values.items() if value is not None}


def _cited(db, observations, *, export=False):
    from .notebook import records
    from itertools import islice
    while batch := list(islice(observations, PAGE_SIZE)):
        evidence = {e["id"]: e for e in records(db, dict.fromkeys(item["id"] for item in batch))}
        for item in batch:
            e = evidence[item["id"]]
            item.update(artifact_path=e["source"], locator=e["locator"], sha256=e["sha256"])
            if e["kind"] == case.PREFETCH:
                fields = case.prefetch.citation(e["kind"], e["details"])
                if fields.get("FILETIME status") == "Outside supported UTC range":
                    item["meaning"] = f"Slot {fields['Run slot']} has an out-of-range FILETIME. No UTC time assigned."
                if fields.get("Path review") == "One candidate":
                    item["meaning"] += " The path is an accessed name. Verify execution independently."
                if not export:
                    item["event"] = fields
            if e["kind"] == case.MEMORY:
                clocks = memory.clock_citation(e["details"])
                if warning := clocks.get("Lifetime warning"):
                    item["meaning"] += " " + warning + ". Check the source before linking this PID."
                if not export:
                    item["event"] = clocks
            if export:
                item["details"] = e["details"]
            elif e["kind"] == case.EVENTS:
                item["event"] = _event_citation(e["details"])
            elif e["kind"] == case.SERVICES:
                item["service"] = service_configuration(e["kind"], e["details"])
            yield item


def _download(db, filters, fmt):
    with _index(db) as idx:
        rows = _cited(db, _records(idx, filters), export=True)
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
            omitted, conflicts = idx.execute("SELECT omitted,channel_conflicts FROM program_coverage").fetchone()
            head = dict(strata=__version__, case=title, exported_utc=datetime.now(timezone.utc).isoformat(),
                        filters=filters, limitation=LIMITATION, coverage=_coverage(db, idx), omitted=omitted,
                        channel_conflicts=conflicts)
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
