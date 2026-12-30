"""Compare offline task definitions, TaskCache keys and Windows event records."""
import csv
import io
import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from itertools import islice

from . import __version__, boots, case, evtx, notebook, task_xml, timeline
from .log_coverage import computer_key, correlation_computer_key
from .observables import windows_key
from .review import distinct_fields

PAGE_SIZE = 50
INDEX_FORMAT = 4  # Retain the reported host separately from a usable correlation key.
ORIGINS = ("XML", "Tree", "Tasks", "Scheduler", "Security")
PROVIDERS = {"microsoft-windows-taskscheduler": "Scheduler",
             "microsoft-windows-security-auditing": "Security"}
EVENTS = {(provider, str(code)): action for provider in PROVIDERS
          for code, (category, action) in evtx.PROVIDERS[provider].items() if category == "Task"}
SNAPSHOTS = {
    (case.TASK_XML, "Scheduled task definition"): "XML",
    (case.TASK_CACHE, "TaskCache tree entry"): "Tree",
    (case.TASK_CACHE, "TaskCache task entry"): "Tasks",
}
LIMITATION = ("Names group observations across the case. Task names can be reused. Verify host and "
              "source before linking records. XML and Registry keys describe configuration. "
              "A task start does not establish the outcome of its actions. Missing evidence can "
              "reflect collection gaps, retention, replay limits or parser warnings.")
SCHEMA = """
CREATE TABLE task_index (
    id INTEGER PRIMARY KEY, source_id INTEGER, key TEXT, name TEXT, origin TEXT, action TEXT,
    time TEXT, guid TEXT, host TEXT, host_key TEXT, instance TEXT, identity TEXT,
    executable TEXT, result TEXT, view TEXT, uri_mismatch INTEGER, needle TEXT
);
CREATE TABLE task_coverage (omitted INTEGER, index_format INTEGER NOT NULL);
CREATE TABLE task_running (id INTEGER PRIMARY KEY, instance TEXT NOT NULL);
"""
# A Tree and Tasks pair must agree on the key path and GUID in the same
# SOFTWARE source. A second hive in the collection must never supply the peer.
GROUPS = """
CREATE INDEX task_order ON task_index(key, time DESC, id);
CREATE INDEX task_scheduler ON task_index(action,key) WHERE origin='Scheduler';
CREATE INDEX task_peer ON task_index(source_id, guid, key, origin) WHERE guid IS NOT NULL;
CREATE INDEX task_hive_name ON task_index(source_id,key,origin) WHERE guid IS NOT NULL;
CREATE TABLE task_groups AS
WITH reused AS (
    SELECT source_id, guid FROM task_index WHERE guid IS NOT NULL AND name IS NOT NULL
    GROUP BY source_id, guid HAVING count(DISTINCT key) > 1
)
SELECT t.key, coalesce(min(t.name) FILTER (WHERE t.origin='XML'), min(t.name), min(t.guid)) AS name,
       count(*) AS n, sum(t.origin='XML') AS xml, sum(t.origin='Tree') AS tree,
       sum(t.origin='Tasks') AS cache, sum(t.origin IN ('Security','Scheduler')) AS events,
       sum(t.origin='Scheduler' AND t.action='Task started') AS starts,
       min(t.time) AS first, max(t.time) AS latest, count(DISTINCT t.host_key) AS hosts,
       max(t.uri_mismatch) AS uri_mismatch, max(t.name IS NULL) AS unnamed,
       max(reused.guid IS NOT NULL) AS shared_guid,
       max(CASE WHEN t.guid IS NOT NULL AND EXISTS (
         SELECT 1 FROM task_index p WHERE p.source_id=t.source_id AND p.key=t.key
          AND p.guid IS NOT NULL AND p.guid<>t.guid AND p.origin<>t.origin
       ) THEN 1 ELSE 0 END) AS guid_mismatch,
       max(CASE WHEN t.origin IN ('Tree','Tasks') AND NOT EXISTS (
         SELECT 1 FROM task_index p WHERE p.source_id=t.source_id AND p.guid=t.guid AND p.key=t.key
          AND p.origin=CASE t.origin WHEN 'Tree' THEN 'Tasks' ELSE 'Tree' END
       ) THEN 1 ELSE 0 END) AS unpaired
FROM task_index t LEFT JOIN reused ON t.source_id=reused.source_id AND t.guid=reused.guid
GROUP BY t.key;
CREATE UNIQUE INDEX task_group_key ON task_groups(key);
"""
ACTIVITY = {
    "failures": tuple(evtx.SCHEDULER_EVENTS[n][0] for n in (101, 103, 202, 203)),
    "processes": (evtx.SCHEDULER_EVENTS[129][0],),
}
SCOPES = {
    "xml_only": "xml>0 AND tree+cache+events=0",
    "registry_only": "tree+cache>0 AND xml+events=0",
    "events_only": "events>0 AND tree+cache+xml=0",
    "without_xml": "xml=0",
    "without_events": "events=0",
    "unpaired": "unpaired=1",
    "difference": "g.uri_mismatch=1 OR g.shared_guid=1 OR g.guid_mismatch=1",
    "started": "starts>0",
    "multiple_hosts": "hosts>1",
    **{scope: "g.key IN (SELECT key FROM task_index WHERE origin='Scheduler' AND action IN ("
       + ",".join("?" for _ in actions) + "))" for scope, actions in ACTIVITY.items()},
}
ORDER = {"latest": "g.latest DESC, g.key", "name": "g.key", "count": "g.n DESC, g.key"}


def _text(value):
    if isinstance(value, str) and value.isprintable() and value.strip() not in ("", "-"):
        return value


def _guid(value):
    if _text(value) and evtx.GUID.fullmatch(value) and value.strip("{}-0"):
        return "{" + value.strip("{}").upper() + "}"


def _name(value):
    if task_xml.valid_path(value):
        return value


def _observation(row):
    number, sid, kind, action, when, raw = row
    try:
        data = json.loads(raw, object_pairs_hook=distinct_fields)
    except (ValueError, TypeError, RecursionError):
        return
    if not isinstance(data, dict):
        return
    origin = SNAPSHOTS.get((kind, action))
    name = guid = host = host_key = instance = running = identity = image = result = view = None
    mismatch = False
    search = []
    if kind == case.EVENTS:
        provider = data.get("Provider")
        if not isinstance(provider, str) or not provider.isascii():
            return
        provider = provider.lower()
        code = str(data.get("Event ID"))
        if (EVENTS.get((provider, code)) != action or data.get("Category", "Task") != "Task"
                or not (evtx.scheduler_channel(data) if PROVIDERS[provider] == "Scheduler"
                        else evtx.security_channel(data))):
            return
        # Text order is chronological only with uniform UTC precision.
        # The source record retains the indexed spelling for citation.
        when = boots.logged_utc(when)
        origin = PROVIDERS[provider]
        name = _name(data.get("TaskName"))
        host = data.get("Computer") if computer_key(data.get("Computer")) else None
        host_key = correlation_computer_key(host, exact=True) or None
        if origin == "Scheduler":
            # Enforce the event schema on older imports too. A correlation ID,
            # writer PID or engine PID cannot identify a task's child process.
            fields = evtx._task_fields(int(code), {
                k: v for k, v in data.items() if type(v) in (str, int)
            })
            identity = _text(fields.get("UserContext")) or _text(fields.get("UserName"))
            instance = (_guid(fields.get("TaskInstanceId")) or _guid(fields.get("InstanceId"))
                        or _guid(fields.get("QueuedTaskInstanceId")))
            running = _guid(fields.get("RunningTaskInstanceId"))
            image = _text(fields.get("ActionName")) or _text(fields.get("Path"))
            if fields.get("ProcessID") is not None:
                search.append(str(fields["ProcessID"]))
            value = fields.get("ResultCode")
            result = str(value) if type(value) is int else _text(value)
        else:
            identity = _text(data.get("SubjectUserName")) or _text(data.get("SubjectUserSid"))
            domain = _text(data.get("SubjectDomainName"))
            if domain and identity and identity == data.get("SubjectUserName") and "\\" not in identity:
                identity = domain + "\\" + identity
        search.extend((code, str(data.get("Record ID", ""))))
    elif origin:
        when = None
        name = _name(data.get("Task name"))
        if origin == "XML":
            mismatch = data.get("URI mismatch") is True
            identity = _text(data.get("Principal"))
            search.append(_text(data.get("Declared URI")))
            schedules = data.get("Trigger schedules")
            if isinstance(schedules, list):
                for schedule in schedules[:64]:
                    if not isinstance(schedule, dict):
                        continue
                    for field in ("pattern", "interval", "duration", "start", "end", "start_utc",
                                  "end_utc", "delay", "random_delay"):
                        search.append(_text(schedule.get(field)))
                    for field, prefix, limit in (("weekdays", "", 7), ("months", "Month ", 12),
                                                 ("days_of_month", "Day ", 32), ("weeks_of_month", "Week ", 5)):
                        values = schedule.get(field)
                        if isinstance(values, list):
                            search.extend(prefix + v for v in values[:limit] if _text(v))
            for field in ("Executables", "Triggers", "Actions"):
                values = data.get(field)
                if isinstance(values, list):
                    search.extend(_text(v) for v in values)
                    if field == "Executables":
                        image = " · ".join(v for v in values if _text(v)) or None
        else:
            guid = _guid(data.get("Task GUID"))
            view = _text(data.get("Registry view"))
    else:
        return
    if not name and not (origin == "Tasks" and guid):
        return
    # Broad search can include spelling variants. Instance and Registry
    # joins must not expand a single character into multiple letters.
    key = windows_key(name or "guid:" + guid)
    search.extend((name, guid, instance, running, action, host, identity, image, result))
    needle = "\n".join(v for v in search if v).casefold().replace("/", "\\")
    return (number, sid, key, name, origin, action, when, guid, host, host_key,
            instance, identity, image, result, view, int(mismatch), needle), running


def build_index(db, check=lambda: None, *, target=None):
    idx = target if target is not None else db
    idx.executescript(SCHEMA)
    actions = sorted({a for _, a in SNAPSHOTS} | set(EVENTS.values()))
    rows = db.execute(f"""SELECT e.id,s.id,s.kind,e.action,e.time,e.details
        FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind IN (?,?,?) AND e.action IN ({','.join('?' for _ in actions)})""",
        (case.EVENTS, case.TASK_XML, case.TASK_CACHE, *actions))
    omitted = 0
    for raw in rows:
        check()
        item = _observation(raw)
        if item is None:
            omitted += 1
        else:
            row, running = item
            idx.execute("INSERT INTO task_index VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", row)
            # A queue event can refer to two different instances. One event
            # stays one observation, regardless of how many instances it cites.
            if running:
                idx.execute("INSERT INTO task_running VALUES (?,?)", (row[0], running))
    idx.execute("INSERT INTO task_coverage VALUES (?,?)", (omitted, INDEX_FORMAT))
    check()
    idx.executescript(GROUPS)
    check()


def _current_index(db):
    tables = db.execute("""SELECT count(*) FROM sqlite_master WHERE type='table'
                           AND name IN ('task_groups','task_running')""").fetchone()[0]
    if tables != 2:
        return False
    if any(col[1] == "index_format" for col in db.execute("PRAGMA table_info(task_coverage)")):
        row = db.execute("SELECT index_format FROM task_coverage LIMIT 1").fetchone()
        return bool(row and row[0] == INDEX_FORMAT)

    # A versionless index cannot attest to the channel of each grouped event.
    return False


@contextmanager
def _index(db):
    if _current_index(db):
        yield db
    else:
        with closing(sqlite3.connect(":memory:")) as scratch:
            build_index(db, target=scratch)
            yield scratch


def _coverage(db, idx, groups=()):
    observations = dict(idx.execute("SELECT origin,count(*) FROM task_index GROUP BY origin"))
    inputs = {}
    for kind in (case.TASK_XML, case.TASK_CACHE, case.EVENTS):
        number, issues = db.execute("SELECT count(*),coalesce(sum(issues),0) FROM sources WHERE kind=?",
                                    (kind,)).fetchone()
        inputs[kind] = dict(count=number, warnings=issues)
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='registry_recovery'").fetchone():
        inputs[case.TASK_CACHE]["limited"] = db.execute("""SELECT count(*) FROM registry_recovery r
            JOIN sources s ON s.id=r.source_id WHERE s.kind=? AND
            json_extract(r.report,'$.state') IN ('partial','skipped')""", (case.TASK_CACHE,)).fetchone()[0]
    omitted, = idx.execute("SELECT omitted FROM task_coverage").fetchone()
    # Keep counts case-wide even when a filter shows only one page or host.
    page = {g["key"]: g for g in groups}
    counts = dict.fromkeys(ACTIVITY, 0)
    for group in groups:
        group.update(counts)
    for label, actions in ACTIVITY.items():
        slots = ",".join("?" for _ in actions)
        for key, n in idx.execute(f"""SELECT key,count(*) FROM task_index WHERE origin='Scheduler'
                                   AND action IN ({slots}) GROUP BY key""", actions):
            counts[label] += n
            if key in page:
                page[key][label] = n
    return dict(inputs=inputs, sources={s: observations.get(s, 0) for s in ORIGINS}, omitted=omitted,
                **counts)


def _options(args):
    values = {}
    accepted = {"q", "scope", "sort", "offset", "task", "origin", "instance", "host"}
    if set(args) - accepted:
        raise ValueError("Unknown task filter.")
    for key, value in args.items():
        if value is None or value == "":
            continue
        if key == "offset":
            if not str(value).isascii() or not str(value).isdigit() or not 0 <= int(value) < 2**63:
                raise ValueError("Invalid task offset.")
            values[key] = int(value)
            continue
        if (not isinstance(value, str) or not value.strip() or not value.isprintable()
                or len(value) > (12288 if key == "task" else 512)):
            raise ValueError("Invalid task filter.")
        if (key == "scope" and value not in SCOPES or key == "sort" and value not in ORDER
                or key == "origin" and value not in ORIGINS):
            raise ValueError("Invalid task selection.")
        if key == "instance":
            value = _guid(value)
            if not value:
                raise ValueError("Invalid task instance.")
        if key == "host":
            value = correlation_computer_key(value, exact=True)
            if not value:
                raise ValueError("Use the full recorded computer name.")
        values[key] = windows_key(value) if key == "task" else value
    if ("host" in values) != ("instance" in values):
        raise ValueError("Task instance review requires both host and instance ID.")
    if "task" in values:
        if values.keys() & {"scope", "sort", "q"}:
            raise ValueError("Choose a task or search by name.")
    elif values.keys() & {"origin", "instance", "host"}:
        raise ValueError("Select a task first.")
    return values


def _where(filters):
    clauses, params = [], []
    if "q" in filters:
        # Search matches a group. Keep all supporting and contradicting rows.
        clauses.append("g.key IN (SELECT key FROM task_index WHERE instr(needle,?))")
        params.append(filters["q"].strip().casefold().replace("/", "\\"))
    if "scope" in filters:
        clauses.append("(" + SCOPES[filters["scope"]] + ")")
        params.extend(ACTIVITY.get(filters["scope"], ()))
    if "instance" in filters:
        clauses.append("(t.instance=? OR running.instance=?)")
        params.extend((filters["instance"], filters["instance"]))
    for key, field in (("task", "g.key"), ("origin", "t.origin"), ("host", "t.host_key")):
        if key in filters:
            clauses.append(field + "=?")
            params.append(filters[key])
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), params


WHY = {
    "XML": "On-disk configuration. Trigger times do not prove execution. Settings can change.",
    "Tree": "Registry name-to-ID mapping. The key time is shared metadata.",
    "Tasks": "Registry ID-to-path mapping. A missing path cannot identify a task by name.",
    "Scheduler": "Task Scheduler event. Verify the instance, computer and action result separately.",
    "Security": "Security audit of a configuration change. The subject account made the change.",
}
FIELDS = ("id", "key", "name", "origin", "action", "time", "host", "instance",
          "instance_role", "running_instance", "guid", "identity", "pid",
          "executable", "result", "view", "meaning", "artifact_path", "locator", "sha256", "details",
          "indexed_time", "host_warning")
JOIN = " FROM task_groups g JOIN task_index t ON g.key=t.key LEFT JOIN task_running running ON running.id=t.id"


_REQUEST_NOTES = {
    "107": "Schedule request. Check the same instance for a start and action result.",
    "110": "User request. The account alone cannot distinguish manual activity from automation.",
    "129": ("Scheduler reported a process creation without a task instance ID. "
            "Check host, PID, path and time against process records."),
    "153": "The missed start was rejected. This record cannot establish execution.",
    "322": "The request was ignored. The recorded instance was already running. No new start is established.",
    "324": "The queued request and the already running instance have separate roles. A queue event cannot establish a new start.",
    "325": "Task request queued. Check later start and completion records.",
}


# Count log observations, never inferred runs. In particular, a request
# referring to a running instance contributes no new start.
_INSTANCE_EVENTS = {"starts": 100, "completions": 102, "action_starts": 200,
                    "action_completions": 201, "ignored": 322, "schedule_requests": 107}
_INSTANCE_COUNTS = (*_INSTANCE_EVENTS, "queued_requests", "running_references")
_ROLE_CONFLICT = ("Event 324 lists the same ID as both queued and running. "
                  "Both roles refer to one record. Check the original event before linking activity.")


_CITATION_ROLES = ("InstanceId", "TaskInstanceId", "QueuedTaskInstanceId", "RunningTaskInstanceId",
                   "ProcessID", "EnginePID", "ResultCode")
CITATION_FIELDS = (*_CITATION_ROLES, "Task fields omitted", "Task interpretation")


def _meaning(code, instance, running):
    if code == "324" and instance and instance == running:
        return _ROLE_CONFLICT
    return _REQUEST_NOTES.get(code, WHY["Scheduler"])


def scheduler_citation(data):
    """Keep the recorded ID roles separate in compact evidence reports."""
    code = data.get("Event ID")
    provider = data.get("Provider")
    if (not isinstance(provider, str) or not provider.isascii()
            or provider.lower() != "microsoft-windows-taskscheduler" or not evtx.scheduler_channel(data)
            or type(code) is not int or code not in evtx.SCHEDULER_EVENTS):
        return {}
    omitted = set()
    roles = evtx._task_fields(code, {k: v if type(v) in (str, int) else None for k, v in data.items()}, omitted)
    allowed = evtx._TASK_CONTEXT + evtx.SCHEDULER_EVENTS[code][1]
    prior = data.get("Task fields omitted")
    if isinstance(prior, str):
        omitted.update(set(prior.split(", ")).intersection(allowed))
    result = {k: roles[k] for k in _CITATION_ROLES if k in roles and k not in omitted}
    if omitted:
        result["Task fields omitted"] = ", ".join(sorted(omitted))
    result["Task interpretation"] = _meaning(str(code), _guid(result.get("QueuedTaskInstanceId")),
                                             _guid(result.get("RunningTaskInstanceId")))
    return result


def _instance_review(db, idx, filters):
    """Check the complete selection before applying the display page limit."""
    where, params = _where(filters)
    actions = [evtx.SCHEDULER_EVENTS[code][0] for code in _INSTANCE_EVENTS.values()]
    counts = ",".join("count(*) FILTER (WHERE t.action=?)" for _ in actions)
    labels = evtx.SCHEDULER_EVENTS
    action_events = (labels[200][0], labels[201][0])
    selected = filters["instance"]
    # An event can be selected through either role. Count only roles
    # matching the selected ID, keeping the underlying row count distinct.
    sql = f"""SELECT count(*), count(t.time), min(t.time), max(t.time),
                     min(t.time) FILTER (WHERE t.action=?), min(t.time) FILTER (WHERE t.action=?),
                     min(t.time) FILTER (WHERE t.action IN (?,?)),
                     max(t.time) FILTER (WHERE t.action IN (?,?)),
                     count(*) FILTER (WHERE t.instance=running.instance),
                     {counts},
                     count(*) FILTER (WHERE t.instance=? AND t.action IN (?,?)),
                     count(*) FILTER (WHERE running.instance=?)""" + JOIN + where
    args = (labels[100][0], labels[102][0], *action_events, *action_events, *actions,
            selected, labels[324][0], labels[325][0], selected, *params)
    total, dated, first, last, start, end, earliest, latest, collision, *values = idx.execute(sql, args).fetchone()
    result = dict(zip(_INSTANCE_COUNTS, values, strict=True))
    notices = []
    if collision:
        notices.append(_ROLE_CONFLICT)
    if total and not result["starts"]:
        notices.append("No Scheduler 100 start in this selection. Check coverage before inferring execution.")
    if result["starts"] > 1 or result["completions"] > 1:
        notices.append("Multiple task starts or completions share this ID. Check for duplicate logs or ID reuse.")
    elif start and end and end <= start:
        notices.append("Task completion is before the start." if end < start else
                       "Task start and completion have equal logged times. Order is unresolved.")
    if result["starts"] == 1 and start and earliest and earliest < start:
        notices.append("An action record precedes the task start. Check clocks, coverage and instance ID reuse.")
    if result["completions"] == 1 and end and latest and latest > end:
        notices.append("An action record follows the task completion. Check clocks, coverage and instance ID reuse.")
    if total > dated:
        notices.append("One undated record cannot be placed in the sequence." if total - dated == 1 else
                       f"{total - dated:,} undated records cannot be placed in the sequence.")
    if dated > 1:
        try:
            starts = boots.boundaries(db, exact=True)
        except ValueError:
            notices.append("Startup checks unavailable. Verify the original System and Security logs.")
        else:
            host = filters["host"]
            if crossing := starts.first_between(host, first, last):
                marker = f" (case row #{crossing[1]})" if crossing[1] else ""
                notices.append(f"A startup{marker} falls at or between these records. "
                               "The instance ID cannot establish a single run.")
            if starts.has_undated(host):
                notices.append(boots.UNDATED_STARTUP)
    return dict(result, total=total, notices=notices)


def _records(db, idx, filters, offset=None):
    where, params = _where(filters)
    sql = ("SELECT t.id,t.key,t.name,t.origin,t.action,t.time,t.host,t.instance,t.guid,t.identity,"
           "t.executable,t.result,t.view,running.instance AS running_instance" + JOIN + where + " ORDER BY " +
           ORDER[filters.get("sort", "latest")] +
           ",CASE t.origin WHEN 'XML' THEN 0 WHEN 'Tree' THEN 1 WHEN 'Tasks' THEN 2 ELSE 3 END,t.time DESC,t.id")
    if offset is not None:
        sql += " LIMIT ? OFFSET ?"
        params.extend((PAGE_SIZE, offset))
    cur = idx.execute(sql, params)
    keys = [k[0] for k in cur.description]
    while batch := list(islice(cur, PAGE_SIZE)):
        citations = {e["id"]: e for e in notebook.records(db, [r[0] for r in batch])}
        for row in batch:
            record = dict(zip(keys, row))
            source = citations[record["id"]]
            record.update(meaning=WHY[record["origin"]], artifact_path=source["source"],
                          locator=source["locator"], sha256=source["sha256"], details=source["details"],
                          pid=None, instance_role=None, indexed_time=None, host_warning=None)
            if record["origin"] in ("Scheduler", "Security"):
                record["indexed_time"] = source["time"]
                if not correlation_computer_key(record["host"], exact=True):
                    record["host_warning"] = ("Missing or unusable computer name. "
                                              "Instance and process comparison unavailable.")
            if record["origin"] == "Scheduler":
                details = record["details"]
                code = str(details.get("Event ID"))
                if record["instance"]:
                    record["instance_role"] = ("Queued" if code in ("324", "325") else
                                               "Running" if code == "322" else "Instance")
                if code == "129":
                    pid = evtx.scheduler_pid(details.get("ProcessID"))
                    record["pid"] = str(pid) if pid is not None else None
                record["meaning"] = _meaning(code, record["instance"], record["running_instance"])
            if record["indexed_time"] and not record["time"]:
                record["meaning"] += " Unusable logged UTC. Check the indexed time in the source record."
            if record["origin"] == "XML" and record["details"].get("URI mismatch") is True:
                record["meaning"] += " The declared URI differs from the task file location."
            if record["name"] and record["name"].endswith(" "):
                record["meaning"] += " Task name ends in a space. Compare the exact spelling."
            yield record


def page(db, args):
    filters = _options(args)
    offset = filters.pop("offset", 0)
    where, params = _where(filters)
    with _index(db) as idx:
        if "task" in filters:
            groups = case.rows(idx, "SELECT * FROM task_groups WHERE key=?", (filters["task"],))
            review = _instance_review(db, idx, filters) if "instance" in filters else None
            total = review["total"] if review else idx.execute("SELECT count(*)" + JOIN + where, params).fetchone()[0]
            results = dict(total=total, observations=total, group=groups[0] if groups else None,
                           records=list(_records(db, idx, filters, offset)))
            if review:
                results["instance_review"] = review
        else:
            base = " FROM task_groups g" + where
            total, n = idx.execute("SELECT count(*),coalesce(sum(n),0)" + base, params).fetchone()
            order = ORDER[filters.get("sort", "latest")]
            groups = case.rows(idx, "SELECT *" + base + " ORDER BY " + order + " LIMIT ? OFFSET ?",
                               [*params, PAGE_SIZE, offset])
            results = dict(total=total, observations=n, items=groups)
        return dict(results, page_size=PAGE_SIZE, offset=offset, filters=filters,
                    coverage=_coverage(db, idx, groups), limitation=LIMITATION)


def _download(db, filters, fmt):
    with _index(db) as idx:
        review = _instance_review(db, idx, filters) if "instance" in filters else None
        rows = _records(db, idx, filters)
        buf = io.StringIO(newline="")
        if fmt == "csv":
            buf.write("\ufeff")
            writer = csv.writer(buf)
            context = {}
            if review:
                context["selected_instance"] = filters["instance"]
                context.update(("instance_" + key, review[key]) for key in _INSTANCE_COUNTS)
                context["instance_notices"] = " ".join(review["notices"])
            writer.writerow((*FIELDS, *context))
        else:
            title, = db.execute("SELECT title FROM info LIMIT 1").fetchone()
            header = dict(strata=__version__, case=title, exported_utc=datetime.now(timezone.utc).isoformat(),
                          filters=filters, coverage=_coverage(db, idx), limitation=LIMITATION)
            if review:
                header["instance_review"] = review
            buf.write(json.dumps(header)[:-1] + ', "records": [\n')
        for i, row in enumerate(rows):
            if fmt == "csv":
                row["details"] = json.dumps(row["details"], ensure_ascii=False)
                row.update(context)
                writer.writerow(timeline._spreadsheet(row[k]) for k in (*FIELDS, *context))
            else:
                buf.write((",\n" if i else "") + json.dumps(row, ensure_ascii=False))
            if buf.tell() >= 65536:
                yield buf.getvalue().encode()
                buf.seek(0)
                buf.truncate()
        if fmt == "json":
            buf.write("\n]}\n")
        yield buf.getvalue().encode()


def export(db, args, fmt):
    if fmt not in ("csv", "json"):
        raise ValueError("Unknown task export format.")
    filters = _options(args)
    filters.pop("offset", None)
    return _download(db, filters, fmt)
