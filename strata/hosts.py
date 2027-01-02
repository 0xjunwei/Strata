"""Review recorded computer names, explicit changes and independent configuration files."""
import csv
import io
import json
import re
from datetime import datetime, timezone

from .review import distinct_fields, json_rows
from . import __version__, case, configured_names, evtx, log_coverage, report, timeline

PAGE_SIZE = 40
MAX_ROWS = 50_000
MAX_BYTES = 32 * 1024 * 1024
LIMITATION = ("Names come from the Computer field in each log. Windows can record a short name and a "
              "fully qualified name separately. Identical names, overlapping times or adjacent records "
              "cannot establish a shared machine. Verify each source and any reported change.")
_COMMON = ("computer", "source_id", "source", "sha256")
_FIELDS = {"names": (*_COMMON, "decoded", "indexed", "first", "last", "min_record", "max_record"),
           "configured": ("name", "role", "setting", "kind", "id", "source_id", "source", "locator", "sha256",
                          "system_hive", "source_layout"),
           "changes": (*_COMMON, "previous", "current", "time", "record_id", "id")}
_CONFIGURED = """SELECT s.id, s.path, s.sha256, s.kind, e.id, e.action, e.time, e.locator, e.path,
                        CASE WHEN length(CAST(e.details AS BLOB))<=65536 THEN e.details END
                 FROM sources s CROSS JOIN events e ON e.source_id=s.id
                 WHERE s.kind IN (?,?,?) ORDER BY s.id,e.id LIMIT ?"""
_OBSERVED = """SELECT c.source_id, s.path, s.sha256, c.computer, c.decoded, c.indexed, c.first,
                      c.last, c.min_record, c.max_record
               FROM log_computers c JOIN sources s ON c.source_id=s.id
               WHERE s.kind=? ORDER BY c.source_id, c.computer LIMIT ?"""
_RENAMES = """SELECT e.source_id, s.path, s.sha256, e.id, e.time,
                     CASE WHEN length(CAST(e.details AS BLOB))<=65536 THEN e.details END
              FROM events e JOIN sources s ON s.id=e.source_id
              WHERE e.action='Computer name change recorded' AND s.kind=? ORDER BY e.id LIMIT ?"""


def _source(sid, path, sha):
    if type(sid) is not int or not 0 < sid < 2**53 or not isinstance(path, str) or not 0 < len(path) <= 16384:
        raise ValueError("Invalid source reference.")
    if not isinstance(sha, str) or not re.fullmatch("[a-fA-F0-9]{64}", sha):
        sha = None
    return dict(source_id=sid, source=path, sha256=sha)


def _record_id(number):
    return isinstance(number, str) and re.fullmatch(r"[1-9][0-9]{0,19}", number) and int(number) < 2**64


def _observation(values):
    sid, path, sha, name, decoded, indexed, first, last, low, high = values
    if (name != "" and not log_coverage.valid_computer(name) or type(decoded) is not int
            or type(indexed) is not int or not 0 < decoded < 2**53 or not 0 <= indexed <= decoded):
        raise ValueError("Invalid computer counts.")
    if (low is not None or high is not None) and (
            not _record_id(low) or not _record_id(high) or int(low) > int(high)):
        raise ValueError("Invalid record range.")
    if first is not None or last is not None:
        first, last = evtx.clock_time(first), evtx.clock_time(last)
        if not first or not last or first > last:
            raise ValueError("Invalid time range.")
    return dict(_source(sid, path, sha), computer=name, decoded=decoded, indexed=indexed,
                first=first, last=last, min_record=low, max_record=high)


def _change(values):
    sid, path, sha, key, when, raw = values
    if type(key) is not int or not 0 < key < 2**53 or not isinstance(raw, str):
        raise ValueError
    d = json.loads(raw, object_pairs_hook=distinct_fields)
    if (not isinstance(d, dict) or d.get("Category") != "Host"
            or str(d.get("Provider")).lower() != "eventlog" or str(d.get("Channel")).lower() != "system"
            or type(d.get("Event ID")) is not int or d["Event ID"] != 6011
            or type(d.get("Record ID")) is not int or not 0 < d["Record ID"] < 2**64):
        raise ValueError
    computer = d.get("Computer")
    previous, current = evtx.host_label(d.get("PreviousName")), evtx.host_label(d.get("NewName"))
    if not previous or not current:
        previous = current = None
    return dict(_source(sid, path, sha), id=key, time=evtx.clock_time(when), record_id=str(d["Record ID"]),
                computer=computer if log_coverage.valid_computer(computer) else "",
                previous=previous, current=current)


def _configured(values):
    sid, path, sha, kind, key, action, when, locator, name, raw = values
    if type(key) is not int or not 0 < key < 2**53 or not isinstance(raw, str):
        raise ValueError
    data = json.loads(raw, object_pairs_hook=distinct_fields)
    if not isinstance(data, dict):
        raise ValueError
    role = configured_names.verified_role(kind, action, when, locator, name, data)
    if not role:
        raise ValueError
    hive = None
    if kind == configured_names.WINDOWS:
        hive = report.hive_fields(data, "SYSTEM")
        hive["Select Current"] = data["Select Current"]
    return dict(_source(sid, path, sha), id=key, name=name, role=role, kind=kind, locator=locator,
                setting=data["Setting"], system_hive=hive, source_layout=configured_names.source_layout(kind, path))


def _scan(db, sql, parse, notices, label, params=(case.EVENTS,)):
    size = skipped = 0
    for n, values in enumerate(db.execute(sql, (*params, MAX_ROWS+1))):
        size += sum(len(v.encode()) for v in values if isinstance(v, str))
        if n >= MAX_ROWS or size > MAX_BYTES:
            notices.append(f"Partial {label} results. The scan limit was reached before filtering. "
                           "Exports have the same limit.")
            break
        try:
            yield parse(values)
        except (ValueError, RecursionError):
            skipped += 1
    if skipped:
        notices.append(f"Skipped {skipped:,} invalid {label} rows. Check the original sources.")


def _selection(db, args):
    scope, q, offset = args.get("scope", "names"), args.get("q", ""), args.get("offset", 0)
    if set(args) - {"scope", "q", "offset", "layout"} or scope not in ("names", "changes", "configured"):
        raise ValueError("Unknown computer name filter.")
    if "layout" in args and (scope != "configured" or args["layout"] not in configured_names.LAYOUTS):
        raise ValueError("Unknown configured name source layout.")
    if not isinstance(q, str) or not q.isprintable() or len(q) > 255:
        raise ValueError("Check the computer name.")
    if isinstance(offset, str) and re.fullmatch("[0-9]{1,9}", offset):
        offset = int(offset)
    if type(offset) is not int or not 0 <= offset <= 999_999_999:
        raise ValueError("Invalid page offset.")
    needle = q.strip().lower()
    sources, issues = db.execute("SELECT count(*),sum(issues) FROM sources WHERE kind=?", (case.EVENTS,)).fetchone()
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    notices, names, changes = [], [], []
    unknown = 0
    if not sources:
        notices.append("No Windows event logs were imported.")
    elif "log_computers" not in tables:
        notices.append("This case has no recorded computer index. Reimport the original logs into a new case.")
        if "log_counts" in tables:
            omitted, = db.execute("""SELECT sum(c.omitted) FROM log_counts c JOIN sources s ON c.source_id=s.id
                WHERE s.kind=? AND lower(c.provider)='eventlog' AND c.event_id=6011""", (case.EVENTS,)).fetchone()
            if omitted:
                notices.append(f"{omitted:,} EventLog 6011 records were decoded outside the timeline.")
    else:
        if "log_ranges" in tables:
            missing, = db.execute("""SELECT count(*) FROM sources s LEFT JOIN log_ranges r ON r.source_id=s.id
                WHERE s.kind=? AND r.source_id IS NULL""", (case.EVENTS,)).fetchone()
            if missing:
                notices.append(f"{missing:,} logs lack a completed coverage summary.")
        for row in _scan(db, _OBSERVED, _observation, notices, "computer name"):
            if not row["computer"]:
                unknown += row["decoded"]
            elif needle in row["computer"].lower():
                names.append(row)
        for row in _scan(db, _RENAMES, _change, notices, "name change"):
            if any(needle in (row[k] or "").lower() for k in ("previous", "current", "computer")):
                changes.append(row)
    if issues:
        notices.append(f"Windows logs have {issues:,} import warnings across this case. Check Evidence coverage.")
    if unknown:
        notices.append(f"{unknown:,} decoded events have missing, unusable or excess computer names across all logs.")
    configured, config_notices = [], []
    count, warnings = db.execute("SELECT count(*),sum(issues) FROM sources WHERE kind IN (?,?,?)",
                                 configured_names.KINDS).fetchone()
    if count:
        configured = [r for r in _scan(db, _CONFIGURED, _configured, config_notices, "configured name",
                                      configured_names.KINDS) if needle in r["name"].lower()]
        if warnings:
            config_notices.append(f"Configuration files have {warnings:,} import warnings. Check Evidence coverage.")
    else:
        config_notices.append("No supported name settings indexed. Import the original files into a new case.")
    filters = {"scope": scope, "q": q.strip()}
    layouts = {}
    if scope == "configured":
        notices = config_notices
        layouts = dict.fromkeys(configured_names.LAYOUTS, 0)
        for row in configured:
            layouts[row["source_layout"]] += 1
        if "layout" in args:
            filters["layout"] = args["layout"]
            configured = [row for row in configured if row["source_layout"] == args["layout"]]
    items = {"names": names, "changes": changes, "configured": configured}[scope]
    if any(r["sha256"] is None for r in items):
        notices.append("Some source hashes are missing or invalid. Verify the evidence separately.")
    if scope == "names":
        items.sort(key=lambda r: (log_coverage.computer_key(r["computer"]), r["source_id"]))
    elif scope == "configured":
        items.sort(key=lambda r: (r["name"].lower(), r["source_id"], r["id"]))
    else:
        items.sort(key=lambda r: (r["time"] is None, r["time"], r["id"]))
    data = dict(scope=scope, total=len(items), source_count=sources, names_total=len(names),
                name_count=len({log_coverage.computer_key(r["computer"]) for r in names}),
                changes_total=len(changes), configured_total=len(configured), configuration_files=count,
                unknown=unknown, notices=notices,
                limitation=configured_names.CONTEXT if scope == "configured" else LIMITATION,
                filters=filters, layouts=layouts)
    return data, items, offset


def page(db, args):
    data, rows, offset = _selection(db, args)
    return dict(data, limit=PAGE_SIZE, offset=offset, records=rows[offset:offset+PAGE_SIZE])


def export(db, args, fmt):
    if fmt not in ("json", "csv"):
        raise ValueError("Unsupported computer export type.")
    data, rows, _ = _selection(db, args)
    if fmt == "json":
        title = db.execute("SELECT title FROM info").fetchone()[0]
        return json_rows(dict(data, case=title, strata=__version__,
                          exported_utc=datetime.now(timezone.utc).isoformat()), rows)
    return _csv(data, rows)


def _csv(data, rows):
    fields = _FIELDS[data["scope"]]
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow((*fields, "limitation", "notices"))
    yield buf.getvalue().encode("utf-8-sig")
    for row in rows:
        buf.seek(0)
        buf.truncate()
        values = [json.dumps(row[k]) if isinstance(row[k], dict) else timeline._spreadsheet(row[k]) for k in fields]
        writer.writerow((*values, data["limitation"], " ".join(data["notices"])))
        yield buf.getvalue().encode()
