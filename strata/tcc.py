"""Read selected metadata from an offline macOS privacy database."""
from datetime import datetime, timedelta
import re
import sqlite3

from . import artifact_databases, downloads

KIND = "macOS privacy settings"
ACTION = "Privacy setting recorded"
LIMIT = 100_000
SERVICE = re.compile(r"kTCCService[A-Za-z0-9_]{1,96}")
BUNDLE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
DECISIONS = {"auth_value": {0: "Denied", 1: "Unknown", 2: "Allowed", 3: "Limited"},
             "allowed": {0: "Not allowed", 1: "Allowed"}}
CONTEXT = ("A stored setting does not establish effective permission, use, execution or who made a change. "
           "Verify the database scope and any target-specific restrictions separately.")


def _modified(seconds):
    if type(seconds) is int and 0 < seconds <= 253402300799:
        instant = datetime(1970, 1, 1) + timedelta(seconds=seconds)
        return instant.isoformat(timespec="seconds") + ".0000000Z"


def _record(rowid, service, client, kind, field, code, reason, seconds, has_time):
    """Produce only bounded labels, decimal integers and fixed descriptions."""
    if not isinstance(service, str) or not SERVICE.fullmatch(service):
        return None
    if kind == 0 and isinstance(client, str) and len(client) <= 255 and BUNDLE.fullmatch(client):
        label = "Bundle identifier"
    else:
        client = None
        label = "Path omitted" if kind == 1 else "Unresolved client"
    decision = DECISIONS[field].get(code, "Unresolved")
    when = _modified(seconds)
    status = "Row modified" if when else ("Missing last_modified column" if not has_time else
                                         "Missing, invalid, zero or outside UTC range")
    meta = {"TCC service": service, "Client form": label, "Decision field": field,
            "Stored decision": decision, "Access rowid": str(rowid),
            "Database view": "Main database only · WAL excluded",
            "Time basis": "access.last_modified · Unix seconds UTC" if has_time else "No row clock",
            "Time status": status, "Context": CONTEXT}
    if client:
        meta["Client bundle ID"] = client
    for name, value in (("Client type", kind), ("Decision code", code),
                        ("Authorization reason code", reason), ("Recorded timestamp", seconds)):
        if type(value) is int:
            meta[name] = str(value)
    if type(seconds) is int:
        meta["Precision"] = "Seconds"
    return client or service, ACTION, f"access · rowid {rowid}", meta, when


def _rows(db, warn, check):
    columns = downloads._columns(db, "access")
    decisions = columns.intersection(DECISIONS)
    if (not {"service", "client", "client_type"} <= columns or len(decisions) != 1
            or columns.intersection({"rowid", "_rowid_", "oid"})):
        raise ValueError("Unsupported or ambiguous TCC access table")
    field, = decisions
    has_time = "last_modified" in columns

    def integer(name):
        # Names come only from the fixed schema variants above.
        return f"CASE WHEN typeof({name})='integer' THEN {name} END" if name in columns else "NULL"

    # Never return path clients, indirect identifiers, signing blobs or policy data.
    query = f"""SELECT rowid,
                CASE WHEN typeof(service)='text' AND length(CAST(service AS BLOB))<=256 THEN service END,
                CASE WHEN typeof(client_type)='integer' AND client_type=0 AND typeof(client)='text'
                     AND length(CAST(client AS BLOB))<=512 THEN client END,
                {integer("client_type")}, {integer(field)},
                {integer("auth_reason") if field == "auth_value" else "NULL"}, {integer("last_modified")}
                FROM main.access ORDER BY rowid LIMIT ?"""
    for index, (rowid, service, client, kind, code, reason, seconds) in enumerate(db.execute(query, (LIMIT+1,))):
        check()
        if index == LIMIT:
            warn("TCC access row limit reached. Additional settings omitted.")
            break
        record = _record(rowid, service, client, kind, field, code, reason, seconds, has_time)
        if not record:
            warn(f"access · rowid {rowid} · unsupported service omitted")
            continue
        _, _, loc, data, when = record
        if data["Stored decision"] == "Unresolved":
            warn(loc + " · missing or unsupported decision code")
        if data["Client form"] == "Unresolved client":
            warn(loc + " · unsupported client or client type")
        if has_time and not when:
            warn(loc + " · unresolved modification time")
        yield record


def read(stream, emit, warn, *, check):
    try:
        artifact_databases._database(stream, emit, warn, check, _rows)
    except ValueError as exc:
        if isinstance(exc.__cause__, sqlite3.Error):
            # SQLite diagnostics can contain untrusted object names and schema fragments.
            raise ValueError("Cannot read TCC access rows from the main database") from None
        raise


def verified_fields(action, time, locator, path, data):
    """Recheck a case row before matching a client or sharing selected details."""
    field = data.get("Decision field")
    if not isinstance(field, str) or field not in DECISIONS or action != ACTION:
        return {}
    values = []
    for label in ("Access rowid", "Client type", "Decision code", "Authorization reason code", "Recorded timestamp"):
        raw = data.get(label)
        if raw is None and label != "Access rowid":
            values.append(None)
        elif isinstance(raw, str) and re.fullmatch(r"-?[0-9]{1,19}", raw) and -(1 << 63) <= int(raw) < 1 << 63:
            values.append(int(raw))
        else:
            return {}
    rowid, kind, code, reason, seconds = values
    has_time = data.get("Time basis") != "No row clock"
    if (not has_time and seconds is not None) or (field == "allowed" and reason is not None):
        return {}
    record = _record(rowid, data.get("TCC service"), data.get("Client bundle ID"), kind, field, code,
                     reason, seconds, has_time)
    if not record:
        return {}
    target, _, loc, fields, when = record
    if (path != target or loc != locator or when != time or any(data.get(k) != v for k, v in fields.items())
            or data.get("Client bundle ID") != fields.get("Client bundle ID")):
        return {}
    return fields
