"""Selected Launch Services fields, without retaining or resolving URLs."""
import math
import re
import struct

from . import downloads, observables

NAME = "com.apple.LaunchServices.QuarantineEventsV2"
SIDECARS = (NAME + "-wal", NAME + "-journal")
KIND = "macOS quarantine"
ACTION = "Quarantine event recorded"
CAUTION = ("Quarantine URL hosts are metadata. Verify file receipt, network activity, opening "
           "and execution independently.")
ROLES = ("Origin URL", "Data URL")
FIELDS = ("Clock storage", "Quarantine rowid", "Database view",
          *(role + suffix for role in ROLES for suffix in (" host", " scheme", " status")))
_LABELS = ("Event identifier", "Agent", "Agent bundle ID")
COMPARABLE = (*_LABELS, *FIELDS, "Quarantine type", "Recorded timestamp", "Date bits", "Event time (UTC)")
_COLUMNS = ("LSQuarantineEventIdentifier", "LSQuarantineAgentName", "LSQuarantineAgentBundleIdentifier")
_URLS = ("LSQuarantineOriginURLString", "LSQuarantineDataURLString")


def verified_view(data, source, digest):
    """Bind a UUID comparison to the source's saved reconstruction report."""
    view = data.get("History view")
    if source is None or (isinstance(source, dict) and source.get("state") in ("main", "skipped")):
        # Old main-only cases have no reconstruction report.
        if source is None:
            if "History view" in data:
                return False
        elif view != "Main database" or source.get("view_sha256") != digest:
            return False
        return (data.get("Database view") == "Main database only · WAL excluded"
                and not any(k in data for k in ("History sidecar", "History sidecar SHA-256", "History view SHA-256",
                                                "History sidecar reference", "WAL commit frame", "History comparison")))
    if not isinstance(source, dict) or source.get("state") not in ("wal", "rollback"):
        return False
    wal = source["state"] == "wal"
    name = SIDECARS[0 if wal else 1]
    expected = "Committed WAL" if wal else "Rollback candidate"
    files, facts = source.get("sidecars"), source.get("facts")
    if (view != expected or data.get("Database view") != expected or data.get("History sidecar") != name
            or not isinstance(files, list) or not isinstance(facts, dict)):
        return False
    matches = [item for item in files if isinstance(item, dict) and item.get("name") == name]
    if len(matches) != 1:
        return False
    sidecar, = matches
    for key, value in (("History view SHA-256", source.get("view_sha256")),
                       ("History sidecar SHA-256", sidecar.get("sha256"))):
        if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value) or data.get(key) != value:
            return False
    if data.get("History sidecar reference") != sidecar.get("reference"):
        return False
    if not wal:
        return "WAL commit frame" not in data
    frame = facts.get("Commit frame")
    return (type(frame) is int and 0 < frame < 2**32 and type(data.get("WAL commit frame")) is int
            and data["WAL commit frame"] == frame)


def verified_row(data, stamp, loc, convert_time, source, digest):
    """Check a saved Launch Services citation before comparing UUIDs."""
    rid = data.get("Quarantine rowid")
    if (not isinstance(rid, str) or not re.fullmatch(r"-?(?:0|[1-9][0-9]{0,18})", rid)
            or not -(1 << 63) <= int(rid) < 1 << 63 or loc != f"LSQuarantineEvent · rowid {rid}"
            or not verified_view(data, source, digest)
            or data.get("Time basis") != "LSQuarantineTimeStamp · seconds since 2001-01-01 UTC"):
        return False
    raw = data.get("Recorded timestamp")
    if raw is None:
        return stamp is None and bool(data.get("Time status"))
    if not isinstance(raw, str) or not 0 < len(raw) <= 32:
        return False
    try:
        if data.get("Clock storage") == "real":
            value = float(raw)
            if data.get("Date bits") != struct.pack(">d", value).hex():
                return False
        elif data.get("Clock storage") == "integer":
            value = int(raw)
            if not -(1 << 63) <= value < 1 << 63:
                return False
        else:
            return False
    except ValueError:
        return False
    return (str(value) == raw and math.isfinite(value) and convert_time(value, {}) == stamp
            and bool(data.get("Time status")) == (stamp is None))


def hosts(data):
    """Keep the columns distinct even when both point to the same host."""
    for role in ROLES:
        field = role + " host"
        host = data.get(field)
        if (not isinstance(host, str) or not host or len(host) > 255
                or data.get(role + " scheme") not in ("http", "https") or role + " status" in data):
            continue
        kind = "ip" if ":" in host or host.replace(".", "").isdigit() else "domain"
        try:
            key = observables.key(kind, host)
        except ValueError:
            continue
        yield kind, host, field, key


def _text_column(columns, name, limit):
    # Project only bounded text and distinguish SQL NULL from malformed/oversized data.
    if name.lower() not in columns:
        return "NULL"
    return (f"CASE WHEN {name} IS NULL THEN NULL WHEN typeof({name})='text' "
            f"AND length(CAST({name} AS BLOB))<={limit} THEN {name} ELSE 0 END")


def _web(meta, role, raw, present, loc, warn):
    from .indicator_fields import url_host

    if not present:
        status = "Column absent"
    elif raw is None or raw == "":
        status = "No value"
    elif not isinstance(raw, str) or not raw.isprintable():
        status = "Invalid or oversized value"
    elif not re.match(r"https?://", raw, re.I | re.ASCII):
        status = "Outside HTTP and HTTPS scope"
    elif host := url_host(raw):
        meta[role + " host"] = host
        meta[role + " scheme"] = raw.partition(":")[0].lower()
        return
    else:
        status = "Invalid HTTP or HTTPS host"
    meta[role + " status"] = status
    if status.startswith("Invalid"):
        warn(f"{loc} · {role} · {status}")


def schema(db):
    columns = downloads._columns(db, "LSQuarantineEvent")
    if "lsquarantinetimestamp" not in columns or columns.intersection(("rowid", "_rowid_", "oid")):
        raise ValueError("Unsupported LSQuarantineEvent table")
    # A WITHOUT ROWID table cannot supply the reader's physical row locator.
    db.execute("SELECT rowid FROM main.LSQuarantineEvent LIMIT 0")
    return columns


def events(db, warn, check, *, limit, convert_time):
    columns = schema(db)
    category = ("CASE WHEN typeof(LSQuarantineTypeNumber)='integer' THEN LSQuarantineTypeNumber END"
                if "lsquarantinetypenumber" in columns else "NULL")
    text = [_text_column(columns, name, 1020) for name in _COLUMNS]
    urls = [_text_column(columns, name, 65536) for name in _URLS]
    query = f"""SELECT rowid, typeof(LSQuarantineTimeStamp),
                 CASE WHEN typeof(LSQuarantineTimeStamp) IN ('real','integer') THEN LSQuarantineTimeStamp END,
                 {category}, {', '.join(text + urls)}
                 FROM main.LSQuarantineEvent ORDER BY rowid LIMIT ?"""
    for i, (rid, storage, raw, number, *values) in enumerate(db.execute(query, (limit+1,))):
        check()
        if i == limit:
            warn("Quarantine event limit reached. Remaining rows omitted.")
            break
        loc = f"LSQuarantineEvent · rowid {rid}"
        meta = {"Time basis": "LSQuarantineTimeStamp · seconds since 2001-01-01 UTC",
                "Clock storage": storage, "Quarantine rowid": str(rid),
                "Database view": "Main database only · WAL excluded", "Context": CAUTION}
        for label, value in zip(_LABELS, values[:3], strict=True):
            if isinstance(value, str) and 0 < len(value) <= 255 and value.isprintable():
                meta[label] = value
            elif value is not None and value != "":
                warn(f"{loc} · invalid or oversized {label}")
        if number is not None:
            meta["Quarantine type"] = number if abs(number) < 2**53 else str(number)
        for role, column, value in zip(ROLES, _URLS, values[3:], strict=True):
            _web(meta, role, value, column.lower() in columns, loc, warn)
        when = convert_time(raw, meta)
        if type(raw) is float:
            meta["Date bits"] = struct.pack(">d", raw).hex()
        if not when:
            if storage == "null":
                reason = "Missing timestamp"
            elif raw is None or not math.isfinite(raw):
                reason = "Invalid timestamp"
            elif not -12622780800 <= raw < 252423993600:
                reason = "Outside supported UTC range"
            else:
                reason = "Finer than 1 ns"
            meta["Time status"] = reason
            warn(f"{loc} · unresolved quarantine timestamp · {reason}")
        yield meta.get("Agent bundle ID") or meta.get("Agent") or "Quarantine", ACTION, loc, meta, when
