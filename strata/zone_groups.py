"""Find other Zone.Identifier observations with one identical recorded field.

Resolve the key inside the selected case. The client only sends a record ID
and a role, so even a URL with credentials stays out of timeline request URLs.
"""
import json

from . import indicator_fields, navigation, observables, origins, zone
from .review import distinct_fields


_FIELDS = {"host": "HostUrl", "referrer": "ReferrerUrl", "digest": "Stream SHA-256"}


def _bounded(column, limit):
    # SQLite may decode malformed text before a Python function can handle
    # it. Pass only bounded UTF-8 bytes and validate the whole citation.
    return (f"CASE WHEN typeof({column})='text' AND length(CAST({column} AS BLOB)) BETWEEN 1 AND {limit} "
            f"THEN CAST({column} AS BLOB) END")


_DATA = f"""CASE WHEN e.id BETWEEN 1 AND 9007199254740991
                     AND s.id BETWEEN 1 AND 9007199254740991
                     AND e.action='{zone.ACTION}' COLLATE BINARY AND e.time IS NULL
                     AND typeof(s.bytes)='integer' AND s.bytes BETWEEN 1 AND {zone.LIMIT}
                THEN {_bounded("e.details", 1 << 20)} END"""
_COLUMNS = ", ".join((_DATA, "s.id", _bounded("s.sha256", 64), _bounded("e.entity", 128),
                      _bounded("s.path", 262144), _bounded("e.locator", 4096),
                      _bounded("e.path", 262144), _bounded("e.name", 1024)))


def _reject(number):
    raise ValueError("Unexpected number in stream metadata.")


def _values(raw, sid, digest, identity, *citation):
    if not raw or not digest or not identity or not all(citation):
        return None
    try:
        sha = digest.decode("ascii")
        if not observables.HASH.fullmatch(sha):
            return None
        entity = identity.decode("utf-8")
        source, locator, path, name = (v.decode("utf-8") for v in citation)
        if ("\0" in source or "\0" in locator or "\0" in path
                or path.replace("/", "\\").rpartition("\\")[2] != name):
            return None
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=distinct_fields,
                          parse_float=_reject, parse_constant=_reject)
        if not isinstance(data, dict):
            return None
        # A lone JSON surrogate cannot be represented in UTF-8 exports.
        if b"\\u" in raw:
            json.dumps(data, ensure_ascii=False).encode()
    except (ValueError, RecursionError):
        return None
    number = data.get("ZoneId")
    if (type(number) is not int or not 0 <= number < 2**32
            or data.get("Zone") != zone._ZONES.get(number, "Unknown")
            or data.get("Hash scope") != "Zone.Identifier stream"):
        return None
    if data.get("Stream storage") == "Export":
        if entity != f"zone:{sid}:0" or "NTFS reference" in data:
            return None
    elif not indicator_fields.zone_reference(entity, data):
        return None
    for field in ("HostUrl", "ReferrerUrl"):
        if field in data and (not isinstance(data[field], str) or len(data[field]) > zone.LIMIT
                              or zone._UNSAFE.search(data[field])):
            return None
    return {"digest": sha, "host": data.get("HostUrl"), "referrer": data.get("ReferrerUrl")}


def _anchor(db, value):
    try:
        record = navigation._number(value, 2**53)
        row = db.execute(f"""SELECT {_COLUMNS} FROM events e JOIN sources s ON s.id=e.source_id
                             WHERE e.id=? AND s.kind=? COLLATE BINARY""", (record, zone.KIND)).fetchone()
        values = _values(*row) if row else None
        if not values:
            raise ValueError
    except ValueError:
        raise ValueError("Choose a verified Zone.Identifier record in this case.") from None
    groups = {}
    for key, field in _FIELDS.items():
        value = values[key]
        if key == "digest":
            kind = "digest"
        elif origins._web(value):
            kind = "web"
        elif origins._drive_path(value):
            kind = "local"
        else:
            continue
        groups[key] = dict(key=key, field=field, type=kind, count=0)
    return record, values, groups


def page(db, args):
    """One pass over stream observations. Count the anchor itself in each group."""
    if not isinstance(args, dict) or set(args) != {"record"}:
        raise ValueError("Choose one Zone.Identifier record.")
    record, anchor, groups = _anchor(db, args["record"])
    warnings = []
    skipped = 0
    issues = False
    for flagged, present, *columns in db.execute(f"""
            SELECT s.issues>0, e.id IS NOT NULL, {_COLUMNS}
            FROM sources s LEFT JOIN events e ON e.source_id=s.id WHERE s.kind=? COLLATE BINARY
            """, (zone.KIND,)):
        issues |= bool(flagged) or not present
        if not present:
            continue
        values = _values(*columns)
        if not values:
            skipped += 1
            continue
        # Only eligible anchor values can match. Do not fold, strip, normalize
        # or parse every other URL in the case to check literal equality.
        for key, group in groups.items():
            if values[key] == anchor[key]:
                group["count"] += 1
    if issues:
        warnings.append("Some streams have import warnings or no records. Check Evidence coverage.")
    if skipped:
        warnings.append(f"Skipped {skipped:,} invalid, incomplete or oversized stream records.")
    return dict(record=record, groups=list(groups.values()), warnings=warnings)


def select(db, args, clauses, params, conditions):
    """Require both scope arguments even for a histogram, empty result or export."""
    record, values, groups = _anchor(db, args.get("zone_anchor"))
    key = args.get("zone_key")
    if not isinstance(key, str) or key not in groups:
        raise ValueError("Choose an available field on the selected Zone.Identifier record.")
    needle = values[key]

    def matches(*columns):
        other = _values(*columns)
        return int(bool(other) and other[key] == needle)

    db.create_function("same_zone_field", 8, matches, deterministic=True)
    if key == "digest":
        clauses.append("s.sha256=? COLLATE BINARY")
        params.append(needle)
    clauses.append(f"same_zone_field({_COLUMNS})")
    conditions.update(zone_anchor=record, zone_key=key)
