"""Compare like-for-like Shell Link metadata within one read-only case.

A repeated machine, drive serial or share is context only. In particular,
never match one member of a DROID or compare it with a DestList identifier.
"""
import json
import math
import re

from . import evtx, navigation, observables, readers
from .review import distinct_fields
from .zone_groups import _bounded


_FIELDS = {"tracker": "Tracker IDs", "birth": "Birth IDs", "machine": "Tracker machine",
           "serial": "Volume serial", "share": "Network share"}
_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_EMPTY_GUID = {"00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff"}
_KIND = "s.kind COLLATE BINARY IN ('Shortcuts','Jump Lists')"
_LINK = """((s.kind='Shortcuts' COLLATE BINARY AND e.action='Shortcut reference' COLLATE BINARY
            AND e.time IS NULL) OR (s.kind='Jump Lists' COLLATE BINARY
            AND e.action='Jump List reference' COLLATE BINARY))"""
# Bound all text sent to Python, including the locator. Decode strictly here
# so one malformed sibling can be excluded without losing the other records.
_DATA = f"""CASE WHEN e.id BETWEEN 1 AND 9007199254740991
                     AND s.id BETWEEN 1 AND 9007199254740991 AND {_LINK}
                THEN {_bounded("e.details", 1 << 20)} END"""
_COLUMNS = ", ".join((_DATA, _bounded("s.sha256", 64), _bounded("s.path", 262144),
                      _bounded("e.locator", 4096), _bounded("e.entity", 262144),
                      _bounded("e.path", 262144), _bounded("e.name", 4096),
                      "e.time IS NULL", _bounded("e.time", 32)))


def _pair(data, prefix):
    pair = (data.get(prefix + " volume ID"), data.get(prefix + " file ID"))
    if all(isinstance(v, str) and _GUID.fullmatch(v) and v not in _EMPTY_GUID for v in pair):
        return pair


def _keys(data):
    keys = {}
    for role, prefix in (("tracker", "Tracker"), ("birth", "Birth")):
        if pair := _pair(data, prefix):
            keys[role] = pair
    machine = data.get("Tracker machine")
    if observables.link_machine(machine, 15):
        keys["machine"] = machine.lower()
    serial = data.get("Volume serial")
    if isinstance(serial, str) and re.fullmatch("[0-9A-F]{8}", serial) and serial != "00000000":
        keys["serial"] = serial
    if share := observables.link_share(data.get("Network share")):
        keys["share"] = share
    return keys


def _invalid(number):
    raise ValueError("Invalid Shell Link metadata number.")


def _score(number):
    value = float(number)
    if not math.isfinite(value):
        raise ValueError("Nonfinite Shell Link score.")
    return value


def _values(raw, digest, source, locator, entity, path, name, undated, stamp):
    if not all((raw, digest, source, locator, entity, path, name)):
        return None
    try:
        time = stamp.decode("ascii") if stamp else None
        if not undated and (not time or evtx.clock_time(time) != time):
            return None
        if not observables.HASH.fullmatch(digest.decode("ascii")):
            return None
        fields = [v.decode("utf-8") for v in (source, locator, entity, path, name)]
        if any("\0" in value for value in fields) or readers.target_name(fields[3]) != fields[4]:
            return None
        # Older cases stored full Unicode folds. Accept either derivation
        # from this exact target without using the entity as a link key.
        if fields[2] not in ("path:" + observables.windows_key(fields[3]), "path:" + fields[3].casefold()):
            return None
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=distinct_fields,
                          parse_float=_score, parse_constant=_invalid)
        if not isinstance(data, dict) or data.get("Target source") == "Icon reference only":
            return None
        if not undated and (data.get("DestList path match", "Same") != "Same"
                            or data.get("DestList last modified", time) != time):
            return None
        if b"\\u" in raw:
            json.dumps(data, ensure_ascii=False).encode()
    except (ValueError, RecursionError):
        return None
    return _keys(data)


def _anchor(db, value):
    try:
        record = navigation._number(value, 2**53)
        row = db.execute(f"""SELECT {_COLUMNS} FROM events e JOIN sources s ON s.id=e.source_id
                             WHERE e.id=?""", (record,)).fetchone()
        keys = _values(*row) if row else None
        if keys is None:
            raise ValueError
    except ValueError:
        raise ValueError("Select a valid Shell Link reference in this case.") from None
    return record, keys


def page(db, args):
    """Include the selected row in each count. Do not return the actual keys."""
    if not isinstance(args, dict) or set(args) != {"record"}:
        raise ValueError("Select one shortcut or embedded link.")
    record, anchor = _anchor(db, args["record"])
    groups = {key: dict(key=key, field=_FIELDS[key], count=0) for key in anchor}
    warnings = []
    if not groups:
        return dict(record=record, groups=[], warnings=["No supported comparison fields on this link."])
    skipped = 0
    issues = False
    for flagged, present, orphan, *values in db.execute(f"""
            SELECT s.issues>0, e.id IS NOT NULL,
                   e.action COLLATE BINARY IN ('DestList reference','Shortcut icon reference'), {_COLUMNS}
            FROM sources s LEFT JOIN events e ON e.source_id=s.id WHERE {_KIND}"""):
        issues |= bool(flagged) or not present
        if not present or orphan:
            continue
        other = _values(*values)
        if other is None:
            skipped += 1
            continue
        for key, value in anchor.items():
            if other.get(key) == value:
                groups[key]["count"] += 1
    if issues:
        warnings.append("Some shortcut sources have warnings or no records. Check Evidence coverage.")
    if skipped:
        warnings.append(f"Skipped {skipped:,} invalid, incomplete or oversized link records.")
    return dict(record=record, groups=list(groups.values()), warnings=warnings)


def select(db, args, clauses, conditions):
    record, anchor = _anchor(db, args.get("link_anchor"))
    key = args.get("link_key")
    if not isinstance(key, str) or key not in anchor:
        raise ValueError("Choose an available comparison on the selected link.")
    needle = anchor[key]

    def matches(*columns):
        other = _values(*columns)
        return int(bool(other) and other.get(key) == needle)

    db.create_function("same_link_field", 9, matches, deterministic=True)
    clauses.extend((_KIND, _LINK, f"same_link_field({_COLUMNS})"))
    conditions.update(link_anchor=record, link_key=key)
