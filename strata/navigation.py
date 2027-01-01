"""Follow Chromium visit IDs or compare exact download URLs in one History file."""
import hashlib
import json
import re

from . import boots, case, clock, downloads
from .review import distinct_fields


LIMIT = 24
MAX_DETAILS = 8 * 1024 * 1024
MAX_DISPLAY = 8192
ROLES = ("Tab URL", "Referrer", "Tab referrer URL", "URL")


def visit_entity(source_id, url):
    """An index key only. Confirm the exact stored URL before reporting a match."""
    return f"visit:{source_id}:" + hashlib.sha256(url.encode("utf-8")).hexdigest()


def _number(value, limit=2**63):
    if isinstance(value, str) and re.fullmatch("[1-9][0-9]{0,18}", value):
        value = int(value)
    if type(value) is not int or not 0 < value < limit:
        raise ValueError("Choose a valid browser record.")
    return value


def _details(db, key):
    row = db.execute("""SELECT CASE WHEN length(CAST(details AS BLOB))<=? THEN details END
                        FROM events WHERE id=?""", (MAX_DETAILS, key)).fetchone()
    raw = row[0] if row else None
    try:
        data = json.loads(raw, object_pairs_hook=distinct_fields) if isinstance(raw, str) else None
    except (RecursionError, ValueError):
        data = None
    if not isinstance(data, dict):
        raise ValueError("Browser record metadata is invalid or too large for comparison.")
    return data


def _source(db, sid, warnings):
    row = db.execute("""SELECT kind, path, sha256, issues,
                            CASE WHEN length(CAST(warnings AS BLOB))<=32768 THEN warnings END
                         FROM sources WHERE id=? AND length(CAST(path AS BLOB))<=16384
                              AND length(CAST(sha256 AS BLOB))=64""",
                     (_number(sid, 2**53),)).fetchone()
    if (not row or not isinstance(row[1], str) or not row[1]
            or not isinstance(row[2], str) or not re.fullmatch("[a-fA-F0-9]{64}", row[2])):
        raise ValueError("Cannot verify the History source.")
    kind, path, sha, issues, raw = row
    if issues:
        try:
            notes = json.loads(raw) if isinstance(raw, str) else None
        except (RecursionError, ValueError):
            notes = None
        if isinstance(notes, list) and notes and all(isinstance(s, str) for s in notes):
            warnings.extend(s[:300] for s in notes[:6])
            if type(issues) is int and issues > min(6, len(notes)):
                warnings.append(f"Only the first import warnings for {kind} are available.")
        else:
            warnings.append("Review import warnings in Evidence coverage.")
    return kind, path, sha


def _visit(db, key, sid, warnings, roles=()):
    key = _number(key, 2**53)
    row = db.execute("""SELECT locator, time FROM events
                         WHERE id=? AND source_id=? AND action='Browser visit'""",
                     (key, sid)).fetchone()
    if not row:
        raise ValueError("Visit unavailable in this History source.")
    data = _details(db, key)
    visit_id = str(_number(data.get("Visit ID")))
    if row[0] != f"visits.id={visit_id}":
        raise ValueError("The visit ID differs from the source locator.")
    when = boots.logged_utc(row[1])
    if not when:
        warnings.append("Some visits lack a usable UTC time.")
    item = dict(id=key, visit_id=visit_id, locator=row[0], time=when, roles=list(roles))
    for name, label in (("title", "Title"), ("url", "URL"), ("transition", "Transition"),
                        ("visit_source", "Visit source")):
        value = data.get(label, "")
        if not isinstance(value, str) or (name == "url" and not downloads._valid_text(value)):
            raise ValueError("Invalid visit field.")
        value.encode("utf-8")  # Reject isolated surrogates from malformed JSON.
        if len(value) > MAX_DISPLAY:
            warnings.append("Long fields are shortened here. Inspect the original record for the full value.")
            value = value[:MAX_DISPLAY] + "…"
        item[name] = value
    return item, data


def _lookup(db, sid, number, warnings):
    found = db.execute("""SELECT id FROM events
                           WHERE source_id=? AND locator=? AND action='Browser visit' LIMIT 2""",
                       (sid, f"visits.id={number}")).fetchall()
    if not found:
        warnings.append(f"Visit {number} is missing from this History source.")
    elif len(found) > 1:
        warnings.append(f"Visit {number} is ambiguous in this History source. The trail stops here.")
    else:
        return found[0][0]


def _trail(db, key, sid, records, warnings):
    item, data = _visit(db, key, sid, warnings)
    if _lookup(db, sid, item["visit_id"], warnings) != key:
        return
    seen = set()
    while True:
        records.append(item)
        seen.add(item["visit_id"])
        parent = data.get("From visit ID")
        if parent == "0" or parent is None or (type(parent) is int and parent == 0):
            return
        try:
            number = str(_number(parent))
        except ValueError:
            warnings.append("Invalid From visit ID. The trail stops here.")
            return
        if number in seen:
            warnings.append(f"Cycle at visit {number}. No visit is shown twice.")
            return
        if len(records) >= LIMIT:
            warnings.append(f"Trail limited to {LIMIT} visits. Open the last record to continue.")
            return
        key = _lookup(db, sid, number, warnings)
        if key is None:
            return
        try:
            item, data = _visit(db, key, sid, warnings)
        except ValueError:
            warnings.append(f"Cannot verify visit {number}. The trail stops here.")
            return
        previous = records[-1]["time"]
        if previous and item["time"] and item["time"] > previous:
            warnings.append(f"Visit {number} has a later timestamp than the visit referring to it.")


def _urls(data):
    indexed = [(int(m[1]), key) for key in data if (m := re.fullmatch(r"URL \[(0|[1-9][0-9]{0,18})\]", key))]
    if len(indexed) > downloads.MAX_URLS:
        raise ValueError("Too many download URL fields.")
    roles = {}
    for role in (*ROLES, *(key for _, key in sorted(indexed))):
        if role in data:
            url = data[role]
            if not downloads._valid_text(url):
                raise ValueError("Invalid download URL field.")
            roles.setdefault(url, []).append(role)
    return roles


def _candidates(db, sid, urls, when):
    # Seek both ways from the download time in the partial visit index. Never
    # decode a whole profile's worth of metadata for a frequently repeated URL.
    start = clock._ticks(when) if when else None
    seeks = [("time IS NULL", (), "id")]
    if when:
        seeks.extend([("time<=?", (when,), "time DESC, id DESC"), ("time>?", (when,), "time, id")])
    else:
        seeks.append(("time IS NOT NULL", (), "time DESC, id DESC"))
    for url in urls:
        entity = visit_entity(sid, url)
        for predicate, bounds, order in seeks:
            sql = f"""SELECT id, time FROM events WHERE source_id=? AND entity=?
                      AND action='Browser visit' AND {predicate} ORDER BY {order} LIMIT ?"""
            for key, stamp in db.execute(sql, (sid, entity, *bounds, LIMIT + 1)):
                utc = boots.logged_utc(stamp)
                tick = clock._ticks(utc) if utc else None
                delta = tick - start if start is not None and tick is not None else None
                rank = abs(delta) if delta is not None else -(tick or 0)
                yield (tick is None, rank, tick, key), url, delta


def _matches(db, sid, data, when, records, warnings):
    urls = _urls(data)
    if not urls:
        warnings.append("The download has no supported URL fields to compare.")
        return
    if not when:
        warnings.append("No download start time. Dated visits are shown most recent first.")
    candidates = sorted(_candidates(db, sid, urls, when))
    if len(candidates) > LIMIT:
        warnings.append(f"Comparison limited to {LIMIT} visit candidates. Other visits may match.")
    for (*_, key), url, delta in candidates[:LIMIT]:
        try:
            item, visit = _visit(db, key, sid, warnings, urls[url])
            if visit["URL"] != url:
                raise ValueError
        except ValueError:
            warnings.append("Skipped a candidate with invalid visit details or a different URL.")
            continue
        item["delta_seconds"] = clock._format(delta)
        records.append(item)


def _same_view(db, downloads_id, visits_id):
    """Identical main databases can have different committed WALs."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='history_recovery'").fetchone():
        return True  # pre-0.19 case
    rows = db.execute("""SELECT CASE WHEN length(CAST(report AS BLOB))<=131072 THEN report END
                         FROM history_recovery WHERE source_id IN (?,?) LIMIT 3""",
                      (downloads_id, visits_id)).fetchall()
    if not rows:
        return True
    if len(rows) != 2:
        return False
    try:
        versions = [json.loads(raw, object_pairs_hook=distinct_fields) for raw, in rows]
        a, b = versions
        return (bool(re.fullmatch("[0-9a-f]{64}", a["view_sha256"])) and
                all(a[k] == b[k] for k in ("state", "view_sha256", "sidecars")))
    except (TypeError, ValueError, KeyError, RecursionError):
        return False


def profile_sources(db, source_id):
    """Resolve both reader IDs from one acquisition, never a path or hash alone."""
    sid = _number(source_id, 2**53)
    kind, path, sha = _source(db, sid, [])
    if kind in (case.unix_artifacts.SAFARI, case.unix_artifacts.LASTLOG2, case.unix_artifacts.QUARANTINE):
        return (sid,)
    if kind not in (case.VISITS, case.BROWSER):
        raise ValueError("Choose a browser History source.")
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='browser_profiles'").fetchone():
        pairs = db.execute("""SELECT downloads, visits FROM browser_profiles
                               WHERE downloads=? OR visits=? LIMIT 2""", (sid, sid)).fetchall()
        if pairs:
            download, visit = pairs[0]
            if (len(pairs) != 1 or _source(db, download, []) != (case.BROWSER, path, sha)
                    or _source(db, visit, []) != (case.VISITS, path, sha)
                    or not _same_view(db, download, visit)):
                raise ValueError("Cannot verify the paired History readers.")
            return download, visit
    return (sid,)


def page(db, args):
    """Return anchor-first visit trails or exact URL candidates nearest to download start."""
    if not isinstance(args, dict) or set(args) != {"record"}:
        raise ValueError("Choose a single browser record.")
    key = _number(args["record"], 2**53)
    anchor = db.execute("SELECT source_id, action, time FROM events WHERE id=?", (key,)).fetchone()
    if not anchor:
        raise ValueError("Browser record not found.")
    sid, action, time = anchor
    records, warnings = [], []
    kind, source, sha = _source(db, sid, warnings)
    if (kind, action) == (case.VISITS, "Browser visit"):
        mode = "trail"
        _trail(db, key, sid, records, warnings)
    elif (kind, action) == (case.BROWSER, "Browser download"):
        mode = "matches"
        data = _details(db, key)
        status = data.get("Redirect chain status")
        if status in (downloads.CHAIN_INCOMPLETE, downloads.CHAIN_AMBIGUOUS):
            warnings.append(status + ". Only retained URLs can be compared.")
        lookup = "SELECT 1 FROM sqlite_master WHERE type='table' AND name='browser_profiles'"
        if not db.execute(lookup).fetchone():
            warnings.append("No browser profile index. Import History into a new case to compare visits.")
        else:
            pair = db.execute("SELECT visits FROM browser_profiles WHERE downloads=?", (sid,)).fetchone()
            if not pair:
                warnings.append("No visit source was indexed for this History file.")
            elif (_source(db, pair[0], warnings) != (case.VISITS, source, sha)
                  or not _same_view(db, sid, pair[0])):
                raise ValueError("The paired source does not match this History file.")
            else:
                _matches(db, pair[0], data, boots.logged_utc(time), records, warnings)
    else:
        raise ValueError("Select a browser visit or download.")
    return dict(mode=mode, records=records, warnings=list(dict.fromkeys(warnings)),
                source=source, source_id=sid, sha256=sha)
