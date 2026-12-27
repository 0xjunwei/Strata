"""Compare a Zone.Identifier and a Chromium download in one read-only case.

The stream has no download timestamp. Use exact URL roles and recorded path
spellings, never time proximity, host-only matches or a stream content hash.
"""
from dataclasses import dataclass
import json
import ntpath
import re
import unicodedata

from . import boots, case, downloads, indicator_fields, navigation, observables, zone
from .report import history_citation
from .review import distinct_fields


MAX_ROWS = 50_000
MAX_BYTES = 32 * 1024 * 1024
LIMIT = 24
_DEVICE = re.compile(r"(?:CON(?:IN\$|OUT\$)?|AUX|NUL|PRN|CLOCK\$|(?:COM|LPT)[0-9])", re.I | re.ASCII)

_FIELDS = """e.id, s.id, s.issues, substr(s.kind,1,32), substr(e.action,1,32),
             CASE WHEN length(CAST(s.path AS BLOB))<=16384 THEN s.path END,
             CASE WHEN length(CAST(s.sha256 AS BLOB))=64 THEN s.sha256 END,
             CASE WHEN length(CAST(e.locator AS BLOB))<=1024 THEN e.locator END,
             CASE WHEN length(CAST(e.path AS BLOB))<=131072 THEN e.path END,
             CASE WHEN length(CAST(e.name AS BLOB))<=1024 THEN e.name END,
             CASE WHEN length(CAST(e.entity AS BLOB))<=64 THEN e.entity END,
             substr(e.time,1,32),
             CASE WHEN length(CAST(e.details AS BLOB))<=8388608 THEN e.details END"""
_ANCHOR = f"SELECT {_FIELDS} FROM events e JOIN sources s ON s.id=e.source_id WHERE e.id=?"
# Walk by_source, including counterpart sources that produced no observations.
_SCAN = f"""SELECT {_FIELDS} FROM sources s LEFT JOIN events e ON e.source_id=s.id
            WHERE s.kind=? ORDER BY s.id,e.id LIMIT ?"""


@dataclass(slots=True)
class _Observation:
    row: dict
    files: dict
    locations: dict
    local: dict
    urls: dict
    referrers: dict


def _web(value):
    # Never normalize a string to obtain a URL match. Even the fragment and
    # letter case are evidence. Reject non-web HostUrl values such as archives.
    return (isinstance(value, str) and re.match(r"https?://", value, re.I | re.ASCII)
            and not re.search(r"[\s\\\x00-\x1f\x7f-\x9f\ud800-\udfff]", value)
            and indicator_fields.url_host(value) is not None)


def _drive_path(value):
    """Accept only unambiguous literal drive paths. Never resolve or rewrite one."""
    if (not isinstance(value, str) or len(value) > 32767 or not re.match(r"[A-Za-z]:\\", value)
            or not value.isprintable() or len(value.encode("utf-16-le")) > 65534):
        return False
    for part in value[3:].split("\\"):
        if (not part or part.startswith(" ") or part.endswith((" ", "."))
                or len(part.encode("utf-16-le")) > 510 or observables.INVALID_NAME.intersection(part)
                or _DEVICE.fullmatch(part.partition(".")[0].rstrip(" "))
                or not unicodedata.is_normalized("NFKC", part)):
            return False
    return True


def _file(obs, path, *, snapshot=False, label=""):
    name = ntpath.basename(path)
    try:
        folded = observables.key("filename", name)
    except ValueError:
        return
    if name != name.strip():
        return
    obs.files.setdefault(folded, label)
    if snapshot:
        relative = path
    elif obs.row["kind"] == case.BROWSER and observables.DRIVE.match(path):
        if _drive_path(path):
            obs.local.setdefault(path, label)
        relative = path[2:].replace("/", "\\")
    else:
        return  # An export directory is not an original folder.
    if indicator_fields.volume_path(relative, name):
        obs.locations.setdefault(observables.windows_key(relative), label)


def _parse(values):
    key, sid, _, kind, action, source, sha, locator, path, name, entity, stamp, raw = values
    if (any(type(n) is not int or not 0 < n < 2**53 for n in (key, sid))
            or not all(isinstance(s, str) and s and "\0" not in s for s in (source, locator, name, path))
            or not isinstance(sha, str) or not observables.HASH.fullmatch(sha)
            or len(path) > 32767 or ntpath.basename(path) != name or not isinstance(raw, str)):
        raise ValueError
    data = json.loads(raw, object_pairs_hook=distinct_fields)
    if not isinstance(data, dict):
        raise ValueError
    row = dict(id=key, source_id=sid, kind=kind, source=source, sha256=sha, locator=locator,
               name=name, path=path, time=None, zone=None, zone_id=None, state=None, view=None)
    obs = _Observation(row, {}, {}, {}, {}, {})
    if (kind, action) == (zone.KIND, zone.ACTION):
        number, label = data.get("ZoneId"), data.get("Zone")
        if (type(number) is not int or not 0 <= number <= 0xffffffff
                or label != zone._ZONES.get(number, "Unknown")):
            raise ValueError
        row.update(zone_id=number, zone=label)
        snapshot = indicator_fields.zone_reference(entity, data) and path == data.get("Target path")
        _file(obs, path, snapshot=snapshot)
        if _drive_path(ref := data.get("ReferrerUrl")):
            obs.local[ref] = "ReferrerUrl"
        for field, bucket in (("HostUrl", obs.urls), ("ReferrerUrl", obs.referrers)):
            if _web(url := data.get(field)):
                bucket[url] = field
    elif (kind, action) == (case.BROWSER, "Browser download"):
        view = data.get("History view")
        state = data.get("Download state")
        if (not re.fullmatch(r"downloads\.id=(0|[1-9][0-9]{0,18})", locator)
                or view not in (None, "Committed WAL", "Main database", "Rollback candidate")
                or state not in (None, "Unknown", *downloads.STATES.values())):
            raise ValueError
        start = boots.logged_utc(stamp)
        end = boots.logged_utc(data.get("End time (UTC)"))
        status = data.get("Redirect chain status")
        row.update(time=start, end_time=end, state=state, view=view, history=history_citation(kind, data),
                   time_status=downloads.REVERSED_TIMES if start and end and end < start else None,
                   redirect_status=status if status in (downloads.CHAIN_INCOMPLETE, downloads.CHAIN_AMBIGUOUS) else None)
        _file(obs, path, label="Current path" if data.get("Path field") == "current_path" else "")
        if "Current path" in data:
            current = data["Current path"]
            if not downloads._valid_text(current):
                raise ValueError
            _file(obs, current, label="Current path")
        for url, roles in navigation._urls(data).items():
            if _web(url):
                for role in roles:
                    group = obs.urls if role == "URL" or role.startswith("URL [") else obs.referrers
                    group.setdefault(url, []).append(role)
    else:
        raise ValueError
    return obs


def _compare(download, stream):
    def overlap(keys, fields):
        return next((fields[key] for key in keys if key in fields), None)

    host = overlap(stream.urls, download.urls)
    name = overlap(stream.files, download.files)
    # Unlike the target snapshot comparison, this is a reference to another
    # path. The drive, case and separators must all agree literally.
    local = overlap(stream.local, download.local)
    if not host and name is None and local is None:
        return  # A shared web page alone is not a download candidate.
    path = overlap(stream.locations, download.locations)
    ref = overlap(stream.referrers, download.referrers)
    reasons, differences = [], []
    if local is not None:
        reasons.append("ReferrerUrl names " + (local or "the download path"))
        differences.append("Local reference only. Extraction and file identity are unverified.")
    if host:
        reasons.append("HostUrl matches " + ", ".join(host))
    elif local is None:
        if stream.urls and download.urls:
            differences.append("HostUrl differs from the recorded download URLs")
        else:
            differences.append("No comparable HTTP(S) " + ("HostUrl" if not stream.urls else "download URL"))
    if path is not None:
        reasons.append("Same path below drive letter" + (" in " + path if path else ""))
    elif name is not None:
        reasons.append("Same filename" + (" in " + name if name else ""))
        if stream.locations and download.locations:
            differences.append("Paths differ below the drive letter")
    elif local is None:
        differences.append("No matching filename")
    if ref:
        reasons.append("ReferrerUrl matches " + ", ".join(ref))
    elif stream.referrers and download.referrers:
        differences.append("ReferrerUrl differs from the recorded page URLs")
    # Ordering is deterministic. No score or clock-based attribution.
    rank = (not host, local is None, path is None, name is None, not ref)
    return rank, dict(reasons=reasons, differences=differences, local_reference=local is not None,
                      weak=not host and local is None and path is None and not ref)


def page(db, args):
    """Scan the opposite artifact family in source and record order."""
    if not isinstance(args, dict) or set(args) != {"record"}:
        raise ValueError("Choose one Zone.Identifier or browser download record.")
    try:
        key = navigation._number(args["record"], 2**53)
        values = db.execute(_ANCHOR, (key,)).fetchone()
        if not values:
            raise ValueError
        anchor = _parse(values)
    except (ValueError, RecursionError):
        raise ValueError("Cannot verify the selected Zone.Identifier or browser download record.") from None
    issues = bool(values[2])
    kind = anchor.row["kind"]
    target = case.BROWSER if kind == zone.KIND else zone.KIND
    warnings, best = [], []
    scanned = skipped = size = total = 0
    for i, row in enumerate(db.execute(_SCAN, (target, MAX_ROWS + 1))):
        if i == MAX_ROWS:
            warnings.append(f"Only the first {MAX_ROWS:,} rows, including empty sources, were checked.")
            break
        issues |= bool(row[2])
        size += sum(len(s.encode("utf-8")) for s in row if isinstance(s, str))
        if size > MAX_BYTES:
            warnings.append("The comparison reached its size limit. More records may match.")
            break
        if row[0] is None:
            continue
        scanned += 1
        try:
            other = _parse(row)
        except (ValueError, RecursionError):
            skipped += 1
            continue
        match = _compare(anchor, other) if target == zone.KIND else _compare(other, anchor)
        if match:
            total += 1
            rank, fields = match
            best.append((rank, row[0], other.row | fields))
            best.sort()
            del best[LIMIT:]
    if not scanned:
        warnings.append(f"No {target} records were checked. Review Evidence coverage.")
    if issues:
        warnings.append("One or more sources have import warnings. Review Evidence coverage.")
    if skipped:
        warnings.append(f"Skipped {skipped:,} invalid, incomplete or oversized records.")
    if scanned and not anchor.urls and not total:
        field = "HostUrl" if kind == zone.KIND else "download URL"
        warnings.append(f"No comparable HTTP(S) {field} on the selected record. "
                        "Only filename or local ReferrerUrl comparisons are possible.")
    if total > LIMIT:
        warnings.append(f"Showing {LIMIT} of {total:,} candidates, prioritizing exact HostUrl and path matches.")
    return dict(kind=kind, target_kind=target, scanned=scanned, skipped=skipped, total=total,
                records=[item for _, _, item in best], warnings=warnings)
