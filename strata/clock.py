"""Read Windows and Linux clocks without altering any case timestamps."""
import csv
import io
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .review import distinct_fields, json_rows
from . import __version__, case, evtx, journal_clock, timeline, wtmp_clock
from .log_coverage import correlation_computer_key, valid_computer


SECURITY = "microsoft-windows-security-auditing"
KERNEL = "microsoft-windows-kernel-general"
TICKS = 10_000_000
PAGE_SIZE = 40
MAX_ROWS = 50_000
MAX_BYTES = 32 * 1024 * 1024
MAX_PEERS = 3
DIRECTIONS = ("backward", "forward", "unchanged", "unknown")
LIMITATION = ("Each row is a recorded event. Two logs can report one change. A matching computer and "
              "identical old and new UTC values support comparison. They cannot establish intent, "
              "the correct wall time or the offset between hosts. Timeline timestamps are unchanged.")
_FIELDS = ("id", "computer", "time", "previous", "current", "delta_seconds", "direction",
           "provider", "event_id", "record_id", "source_id", "source", "sha256", "peer_count",
           "channel", "locator", "computer_usable", "indexed_time", "system_time_raw",
           "creation_filetime", "creation_status", "previous_field", "previous_raw", "current_raw")
# The predicate also selects the partial index on new cases. Do not scan the whole
# timeline to answer a question about the small set of clock records.
_SELECT = """SELECT e.id, e.source_id, e.time,
                   CASE WHEN length(CAST(e.details AS BLOB))<=65536 THEN e.details END,
                   CASE WHEN length(CAST(s.path AS BLOB))<=16384 THEN s.path END,
                   CASE WHEN length(CAST(s.sha256 AS BLOB))=64 THEN s.sha256 END,
                   CASE WHEN length(CAST(e.locator AS BLOB))<=16384 THEN e.locator END"""
_COLUMNS = _SELECT + " FROM events e JOIN sources s ON s.id=e.source_id"
_QUERY = _COLUMNS + " WHERE e.action='System time change recorded' AND s.kind=? ORDER BY e.id LIMIT ?"


def _ticks(text):
    moment = datetime.fromisoformat(text[:19])
    seconds = ((moment.toordinal() * 24 + moment.hour) * 60 + moment.minute) * 60 + moment.second
    return seconds * TICKS + int(text[20:27])


def _format(delta):
    if delta is None:
        return None
    seconds, part = divmod(abs(delta), TICKS)
    sign = "-" if delta < 0 else "+" if delta > 0 else ""
    return f"{sign}{seconds}.{part:07d}"


def _minimum(value, *, journal=False):
    digits = 14 if journal else 12
    if not isinstance(value, str) or (value and not re.fullmatch(rf"[0-9]{{1,{digits}}}(?:\.[0-9]{{1,7}})?", value)):
        raise ValueError("Enter non-negative seconds with up to seven decimal places.")
    whole, _, part = value.partition(".")
    return int(whole or "0") * TICKS + int(part.ljust(7, "0"))


def _reading(data, key):
    value = data.get(key)
    stamp = evtx.clock_time(value)
    literal = data.get("Recorded " + key)
    if stamp and evtx.clock_time(literal) == stamp:
        return stamp, literal
    return stamp, value if evtx.clock_literal(value) else None


def _direction(delta):
    return ("unknown" if delta is None else "backward" if delta < 0
            else "forward" if delta > 0 else "unchanged")


def _row(key, sid, when, raw, path, sha, locator):
    if not isinstance(raw, str) or not isinstance(path, str) or not path or not (0 < key <= 2**53-1 and 0 < sid <= 2**53-1):
        raise ValueError
    data = json.loads(raw, object_pairs_hook=distinct_fields)
    if not isinstance(data, dict) or data.get("Category") != "Clock":
        raise ValueError
    provider = data.get("Provider")
    code, channel = data.get("Event ID"), data.get("Channel")
    if (not isinstance(provider, str) or not provider.isascii() or not isinstance(channel, str)
            or not channel.isascii() or type(code) is not int):
        raise ValueError
    if (provider.lower(), code, channel.lower()) == (SECURITY, 4616, "security"):
        old = "PreviousTime"
    elif (provider.lower(), code, channel.lower()) == (KERNEL, 1, "system"):
        old = "OldTime"
    else:
        raise ValueError
    rec = data.get("Record ID")
    if type(rec) is not int or not 1 <= rec <= 2**64-1:
        raise ValueError
    host = data.get("Computer")
    if not valid_computer(host):
        host = ""
    previous, previous_raw = _reading(data, old)
    current, current_raw = _reading(data, "NewTime")
    delta = _ticks(current) - _ticks(previous) if previous and current else None
    if not isinstance(sha, str) or not re.fullmatch(r"[A-Fa-f0-9]{64}", sha):
        sha = None
    return dict(id=key, computer=host, time=evtx.logged_utc(when), previous=previous, current=current,
                channel=channel, locator=locator if isinstance(locator, str) else None,
                indexed_time=when if evtx.clock_literal(when) else None, **evtx.clock_citation(data),
                previous_field=old, previous_raw=previous_raw, current_raw=current_raw,
                delta_seconds=_format(delta), direction=_direction(delta), provider=provider, event_id=code,
                record_id=str(rec), source_id=sid, source=path, sha256=sha, peer_count=0, peers=[]), delta


def _coverage(db, notices):
    count, issues = db.execute("SELECT COUNT(*), SUM(issues) FROM sources WHERE kind=?", (case.EVENTS,)).fetchone()
    if not count:
        notices.append("No Windows event logs were imported. Check the Security and System logs.")
        return False
    if issues:
        notices.append(f"Windows logs have {issues:,} import warnings across this case. Check Evidence coverage.")
    tables = {name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    version = db.execute("SELECT version FROM parser_info LIMIT 1").fetchone() if "parser_info" in tables else None
    parts = re.fullmatch(r"([0-9]{1,4})\.([0-9]{1,4})\.[0-9]{1,4}", str(version[0])) if version else None
    legacy = parts and (int(parts[1]), int(parts[2])) < (0, 13)
    if not parts or legacy:
        notices.append("This index predates clock analysis or has no import version. Reimport the logs "
                       "into a new case to check for clock changes.")
    if "log_counts" in tables:
        missed = db.execute("""SELECT SUM(c.omitted) FROM log_counts c JOIN sources s ON c.source_id=s.id
            WHERE s.kind=? AND ((c.event_id=4616 AND lower(c.provider)=?) OR
                                (c.event_id=1 AND lower(c.provider)=?))""",
                            (case.EVENTS, SECURITY, KERNEL)).fetchone()[0]
        if missed:
            notices.append(f"{missed:,} decoded records with these providers and IDs are outside the timeline. "
                           "Check source channels and import versions.")
    # Pre-feature case indexes have no matching action and can be many gigabytes.
    if not parts:
        return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='clock_changes'").fetchone())
    return not legacy


def _selection(db, args):
    scope = args.get("scope", "windows")
    journal = scope in ("journal", "journal-source")
    linux = scope == "wtmp" or journal
    allowed = {"scope", "direction", "source" if linux else "host", "order", "offset", "minimum"}
    if journal:
        allowed.add("boot")
    if (not linux and scope != "windows") or set(args) - allowed:
        raise ValueError("Unknown clock filter.")
    direction, host = args.get("direction", ""), args.get("host", "")
    order, offset = args.get("order", ""), args.get("offset", 0)
    choices = journal_clock.DIRECTIONS if journal else DIRECTIONS
    if direction not in ("", *choices) or order not in ("", "largest", "time"):
        raise ValueError("Invalid clock selection.")
    if not isinstance(host, str) or len(host) > 255 or not host.isprintable():
        raise ValueError("Check the computer name.")
    if isinstance(offset, str) and re.fullmatch("[0-9]{1,9}", offset):
        offset = int(offset)
    if type(offset) is not int or not 0 <= offset <= 999_999_999:
        raise ValueError("Invalid page offset.")
    minimum = _minimum(args.get("minimum", ""), journal=journal)
    host = host.strip().lower()
    notices, rows = [], []
    if linux:
        source = args.get("source", "")
        if not isinstance(source, str) or len(source) > 255 or not source.isprintable():
            raise ValueError("Check the source path.")
        source = source.strip().casefold()
        boot = args.get("boot", "")
        if boot != "" and not journal_clock.valid_boot(boot):
            raise ValueError("Enter a nonzero 32-digit hexadecimal boot ID.")
        reader = {"journal-source": journal_clock.source_comparisons, "journal": journal_clock.comparisons,
                  "wtmp": wtmp_clock.comparisons}[scope]
        for row, micros in reader(db, _SELECT if journal else _COLUMNS, notices, MAX_ROWS, MAX_BYTES):
            if source not in row["source"].casefold() or boot and not journal_clock.same_boot(boot, row["boot_id"]):
                continue
            delta = micros * 10 if micros is not None else None
            label = journal_clock.direction(micros) if journal else _direction(delta)
            if (direction and direction != label) or minimum and (delta is None or abs(delta) < minimum):
                continue
            # Filters use 100 ns ticks. Keep the original Linux microsecond precision.
            row.update(direction=label, delta_seconds=_format(delta)[:-1] if delta is not None else None)
            rows.append((row, delta))
        return _results(args, rows, notices, offset, order, linux=True)
    skipped = size = 0
    if _coverage(db, notices):
        for index, values in enumerate(db.execute(_QUERY, (case.EVENTS, MAX_ROWS+1))):
            size += sum(len(x.encode("utf-8")) for x in values if isinstance(x, str))
            if index >= MAX_ROWS or size > MAX_BYTES:
                notices.append("Results and exports are partial. The clock record scan limit was reached "
                               "before filtering. Other matching records may exist.")
                break
            try:
                row, delta = _row(*values)
            except (ValueError, RecursionError):
                skipped += 1
                continue
            if (host not in row["computer"].lower() or direction and direction != row["direction"]
                    or minimum and (delta is None or abs(delta) < minimum)):
                continue
            rows.append((row, delta))
    if skipped:
        notices.append(f"Skipped {skipped:,} invalid or oversized clock records. Check the original logs.")

    # All filters depend only on the grouping key. Keep each observation and
    # link only the opposite provider, never a second copy of the same log.
    pairs = defaultdict(list)
    for row, delta in rows:
        key = correlation_computer_key(row["computer"], exact=True)
        row["computer_usable"] = bool(key)
        if delta is not None and key:
            pairs[key, row["previous"], row["current"], row["event_id"]].append(row)
    for (key, previous, current, code), group in pairs.items():
        other = 1 if code == 4616 else 4616
        peers = pairs.get((key, previous, current, other), ())
        for row in group:
            row["peer_count"] = len(peers)
            row["peers"] = [{k: p[k] for k in ("id", "source_id", "record_id")} for p in peers[:MAX_PEERS]]

    if any(not r["computer_usable"] for r, _ in rows):
        notices.append("Events with missing or unusable computer names are excluded from cross-log matching.")
    return _results(args, rows, notices, offset, order)


def _results(args, rows, notices, offset, order, *, linux=False):
    origin = args.get("scope") == "journal-source"

    def sort_key(pair):
        r, change = pair
        if origin:
            stamp, key = r["reception_utc"], r["id"]
        elif linux:
            stamp, key = r["previous"] or r["current"], r["previous_id"] or r["current_id"]
        else:
            stamp, key = r["time"], r["id"]
        logged = (stamp is None, stamp, key)
        return logged if order == "time" else (change is None, -abs(change or 0), *logged)

    matches = [row for row, _ in sorted(rows, key=sort_key)]
    totals = Counter(r["direction"] for r in matches)
    journal = origin or args.get("scope") == "journal"
    counts = {k: totals[k] for k in (journal_clock.DIRECTIONS if journal else DIRECTIONS)}
    if origin:
        counts["comparable"] = len(matches) - counts["unknown"]
    elif linux:
        counts["paired"] = sum(bool(r["previous_id"] and r["current_id"]) for r in matches)
    else:
        counts["paired"] = sum(bool(r["peer_count"]) for r in matches)
    if matches and not all(r["sha256"] for r in matches):
        notices.append("Some source hashes are missing or invalid. Verify the evidence separately.")
    limitation = {"journal-source": journal_clock.SOURCE_LIMITATION, "journal": journal_clock.LIMITATION,
                  "wtmp": wtmp_clock.LIMITATION}.get(args.get("scope"), LIMITATION)
    data = dict(total=len(matches), counts=counts, notices=notices, limitation=limitation,
                filters={k: v for k, v in args.items() if k != "offset"})
    return data, matches, offset


def page(db, args):
    data, rows, offset = _selection(db, args)
    return dict(data, limit=PAGE_SIZE, offset=offset, records=rows[offset:offset+PAGE_SIZE])


def export(db, args, fmt):
    if fmt not in ("json", "csv"):
        raise ValueError("Unsupported clock export type.")
    data, rows, _ = _selection(db, args)
    if fmt == "json":
        title = db.execute("SELECT title FROM info").fetchone()[0]
        return json_rows(dict(data, case=title, strata=__version__,
                          exported_utc=datetime.now(timezone.utc).isoformat()), rows)
    return _csv(data, rows)


def _csv(data, rows):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    scope = data["filters"].get("scope", "windows")
    fields = {"journal-source": journal_clock.SOURCE_FIELDS, "journal": journal_clock.FIELDS,
              "wtmp": wtmp_clock.FIELDS}.get(scope, (*_FIELDS, "peer_ids"))
    writer.writerow((*fields, "limitation", "notices"))
    yield buf.getvalue().encode("utf-8-sig")
    for row in rows:
        buf.seek(0)
        buf.truncate()
        # Only computed signed numbers may bypass spreadsheet escaping.
        if scope == "windows":
            row = dict(row, peer_ids=", ".join(str(peer["id"]) for peer in row["peers"]))
        values = [row[k] if k in ("delta_seconds", "realtime_elapsed_us") else timeline._spreadsheet(row[k])
                  for k in fields]
        writer.writerow((*values, data["limitation"], " ".join(data["notices"])))
        yield buf.getvalue().encode()
