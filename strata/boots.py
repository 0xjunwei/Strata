"""Review Windows startup evidence and recorded Linux journal boot IDs without inferring uptime."""
from bisect import bisect_left
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import io
import json
import re

from . import __version__, case, clock, evtx, journal_boots, timeline
from .log_coverage import computer_key, correlation_computer_key, valid_computer
from .review import distinct_fields, json_rows

PAGE_SIZE = 40
MAX_ROWS = 50_000
MAX_BYTES = 32 * 1024 * 1024
SCOPES = ("start", "stop", "request", "unexpected", "service")
LIMITATION = ("Counts are events. One boot can produce several records. Shutdown initiation does not "
              "prove completion. A service change or request alone cannot establish a reboot. "
              "Check clock changes, gaps and computer names before linking activity.")
_CITATION = ("locator", "indexed_time", "system_time_raw", "creation_filetime", "creation_status",
             "event_time_raw", "event_time_status")
_FIELDS = ("id", "time", "computer", "kind", "action", "reported_time", "boot_mode", "bugcheck",
           "provider", "channel", "event_id", "record_id", "source_id", "source", "sha256",
           "computer_usable", *_CITATION)
_ANCHOR_FIELDS = ("id", "time", "record_id", "source", "sha256", "source_id", "computer", "computer_usable",
                  "provider", "channel", "event_id", "reported_time", "coincident", *_CITATION)
_COLUMNS = """SELECT e.id, e.source_id, e.time,
                     CASE WHEN length(CAST(e.details AS BLOB))<=65536 THEN e.details END,
                     CASE WHEN length(CAST(s.path AS BLOB))<=16384 THEN s.path END,
                     CASE WHEN length(CAST(s.sha256 AS BLOB))=64 THEN s.sha256 END, e.action,
                     CASE WHEN length(CAST(e.locator AS BLOB))<=16384 THEN e.locator END
              FROM events e JOIN sources s ON s.id=e.source_id WHERE s.kind=? AND """
_QUERY = _COLUMNS + case.BOOT_PREDICATE + " ORDER BY e.id LIMIT ?"
_ANCHOR = _COLUMNS + "e.id=?"


logged_utc = evtx.logged_utc
UNDATED_STARTUP = ("An undated startup on this computer could fall between the records. "
                   "Check Boot activity before linking them.")


def _parse(values, *, anchor=False, keep_code=False):
    key, sid, when, raw, path, sha, label, locator = values
    if (any(type(n) is not int or not 0 < n < 2**53 for n in (key, sid))
            or not isinstance(raw, str) or not isinstance(path, str) or not path
            or not isinstance(label, str) or not label or len(label) > 256):
        raise ValueError
    data = json.loads(raw, object_pairs_hook=distinct_fields)
    if not isinstance(data, dict):
        raise ValueError
    code, rec = data.get("Event ID"), data.get("Record ID")
    provider, channel = data.get("Provider"), data.get("Channel")
    if (type(code) is not int or not 0 <= code < 2**16 or type(rec) is not int or not 0 < rec < 2**64
            or not all(isinstance(s, str) and 0 < len(s) <= 512 and s.isascii() and s.isprintable()
                       for s in (provider, channel))):
        raise ValueError
    if not isinstance(sha, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", sha):
        sha = None
    host = data.get("Computer")
    row = dict(id=key, source_id=sid, time=logged_utc(when), computer=host if valid_computer(host) else "",
               provider=provider, channel=channel, event_id=code, record_id=str(rec), source=path,
               sha256=sha, action=label, locator=locator if isinstance(locator, str) else None,
               computer_usable=bool(correlation_computer_key(host, exact=True)),
               indexed_time=when if evtx.clock_literal(when) else None, **evtx.clock_citation(data))
    if anchor and (not row["time"] or not row["computer"]):
        raise ValueError
    spec = evtx.BOOT_EVENTS.get((provider.lower(), code))
    if not spec or data.get("Category") != "Boot" or spec[0] != channel.lower() or spec[2] != label:
        if anchor:
            return row
        raise ValueError
    fields = evtx._boot_fields(code, data)
    if keep_code:
        row["code_literal"] = str(fields["BugcheckCode"]) if "BugcheckCode" in fields else None
    return dict(row, kind=spec[1], reported_time=fields.get("StartTime") or fields.get("StopTime"),
                boot_mode=int(fields["BootMode"]) if "BootMode" in fields else None,
                bugcheck=int(fields["BugcheckCode"]) if "BugcheckCode" in fields else None)


def _read(db, *, notices=None, check=None, keep_code=False):
    size = invalid = 0
    for i, values in enumerate(db.execute(_QUERY, (case.EVENTS, MAX_ROWS + 1))):
        if check and i % 256 == 0:
            check()
        size += sum(len(x.encode("utf-8")) for x in values if isinstance(x, str))
        if i >= MAX_ROWS or size > MAX_BYTES:
            raise ValueError("Too many startup and shutdown events. Review a smaller set of logs.")
        try:
            row = _parse(values, keep_code=keep_code)
        except (ValueError, RecursionError):
            # Do not use a partial set to make automatic correlation decisions.
            if notices is None:
                raise ValueError("Invalid boot activity record. Check the original logs.") from None
            invalid += 1
            continue
        yield row
    if invalid:
        notices.append(f"Skipped {invalid:,} invalid boot records. Check the original logs.")


def _ticks(value):
    # Use the same ordinal and 100 ns units as lead_process._ticks.
    if type(value) is int:
        return value
    if isinstance(value, datetime) and value.tzinfo is not None:
        value = value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    stamp = logged_utc(value)
    return clock._ticks(stamp) if stamp else None


class _Starts:
    """A conservative veto on a candidate link. Equal segments cannot prove a session."""
    def __init__(self, groups, key, undated):
        self._key = key
        self._undated = undated
        self._times = {host: sorted(values) for host, values in groups.items()}
        self._ids = {host: [groups[host][t] for t in times] for host, times in self._times.items()}

    def has_undated(self, host):
        return self._key(host) in self._undated

    def preceding_id(self, host, segment):
        """A unique preceding recorded marker, never an inferred boot number."""
        if not segment:
            return None
        return self._ids[self._key(host)][segment - 1]

    def segment(self, host, when):
        name = self._key(host)
        if not name:
            return None
        times = self._times.get(name, ())
        value = _ticks(when)
        if value is None:
            return None
        index = bisect_left(times, value)
        return None if index < len(times) and times[index] == value else index

    def first_between(self, host, a, b):
        """Return a crossing time and the row ID if unique. Ties count as crossings."""
        name = self._key(host)
        times = self._times.get(name)
        if not times:
            return None
        first, last = _ticks(a), _ticks(b)
        if first is None or last is None:
            return None
        i = bisect_left(times, min(first, last))
        if i < len(times) and times[i] <= max(first, last):
            return times[i], self._ids[name][i]
        return None

    def separates(self, host, a, b):
        return self.first_between(host, a, b) is not None


def boundaries(db, check=None, *, exact=False):
    """Keep undated startup evidence separate from dated correlation boundaries."""
    def key(host):
        return correlation_computer_key(host, exact=exact)

    groups = defaultdict(dict)
    undated = set()
    if check:
        check()
    for row in _read(db, check=check):
        if row["kind"] != "start" or not (host := key(row["computer"])):
            continue
        if not row["time"]:
            undated.add(host)
            continue
        stamp = clock._ticks(row["time"])
        groups[host][stamp] = None if stamp in groups[host] else row["id"]
    return _Starts(groups, key, undated)


def _coverage(db, notices):
    count, issues = db.execute("SELECT count(*),sum(issues) FROM sources WHERE kind=?", (case.EVENTS,)).fetchone()
    if not count:
        notices.append("No Windows event logs were imported. Check System and Security.")
        return 0
    if issues:
        notices.append(f"Windows logs have {issues:,} import warnings across this case. Check Evidence coverage.")
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    version = db.execute("SELECT version FROM parser_info LIMIT 1").fetchone() if "parser_info" in tables else None
    parts = re.fullmatch(r"([0-9]{1,4})\.([0-9]{1,4})\.[0-9]{1,4}", str(version[0])) if version else None
    if not parts or (int(parts[1]), int(parts[2])) < (0, 15):
        notices.append("This index predates boot review or has no import version. Reimport the original logs "
                       "into a new case to check startup evidence and logon links.")
    if "log_counts" in tables:
        missing = sum(n for provider, code, n in db.execute(
            """SELECT lower(c.provider), c.event_id, sum(c.omitted) FROM log_counts c
               JOIN sources s ON s.id=c.source_id WHERE s.kind=? AND c.omitted>0
               GROUP BY lower(c.provider), c.event_id""", (case.EVENTS,))
                      if (provider, code) in evtx.BOOT_EVENTS)
        if missing:
            notices.append(f"{missing:,} decoded events with relevant providers and IDs were outside the "
                           "timeline. Check the import version and channels.")
    return count


def _integer(value, minimum, maximum, label):
    if isinstance(value, str) and re.fullmatch("[0-9]{1,16}", value):
        value = int(value)
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("Invalid " + label + ".")
    return value


def _context(anchor, rows, notices):
    # These are observations in logged-time order. Do not create a synthetic
    # boot ID, infer completion from a shutdown, or resolve ties by row order.
    if not anchor["computer_usable"]:
        anchor.update(before=None, after=None, coincident=None)
        return
    direct = [r for r in rows if r["event_id"] in (12, 13, 4608) and r["time"] and r["id"] != anchor["id"]]
    before = [r for r in direct if r["time"] < anchor["time"]]
    after = [r for r in direct if r["time"] > anchor["time"]]
    anchor["coincident"] = len(direct) - len(before) - len(after)
    for key, side, pos, label in (("before", before, -1, "earlier"), ("after", after, 0, "later")):
        near = side[pos] if side else None
        if near and len(side) > 1 and near["time"] == side[-2 if pos else 1]["time"]:
            notices.append(f"Several {label} markers share the nearest timestamp. No single record was selected.")
            near = None
        anchor[key] = near


def _selection(db, args):
    if args.get("scope") in journal_boots.SCOPES:
        offset = _integer(args.get("offset", 0), 0, 999_999_999, "page offset")
        source = _integer(args["source_id"], 1, 2**53 - 1, "source") if "source_id" in args else None
        return journal_boots.selection(db, args, source, offset, MAX_ROWS, MAX_BYTES)
    if set(args) - {"scope", "offset", "anchor", "computer"}:
        raise ValueError("Unknown boot activity filter.")
    scope = args.get("scope", "all")
    if scope not in ("all", *SCOPES):
        raise ValueError("Invalid boot activity scope.")
    offset = _integer(args.get("offset", 0), 0, 999_999_999, "page offset")
    computer, anchor = args.get("computer", ""), None
    if "computer" in args and (not valid_computer(computer) or "anchor" in args):
        raise ValueError("Use an exact recorded computer name or a single selected event.")
    if "anchor" in args:
        eid = _integer(args["anchor"], 1, 2**53 - 1, "case row")
        values = db.execute(_ANCHOR, (case.EVENTS, eid)).fetchone()
        try:
            if not values:
                raise ValueError
            anchor = _parse(values, anchor=True)
        except (ValueError, RecursionError):
            raise ValueError("Select a dated Windows event with a recorded computer name.") from None
        computer = anchor["computer"]
    notices = []
    sources = _coverage(db, notices)
    lookup = computer_key(computer)
    records = _read(db, notices=notices) if sources else ()
    rows = [r for r in records if not lookup or computer_key(r["computer"]) == lookup]
    rows.sort(key=lambda r: (r["time"] is None, r["time"], r["id"]))
    if (lookup and not correlation_computer_key(computer, exact=True)) or any(not r["computer_usable"] for r in rows):
        notices.append("Missing or unusable computer names cannot establish startup context. "
                       "Records with the same label may come from different computers.")
    if any(not r["time"] for r in rows):
        notices.append("Undated records cannot establish startup context.")
    if any(not r["sha256"] for r in rows) or (anchor and not anchor["sha256"]):
        notices.append("One or more source hashes are missing or invalid. Verify the original logs.")
    if any(r["event_id"] in (12, 13) and not r["reported_time"] for r in rows):
        notices.append("Some Kernel-General events have no usable reported time. Check their original XML.")
    if any(r["event_id"] == 4609 for r in rows):
        notices.append("Security 4609 is defined but unexpected on current Windows versions. Verify the original source.")
    if anchor is not None:
        _context(anchor, rows, notices)

    def group(r):
        return "service" if r["kind"].startswith("service_") else r["kind"]

    counts = Counter(group(r) for r in rows)
    selected = rows if scope == "all" else [r for r in rows if group(r) == scope]
    filters = dict(scope=scope, computer=computer, anchor=anchor["id"] if anchor else None)
    data = dict(scope=scope, total=len(selected), source_count=sources, counts={k: counts[k] for k in SCOPES},
                notices=notices, limitation=LIMITATION, anchor=anchor, filters=filters)
    return data, selected, offset


def page(db, args):
    data, rows, offset = _selection(db, args)
    return dict(data, limit=PAGE_SIZE, offset=offset, records=rows[offset:offset+PAGE_SIZE])


def export(db, args, fmt):
    if fmt not in ("csv", "json"):
        raise ValueError("Unsupported boot export format.")
    data, rows, _ = _selection(db, args)
    if fmt == "json":
        title, = db.execute("SELECT title FROM info").fetchone()
        return json_rows(dict(data, case=title, strata=__version__,
                              exported_utc=datetime.now(timezone.utc).isoformat()), rows)
    if data["scope"] in journal_boots.SCOPES:
        return journal_boots.csv_rows(data, rows)
    return _csv(data, rows)


def _csv(data, rows):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow((*_FIELDS, "scope", *("anchor_" + k for k in _ANCHOR_FIELDS),
                     "before_id", "after_id", "limitation", "notices"))
    yield buf.getvalue().encode("utf-8-sig")
    anchor = data["anchor"] or {}
    suffix = [data["scope"], *(anchor.get(k) for k in _ANCHOR_FIELDS),
              *((anchor.get(side) or {}).get("id") for side in ("before", "after")),
              data["limitation"], " ".join(data["notices"])]
    for row in rows:
        buf.seek(0)
        buf.truncate()
        writer.writerow(timeline._spreadsheet(v) for v in [*(row[k] for k in _FIELDS), *suffix])
        yield buf.getvalue().encode()
