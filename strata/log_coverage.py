"""Per-source EVTX coverage. Unselected records contribute counts, never event payloads."""
import csv
import io
import json
import re
from datetime import datetime, timezone

from . import __version__, case, timeline

MAX_GROUPS = 4096
MAX_COMPUTERS = 1024
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
PAGE_SIZE = 40
FIELDS = ("provider", "event_id", "action", "decoded", "indexed", "omitted", "first", "last", "sample_record_id")
LIMITATION = ("Counts cover decoded records in this log only. Unreadable records, collection gaps and "
              "retention can limit coverage. Sample record IDs refer to this source, not to STRATA row IDs.")


def valid_computer(value):
    """Accept a recorded Computer value without guessing or trimming a hostname."""
    return (isinstance(value, str) and 0 < len(value) <= 255 and value != "-"
            and value.isprintable() and not re.search(r"\s", value))


def computer_key(value):
    """Match ASCII case only, preserving non-ASCII characters and the full DNS suffix."""
    if not valid_computer(value):
        return ""
    return value.lower() if value.isascii() else value.translate(_ASCII_LOWER)


def local_computer_key(value):
    """Session and connection scopes also accept one final DNS root dot."""
    key = computer_key(value)
    return "" if key.endswith("..") or key == "-." else key.removesuffix(".")


def correlation_computer_key(value, *, exact=False):
    """Require a usable event computer for a join without altering coverage."""
    host = local_computer_key(value)
    if host == "unknown" or not re.fullmatch(r"[\w-]+(?:\.[\w-]+)*", host):
        return ""
    return computer_key(value) if exact else host


class Tally:
    """Bound provider/ID pairs and recorded computers independently for each source."""

    def __init__(self):
        self.groups = {}
        self.computers = {}
        self.unclassified = self.unclassified_indexed = 0

    def __call__(self, event, action):
        self.add(event["provider"], event["event_id"], event["time"], event["record_id"], action,
                 computer=event.get("computer"))

    def _computer(self, computer, when, record, indexed):
        key = computer_key(computer)
        # The unknown/overflow bucket does not consume one of the named slots.
        if key and key not in self.computers and len(self.computers) - ("" in self.computers) >= MAX_COMPUTERS:
            key = ""
        row = self.computers.get(key)
        if row is None:
            row = self.computers[key] = dict(computer=computer if key else "", decoded=0, indexed=0,
                                            first=None, last=None, min_record=None, max_record=None)
        row["decoded"] += 1
        row["indexed"] += int(indexed)
        if when:
            row["first"] = min(row["first"] or when, when)
            row["last"] = max(row["last"] or when, when)
        # Compare numerically before storing unsigned 64-bit IDs as decimal text.
        if type(record) is int and 0 < record < 2**64:
            row["min_record"] = min(row["min_record"] or record, record)
            row["max_record"] = max(row["max_record"] or record, record)

    def add(self, provider, code, when, record, action, *, computer=None):
        self._computer(computer, when, record, action is not None)
        valid = (isinstance(provider, str) and 0 < len(provider) <= 256 and provider.isprintable()
                 and provider.strip() and type(code) is int and 0 <= code <= 65535)
        key = (provider.casefold(), code) if valid else None
        if not key or (key not in self.groups and len(self.groups) >= MAX_GROUPS):
            self.unclassified += 1
            self.unclassified_indexed += int(action is not None)
            return
        row = self.groups.get(key)
        if row is None:
            # EVTX record numbers are unsigned 64-bit. Keep them exact even in JavaScript.
            sample = str(record) if type(record) is int and 0 < record < 2**64 else None
            row = self.groups[key] = dict(provider=provider, event_id=code, action=action,
                                          decoded=0, indexed=0, omitted=0, first=None, last=None,
                                          sample_record_id=sample)
        row["decoded"] += 1
        if action is None:
            row["omitted"] += 1
        else:
            row["indexed"] += 1
        if when:
            row["first"] = min(row["first"] or when, when)
            row["last"] = max(row["last"] or when, when)

    def save(self, db, source, bounds):
        db.execute("""CREATE TABLE IF NOT EXISTS log_ranges
                   (source_id INTEGER PRIMARY KEY, decoded INTEGER, earliest TEXT, latest TEXT,
                    unclassified INTEGER, unclassified_indexed INTEGER)""")
        db.execute("""CREATE TABLE IF NOT EXISTS log_counts
                   (source_id INTEGER, provider TEXT, event_id INTEGER, action TEXT,
                    decoded INTEGER, indexed INTEGER, omitted INTEGER, first TEXT, last TEXT,
                    sample_record_id TEXT, PRIMARY KEY (source_id,provider,event_id)) WITHOUT ROWID""")
        db.execute("""CREATE TABLE IF NOT EXISTS log_computers
                   (source_id INTEGER, computer TEXT, decoded INTEGER, indexed INTEGER,
                    first TEXT, last TEXT, min_record TEXT, max_record TEXT,
                    PRIMARY KEY (source_id,computer)) WITHOUT ROWID""")
        db.execute("INSERT INTO log_ranges VALUES (?,?,?,?,?,?)",
                   (source, bounds.get("decoded", 0), bounds.get("first"), bounds.get("last"),
                    self.unclassified, self.unclassified_indexed))
        db.executemany("INSERT INTO log_counts VALUES (?,?,?,?,?,?,?,?,?,?)",
                       ((source, *(r[k] for k in FIELDS)) for r in self.groups.values()))
        db.executemany("INSERT INTO log_computers VALUES (?,?,?,?,?,?,?,?)",
                       ((source, r["computer"], r["decoded"], r["indexed"], r["first"], r["last"],
                         str(r["min_record"]) if r["min_record"] is not None else None,
                         str(r["max_record"]) if r["max_record"] is not None else None)
                        for r in self.computers.values()))


def _load(db, source_id):
    source, = case.rows(db, "SELECT id,path,sha256,issues,warnings FROM sources WHERE id=?", (source_id,))
    source["warnings"] = json.loads(source["warnings"])
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' "
                                       "AND name IN ('log_ranges','log_counts','parser_info')")}
    source["import_version"] = None
    if "parser_info" in tables:
        version = db.execute("SELECT version FROM parser_info LIMIT 1").fetchone()
        if version:
            source["import_version"] = version[0]
    bounds = case.rows(db, "SELECT * FROM log_ranges WHERE source_id=?", (source_id,)) if "log_ranges" in tables else []
    source["decoded"] = bounds[0]["decoded"] if bounds else None
    if bounds and (type(source["decoded"]) is not int or source["decoded"] < 0):
        raise ValueError("Invalid decoded record count.")
    if bounds and "log_counts" in tables and "unclassified" in bounds[0]:
        rows = case.rows(db, f"SELECT {','.join(FIELDS)} FROM log_counts WHERE source_id=? LIMIT ?",
                         (source_id, MAX_GROUPS + 1))
        if len(rows) > MAX_GROUPS:
            raise ValueError("Unexpected log coverage size.")
        for row in rows:
            if (any(type(row[k]) is not int or row[k] < 0 for k in ("indexed", "omitted", "decoded", "event_id"))
                    or row["event_id"] > 65535 or row["decoded"] != row["indexed"] + row["omitted"]
                    or not isinstance(row["provider"], str) or not row["provider"].strip()
                    or len(row["provider"]) > 256 or not row["provider"].isprintable()):
                raise ValueError("Invalid log coverage entry.")
        source["unclassified"] = bounds[0]["unclassified"]
        unclassified_indexed = bounds[0]["unclassified_indexed"]
        if (type(source["unclassified"]) is not int or type(unclassified_indexed) is not int
                or not 0 <= unclassified_indexed <= source["unclassified"]
                or sum(r["decoded"] for r in rows) + source["unclassified"] != source["decoded"]):
            raise ValueError("Log coverage counts disagree.")
        source["indexed"] = sum(r["indexed"] for r in rows) + unclassified_indexed
        mode = "decoded"
    else:
        # Older cases retain only selected records. Use their stored action labels,
        # never infer missing records from the current version's event allowlist.
        tally = Tally()
        for raw, when, action in db.execute("""SELECT CASE WHEN length(details)<=262144 THEN details END,
                                               time,action FROM events WHERE source_id=?""", (source_id,)):
            # json_extract coerces booleans to integers and arrays to text.
            # Keep the original types so they cannot become valid IDs or providers.
            try:
                data = json.loads(raw)
            except (TypeError, ValueError, RecursionError):
                data = {}
            if not isinstance(data, dict):
                data = {}
            if not isinstance(when, str) or not re.fullmatch(
                    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z", when):
                when = None
            tally.add(data.get("Provider"), data.get("Event ID"), when, data.get("Record ID"), action or "Indexed")
        rows = list(tally.groups.values())
        for r in rows:
            r["decoded"] = r["omitted"] = None
        source["indexed"] = sum(r["indexed"] for r in rows) + tally.unclassified_indexed
        source["unclassified"] = tally.unclassified
        mode = "indexed_only"
    return source, mode, rows


def _selection(db, args):
    if set(args) - {"log_source", "scope", "event_id", "q", "sort", "offset"}:
        raise ValueError("Unknown coverage filter.")
    sid = timeline._log_source(db, args.get("log_source"))
    scope, sort = args.get("scope", ""), args.get("sort", "omitted")
    q, code = args.get("q", ""), args.get("event_id", "")
    off = args.get("offset", 0)
    if isinstance(off, str) and re.fullmatch(r"\d{1,9}", off, re.ASCII):
        off = int(off)
    if type(off) is not int or off < 0:
        raise ValueError("Invalid page offset.")
    if scope not in ("", "omitted", "indexed") or sort not in ("omitted", "count", "id"):
        raise ValueError("Invalid log coverage selection.")
    if not isinstance(q, str) or len(q) > 256 or not q.isprintable():
        raise ValueError("Check the provider name.")
    if code != "" and (not isinstance(code, str) or not re.fullmatch("[0-9]{1,5}", code) or int(code) > 65535):
        raise ValueError("Use a single event ID from 0 to 65535.")
    source, mode, rows = _load(db, sid)
    q = q.strip().casefold()
    matches = [r for r in rows if (not scope or r[scope]) and q in r["provider"].casefold()
               and (code == "" or r["event_id"] == int(code))]

    def order(r):
        if sort == "id":
            return r["event_id"], r["provider"].casefold()
        count = r["decoded"] if mode == "decoded" else r["indexed"]
        return (-(r["omitted"] or 0) if sort == "omitted" else 0, -count, r["event_id"], r["provider"].casefold())

    matches.sort(key=order)
    data = {"source": source, "mode": mode, "total": len(matches), "groups": len(rows),
            "filters": {k: v for k, v in args.items() if k != "offset"}, "limitation": LIMITATION}
    return data, matches, off


def page(db, args):
    data, matches, offset = _selection(db, args)
    return dict(data, offset=offset, page_size=PAGE_SIZE, records=matches[offset:offset+PAGE_SIZE])


def export(db, args, fmt):
    data, matches, _ = _selection(db, args)
    if fmt == "json":
        title = db.execute("SELECT title FROM info").fetchone()[0]
        report = dict(data, case=title, strata=__version__, exported_utc=datetime.now(timezone.utc).isoformat(),
                      records=matches)
        return (json.dumps(report, indent=2).encode(),)
    if fmt != "csv":
        raise ValueError("Unsupported export type.")
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    src = data["source"]
    writer.writerow(("source_id", "source", "sha256", "mode", "issues", "unclassified", *FIELDS, "warnings"))
    # Bound the messages repeated on each row. Older sources outside the
    # importer's limits can still be inspected and exported as JSON.
    messages = src["warnings"]
    if (not isinstance(messages, list) or len(messages) > case.MAX_WARNINGS
            or any(not isinstance(w, str) or len(w) > case.MAX_WARNING_LENGTH for w in messages)):
        raise ValueError("Unexpected source warnings. Export log coverage as JSON.")
    warnings = json.dumps(messages, ensure_ascii=False)
    header = (src["id"], src["path"], src["sha256"], data["mode"], src["issues"], src["unclassified"])
    for r in matches:
        writer.writerow(timeline._spreadsheet(v) for v in (*header, *(r[k] for k in FIELDS), warnings))
    return (out.getvalue().encode("utf-8-sig"),)
