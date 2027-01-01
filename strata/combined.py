"""Chronological review of several independent, closed STRATA cases.

A case selection is ordered and supplied by the local view registry. Never
interpret an event ID, file identity or process ID across case boundaries.
"""
import csv
import hashlib
import heapq
import io
import itertools
import json
import re
from contextlib import ExitStack, closing
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, case, inode_owners, instants, link_clocks, linux_pam, linux_task_ids, notebook, report, review, timeline
from . import transcript_comparison, transcripts
from .manager import readonly


MAX_CASES = 8
HASH_REVIEW_LIMIT = 250_000
_HASH_COLUMN = timeline.FIELDS.index("sha256")
_HASH_LIMITS = ("Compare recorded source SHA-256 values only across the filtered selection. "
                "A match cannot establish a common host, identical events or independent corroboration. "
                "Compare database sidecars, hive replay, parser settings and clock interpretations separately.")
FILTERS = frozenset(("memory_clock", "inode_owner", "ext4_owner", "q", "detail", "kind", "activity", "time_scope", "start", "end", "event_id",
                     "record_id", "usn_file_id", "family", "pid", "uid", "pam_by", "task_ids", "principal", "ip", "computer", "host_label", "provider"))
_LIMITS = ("UTC ordering uses indexed times, including conversions from local clocks. "
           "Check the recorded clock and time basis. Ties follow case order and then case row ID. "
           "Undated observations follow dated rows. Review clock differences and source coverage. "
           "The same PID may refer to unrelated processes or different hosts. Verify the recorded field role. "
           "The same evidence can appear in more than one case. No duplicates are removed.")
_CHANGED = "The selection changed. Run the combined timeline again before continuing."


def _options(args):
    if not isinstance(args, dict) or set(args) - FILTERS - {"offset", "scope", "reviewed", "source_match"}:
        raise ValueError("Unknown combined timeline option.")
    if "source_match" in args and args["source_match"] not in ("mark", "shared", "clocks"):
        raise ValueError("Choose whether to mark or restrict results to shared source hashes.")
    scope = args.get("scope", "events")
    if scope not in ("events", "findings"):
        raise ValueError("Choose events or findings.")
    offset = args.get("offset", 0)
    if isinstance(offset, str) and re.fullmatch(r"[0-9]{1,16}", offset):
        offset = int(offset)
    if type(offset) is not int or not 0 <= offset < 2**53:
        raise ValueError("Invalid combined timeline offset.")
    filters = {k: v for k, v in args.items() if k in FILTERS}
    for key, value in filters.items():
        if (not isinstance(value, str) or not value.strip() or len(value) > 512 or "\0" in value
                or any(0xd800 <= ord(c) <= 0xdfff for c in value)):
            raise ValueError("Use nonempty filter text up to 512 characters.")
        if key in ("start", "end"):
            if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:[.,]\d+)?)?", value):
                raise ValueError("Use a UTC date and time to whole seconds.")
            filters[key] = timeline._second(value)
    if args.get("source_match") == "clocks":
        if filters.get("kind", transcripts.KIND) != transcripts.KIND or filters.get("activity", "transcript") != "transcript":
            raise ValueError("Choose PowerShell transcripts or clear the artifact and activity filters.")
        filters["kind"] = transcripts.KIND
    return scope, offset, filters


def _stamps(paths):
    # Reject symlinks, journals and hard-link aliases. Metadata identifies a
    # review session only. Source hashes in the rows are the evidence citations.
    try:
        stamps = [notebook._case_stamp(path) for path in paths]
        if len({s[:2] for s in stamps}) != len(paths):
            raise ValueError("Choose distinct case files.")
        return stamps
    except OSError:
        raise ValueError("A selected case is unavailable.") from None


def _digest(value):
    if isinstance(value, str) and re.fullmatch("[0-9a-fA-F]{64}", value):
        return value.lower()


class _SourceMatches:
    """Compare only filtered rows. Never infer overlap from a title, path, host or local row ID."""

    def __init__(self, mode):
        self.mode = mode
        self.groups = {}
        self.clocks = transcript_comparison.Comparison() if mode == "clocks" else None
        self.total = self.missing = 0

    def include(self, db, tables, params, index, saved):
        # Reuse timeline conditions. Only the opt-in transcript mode reads bounded clock metadata.
        extra = transcript_comparison.PROJECTION if self.clocks else ""
        query = """SELECT e.id AS id, CASE WHEN typeof(s.sha256)='text'
                   AND length(CAST(s.sha256 AS BLOB))=64 THEN s.sha256 END AS digest""" + extra + tables
        if saved is not None:
            if not saved:
                return
            slots = ",".join("?" for _ in saved)
            query = f"SELECT * FROM ({query}) WHERE id IN ({slots})"
            params = [*params, *saved]
        limit = transcript_comparison.LIMIT if self.clocks else HASH_REVIEW_LIMIT
        remaining = limit - self.total
        for row in db.execute(query + " LIMIT ?", [*params, remaining + 1]):
            if self.total == limit:
                raise ValueError(f"Source comparison supports up to {limit:,} matching records. "
                                 "Narrow the filters or turn off source comparison.")
            self.total += 1
            digest = _digest(row[1])
            if digest is None:
                self.missing += 1
                continue
            if self.clocks:
                self.clocks.add(index, row[0], digest, row[2:])
            # One bit per selected case, regardless of repeated rows or multiple sources.
            group = self.groups.setdefault(digest, [0, 0])
            group[0] |= 1 << index
            group[1] += 1

    def summary(self):
        shared = records = 0
        for mask, count in self.groups.values():
            if mask.bit_count() > 1:
                shared += 1
                records += count
        summary = dict(mode=self.mode, checked=self.total, unavailable=self.missing,
                       shared_hashes=shared, shared_records=records, limits=_HASH_LIMITS)
        if self.clocks:
            summary["clocks"] = self.clocks.finish()
        return summary

    def peers(self, value, index):
        digest = _digest(value)
        if digest is None:
            return None
        group = self.groups.get(digest)
        if not group or not group[0] & (1 << index):
            raise ValueError(_CHANGED)
        return [i for i in range(MAX_CASES) if i != index and group[0] & (1 << i)]


def _selection(paths, args, book):
    scope, offset, filters = _options(args)
    if not 2 <= len(paths) <= MAX_CASES:
        raise ValueError(f"Choose 2 to {MAX_CASES} cases.")
    paths = [Path(p).absolute() for p in paths]
    stamps = _stamps(paths)
    cases, notes = [], []
    matches = _SourceMatches(args["source_match"]) if "source_match" in args else None
    for i, path in enumerate(paths):
        with closing(readonly(path)) as db:
            (title, demo), = db.execute("SELECT title,demo FROM info LIMIT 2")
            if not isinstance(title, str) or not title.strip() or demo not in (0, 1):
                raise ValueError("Invalid combined timeline case.")
            _, tables, params, normalized = timeline._filter(db, filters)
            if normalized.keys() != filters.keys():
                raise ValueError("Unsupported combined filter.")
            meta = dict(title=title, demo=bool(demo))
            saved = {}
            if scope == "findings":
                findings = book(path).list(path)
                meta["case_sha256"] = findings["case_sha256"]
                for item in findings["findings"]:
                    saved[item["record"]["id"]] = dict(note=item["note"], saved_utc=item["saved_utc"])
            if matches:
                matches.include(db, tables, params, i, saved if scope == "findings" else None)
        cases.append(meta)
        notes.append(saved)
    context = dict(strata=__version__, scope=scope, filters=normalized, cases=cases, limits=_LIMITS)
    if matches:
        if _stamps(paths) != stamps:
            raise ValueError(_CHANGED)
        context["source_match"] = matches.summary()
    if "task_ids" in filters:
        context["limits"] += " " + linux_task_ids.CAUTION
    if "pam_by" in filters or filters.get("activity") == linux_pam.MODE:
        context["limits"] += " " + linux_pam.CAUTION
    if "uid" in filters:
        context["limits"] += (" Unix UID matches local account listings, PAM session users, lastlog slots and Linux or macOS process UIDs. "
                              "Check the host, namespace and time for UID reuse before attributing activity.")
    if "usn_file_id" in filters:
        context["limits"] += " USN v3 file IDs are journal-local. Equal bytes across cases are leads only."
    # Page position never restricts a full export. Bind annotations only if the
    # analyst chose to share them. Do not include library paths in the response.
    if "inode_owner" in filters or "ext4_owner" in filters:
        context["limits"] += " " + inode_owners.LIMITS
        if "inode_owner" in filters:
            context["limits"] += inode_owners.APFS_LIMIT
    token = json.dumps([context, list(map(str, paths)), stamps, notes], sort_keys=True)
    context["fingerprint"] = hashlib.sha256(token.encode()).hexdigest()
    if "reviewed" in args and args["reviewed"] != context["fingerprint"]:
        raise ValueError(_CHANGED)
    return context, offset, paths, stamps, notes, filters, matches


def _stream(db, filters, index, saved, limit, matches, *, coordinates_only=False):
    select, _, params, _ = timeline._filter(db, filters, coordinates_only=coordinates_only)
    if matches and matches.clocks:
        # Membership was computed after all filters, including saved findings. Exclude
        # skipped rows in SQLite before loading any oversized details for display.
        links = matches.clocks.links
        if not links:
            return
        db.create_function("compared_marker", 1, lambda key: (index, key) in links, deterministic=True)
        tick = instants.order(db, "time")
        select = f"SELECT * FROM ({select}) WHERE compared_marker(id) ORDER BY time IS NULL, {tick}, id"
    elif saved is not None:
        if not saved:
            return
        slots = ",".join("?" for _ in saved)
        tick = instants.order(db, "time")
        select = f"SELECT * FROM ({select}) WHERE id IN ({slots}) ORDER BY time IS NULL, {tick}, id"
        params = [*params, *saved]
    # A shared source can first occur after a whole page of unrelated records.
    shared_only = matches and matches.mode == "shared"
    if limit is not None and not shared_only:
        select += " LIMIT ?"
        params.append(limit)
    cursor = db.execute(select, params)
    rows = cursor if coordinates_only else timeline.review_rows(cursor)
    hash_column = 3 if coordinates_only else _HASH_COLUMN
    previous = None
    for row in rows:
        if shared_only and not matches.peers(row[hash_column], index):
            continue
        # Refuse noncanonical times instead of silently merging in a wrong order.
        stamp = row[1]
        if stamp is not None and not instants.canonical(stamp):
            raise ValueError("Invalid UTC timestamp in a selected case.")
        # A missing precise-time index can order a nanosecond before the preceding tick.
        # heapq.merge requires every input stream to be ordered by the same key.
        key = stamp is None, instants.key(stamp), index, row[0]
        if previous is not None and key < previous:
            raise ValueError("Inconsistent timeline order. Check the selected case indexes.")
        previous = key
        yield (*key, row)


def _merged(context, paths, stamps, notes, filters, matches, *, limit=None, offset=0, coordinates_only=False):
    with ExitStack() as stack:
        streams = []
        for i, path in enumerate(paths):
            db = stack.enter_context(closing(readonly(path)))
            db.execute("BEGIN")
            saved = notes[i] if context["scope"] == "findings" else None
            streams.append(_stream(db, filters, i, saved, None if limit is None else limit + offset, matches,
                                   coordinates_only=coordinates_only))
        if _stamps(paths) != stamps:
            raise ValueError(_CHANGED)
        # Keep one lookahead per case. Offsets apply after merging, never to
        # individual cases. A later page can consist entirely of one case.
        stop = None if limit is None else offset + limit
        yield from itertools.islice(heapq.merge(*streams), offset, stop)
        if _stamps(paths) != stamps:
            raise ValueError(_CHANGED)


def _rows(context, paths, stamps, notes, filters, matches, *, limit=None, offset=0):
    merged = _merged(context, paths, stamps, notes, filters, matches, limit=limit, offset=offset)
    for _, _, i, key, row in merged:
        result = dict(zip(timeline.FIELDS, row))
        result.update(case_index=i, case_title=context["cases"][i]["title"])
        if matches:
            peers = matches.peers(result["sha256"], i)
            result["source_hash_status"] = ("Unavailable" if peers is None else
                                            "Shared" if peers else "No other case match")
            result["source_hash_peer_indexes"] = peers or []
            if matches.clocks:
                result["clock_peers"] = matches.clocks.links[i, key]
        if context["scope"] == "findings":
            result.update(notes[i][key])
        yield result


def _clock(row):
    """Project the indexed UTC instant and bounded supporting readings, never a corrected timestamp."""
    stamp = row["time"]  # Already verified as canonical by _stream.
    ns = None
    if stamp:
        span = datetime.fromisoformat(stamp[:19]) - datetime(1970, 1, 1)
        ns = str((span.days * 86400 + span.seconds) * 10**9 + int(stamp[20:-1].ljust(9, "0")))
    kind = row["kind"]
    browser = kind == case.VISITS or kind in case.HISTORY_INPUTS
    scope = "Main database SHA-256" if browser else report.source_hash_label(kind)
    fields = {}
    raw = row["details"]
    data = review.unique_metadata(raw) if isinstance(raw, str) and len(raw) <= 65536 else None
    if data is None:
        fields["Clock metadata"] = "Unavailable, oversized or ambiguous. Check the case record."
    else:
        if kind == case.TRANSCRIPTS:
            values = dict(report.transcript_fields({"kind": kind, "clock": data}))
            keys = ("Machine", "Recorded time", "Recorded precision", "Local time status", "Time basis",
                    "IANA zone", "Timezone database", "UTC offset", "UTC candidate 1", "UTC candidate 2",
                    "Session offset", "Byte offset", "Line")
        elif kind == case.EVENTS:
            clocks = case.evtx.clock_citation(data)
            values = {"Computer": data.get("Computer"), "Event creation SystemTime": clocks["system_time_raw"],
                      "Event creation FILETIME": clocks["creation_filetime"], "Creation status": clocks["creation_status"],
                      "Sysmon UtcTime (separate)": clocks["event_time_raw"], "Sysmon status": clocks["event_time_status"]}
            keys = values
        elif kind in ("Shortcuts", "Jump Lists"):
            values = link_clocks.citation(kind, data)
            keys = values
        elif kind == case.MEMORY:
            values = case.memory.clock_citation(data)
            keys = ("Time basis", "Recorded creation", "Creation time status", "Recorded exit",
                    "Exit time status", "Recorded load", "Load time status")
        else:
            values = data
            keys = ("Time basis", "Recorded timestamp", "Recorded time", "Recorded precision", "Time precision",
                    "Precision", "Time units", "Time status", "Local time status", "UTC offset", "Inferred year",
                    "Unix seconds", "Microseconds", "Nanoseconds", "Date bits", "Recorded ticks", "Ticks per second",
                    "Interface offset (s)", "Start time (raw)", "End time (raw)", "Visit time (raw)", "FILETIME",
                    "Clock marker")
        for k in keys:
            v = values.get(k)
            if type(v) is int and -(1 << 63) <= v < 1 << 64:
                fields[k] = str(v)
            elif isinstance(v, str) and 0 < len(v) <= 256 and v.isprintable():
                fields[k] = v
        if browser:
            view = data.get("History view")
            if isinstance(view, str) and len(view) <= 80 and view.isprintable():
                fields["History view"] = view
        # The source digest alone may not identify a reconstructed view.
        hashes = ("History sidecar SHA-256", "History view SHA-256") if browser else ("Recovered hive SHA-256",)
        if browser or scope == "Main hive SHA-256":
            for k in hashes:
                digest = data.get(k)
                if isinstance(digest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", digest):
                    fields[k] = digest
    return dict(unix_ns=ns, fields=fields, hash_scope=scope)


def page(paths, args, book):
    context, offset, *selection = _selection(paths, args, book)
    size = timeline.PAGE_SIZE
    rows = list(_rows(context, *selection, limit=size+1, offset=offset))
    return dict(context, offset=offset, page_size=size, more=len(rows) > size, records=rows[:size],
                clocks=[_clock(row) for row in rows[:size]])


def _csv(context, rows):
    fields = ("case_index", "case_title", *timeline.FIELDS)
    if "source_match" in context:
        fields += ("source_hash_status", "source_hash_peer_indexes")
        if "clocks" in context["source_match"]:
            fields += ("clock_peers",)
    if context["scope"] == "findings":
        fields += ("note", "saved_utc")
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(fields)
    yield b"\xef\xbb\xbf"
    for row in rows:
        if "source_match" in context:
            row["source_hash_peer_indexes"] = json.dumps(row["source_hash_peer_indexes"])
            if "clock_peers" in row:
                row["clock_peers"] = json.dumps(row["clock_peers"])
        writer.writerow(timeline._spreadsheet(row[k]) for k in fields)
        if out.tell() >= 65536:
            yield out.getvalue().encode()
            out.seek(0)
            out.truncate()
    yield out.getvalue().encode()


def _json(context, rows):
    yield json.dumps(context).encode()[:-1] + b', "records": [\n'
    buf = bytearray()
    for i, row in enumerate(rows):
        row["details"] = json.loads(row["details"], object_pairs_hook=review.distinct_fields)
        if i:
            buf.extend(b",\n")
        buf.extend(json.dumps(row, allow_nan=False).encode())
        if len(buf) >= 65536:
            yield bytes(buf)
            buf.clear()
    yield bytes(buf) + b"\n]}\n"


def export(paths, args, book, fmt, reviewed):
    """Check the reviewed scope before sending HTTP headers. Export every matching row."""
    if fmt not in ("csv", "json"):
        raise ValueError("Choose CSV or JSON.")
    context, _, *selection = _selection(paths, args, book)
    if reviewed != context["fingerprint"]:
        raise ValueError(_CHANGED)
    context["exported_utc"] = datetime.now(timezone.utc).isoformat()
    rows = _rows(context, *selection)
    return _csv(context, rows) if fmt == "csv" else _json(context, rows)
