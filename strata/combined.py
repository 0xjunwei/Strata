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

from . import __version__, evtx, notebook, review, timeline
from .manager import readonly


MAX_CASES = 8
FILTERS = frozenset(("q", "detail", "kind", "activity", "time_scope", "start", "end", "event_id",
                     "record_id", "family", "pid", "principal", "ip", "computer", "provider"))
_LIMITS = ("UTC ordering uses indexed times, including conversions from local clocks. "
           "Check the recorded clock and time basis. Ties follow case order and then case row ID. "
           "Undated observations follow dated rows. Review clock differences and source coverage. "
           "The same PID may refer to unrelated processes or different hosts. Verify the recorded field role. "
           "The same evidence can appear in more than one case. No duplicates are removed.")
_CHANGED = "The selection changed. Run the combined timeline again before continuing."


def _options(args):
    if not isinstance(args, dict) or set(args) - FILTERS - {"offset", "scope", "reviewed"}:
        raise ValueError("Unknown combined timeline option.")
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


def _selection(paths, args, book):
    scope, offset, filters = _options(args)
    if not 2 <= len(paths) <= MAX_CASES:
        raise ValueError(f"Choose 2 to {MAX_CASES} cases.")
    paths = [Path(p).absolute() for p in paths]
    stamps = _stamps(paths)
    cases, notes = [], []
    for path in paths:
        with closing(readonly(path)) as db:
            (title, demo), = db.execute("SELECT title,demo FROM info LIMIT 2")
            if not isinstance(title, str) or not title.strip() or demo not in (0, 1):
                raise ValueError("Invalid combined timeline case.")
            _, _, _, normalized = timeline._filter(db, filters)
            if normalized.keys() != filters.keys():
                raise ValueError("Unsupported combined filter.")
        meta = dict(title=title, demo=bool(demo))
        saved = {}
        if scope == "findings":
            findings = book(path).list(path)
            meta["case_sha256"] = findings["case_sha256"]
            for item in findings["findings"]:
                saved[item["record"]["id"]] = dict(note=item["note"], saved_utc=item["saved_utc"])
        cases.append(meta)
        notes.append(saved)
    context = dict(strata=__version__, scope=scope, filters=normalized, cases=cases, limits=_LIMITS)
    # Page position never restricts a full export. Bind annotations only if the
    # analyst chose to share them. Do not include library paths in the response.
    token = json.dumps([context, list(map(str, paths)), stamps, notes], sort_keys=True)
    context["fingerprint"] = hashlib.sha256(token.encode()).hexdigest()
    if "reviewed" in args and args["reviewed"] != context["fingerprint"]:
        raise ValueError(_CHANGED)
    return context, offset, paths, stamps, notes, filters


def _stream(db, filters, index, saved, limit):
    select, _, params, _ = timeline._filter(db, filters)
    if saved is not None:
        if not saved:
            return
        slots = ",".join("?" for _ in saved)
        select = f"SELECT * FROM ({select}) WHERE id IN ({slots}) ORDER BY time IS NULL, time, id"
        params = [*params, *saved]
    if limit is not None:
        select += " LIMIT ?"
        params.append(limit)
    for row in timeline.review_rows(db.execute(select, params)):
        # Compare the original fixed-width strings, including every 100 ns tick.
        # Refuse noncanonical times instead of silently merging in a wrong order.
        stamp = row[1]
        if stamp is not None and evtx.clock_time(stamp) != stamp:
            raise ValueError("Invalid UTC timestamp in a selected case.")
        yield stamp is None, stamp, index, row[0], row


def _rows(context, paths, stamps, notes, filters, *, limit=None, offset=0):
    with ExitStack() as stack:
        streams = []
        for i, path in enumerate(paths):
            db = stack.enter_context(closing(readonly(path)))
            db.execute("BEGIN")
            saved = notes[i] if context["scope"] == "findings" else None
            streams.append(_stream(db, filters, i, saved, None if limit is None else limit + offset))
        if _stamps(paths) != stamps:
            raise ValueError(_CHANGED)
        # Keep one lookahead per case. Offsets apply after merging, never to
        # individual cases. A later page can consist entirely of one case.
        stop = None if limit is None else offset + limit
        for _, _, i, key, row in itertools.islice(heapq.merge(*streams), offset, stop):
            result = dict(zip(timeline.FIELDS, row))
            result.update(case_index=i, case_title=context["cases"][i]["title"])
            if context["scope"] == "findings":
                result.update(notes[i][key])
            yield result
        if _stamps(paths) != stamps:
            raise ValueError(_CHANGED)


def page(paths, args, book):
    context, offset, *selection = _selection(paths, args, book)
    size = timeline.PAGE_SIZE
    rows = list(_rows(context, *selection, limit=size+1, offset=offset))
    return dict(context, offset=offset, page_size=size, more=len(rows) > size, records=rows[:size])


def _csv(context, rows):
    fields = ("case_index", "case_title", *timeline.FIELDS)
    if context["scope"] == "findings":
        fields += ("note", "saved_utc")
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(fields)
    yield b"\xef\xbb\xbf"
    for row in rows:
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
