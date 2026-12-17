"""Read Chromium History visits. Preserve each row's source-local identifiers.

See Chromium's components/history/core/browser/{visit_database.cc,history_types.h},
ui/base/page_transition_types.h and sql/statement.cc. A visit can be synced,
imported, automated or blocked. Neither a visit nor a duration proves attention.
"""
from . import downloads
from .readers import utc


CORES = {
    0: "Link", 1: "Typed", 2: "Auto bookmark", 3: "Auto subframe",
    4: "Manual subframe", 5: "Generated", 6: "Auto top level", 7: "Form submit",
    8: "Reload", 9: "Keyword", 10: "Keyword generated",
}
FLAGS = {
    0x00800000: "Blocked", 0x01000000: "Forward/back", 0x02000000: "From address bar",
    0x04000000: "Home page", 0x08000000: "From API", 0x10000000: "Chain start",
    0x20000000: "Chain end", 0x40000000: "Client redirect", 0x80000000: "Server redirect",
}
SOURCES = {
    0: "Synced", 1: "Browsed", 2: "Extension", 3: "Firefox import", 4: "Internet Explorer import",
    5: "Safari import", 6: "Actor", 7: "OS migration import",
}
LINKS = {
    "from_visit": "From visit ID", "opener_visit": "Opener visit ID",
    # These refer to the originating client's key space. Never follow them locally.
    "originator_visit_id": "Originator visit ID", "originator_from_visit": "Originator from visit ID",
    "originator_opener_visit": "Originator opener visit ID",
}
TEXT = {"originator_cache_guid": "Originator cache GUID", "external_referrer_url": "External referrer URL"}


def _relation(db, table, fields, warn):
    """Use Chromium's primary keys when present. Count ambiguous IDs before joining.

    Table and field names are constants. A malformed table without a unique key
    must not multiply the number of observations or pick an arbitrary URL.
    """
    names = ", ".join(fields)
    pk = [key.lower() for _, key, _, _, _, pos, _
          in db.execute(f"PRAGMA main.table_xinfo({table})") if pos]
    # An id backed by the rowid (no separate primary-key index) is necessarily
    # unique and integer. Other layouts, including INTEGER PRIMARY KEY DESC,
    # can store keys of the wrong type.
    if pk == ["id"] and not any(index[3] == "pk" for index in db.execute(f"PRAGMA main.index_list({table})")):
        return f"(SELECT {names}, 1 AS n FROM main.{table})", True
    # Require real integer keys even when SQLite affinity could coerce a match.
    valid = "typeof(id)='integer' AND id>0"
    bad_key = db.execute(f"SELECT 1 FROM main.{table} WHERE NOT ({valid}) LIMIT 1").fetchone()
    if bad_key:
        warn(f"Invalid {table}.id values. Skipped rows with invalid keys")
    return f"(SELECT {names}, count(*) AS n FROM main.{table} WHERE {valid} GROUP BY id)", not bad_key


def _rows(db, warn):
    visits = downloads._columns(db, "visits")
    urls = downloads._columns(db, "urls")
    if not {"id", "url", "visit_time"} <= visits or not {"id", "url"} <= urls:
        raise ValueError("No supported Chromium visits and urls tables in History")
    sources = downloads._columns(db, "visit_source")
    fields = [key for key in ("id", "url", "visit_time", "transition", "visit_duration",
                              "is_known_to_sync", *LINKS, *TEXT) if key in visits]
    v, _ = _relation(db, "visits", fields, warn)
    u, _ = _relation(db, "urls", ["id", "url", "title"] if "title" in urls else ["id", "url"], warn)
    title = "u.title" if "title" in urls else "NULL"
    source, join = "0, NULL", ""
    if {"id", "source"} <= sources:
        s, clean = _relation(db, "visit_source", ["id", "source"], warn)
        # A corrupt key may hide a sync or import record. Suppress the
        # "Browsed" default in this case while retaining unambiguous joins.
        source = "s.n, s.source" if clean else "coalesce(s.n,0), s.source"
        join = f"LEFT JOIN {s} s ON s.id=v.id"
    elif sources:
        warn("Missing visit_source columns. Visit sources unavailable")
    rows = db.execute(f"""SELECT v.*, u.n, u.url, {title}, {source}
                          FROM {v} v LEFT JOIN {u} u ON u.id=v.url {join} ORDER BY v.id""")
    for row in rows:
        yield dict(zip(fields, row)), *row[len(fields):]


def _transition(meta, code, locator, warn):
    if type(code) is not int or not -(1 << 31) <= code < (1 << 32):
        warn(f"{locator}: invalid transition")
        return
    meta["Transition code"] = code
    meta["Transition"] = CORES.get(code & 0xff, "Unknown")
    flags = [label for bit, label in FLAGS.items() if code & bit]
    unknown = code & 0x007fff00
    if unknown:
        flags.append(f"Unknown bits 0x{unknown:08x}")
    if flags:
        meta["Transition qualifiers"] = ", ".join(flags)


def _details(row, title, nsource, source, locator, warn):
    meta = {"Visit ID": str(row["id"]), "URL ID": str(row["url"])}
    for key, label in LINKS.items():
        value = row.get(key)
        if value is not None:
            if type(value) is not int or value < 0:
                warn(f"{locator}: invalid {key}")
            elif value:
                meta[label] = str(value)
    if "transition" in row:
        _transition(meta, row["transition"], locator, warn)
    duration = row.get("visit_duration")
    if duration is not None:
        if type(duration) is int and duration >= 0:
            meta["Duration (µs)"] = str(duration)
        else:
            warn(f"{locator}: invalid visit_duration")

    for key, label in (("title", "Title"), *TEXT.items()):
        value = title if key == "title" else row.get(key)
        if downloads._valid_text(value):
            meta[label] = value
        elif value not in ("", None):
            warn(f"{locator}: invalid or oversized {key}")

    # NULL here means a supported source table with no matching row. Chromium
    # omits SOURCE_BROWSED. Do not infer a local visit from a missing table.
    meta["Visit source"] = "Unknown"
    if nsource is None:
        if row.get("originator_cache_guid") in ("", None):
            meta["Visit source"] = "Browsed (default, no source row)"
    elif nsource:
        if nsource != 1 or type(source) is not int or not -(1 << 31) <= source < (1 << 31):
            warn(f"{locator}: duplicate or invalid visit_source entry")
        else:
            meta["Visit source code"] = source
            meta["Visit source"] = SOURCES.get(source, "Unknown")
    synced = row.get("is_known_to_sync")
    if synced is not None:
        if type(synced) is int and synced in (0, 1):
            meta["Known to sync"] = bool(synced)
        else:
            warn(f"{locator}: invalid is_known_to_sync")
    return meta


def _records(db, warn, check):
    for row, nvisit, nurl, url, title, nsource, source in _rows(db, warn):
        check()
        if type(row["id"]) is not int or row["id"] <= 0:
            warn("Invalid visits.id. Skipped record")
            continue
        locator = f"visits.id={row['id']}"
        if nvisit != 1:
            warn(f"Duplicate {locator}. Skipped ambiguous records")
            continue
        if type(row["url"]) is not int or row["url"] <= 0 or nurl != 1:
            warn(f"{locator}: missing, invalid or ambiguous URL ID. Skipped record")
            continue
        if not downloads._valid_text(url):
            warn(f"{locator}: invalid or oversized URL. Skipped record")
            continue
        meta = _details(row, title, nsource, source, locator, warn)
        meta["URL"] = url
        micros = row["visit_time"]
        timestamp = None
        if type(micros) is int:
            meta["Visit time (raw)"] = str(micros)
            meta["Time units"] = "Microseconds since 1601-01-01 UTC"
            if micros > 0:
                try:
                    timestamp = utc(micros * 10)
                except OverflowError:
                    pass
        if timestamp is None:
            warn(f"{locator}: missing or invalid visit_time. Kept undated")
        yield url, "Browser visit", locator, meta, timestamp


def read(stream, emit, warn, *, check=lambda: None):
    """Parse only the private main-file copy. Never navigate, fetch or decode a URL."""
    downloads.read(stream, emit, warn, check=check, reader=_records)
