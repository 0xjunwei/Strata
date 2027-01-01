"""Chromium History downloads. Read the chosen isolated SQLite view.

Schema, URL chain ordering and legacy timestamp migration are documented in
Chromium's components/history/core/browser/download_{database.cc,row.h,constants.h}.
Paths and URLs in a download record are data. Never open them.
"""
import hashlib
import ntpath
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import dataclass
from itertools import groupby
from operator import itemgetter
from pathlib import Path
from tempfile import TemporaryDirectory

from .readers import utc


HASH_SCOPE = "Browser-reported hash of complete or partial download data."
STATES = {0: "In progress", 1: "Complete", 2: "Cancelled", 4: "Interrupted"}
TEXT = {
    "guid": "GUID", "url": "URL", "referrer": "Referrer", "site_url": "Site URL", "tab_url": "Tab URL",
    "tab_referrer_url": "Tab referrer URL", "mime_type": "MIME type",
    "original_mime_type": "Original MIME type", "http_method": "HTTP method",
    "by_ext_id": "Extension ID", "by_ext_name": "Extension name", "by_web_app_id": "Web app ID",
    "etag": "ETag", "last_modified": "Last-Modified header",
}
NUMERIC = {
    "received_bytes": "Received bytes", "total_bytes": "Total bytes", "opened": "Browser opened flag",
    "danger_type": "Danger type code", "interrupt_reason": "Interrupt reason code", "state": "State code",
}
TIMES = {"start_time": "Start", "end_time": "End", "last_access_time": "Last access"}
MAX_TEXT = 256 * 1024
MAX_URLS = 64
CHAIN_INCOMPLETE = "Incomplete redirect chain"
CHAIN_AMBIGUOUS = "Incomplete redirect chain. Duplicate positions omitted"
REVERSED_TIMES = "Recorded download end precedes start"


def _text(raw):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw  # Treat malformed text as binary and flag just this field.


def _columns(db, table):
    definition = db.execute(
        "SELECT type, rootpage FROM main.sqlite_master WHERE name=? COLLATE NOCASE", (table,)
    ).fetchone()
    if not definition:
        return set()
    if definition[0] != "table" or definition[1] <= 0:
        raise ValueError(f"Expected an ordinary {table} table")
    # 'table' and all column names used in queries are private constants.
    columns = set()
    for _, name, _, _, _, _, hidden in db.execute(f"PRAGMA main.table_xinfo({table})"):
        if hidden or not isinstance(name, str):
            raise ValueError(f"Unexpected hidden, generated or invalid column in {table}")
        columns.add(name.lower())
    return columns


def _valid_text(value):
    return isinstance(value, str) and 0 < len(value) <= MAX_TEXT and "\0" not in value


def _chains(db, warn, check):
    """Merge in ID order, avoiding both a case-sized URL map and one scan per ID."""
    columns = _columns(db, "downloads_url_chains")
    if not columns:
        return
    if not {"id", "chain_index", "url"} <= columns:
        warn("Missing downloads_url_chains columns. Redirect chains unavailable")
        return
    rows = db.execute("SELECT id, chain_index, url FROM main.downloads_url_chains ORDER BY id, chain_index")
    for _, links in groupby(rows, itemgetter(0)):
        data = {}
        length = 0
        incomplete = ambiguous = False
        download_id = None
        # SQLite can sort numerically equal INTEGER and REAL keys together.
        # Validate every row and finish each position before accepting a URL.
        for index, entries in groupby(links, itemgetter(1)):
            count = 0
            for owner, _, url in entries:
                check()
                count += 1
                if type(owner) is int:
                    download_id = owner
            if count > 1:
                ambiguous = True
                continue
            if (type(owner) is not int or type(index) is not int or index < 0 or not _valid_text(url)
                    or len(data) >= MAX_URLS or length + len(url) > MAX_TEXT):
                incomplete = True
                continue
            if index != len(data):
                incomplete = True
            data[f"URL [{index}]"] = url
            length += len(url)
        if download_id is None:
            warn("Invalid download ID in downloads_url_chains")
            continue
        if incomplete or ambiguous:
            data["Redirect chain status"] = CHAIN_AMBIGUOUS if ambiguous else CHAIN_INCOMPLETE
            warn(f"downloads.id={download_id}: URL chain incomplete, duplicated or over the size limit")
        yield download_id, data


def _record(row, legacy, chain, warn):
    locator = f"downloads.id={row['id']}"
    meta = {}
    path = None
    for field in (("full_path",) if legacy else ("target_path", "current_path")):
        value = row.get(field)
        if value in (None, ""):
            continue
        if not _valid_text(value) or not ntpath.basename(value).strip():
            warn(f"{locator}: invalid {field}")
            continue
        if path is None:
            path = value
            meta["Path field"] = field
        elif path != value:
            meta["Current path"] = value
    if path is None:
        warn(f"{locator}: no usable download path")
        return

    for field, label in NUMERIC.items():
        value = row.get(field)
        if type(value) is int:
            meta[label] = value
        elif value is not None:
            warn(f"{locator}: invalid {field}")
    if "State code" in meta:
        meta["Download state"] = STATES.get(meta["State code"], "Unknown")
    meta.update(chain)
    for field, label in TEXT.items():
        value = row.get(field)
        if _valid_text(value):
            meta[label] = value
        elif value not in (None, ""):
            warn(f"{locator}: invalid or oversized {field}")
    digest = row.get("hash")
    if isinstance(digest, bytes) and len(digest) == 32:
        meta["Browser SHA-256"] = digest.hex()
        meta["Hash scope"] = HASH_SCOPE
    elif digest not in (None, b"", ""):
        warn(f"{locator}: expected a 32-byte browser hash")

    meta["Time units"] = "Unix seconds" if legacy else "Microseconds since 1601-01-01 UTC"
    for field, label in TIMES.items():
        value = row.get(field)
        if value is None:
            continue
        if type(value) is int:
            meta[f"{label} time (raw)"] = str(value)
            if value == 0:  # No time recorded
                continue
            micros = (value + 11644473600) * 1000000 if legacy else value
            if micros > 0:
                try:
                    meta[f"{label} time (UTC)"] = utc(micros * 10)
                    continue
                except OverflowError:
                    pass
        warn(f"{locator}: invalid {field}")
    start, end = meta.get("Start time (UTC)"), meta.get("End time (UTC)")
    if start and end and end < start:
        meta["Download time status"] = REVERSED_TIMES
        warn(f"{locator}: {REVERSED_TIMES}")
    return path, locator, meta


def _records(db, warn, check):
    columns = _columns(db, "downloads")
    modern = columns & {"current_path", "target_path"}
    if "id" not in columns or not (modern or "full_path" in columns):
        raise ValueError("No supported Chromium downloads table in History")
    # The pre-migration full_path layout uses Unix seconds. Never infer the
    # clock from the magnitude of an individual timestamp.
    layout = ("current_path", "target_path") if modern else ("full_path",)
    fields = [key for key in ("id", *layout, *TEXT, *NUMERIC, *TIMES, "hash") if key in columns]
    rows = db.execute(f"SELECT {', '.join(fields)} FROM main.downloads ORDER BY id")
    chains = _chains(db, warn, check)
    chain = next(chains, None)
    for download_id, group in groupby(rows, itemgetter(0)):
        check()
        row = next(group)
        if type(download_id) is not int or download_id < 0:
            warn("Invalid downloads.id. Skipped record")
            continue
        if next(group, None) is not None:
            warn(f"Duplicate downloads.id={download_id}. Skipped ambiguous records")
            continue
        while chain and chain[0] < download_id:
            chain = next(chains, None)
        urls = chain[1] if chain and chain[0] == download_id else {}
        record = _record(dict(zip(fields, row)), not modern, urls, warn)
        if record:
            target, locator, metadata = record
            yield target, "Browser download", locator, metadata, metadata.get("Start time (UTC)")


def _history(path, warn, check, reader=_records, *, label='Chromium History'):
    interrupted = None

    def poll():
        nonlocal interrupted
        try:
            check()
            return 0
        except Exception as exc:
            interrupted = exc
            return 1

    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            if hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):
                db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            db.execute("PRAGMA trusted_schema=OFF")
            if db.execute("PRAGMA trusted_schema").fetchone() != (0,):
                raise ValueError("SQLite lacks support for disabling trusted schemas")
            db.execute("PRAGMA query_only=ON")
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 16 * 1024 * 1024)
            db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 512)
            db.set_progress_handler(poll, 10000)
            db.text_factory = _text
            yield from reader(db, warn, check)
    except sqlite3.Error as exc:
        if interrupted is not None:
            raise interrupted from None
        # Keep corrupt input separate from failures writing to the case database.
        raise ValueError(f"Cannot read {label} main database: {exc}") from exc


@dataclass(frozen=True)
class Snapshot:
    """A private database copy shared by the two History readers."""
    path: Path
    size: int
    sha256: str


@contextmanager
def snapshot(stream, check):
    if isinstance(stream, Snapshot):
        yield stream
        return
    with TemporaryDirectory(prefix="strata-history-") as temp:
        path = Path(temp).resolve() / "History"
        check()
        stream.seek(0)
        digest = hashlib.sha256()
        with path.open("xb") as copy:
            while block := stream.read(1024 * 1024):
                check()
                digest.update(block)
                copy.write(block)
            size = copy.tell()
        yield Snapshot(path, size, digest.hexdigest())


def has_visits(copy, check):
    def probe(db, warn, check):
        yield bool(db.execute("""SELECT 1 FROM main.sqlite_master
                                 WHERE name COLLATE NOCASE IN ('visits','urls') LIMIT 1""").fetchone())

    with closing(_history(copy.path, None, check, probe)) as result:
        return next(result)


def read(stream, emit, warn, *, check=lambda: None, reader=_records):
    """Parse only a private copy. Never expose the evidence directory to SQLite."""
    with snapshot(stream, check) as copy:
        with copy.path.open("rb") as f:
            if f.read(16) != b"SQLite format 3\x00":
                raise ValueError("Expected a SQLite Chromium History file")
        with closing(_history(copy.path, warn, check, reader)) as records:
            for target, action, locator, metadata, time in records:
                emit(target, action, locator, metadata, time=time)
