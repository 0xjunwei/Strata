"""Offline main-database observations. No URL, path or application is opened."""
import hashlib
import json
import ntpath
import re
from contextlib import closing
from urllib.parse import unquote, urlsplit
from uuid import UUID

from dissect.esedb import EseDB

from . import downloads, readers

FIREFOX = "Firefox Places"
ACTIVITY = "Windows activity"
SEARCH = "Windows Search"
BITS = "BITS queue"
LIMIT = 1024**3
EPOCH = 116444736000000000


def _timestamp(value, unit, meta, warn, locator):
    meta["Time basis"] = "Unix " + unit + " · UTC"
    if type(value) is int:
        meta["Recorded timestamp"] = str(value)
        ticks = EPOCH + value * (10 if unit == "microseconds" else 10_000_000)
        if ticks > 0:
            try:
                return readers.utc(ticks)
            except OverflowError:
                pass
    warn(locator + " · missing or invalid timestamp")
    meta["Time status"] = "Unresolved"


def _places(db, warn, check):
    places = downloads._columns(db, "moz_places")
    visits = downloads._columns(db, "moz_historyvisits")
    if not {"id", "url"} <= places or not {"id", "place_id", "visit_date", "visit_type"} <= visits:
        raise ValueError("Unsupported Firefox Places tables")
    # Only use an unambiguous numeric visit-to-place reference.
    title = "min(title)" if "title" in places else "NULL"
    origin = "v.from_visit" if "from_visit" in visits else "NULL"
    for row in db.execute(f"""SELECT v.id,v.place_id,v.visit_date,v.visit_type,{origin},p.url,p.title
            FROM moz_historyvisits v LEFT JOIN
            (SELECT id,min(url) url,{title} title FROM moz_places GROUP BY id HAVING count(*)=1) p
            ON p.id=v.place_id"""):
        check()
        visit, place, stamp, transition, ref, url, title = row
        if (not all(type(x) is int for x in (visit, place, transition)) or
                not downloads._valid_text(url) or not url.isprintable()):
            warn("Skipped invalid visit or unresolved Firefox place")
            continue
        locator = f"moz_historyvisits.id={visit} · moz_places.id={place}"
        meta = {"URL": url, "Visit type": transition, "Place ID": str(place), "Visit ID": str(visit),
                "Context": "Main database only. A download transition does not establish completion."}
        if type(ref) is int and ref > 0:
            meta["From visit"] = str(ref)
        if downloads._valid_text(title):
            meta["Title"] = title
        when = _timestamp(stamp, "microseconds", meta, warn, locator)
        action = "Firefox download transition" if transition == 7 else "Firefox visit recorded"
        yield f"Firefox visit {visit}", action, locator, meta, when


    # Places annotations apply to the URL, potentially across several visits.
    # Never attach them to one visit or give them the visit's timestamp.
    if ({"id", "place_id", "anno_attribute_id", "content"} <= downloads._columns(db, "moz_annos")
            and {"id", "name"} <= downloads._columns(db, "moz_anno_attributes")):
        for ident, place, uri in db.execute("""SELECT id,place_id,content FROM moz_annos
                WHERE anno_attribute_id IN (SELECT id FROM moz_anno_attributes GROUP BY id
                    HAVING count(*)=1 AND min(name)='downloads/destinationFileURI')"""):
            check()
            try:
                if not downloads._valid_text(uri) or not uri.isprintable() or not uri.lower().startswith("file:///"):
                    raise ValueError
                parts = urlsplit(uri)
                if parts.netloc or parts.query or parts.fragment or type(ident) is not int or type(place) is not int:
                    raise ValueError
                path = unquote(parts.path[1:], errors="strict").replace("/", "\\")
                if (not re.match(r"^[A-Za-z]:\\", path) or not path.isprintable()
                        or not ntpath.basename(path) or len(path) > 32767):
                    raise ValueError
            except ValueError:
                warn("Skipped unsupported Firefox download annotation")
                continue
            yield path, "Firefox download destination", f"moz_annos.id={ident}", {
                "Place ID": str(place), "Destination URI": uri,
                "Context": "URL-level annotation. Verify visit, file identity and completion separately."}, None


def _activities(db, warn, check):
    if not {"id", "activitytype", "starttime", "endtime"} <= downloads._columns(db, "Activity"):
        raise ValueError("Unsupported Activity table")
    app_column = "AppId" if "appid" in downloads._columns(db, "Activity") else "NULL"
    for key, kind, start, end, app in db.execute(f"SELECT Id,ActivityType,StartTime,EndTime,{app_column} FROM Activity"):
        check()
        if not isinstance(key, bytes) or len(key) != 16 or type(kind) is not int:
            warn("Skipped invalid Activity identifier or type")
            continue
        locator = "Activity.Id · hex " + key.hex()
        meta = {"Activity type": kind, "Activity ID bytes": key.hex(),
                "Context": "Activity start. Synced activity may originate on another device."}
        if app:
            # Only application identifiers in the Windows platform namespace.
            try:
                if not isinstance(app, str) or len(app) > 65536:
                    raise ValueError
                entries = json.loads(app)
                if not isinstance(entries, list) or len(entries) > 64:
                    raise ValueError
                names = [r.get("application") for r in entries if isinstance(r, dict) and
                         r.get("platform") in ("windows_win32", "windows_universal")]
                if names and all(isinstance(n, str) and n.isprintable() and len(n) <= 1024 for n in names):
                    meta["Windows application IDs"] = names
            except (ValueError, RecursionError):
                warn(locator + " · unsupported activity application identifiers")
        when = _timestamp(start, "seconds", meta, warn, locator)
        if end:
            other = {}
            until = _timestamp(end, "seconds", other, warn, locator)
            meta["Recorded end"] = other.get("Recorded timestamp")
            if when and until and until < when:
                warn(locator + " · end precedes start")
                meta["End status"] = "Precedes start"
            elif until:
                meta["End (UTC)"] = until
        yield f"Activity {kind}", "Windows activity recorded", locator, meta, when


def _database(stream, emit, warn, check, reader):
    size = stream.size if isinstance(stream, downloads.Snapshot) else stream.seek(0, 2)
    if size > LIMIT:
        raise ValueError("Database exceeds 1 GiB")
    with downloads.snapshot(stream, check) as copy:
        with closing(downloads._history(copy.path, warn, check, reader, label="artifact")) as rows:
            for path, action, locator, meta, when in rows:
                emit(path, action, locator, meta, time=when)


def firefox(stream, emit, warn, *, check=lambda: None):
    _database(stream, emit, warn, check, _places)


def activity(stream, emit, warn, *, check=lambda: None):
    _database(stream, emit, warn, check, _activities)


def _ese(stream, check):
    check()
    if stream.seek(0, 2) > LIMIT:
        raise ValueError("ESE database exceeds 1 GiB")
    stream.seek(0)
    return EseDB(stream)


def search(stream, emit, warn, *, check=lambda: None):
    table = _ese(stream, check).table("SystemIndex_PropertyStore")
    columns = [c for c in table.column_names if re.fullmatch(r"(?:[0-9]+-)?System_ItemPathDisplay", c, re.I)]
    if len(columns) != 1:
        raise ValueError("Unsupported or ambiguous Search property layout")
    for n, record in enumerate(table.records(), 1):
        check()
        path = record.get(columns[0])
        locator = f"SystemIndex_PropertyStore · row {n} · {columns[0]}"
        if path is None:
            continue
        if not isinstance(path, str) or not path.isprintable() or len(path) > 32767 or not ntpath.basename(path):
            warn(locator + " · undecodable indexed path")
            continue
        emit(path, "Search index reference", locator,
             {"Property": columns[0], "Context": "Index metadata only. File presence and access are unconfirmed."})


def bits(stream, emit, warn, *, check=lambda: None):
    db = _ese(stream, check)
    found = False
    for table in db.tables():
        if table.name not in ("Jobs", "Files"):
            continue
        found = True
        names = {x.lower(): x for x in table.column_names}
        if "id" not in names or "blob" not in names:
            warn("Unsupported BITS " + table.name + " layout")
            continue
        for n, record in enumerate(table.records(), 1):
            check()
            locator = f"{table.name} · row {n}"
            key, blob = (record.get(names[x]) for x in ("id", "blob"))
            if isinstance(key, bytes) and len(key) == 16:
                key = UUID(bytes_le=key)
            try:
                key = str(UUID(str(key)))
            except ValueError:
                warn(locator + " · invalid BITS identifier")
                continue
            if not isinstance(blob, bytes) or not 0 < len(blob) <= 16*1024**2:
                warn(locator + " · invalid BITS blob")
                continue
            emit(key, "BITS job recorded" if table.name == "Jobs" else "BITS file record",
                 locator, {"BITS identifier": key, "Table": table.name, "Blob bytes": len(blob),
                           "Blob SHA-256": hashlib.sha256(blob).hexdigest(),
                           "Context": "Queue inventory only. Job state, file linkage and receipt are unresolved."})

    if not found:
        warn("No supported BITS tables")


READERS = {FIREFOX: firefox, ACTIVITY: activity, SEARCH: search, BITS: bits}
NAMES = {"places.sqlite": FIREFOX, "activitiescache.db": ACTIVITY, "windows.edb": SEARCH, "qmgr.db": BITS}
