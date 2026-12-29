"""Read small, precomputed case inventories without opening external recents."""
import json
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from time import monotonic

DEFAULT_RECENT_LIMIT = 12
MAX_RECENT_LIMIT = 50


def _text(value, limit=100):
    if not isinstance(value, str) or not 0 < len(value) <= limit or not value.isprintable():
        raise ValueError("Invalid metadata")
    return value


def _number(value):
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError("Invalid count")
    return value


def _local_path(value):
    path = Path(_text(value, 4096))
    if (not path.is_absolute() or value.startswith(("//", "\\\\")) or ".." in path.parts
            or "\\" in value and os.name != "nt"):
        raise ValueError("Invalid local path")
    if os.name == "nt":
        if len(path.drive) != 2 or not path.drive[0].isalpha() or path.drive[1] != ":":
            raise ValueError("Invalid Windows drive")
        if any(":" in part or part.endswith((" ", ".")) for part in path.parts[1:]):
            raise ValueError("Invalid Windows path")
    return path


def _case_size(root, path):
    if os.name == "nt":
        import ctypes
        # Exclude network drives, device names and directory junctions.
        if ctypes.windll.kernel32.GetDriveTypeW(root.anchor) not in (2, 3, 5, 6):
            return None
        reserved = os.path.isreserved(path.name) if hasattr(os.path, "isreserved") else path.is_reserved()
        if reserved:
            return None
    folder = root.lstat()
    if (not stat.S_ISDIR(folder.st_mode)
            or getattr(folder, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        return None
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return None
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return None
    return info.st_size


class _PreviewLimit(Exception):
    """The preview stopped before all stored counts could be checked."""


def _range_key(stamp):
    # A terminal Z sorts after digits. Compare the counters at equal width,
    # while retaining the original strings for display and separate validation.
    if stamp.endswith(("Z", "+00:00")):
        raw = stamp.removesuffix("Z").removesuffix("+00:00")
        seconds, _, fraction = raw.partition(".")
        return seconds + "." + fraction.ljust(9, "0")
    return stamp


def _utc_ns(stamp):
    """Recognize indexed UTC, including older +00:00 forms, without rounding."""
    from . import clock, evtx, instants

    if not isinstance(stamp, str):
        return None
    if stamp.endswith("+00:00"):
        stamp = stamp[:-6] + "Z"
    if len(stamp) == 30 and instants.canonical(stamp):
        return clock._ticks(stamp) * 100 + int(stamp[27:29])
    normalized = evtx.logged_utc(stamp)
    return clock._ticks(normalized) * 100 if normalized else None


def _counts(db):
    # Reading two bounded tables separately avoids a quadratic join if a
    # database has missing indexes or duplicate source IDs.
    # Legacy cases can contain a source per alternate data stream. Keep
    # the same SQL instruction, row-length and wall-clock budgets.
    limit = 65536
    totals = {}
    for key, n, first, last in db.execute(
            "SELECT source_id,n,first,last FROM source_totals NOT INDEXED LIMIT ?", (limit + 1,)):
        if len(totals) >= limit:
            raise _PreviewLimit
        if key in totals:
            raise ValueError("Invalid source totals")
        totals[_number(key)] = (_number(n), first, last)
        for timestamp in (first, last):
            if timestamp is not None:
                _text(timestamp, 64)
    kinds = {}
    seen = set()
    records = 0
    for key, name, issues in db.execute(
            "SELECT id,kind,issues FROM sources NOT INDEXED LIMIT ?", (limit + 1,)):
        if len(seen) >= limit:
            raise _PreviewLimit
        if key in seen:
            raise ValueError("Invalid sources")
        seen.add(_number(key))
        n, first, last = totals.pop(key, (0, None, None))
        group = kinds.get(name)
        if group is None:
            if len(kinds) >= 64:
                raise ValueError("Too many kinds")
            group = kinds[_text(name)] = dict(kind=name, n=0, issues=0, inputs=0, first=None, last=None)
        records = _number(records + n)
        group["n"] += n
        group["issues"] = _number(group["issues"] + _number(issues))
        group["inputs"] += 1
        if first and (not group["first"] or _range_key(first) < _range_key(group["first"])):
            group["first"] = first
        if last and (not group["last"] or _range_key(last) > _range_key(group["last"])):
            group["last"] = last
    if totals:
        raise ValueError("Unmatched source totals")
    return records, [kinds[k] for k in sorted(kinds)]


def _inventory_totals(db):
    """Bound the library preview by artifact kinds, independent of stream count."""
    records, kinds = 0, {}
    for name, inputs, n, issues, first, last in db.execute(
            "SELECT kind,inputs,n,issues,first,last FROM inventory_totals NOT INDEXED LIMIT 65"):
        name = _text(name)
        if len(kinds) >= 64 or name in kinds or not _number(inputs):
            raise ValueError("Invalid inventory totals")
        for stamp in (first, last):
            if stamp is not None:
                _text(stamp, 64)
        if (first is None) != (last is None) or first and (not n or _range_key(first) > _range_key(last)):
            raise ValueError("Invalid inventory range")
        records = _number(records + _number(n))
        kinds[name] = dict(kind=name, inputs=inputs, n=n, issues=_number(issues), first=first, last=last)
    return records, [kinds[k] for k in sorted(kinds)]


def _metadata(db):
    # No events fallback. Opening a legacy case is an explicit user action.
    budget = 1000
    deadline = monotonic() + 0.4

    stopped = False

    def stop():
        nonlocal budget, stopped
        budget -= 1
        stopped = budget <= 0 or monotonic() > deadline
        return stopped

    db.set_progress_handler(stop, 1000)
    try:
        return _read_metadata(db)
    except sqlite3.OperationalError as exc:
        if stopped and getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
            raise _PreviewLimit from None
        raise


def _read_metadata(db):
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 256 * 1024)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    # Views and virtual tables do not have their own positive root page.
    tables = {}
    for name, table_type, page in db.execute(
            "SELECT name,type,rootpage FROM sqlite_schema WHERE name COLLATE NOCASE IN "
            "('info','sources','events','provenance','source_totals','inventory_totals') LIMIT 7"):
        if table_type != "table" or not page or page < 2:
            raise ValueError("Invalid table")
        tables[name] = page
    if not {"info", "sources", "events"} <= tables.keys() or len(set(tables.values())) != len(tables):
        raise ValueError("Invalid case schema")
    (title,), = db.execute("SELECT title FROM info NOT INDEXED LIMIT 2")
    result = dict(title=_text(title, 256), status="legacy")
    if "provenance" in tables:
        rows = db.execute("SELECT image FROM provenance NOT INDEXED LIMIT 2").fetchall()
        if rows:
            (encoded,), = rows
            data = json.loads(encoded)
            if not isinstance(data, dict):
                raise ValueError("Invalid provenance")
            for field in ("format", "serial", "disk_size", "volume"):
                if data.get(field) is not None:
                    result[field] = (_text(data[field]) if field in ("format", "serial")
                                     else _number(data[field]))
    if "source_totals" in tables:
        result["records"], result["kinds"] = (
            _inventory_totals(db) if "inventory_totals" in tables else _counts(db))
        result["status"] = "ready"
    return result


def inventory(library, recent):
    """Keep recent order. Never resolve, stat or open an external case path."""
    if not isinstance(recent, (list, tuple)):
        return []
    try:
        root = _local_path(str(library))
    except ValueError:
        return []
    entries = []
    # Manager has already applied this launch's limit.
    for item in recent[:MAX_RECENT_LIMIT]:
        try:
            path = _local_path(item["path"])
            title = _text(item["title"], 256)
        except (KeyError, ValueError, TypeError):
            continue
        card = dict(path=str(path), title=title, bytes=None, format=None, volume=None,
                    serial=None, disk_size=None, records=None, kinds=[], status="external")
        entries.append(card)
        if path.parent != root:
            continue
        card["status"] = "unavailable"
        if path.suffix.lower() != ".sqlite" or path.name.startswith("."):
            continue
        try:
            size = _case_size(root, path)
            if size is None:
                continue
            # STRATA cases are immutable. Ignore adjacent journals and
            # never create a shared-memory file on the evidence volume.
            uri = path.as_uri() + "?mode=ro&immutable=1"
            with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
                metadata = _metadata(db)
            card.update(metadata, bytes=size)
        except _PreviewLimit:
            card["status"] = "limited"
        except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError):
            continue
    return entries


def browser_inventory(library, recent):
    """Scale valid UTC ranges before sending numbers to a millisecond-resolution browser."""
    cards = inventory(library, recent)
    for card in cards:
        # SQLite counters can exceed the exact integer range of JSON.parse.
        if card["records"] is not None and card["records"] >= 2**53:
            card["records"] = str(card["records"])
        ranges = []
        for row in card["kinds"]:
            for field in ("n", "issues"):
                if row[field] >= 2**53:
                    row[field] = str(row[field])
            first, last = _utc_ns(row["first"]), _utc_ns(row["last"])
            if first is not None and last is not None and first <= last:
                ranges.append((row, first, last))
        if ranges:
            start = min(first for _, first, _ in ranges)
            duration = max(1, max(last for _, _, last in ranges) - start)
            for row, first, last in ranges:
                row["span"] = [100 * (t - start) / duration for t in (first, last)]
    return cards
