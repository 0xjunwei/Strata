"""Compare browser-reported SHA-256 values with saved NTFS stream hashes offline."""
from collections import defaultdict
from contextlib import closing
import json
import re
import sqlite3

from . import case, disk_compare, downloads, filehash, jobs, paths, report, review
from .manager import readonly

MODE = "download-hashes"
CONTEXT = ("UTC bounds select Chromium starts. Matching NTFS snapshots remain undated. "
           "A browser hash can cover partial data. Byte agreement cannot prove completion, "
           "file identity, transfer between hosts or execution. Only selected NTFS streams were hashed.")
_HASH = re.compile("[0-9a-fA-F]{64}")
_COUNTS = ("Received bytes", "Total bytes")
_BROWSER = ("Browser SHA-256", "Hash scope", "Path field", "Download state", "State code",
            *_COUNTS, "Time units", "Start time (raw)", "Start time (UTC)", "End time (raw)",
            "End time (UTC)", "Download time status", "History view")
_DISK = ("File SHA-256", "File size", "File hash status", "Parent reference")


def query(value):
    if value and not _HASH.fullmatch(value):
        raise ValueError("Enter a complete SHA-256 (64 hexadecimal digits) or leave the field empty.")
    return value.lower()


def fields(kind, data):
    """Keep large byte counters exact through JavaScript and CSV."""
    keys = _BROWSER if kind == case.BROWSER else _DISK
    return {k: str(data[k]) for k in keys if type(data.get(k)) in (int, str)}


def _clock(data, label):
    raw = data.get(label+" time (raw)")
    if raw is None:
        return None
    if not isinstance(raw, str) or not re.fullmatch(r"-?[0-9]{1,19}", raw) or not -(1 << 63) <= int(raw) < 1 << 63:
        raise ValueError("Invalid recorded clock")
    micros = int(raw)
    if not micros:
        return None
    if data["Time units"] == "Unix seconds":
        micros = (micros + 11644473600) * 1000000
    try:
        return downloads.utc(micros * 10) if micros > 0 else None
    except OverflowError:
        return None


def _browser(row, data):
    _, _, _, _, _, stamp, locator, *_ = row
    match = re.fullmatch(r"downloads\.id=(0|[1-9][0-9]{0,18})", locator)
    if not match or int(match[1]) >= 1 << 63 or data.get("Hash scope") != downloads.HASH_SCOPE:
        return False
    field = data.get("Path field")
    if field not in ("target_path", "current_path", "full_path"):
        return False
    units = "Unix seconds" if field == "full_path" else "Microseconds since 1601-01-01 UTC"
    if data.get("Time units") != units or data.get("Start time (UTC)") != stamp:
        return False
    try:
        if any(_clock(data, label) != data.get(label+" time (UTC)") for label in ("Start", "End")):
            return False
    except ValueError:
        return False
    for name in ("State code", *_COUNTS):
        if name in data and (type(data[name]) is not int or not -(1 << 63) <= data[name] < 1 << 63):
            return False
    code = data.get("State code")
    if data.get("Download state") != (None if code is None else downloads.STATES.get(code, "Unknown")):
        return False
    if data.get("History view") == "Main database":
        return True
    citation = report.history_citation(case.BROWSER, data)
    if not all(key in citation for key in ("History view SHA-256", "History sidecar SHA-256", "History sidecar")):
        return False
    if citation["History view"] == "Committed WAL":
        return citation["History sidecar"].lower() == "history-wal" and "WAL commit frame" in citation
    return citation["History sidecar"].lower() == "history-journal"


def _shadow(data):
    # A selected VSS store is provenance, never a time for a file or download.
    if isinstance(data, dict) and disk_compare._identifier(data.get("id")):
        ticks = data.get("filetime")
        if isinstance(ticks, str) and re.fullmatch(r"[1-9][0-9]{0,18}", ticks):
            try:
                if downloads.utc(int(ticks)) == data.get("created"):
                    return {key: data[key] for key in ("id", "filetime", "created")}
            except OverflowError:
                pass
    raise ValueError("Invalid shadow copy citation. Check the selected disk case.")


def _snapshot(row, data):
    _, _, name, path, _, stamp, locator, _, historical, status, _, _, entity = row
    match = re.fullmatch(r"FILE ([0-9]{1,15}) · offset ([0-9]{1,19})", locator)
    if not match or stamp is not None or not isinstance(entity, str) or not entity.startswith("ntfs:"):
        return False
    number, pos = map(int, match.groups())
    # An extension record may cite a different base segment in the file reference.
    ref = entity[5:]
    return (paths._valid(ref) and pos in (number*1024, number*2048, number*4096)
            and status == "snapshot" and isinstance(historical, str) and name == path
            and filehash._selected(historical, name) and data.get("File hash status") == "Hashed"
            and data.get("In use") is True and data.get("Directory") is False
            and type(data.get("File size")) is int and 0 <= data["File size"] <= filehash.MAX_FILE)


def _rows(db, disk):
    # Filter on the source and action before decoding any details. The History
    # source digest identifies the database, never the downloaded content.
    columns = """e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                 CASE WHEN length(CAST(e.details AS BLOB))<=8388608 THEN e.details END,"""
    if disk:
        if not case._has_paths(db):
            return ()
        return db.execute("SELECT " + columns + """h.path,h.status,s.path,s.sha256,e.entity
            FROM events e JOIN sources s ON s.id=e.source_id LEFT JOIN historical h ON h.event_id=e.id
            WHERE s.kind='MFT' AND e.action='File record snapshot' AND instr(e.details,'"File SHA-256"')>0
            ORDER BY e.id""")
    return db.execute("SELECT " + columns + """NULL,NULL,s.path,s.sha256,e.entity
        FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind=? AND e.action='Browser download' ORDER BY s.id,e.id""", (case.BROWSER,))


def _annotate(browser, disk):
    sizes = {int(row["details"]["File size"]) for row in disk}
    conflicts = 0
    for row in browser:
        details = row["details"]
        received, total = (int(details.get(field, "-1")) for field in _COUNTS)
        if not sizes:
            comparison = "No indexed match"
        elif len(sizes) > 1:
            comparison = "Conflicting NTFS sizes"
        elif received < 0:
            comparison = "Received size unknown"
        else:
            comparison = "Received size agrees" if received in sizes else "Received size differs"
        if len(sizes) == 1:
            details["NTFS stream bytes"] = str(next(iter(sizes)))
        if comparison in ("Received size differs", "Conflicting NTFS sizes"):
            conflicts += 1
        details["Size comparison"] = comparison
        if received >= 0 and total > 0:
            details["Received versus total"] = "Equal" if received == total else "Below" if received < total else "Above"
        else:
            details["Received versus total"] = "Unknown"
        if row["time"] and details.get("End time (UTC)", "") and details["End time (UTC)"] < row["time"]:
            details["Download time status"] = downloads.REVERSED_TIMES
    for row in browser + disk:
        row["details"].update({"Download rows": len(browser), "NTFS snapshot rows": len(disk),
                               "Rows with size conflicts": conflicts})


def compare(files, cases, key, first, last, progress, stopped, make_record, limit, budget):
    """Select browser records first, then look for matching undated snapshots in any case."""
    groups = defaultdict(lambda: ([], []))
    results = []
    for disk in (False, True):
        field = "File SHA-256" if disk else "Browser SHA-256"
        for index, path in enumerate(files):
            stats = cases[index]
            if not disk:
                stats.update(download_rows=0, download_hashes=0, snapshot_hashes=0)
                if stats.get("shadow") is not None:
                    stats["shadow"] = _shadow(stats["shadow"])
            if stopped():
                raise jobs.Cancelled
            with closing(readonly(path)) as db:
                db.set_progress_handler(lambda: int(stopped()), 5000)
                try:
                    for count, row in enumerate(_rows(db, disk)):
                        if count % 256 == 0:
                            if stopped():
                                raise jobs.Cancelled
                            progress(index+1, "Checking "+field, count)
                        if not disk:
                            stats["download_rows"] += 1
                        data = review.unique_metadata(row[7])
                        if data is not None and not disk and field not in data:
                            continue
                        digest = data.get(field) if data else None
                        if (not isinstance(digest, str) or not _HASH.fullmatch(digest)
                                or not all(isinstance(row[i], str) and row[i] for i in (2, 3, 6, 10, 11))
                                or not _HASH.fullmatch(row[11])
                                or not (_snapshot(row, data) if disk else _browser(row, data))):
                            stats["ambiguous"] += 1
                            continue
                        digest = digest.lower()
                        if disk:
                            stats["snapshot_hashes"] += 1
                            if digest not in groups:
                                continue
                        else:
                            stats["download_hashes"] += 1
                            if key and key != digest:
                                continue
                            if (first or last) and (not row[5] or first and row[5] < first or last and row[5] > last):
                                continue
                        item = make_record(index, row, {}, {field: digest}, MODE)
                        details = fields(row[1], data)
                        if disk:
                            details["Hash scope"] = "Allocated NTFS unnamed data stream"
                            if stats.get("shadow"):
                                details["Shadow store"] = stats["shadow"]["id"]
                                details["Shadow creation FILETIME"] = stats["shadow"]["filetime"]
                        else:
                            details.update(report.history_citation(case.BROWSER, data))
                            details.pop("Download time status", None)
                        item.update(details=details, host=None)
                        budget -= len(json.dumps(item))
                        if len(results) >= limit or budget < 0:
                            raise ValueError("Download review exceeds 2,000 rows or 12 MiB. Filter by hash or start time.")
                        groups[digest][disk].append(item)
                        results.append(item)
                        stats["direct"] += 1
                        stats["undated"] += int(item["time"] is None)
                except sqlite3.OperationalError:
                    if stopped():
                        raise jobs.Cancelled from None
                    raise
    for browser, disk in groups.values():
        _annotate(browser, disk)
    return results
