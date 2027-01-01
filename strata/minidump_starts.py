"""Compare indexed Windows minidump process fields with process CSV creation clocks."""
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3

from . import __version__, combined, jobs, memory, memory_layout, minidump_file, review
from .manager import readonly

MODE = "windows-dump-process"
LIMITS = ("Windows only. Each minidump is compared with pslist, pstree and psscan rows for its nonzero PID. "
          "Same second compares the whole UTC second, retaining the CSV fraction. Check capture origin and "
          "clock accuracy independently. PIDs recur across hosts and boots. Scans can be stale. Repeated "
          "citations are not independent. A shared PID and second cannot establish process identity.")


def _record(index, kind, sid, source, digest, locator, pid, utc, details, rid=None):
    return dict(case_index=index, kind=kind, source_id=sid, source=source, sha256=digest, locator=locator,
                id=rid, pid=pid, utc=utc, details=details)


def _hash(value):
    return isinstance(value, str) and value != "0"*64 and re.fullmatch("[0-9a-fA-F]{64}", value)


def _dump(db, index, warnings):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='memory_segments'").fetchone():
        return
    try:
        data = memory_layout.page(db, limit=1)
        coverage = data["coverage"]
        if not coverage["Layout"].startswith("Minidump"):
            return
        info = coverage.get("MiscInfoStream")
        if not info:
            warnings.append("No indexed MiscInfoStream. Check the directory or reimport an older capture separately.")
            return
        sid, = db.execute("SELECT source_id FROM memory_segments LIMIT 1").fetchone()
        if not 0 < sid < 2**53 or coverage["Map check"] != "Checksum matched" or not _hash(data["sha256"]):
            raise ValueError
    except (ValueError, TypeError, OverflowError, KeyError, RecursionError, sqlite3.DatabaseError):
        warnings.append("Invalid memory map. No process comparison for this capture.")
        return
    if not info.get("pid"):
        warnings.append("No usable minidump PID. Check the stream flags, size and count in Evidence coverage.")
        return
    locator = f"MiscInfoStream · directory byte {info['directory_offset']} · PID byte {info['pid_offset']}"
    details = {"Map SHA-256": coverage["Map SHA-256"], minidump_file.MARKER: coverage[minidump_file.MARKER],
               "Stream offset": info["stream_offset"], "Stream bytes": info["stream_bytes"],
               "Flags1": info["flags"], "PID offset": info["pid_offset"]}
    if "creation_seconds" in info:
        details.update({"Creation Unix seconds": info["creation_seconds"], "Creation offset": info["creation_offset"]})
        if not info["creation_seconds"]:
            details["Creation time status"] = "Zero clock"
    else:
        details["Creation time status"] = "Process times flag clear"
    return _record(index, "Minidump", sid, data["source"], data["sha256"], locator, info["pid"],
                   info.get("creation_utc"), details)


def _valid_name(name):
    try:
        return isinstance(name, str) and memory._process(name) == name
    except ValueError:
        return False


def _valid_clock(data, role, field):
    recorded = data.get("Recorded " + role)
    if recorded is None:
        return field not in data
    checked = {}
    return (isinstance(recorded, str) and len(recorded) <= 64 and recorded.isprintable()
            and memory._clock(recorded, role, checked) == data.get(field)
            and checked.get("Recorded " + role) == recorded)


def _processes(db, index, case, pids, check):
    rows = db.execute("""SELECT e.id, s.id,
        CASE WHEN length(CAST(s.sha256 AS BLOB))=64 THEN s.sha256 END,
        CASE WHEN typeof(s.bytes)='integer' THEN s.bytes END,
        CASE WHEN length(CAST(s.path AS BLOB)) BETWEEN 1 AND 4096 THEN s.path END,
        CASE WHEN length(CAST(e.locator AS BLOB))<=64 THEN e.locator END,
        CASE WHEN length(CAST(e.time AS BLOB))<=64 THEN e.time END, e.time IS NULL,
        CASE WHEN length(CAST(e.details AS BLOB))<=8192 THEN e.details END
        FROM events e JOIN sources s ON e.source_id=s.id
        WHERE s.kind='Memory observations' AND e.action='Memory process observed' ORDER BY e.id""")
    for rid, sid, digest, size, source, locator, utc, undated, raw in rows:
        check()
        case["checked"] += 1
        data = review.unique_metadata(raw)
        if not data or type(data.get("PID")) is not int:
            case["skipped"] += 1
            continue
        if data["PID"] not in pids:
            continue
        method, name = data.get("CSV method"), data.get("Process")
        span = memory.csv_citation(data)
        if (method not in ("pslist", "psscan", "pstree") or not span or not _hash(digest)
                or not isinstance(source, str) or not _valid_name(name) or type(size) is not int
                or int(span["CSV byte offset"]) + span["CSV row bytes"] > size
                or locator != f"CSV row {span['CSV first line']}"
                or any(type(v) is not int or not 0 < v < 2**53 for v in (rid, sid))):
            case["skipped"] += 1
            continue
        # Recheck the raw UTC basis before comparing the indexed second.
        if (not _valid_clock(data, "creation", "Created (UTC)") or not _valid_clock(data, "exit", "Exited (UTC)")
                or data.get("Created (UTC)") != utc or not undated and (
                    not isinstance(utc, str) or data.get("Time basis") != "Process creation"
                    or "Creation time status" in data)):
            case["skipped"] += 1
            continue
        details = {"Process": name, **memory.clock_citation(data), **memory.run_citation(data)}
        if not undated:
            details["Time basis"] = "Process creation"
        exited = data.get("Exited (UTC)")
        if undated or "Lifetime warning" in data or (exited and exited < utc):
            details["Comparison caution"] = "Missing creation clock" if undated else "Inconsistent lifetime"
        yield _record(index, method, sid, source, digest, locator, data["PID"], utc, details, rid)


def _compare(row, peers):
    buckets = {"Same second": [], "Different second": [], "Unresolved": []}
    for other in peers:
        if row["pid"] != other["pid"]:
            continue
        if (not row["utc"] or not other["utc"] or "Comparison caution" in row["details"]
                or "Comparison caution" in other["details"]):
            label = "Unresolved"
        else:
            label = "Same second" if row["utc"][:19] == other["utc"][:19] else "Different second"
        letter = chr(65 + other["case_index"])
        buckets[label].append(letter + (f" R{other['id']}" if other["id"] else f" S{other['source_id']}"))
    labels = [k for k, refs in buckets.items() if refs]
    row["comparison"] = ("No CSV row" if not labels else labels[0] if len(labels) == 1 else "Mixed readings")
    row["details"].update({label: ", ".join(refs) for label, refs in buckets.items() if refs})


def scan(paths, value, start, end, progress, stopped, limit, max_bytes):
    if start or end:
        raise ValueError("Clear UTC bounds to compare all readings of a PID, including unresolved clocks.")
    if value and (not re.fullmatch("[1-9][0-9]{0,9}", value) or int(value) >= 2**32):
        raise ValueError("Enter a positive 32-bit decimal PID or leave it blank.")
    paths = [Path(p).absolute() for p in paths]
    stamps = combined._stamps(paths)
    cases, dumps, processes = [], [], []

    def check():
        if stopped():
            raise jobs.Cancelled

    for index, path in enumerate(paths):
        check()
        progress(index+1, "Checking minidump process fields", 0)
        with closing(readonly(path)) as db:
            db.set_progress_handler(lambda: int(stopped()), 5000)
            db.execute("BEGIN")
            title, = db.execute("SELECT substr(title,1,256) FROM info").fetchone()
            case = dict(title=title or "Untitled case", direct=0, checked=0, skipped=0, warnings=[])
            cases.append(case)
            dump = _dump(db, index, case["warnings"])
            if dump and (not value or dump["pid"] == int(value)):
                dumps.append(dump)
                case["direct"] += 1
    pids = {r["pid"] for r in dumps}
    if pids:
        for index, path in enumerate(paths):
            check()
            progress(index+1, "Checking Windows process starts", len(processes))
            case = cases[index]
            with closing(readonly(path)) as db:
                db.set_progress_handler(lambda: int(stopped()), 5000)
                for record in _processes(db, index, case, pids, check):
                    if len(processes) + len(dumps) >= limit:
                        raise ValueError("Too many process readings. Filter by PID or choose fewer cases.")
                    processes.append(record)
                    case["direct"] += 1
            if case["skipped"]:
                case["warnings"].append(f"{case['skipped']} incomplete or inconsistent CSV citations excluded.")
    check()
    if stamps != combined._stamps(paths):
        raise ValueError("A selected case changed during review. Compare the cases again.")
    for row in dumps:
        _compare(row, processes)
    for row in processes:
        _compare(row, dumps)
    rows = sorted(dumps + processes, key=lambda r: r["pid"])
    if len(rows) > limit or sum(len(json.dumps(r)) for r in rows) > max_bytes:
        raise ValueError("Process comparison too large. Filter by PID or choose fewer cases.")
    return dict(version=__version__, generated=datetime.now(timezone.utc).isoformat(), mode=MODE,
                value=value, cases=cases, records=rows, limits=LIMITS, start=None, end=None, stages=[], flows=[])
