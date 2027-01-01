"""Compare saved Windows physical dump header codes with Kernel-Power 41 citations."""
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from itertools import chain
import json
from pathlib import Path
import re
import sqlite3

from . import __version__, boots, combined, dump_header, jobs, memory_layout
from .manager import readonly

MODE = "windows-stop-codes"
LIMITS = ("Matching codes are leads only. Check acquisition records and computer names independently. "
          "Event 41 is logged on a later startup. Header SystemTime may be writer supplied. "
          "Neither clock establishes crash time. Zero, unavailable and possible fill codes are excluded "
          "from links. Repeated citations do not provide independent corroboration.")


def query(value):
    if not value:
        return None
    if re.fullmatch("0[xX][0-9A-Fa-f]{1,8}", value):
        return int(value, 16)
    if re.fullmatch("[0-9]{1,10}", value) and int(value) < 1 << 32:
        return int(value)
    raise ValueError("Use an unsigned 32-bit decimal or hexadecimal stop code such as 159 or 0x9F.")


def _record(index, kind, code, raw, sid, digest, locator, utc, details, *, rid=None, host=None):
    return dict(case_index=index, kind=kind, code=code, recorded=raw,
                hex_code=f"0x{code:08X}" if code is not None else None,
                status=dump_header.code_status(code), source_id=sid, sha256=digest,
                locator=locator, id=rid, computer=host, utc=utc, details=details)


def _dump(db, index, case):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='memory_segments'").fetchone():
        return None
    try:
        data = memory_layout.page(db, limit=1)
        coverage = data["coverage"]
        if coverage["Layout"] not in (memory_layout.DUMP_NAME, memory_layout.bitmap.NAME):
            return None
        header = coverage.get(dump_header.MARKER)
        if not header:
            case["warnings"].append("Older dump map. Reimport separately for header fields.")
            return None
        sid, = db.execute("SELECT source_id FROM memory_segments LIMIT 1").fetchone()
        if not 0 < sid < 2**53 or coverage["Map check"] != "Checksum matched":
            raise ValueError
    except (ValueError, TypeError, OverflowError, KeyError, RecursionError, sqlite3.DatabaseError):
        case["warnings"].append("Memory map unavailable or invalid. No dump comparison.")
        return None
    details = {"Layout": coverage["Layout"], "Dump type": coverage["Dump type"],
               "Capture bytes": data["file_size"], "Map SHA-256": coverage["Map SHA-256"], **header}
    locator = (f"BugCheckCode · byte {dump_header.CODE} (4 bytes) · "
               f"SystemTime · byte {dump_header.CLOCK} (8 bytes)")
    return _record(index, "Dump header", int(header["BugCheckCode"]), header["BugCheckCode"],
                   sid, data["sha256"], locator,
                   header["Header UTC"], details)


def _events(db, index, case, check):
    for item in boots._read(db, notices=case["warnings"], check=check, keep_code=True):
        if item["event_id"] != 41 or item["provider"].lower() != "microsoft-windows-kernel-power":
            continue
        details = {"Log source": item["source"], "Provider": item["provider"], "Channel": item["channel"],
                   "Record ID": item["record_id"],
                   "Indexed time": item["indexed_time"], "SystemTime": item["system_time_raw"],
                   "Creation FILETIME": item["creation_filetime"], "Creation status": item["creation_status"],
                   "Event time": item["event_time_raw"], "Event time status": item["event_time_status"]}
        yield _record(index, "Event 41", item["bugcheck"], item["code_literal"], item["source_id"],
                      item["sha256"], item["locator"], item["time"], details, rid=item["id"],
                      host=item["computer"] or None)


def _citation(row):
    if row["sha256"] in (None, "0"*64):
        return None
    number = row["details"].get("Record ID")
    if number and row["locator"] != f"EVTX record {number} · event 41":
        return None
    return bytes.fromhex(row["sha256"]), int(number) if number else None


def _compare(rows, readings):
    peers = defaultdict(set)
    for row in rows:
        citation = _citation(row)
        if citation is None:
            row["citation_copies"] = 0
            if row["status"] == "Recorded":
                row["status"] = "Incomplete citation"
        else:
            code, row["citation_copies"] = readings[citation]
            if code == -1:
                row["status"] = "Conflicting codes"
        if row["status"] == "Recorded":
            peers[row["code"], row["kind"]].add(row["case_index"])
    for row in rows:
        other = "Event 41" if row["kind"] == "Dump header" else "Dump header"
        row["counterpart_cases"] = sorted(peers[row["code"], other]) if row["status"] == "Recorded" else []
    rows.sort(key=lambda r: (r["code"] is None, r["code"], r["kind"], r["case_index"]))


def scan(paths, value, start, end, progress, stopped, limit, max_bytes):
    if start or end:
        raise ValueError("Header and event clocks have different meanings. Clear the UTC range.")
    key = query(value)
    paths = [Path(p).absolute() for p in paths]
    stamps = combined._stamps(paths)
    cases, rows, size = [], [], 0
    readings = {}

    def check():
        if stopped():
            raise jobs.Cancelled

    for index, path in enumerate(paths):
        check()
        progress(index+1, "Checking stop codes", len(rows))
        with closing(readonly(path)) as db:
            db.set_progress_handler(lambda: int(stopped()), 5000)
            db.execute("BEGIN")
            title, = db.execute("""SELECT CASE WHEN typeof(title)='text'
                AND length(CAST(title AS BLOB)) BETWEEN 1 AND 1024 THEN title END FROM info""").fetchone()
            case = dict(title=title or "Untitled case", headers=0, events=0, direct=0, warnings=[])
            cases.append(case)
            header = _dump(db, index, case)
            check()
            for row in chain([header] if header else [], _events(db, index, case, check)):
                case["headers" if row["kind"] == "Dump header" else "events"] += 1
                # A filter must not hide conflicting readings of the same citation.
                # Store only digest bytes, record number, code and count per citation.
                if citation := _citation(row):
                    prior, copies = readings.get(citation, (row["code"], 0))
                    readings[citation] = (prior if prior == row["code"] else -1, copies+1)
                if key is not None and row["code"] != key:
                    continue
                size += len(json.dumps(row))
                if size > max_bytes or len(rows) >= limit:
                    raise ValueError("Too many stop code records. Choose fewer cases or filter by code.")
                rows.append(row)
                case["direct"] += 1
    check()
    if stamps != combined._stamps(paths):
        raise ValueError("A selected case changed during review. Compare the cases again.")
    _compare(rows, readings)
    return dict(version=__version__, generated=datetime.now(timezone.utc).isoformat(), mode=MODE,
                value=value, cases=cases, records=rows, limits=LIMITS, start=None, end=None, stages=[], flows=[])
