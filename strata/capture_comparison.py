"""Compare indexed native memory inputs without relying on event rows or opening captures."""
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from . import __version__, combined, jobs, memory_layout
from .manager import readonly

MODE = "memory-captures"
LIMITS = ("Uses saved capture SHA-256 and byte counts. Original files were not reopened. "
          "Shared inputs cannot establish a common host, capture time or independent corroboration. "
          "Range comparisons cover declared address and file coordinates only.")


def _input(db, maps, index):
    tables = dict(db.execute("""SELECT lower(name),type FROM sqlite_master
        WHERE lower(name) IN ('memory_runs','memory_segments','memory_map_checks','memory_elf_notes',
                               'memory_mach_commands','memory_minidump_streams')"""))
    if not tables:
        return None, None, "No capture index"
    if tables.get("memory_runs") != "table" or set(tables.values()) != {"table"}:
        return None, None, "Invalid memory index"
    coordinates = None
    if "memory_segments" in tables:
        ids = db.execute("SELECT DISTINCT source_id FROM memory_segments LIMIT 2").fetchall()
        if len(ids) != 1 or type(ids[0][0]) is not int or not 1 <= ids[0][0] < 2**53:
            raise ValueError("Invalid memory source")
        sid = ids[0][0]
        item = memory_layout.page(db, limit=memory_layout.LIMIT, expected_source=sid)
        coverage = item["coverage"]
        layout = coverage["Layout"]
        platform = ("macOS" if layout.startswith("Mach-O") else
                    "Linux" if layout.startswith(("ELF", "LiME")) else "Windows")
        role = coverage["Address role"]
        # The saved map checksum is case-specific (includes path and source ID).
        # Compare validated coordinates directly, independent of segment enumeration.
        coordinates = (role, tuple(sorted((r["address_start"], r["address_end"], r["mapped_start"] or "",
                                           r["file_offset"] or "", r["file_bytes"]) for r in item["segments"])))
    else:
        item = memory_layout.flat_input(db)
        if not item:
            return None, None, "No single validated capture" if len(tables) == 1 else "Invalid memory index"
        sid, platform, layout = item["source_id"], item["platform"], item["mode"]
        role, coverage = None, {}
    sources = db.execute("""SELECT CASE WHEN typeof(s.issues)='integer' THEN s.issues END
        FROM sources s JOIN memory_runs m ON m.source_id=s.id WHERE s.id=? LIMIT 2""", (sid,)).fetchall()
    if len(sources) != 1 or type(sources[0][0]) is not int or not 0 <= sources[0][0] < 2**53:
        raise ValueError("Invalid source citation")
    record = dict(source_id=sid, sha256=item["sha256"].lower(), file_bytes=item["file_size"],
                  reader=platform, layout=layout, import_issues=sources[0][0], address_role=role,
                  segments=item.get("total"), backed_bytes=coverage.get("File-backed bytes"),
                  unbacked_bytes=coverage.get("Unbacked segment bytes"),
                  outside_bytes=coverage.get("Outside segments (bytes)"),
                  map_check=coverage.get("Map check", "No map"), map_sha256=coverage.get("Map SHA-256"))
    if maps is not None and coordinates is not None:
        maps[index] = item
    return record, coordinates, "Indexed"


def _compare(records, coordinates):
    groups = defaultdict(list)
    for row in records:
        groups[row["sha256"]].append(row)
    for group in groups.values():
        conflict = len({row["file_bytes"] for row in group}) != 1
        for row in group:
            i = row["case_index"]
            peers = [r for r in group if r is not row]
            status = "Shared" if peers else "No match" if len(records) > 1 else "No comparison"
            if conflict:
                status = "Size conflict"
            row.update(status=status, peer_indexes=[], conflict_indexes=[], same_map_indexes=[],
                       different_map_indexes=[], no_map_indexes=[], different_reader_indexes=[])
            for peer in peers:
                j = peer["case_index"]
                if conflict:
                    row["conflict_indexes"].append(j)
                    continue
                row["peer_indexes"].append(j)
                if (row["reader"], row["layout"]) != (peer["reader"], peer["layout"]):
                    row["different_reader_indexes"].append(j)
                if coordinates[i] is None or coordinates[j] is None:
                    row["no_map_indexes"].append(j)
                elif coordinates[i] == coordinates[j]:
                    row["same_map_indexes"].append(j)
                else:
                    row["different_map_indexes"].append(j)


def scan(paths, value, start, end, progress, stopped):
    if start != "" or end != "":
        raise ValueError("Capture indexes are undated. Clear the UTC range.")
    key = value.lower()
    if key and key != "shared" and not combined._digest(key):
        raise ValueError("Enter a full capture SHA-256 or choose shared inputs.")
    cases, records = read_inputs(paths, progress, stopped)
    selected = []
    for r in records:
        c = cases[r["case_index"]]
        if not key or (key == "shared" and r["status"] == "Shared") or key == r["sha256"]:
            selected.append(r)
            c["direct"] = 1
    scope = f"{len(records)} of {len(cases)} cases have an indexed input. "
    if any(r["status"] == "Size conflict" for r in records):
        scope += "Conflicting sizes exclude the entire hash group from matches. "
    return dict(version=__version__, generated=datetime.now(timezone.utc).isoformat(), mode=MODE, value=key,
                cases=cases, records=selected, limits=scope + LIMITS, start=None, end=None, stages=[], flows=[])


def read_inputs(paths, progress, stopped, *, maps=None):
    """Check each saved input once, optionally keeping validated maps for address queries."""
    paths = [Path(p).absolute() for p in paths]
    stamps = combined._stamps(paths)
    cases, records, coordinates = [], [], {}
    for i, path in enumerate(paths):
        if stopped():
            raise jobs.Cancelled
        progress(i+1, "Checking capture index", 0)
        with closing(readonly(path)) as db:
            db.set_progress_handler(lambda: int(stopped()), 5000)
            db.execute("BEGIN")
            title, = db.execute("""SELECT CASE WHEN typeof(title)='text'
                AND length(CAST(title AS BLOB)) BETWEEN 1 AND 1024 THEN title END FROM info""").fetchone()
            try:
                row, coords, status = _input(db, maps, i)
            except (ValueError, TypeError, KeyError, OverflowError, sqlite3.DatabaseError):
                if stopped():
                    raise jobs.Cancelled from None
                row, coords, status = None, None, "Invalid memory index"
            cases.append(dict(title=title or "Untitled case", coverage=status, direct=0))
            if row:
                coordinates[i] = coords
                records.append(dict(case_index=i, **row))
    if stopped():
        raise jobs.Cancelled
    if stamps != combined._stamps(paths):
        raise ValueError("A selected case changed during review. Run the comparison again.")
    _compare(records, coordinates)
    for r in records:
        if r["status"] == "Size conflict":
            cases[r["case_index"]]["coverage"] = "Size conflict"
    return cases, records
