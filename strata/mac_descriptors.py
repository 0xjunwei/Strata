"""Exact macOS descriptor labels and APFS directory names across selected cases."""
from collections import defaultdict
from contextlib import closing
import json
import ntpath
import re
import sqlite3

from . import apfs, case, inode_owners, jobs, mac_nodes, memory
from .manager import readonly

MODE = "macos-descriptors"
CONTEXT = ("Grouped by literal path. PID filters select descriptors in each export. APFS rows show directory "
           "entry times. Descriptor snapshots are undated and supply no file ID. Verify the host, volume, "
           "mount point and acquisition separately. A shared path cannot establish identity or access. "
           "Counts include copies.")


def _absolute(path):
    return path.startswith("/") and "\ufffd" not in path and mac_nodes.volume_path(path) == path


def query(value, start, end):
    if start or end:
        raise ValueError("Clear UTC bounds to include undated descriptors.")
    if re.fullmatch("[0-9]{1,10}", value) and int(value) < 2**32:
        return int(value)
    if _absolute(value):
        return value
    raise ValueError("Enter a decimal PID or an exact absolute path without dot or empty components.")


def _rows(db, disk, key):
    # Match literal spelling only. No path from an export is opened or resolved.
    kind, action = (apfs.KIND, apfs.ENTRY) if disk else (case.MEMORY, memory.DESCRIPTOR)
    sql = f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                     {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,e.entity,s.id,s.bytes
              FROM sources s CROSS JOIN events e ON e.source_id=s.id WHERE s.kind=? AND e.action=?"""
    params = [inode_owners.MAX_DETAILS, kind, action]
    if isinstance(key, str):
        sql += " AND e.path COLLATE BINARY=?"
        params.append(key)
    return db.execute(sql+" ORDER BY s.id,e.id", params)


def _descriptor(row, data):
    plugin = memory._DESCRIPTOR_FILE.search(ntpath.basename(row[10]).casefold())
    pid, fd = data.get("PID"), data.get("FD")
    span = memory.csv_citation(data)
    if (not plugin or plugin[1] != "mac" or data.get("Platform") != "macOS" or data.get("CSV method") != "lsof"
            or type(pid) is not int or not 0 <= pid < 2**32 or type(fd) is not int or not 0 <= fd < 2**31
            or any(k in data for k in ("Inode", "Device", "TID", "Inode type"))
            or row[5] is not None or not span or row[6] != f"CSV row {span['CSV first line']}"
            or row[12] != f"memory:{row[13]}:{row[6]}"
            or int(span["CSV byte offset"])+span["CSV row bytes"] > row[14]):
        return
    fields = {"Platform": "macOS", "PID": pid, "FD": fd, "CSV method": "lsof", "CSV source ID": row[13],
              **span, **memory.run_citation(data)}
    if not _absolute(row[3]):
        fields["Comparison"] = "Label outside comparison"
    return fields


def _fields(row, data, disk):
    if (not data or not all(isinstance(row[i], str) and 0 < len(row[i]) <= 4096
                            and row[i].isprintable() for i in (3, 10))
            or not isinstance(row[11], str) or not re.fullmatch("[a-fA-F0-9]{64}", row[11])
            or row[2] != (row[3].rsplit("/", 1)[-1] or row[3])
            or type(row[14]) is not int or row[14] <= 0):
        return
    if not disk:
        return _descriptor(row, data)
    entry = mac_nodes.directory_entry(row, data)
    if (entry and entry["Directory entry offset"]+16 <= row[14]
            and isinstance(row[12], str)):
        if "Inode" in entry:
            if entry["Inode byte offset"] < row[14] and row[12] == f"apfs:{row[13]}:{entry['Inode']}":
                return entry
        elif re.fullmatch(rf"artifact:{row[13]}:[0-9]+", row[12]):
            return entry


def _annotate(group):
    entries = [r for r in group if r["kind"] == apfs.KIND]
    # Count the same directory record from an identical container once, even
    # when selected twice. Different snapshots can hold the same inode number.
    candidates = {(r["sha256"].lower(), *(r["details"][k] for k in mac_nodes.VOLUME),
                   r["details"]["Directory entry offset"]) for r in entries}
    descriptors = len(group)-len(entries)
    unresolved = sum("Inode" not in r["details"] for r in entries)
    for r in group:
        d = r["details"]
        if d.get("Comparison") == "Label outside comparison":
            continue
        if len(candidates) > 1:
            status = "Multiple APFS entries"
        elif not entries:
            status = "No APFS entry"
        elif unresolved:
            status = "Inode unavailable"
        elif not descriptors:
            status = "No descriptor"
        else:
            status = "Path only"
        d.update({"Comparison": status, "Descriptor rows": descriptors, "APFS rows": len(entries),
                  "Distinct APFS citations": len(candidates), "Unresolved APFS rows": unresolved})


def compare(paths, cases, key, progress, stopped, make_record, limit, budget):
    """Collect selected descriptors first, regardless of case order, then look up their paths."""
    groups = defaultdict(list)
    slots = defaultdict(set)
    count = 0
    for disk in (False, True):
        for index, path in enumerate(paths):
            stats = cases[index]
            if not disk:
                stats.update(disk_names=0, descriptors=0, excluded_labels=0)
            if stopped():
                raise jobs.Cancelled
            if disk and not groups and isinstance(key, int):
                continue
            with closing(readonly(path)) as db:
                db.set_progress_handler(lambda: int(stopped()), 5000)
                try:
                    for n, row in enumerate(_rows(db, disk, key)):
                        if n % 256 == 0:
                            if stopped():
                                raise jobs.Cancelled
                            progress(index+1, "Checking APFS names" if disk else "Checking descriptors", n)
                        if disk and isinstance(key, int) and (row[3] not in groups or not _absolute(row[3])):
                            continue
                        data = inode_owners.owner_metadata(row[7])
                        if not disk and data and (data.get("Platform") == "Linux"
                                or isinstance(key, int) and data.get("PID") != key):
                            continue
                        fields = _fields(row, data, disk)
                        if not fields:
                            stats["ambiguous"] += 1
                            continue
                        roles = {"Recorded path": row[3]} if disk or isinstance(key, str) else {"PID": str(key)}
                        if any(part != part.strip() for part in row[3].split("/")):
                            fields["Spacing"] = "Leading or trailing space in name"
                        record = make_record(index, row[:13], {}, roles, MODE)
                        record["details"] = fields
                        budget -= len(json.dumps(record))
                        if count >= limit or budget < 0:
                            raise ValueError("Over 2,000 rows or 12 MiB. Select fewer cases or one exact path.")
                        if not disk and isinstance(key, int):
                            # Check repeated slots only inside one selected CSV, never across captures.
                            slots[index, row[13], fields["FD"]].add(row[3])
                        groups[row[3]].append(record)
                        count += 1
                        stats["disk_names" if disk else "descriptors"] += 1
                        stats["excluded_labels"] += int(fields.get("Comparison") == "Label outside comparison")
                        stats["direct"] += 1
                        stats["undated"] += int(row[5] is None)
                except sqlite3.OperationalError:
                    if stopped():
                        raise jobs.Cancelled from None
                    raise
    results = []
    for name in sorted(groups):
        _annotate(groups[name])
        results.extend(groups[name])
    if slots:
        for r in results:
            d = r["details"]
            if "FD" in d:
                d["Labels for PID and FD in this CSV"] = len(slots[r["case_index"], d["CSV source ID"], d["FD"]])
    return results
