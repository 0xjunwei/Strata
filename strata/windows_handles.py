"""Compare Windows File handle labels with allocated NTFS snapshot paths offline."""
from bisect import bisect_left
from collections import defaultdict
from contextlib import closing
import json
import re
import sqlite3

from . import case, download_review, inode_owners, instants, jobs, memory, ntfs_links, paths
from .manager import readonly

MODE = "windows-handles"
CONTEXT = ("Exact volume-relative spelling only. Check the recorded prefix, host, volume and acquisition "
           "independently. Drive and device names can change. A shared path cannot establish file identity, "
           "a read or a write. Snapshots are undated. PIDs can recur. Counts include copies. "
           "Reparse directory prefixes are separate spelling leads across selected cases. No target was followed. "
           "Older imports may lack reparse details.")
_PREFIX = re.compile(r"(?:\\Device\\HarddiskVolume[0-9]{1,10}|(?:\\\?\?\\)?[A-Za-z]:)(?=\\)", re.I | re.ASCII)
_RESERVED = {"device", "globalroot", "global??", "dosdevices", "systemroot", "registry", "knowndlls",
             "basenamedobjects", "sessions", "pipe", "mailslot"}


def relative(path):
    """Use a conservative subset of literal root-relative names. Never open or normalize them."""
    if (not isinstance(path, str) or not path.startswith("\\") or len(path) > 4096
            or not path.isprintable() or any(c in path for c in '/:*?"<>|\ufffd')):
        return False
    parts = path[1:].split("\\")
    return (parts[0].lower() not in _RESERVED
            and all(part and part not in (".", "..") for part in parts))


def query(value, start, end):
    if start or end:
        raise ValueError("Clear UTC bounds to compare undated File handles and MFT snapshots.")
    if re.fullmatch("[0-9]{1,10}", value) and int(value) < 2**32:
        return int(value)
    if relative(value):
        return value
    raise ValueError(r"Enter a decimal PID or an exact volume-relative path such as \Reports\Review.txt.")


def file_handle(row, data, key, stats):
    """Verify the CSV span and stored spelling before offering an exact File name."""
    if data.get("Object type") != "File":
        return
    pid = data.get("PID")
    if type(key) is int and pid != key:
        return
    span = memory.csv_citation(data)
    name = data.get("Object name")
    if (type(pid) is not int or not 0 <= pid < 2**32 or row[5] is not None
            or not isinstance(row[10], str) or not row[10] or not row[10].isprintable()
            or not isinstance(row[11], str) or not re.fullmatch("[0-9a-fA-F]{64}", row[11])
            or not isinstance(row[3], str) or row[3] != data.get("Process")
            or not row[3].isprintable() or not 1 <= len(row[3]) <= 256
            or not isinstance(row[6], str) or not re.fullmatch("CSV row [1-9][0-9]{0,18}", row[6])
            or name is not None and (not isinstance(name, str) or len(name) > 4096
                                     or not name.isprintable() or not name.strip())
            or name is None and any(k in data for k in ("Object name basis", "Name length", "Name spacing"))
            or any(k in data and (not isinstance(data[k], str) or not re.fullmatch("0[xX][0-9a-fA-F]{1,16}", data[k]))
                   for k in ("Handle", "Granted access", "Offset"))):
        stats["ambiguous"] += 1
        return
    fields = {k: data[k] for k in ("PID", "Process", "Object type", "Handle", "Granted access", "Offset")
              if k in data}
    fields["Context"] = memory.HANDLE_CONTEXT
    if data.get("CSV method") == "handles":
        fields["CSV method"] = "handles"
    if span and row[6] == f"CSV row {span['CSV first line']}" and row[12] == f"memory:{row[13]}:{row[6]}" and (
            type(row[14]) is int and int(span["CSV byte offset"])+span["CSV row bytes"] <= row[14]):
        fields.update(span)
    elif "Object name basis" in data:
        stats["ambiguous"] += 1
        return
    if name is not None:
        fields["Object name"] = name
        if "Object name basis" not in data:
            stats["legacy_names"] += 1
            if isinstance(key, str):
                return
            fields["Object name basis"] = "Older index · spacing unverified"
        else:
            expected = memory.name_details(name)
            if (type(data.get("Name length")) is not int
                    or any(data.get(k) != v for k, v in expected.items())
                    or data.get("Name spacing") != expected.get("Name spacing")):
                stats["ambiguous"] += 1
                return
            fields.update(expected)
    else:
        stats["unnamed_handles"] += 1
    fields.update(memory.run_citation(data))
    return fields


def _handle(row, data, key, stats):
    pid = isinstance(key, int)
    fields = file_handle(row, data, key, stats)
    if not fields:
        return
    label = fields.get("Object name", "")
    prefix = _PREFIX.match(label)
    path = label[prefix.end():] if prefix else label
    if (fields.get("Object name basis") != memory.FILE_NAME_BASIS or not relative(path)):
        if not pid:
            return
        fields["Comparison"] = "Outside path comparison"
        fields["Exclusion"] = ("No name" if not label else "Spacing unverified" if
                               fields.get("Object name basis") != memory.FILE_NAME_BASIS else "Unsupported path or namespace")
        stats["outside_paths"] += 1
    elif not pid and path != key:
        return
    elif fields.get("CSV method") != "handles":
        stats["ambiguous"] += 1
        return
    else:
        fields["Volume-relative path"] = path
        fields["Prefix removed"] = prefix[0] if prefix else "None"
    fields["CSV source ID"] = str(row[13])
    return fields


def _snapshot(row, data, shadow):
    name, path, ref = row[2], row[8], row[12]
    loc = re.fullmatch(r"FILE (0|[1-9][0-9]{0,14}) · offset (0|[1-9][0-9]{0,18})", row[6])
    parent = data.get("Parent reference")
    if (not loc or not relative(path) or name != row[3] or name != path.rsplit("\\", 1)[1]
            or not isinstance(ref, str) or not ref.startswith("ntfs:") or not paths._valid(ref[5:])
            or not paths._valid(parent) or row[9] != "snapshot" or row[5] is not None
            or type(data.get("Directory")) is not bool or type(data.get("In use")) is not bool):
        return
    number, pos = map(int, loc.groups())
    # Extension records may cite a different base segment. Keep both references.
    if not any(pos == number * n and pos + n <= row[14] for n in (1024, 2048, 4096)):
        return
    fields = {"Volume-relative path": path, "NTFS reference": ref, "Parent reference": parent,
              "Entry type": "Directory" if data["Directory"] else "File", "In use": data["In use"],
              "Path basis": "MFT snapshot parent chain", "MFT source ID": str(row[13])}
    if any(k in data for k in ("Reparse status", "Reparse tag", "Target bytes (hex)", "Reparse SHA-256")):
        if not ntfs_links.verified(row, data):
            return
        if "FILE bytes" in data and pos + data["FILE bytes"] > row[14]:
            return
        # Cite the snapshot. Neither name from the reparse buffer participates in matching.
        fields["Entry type"] = data.get("Reparse type", "Reparse point")
        fields["Directory"] = data["Directory"]
        for key in ("Reparse status", "Reparse type", "Reparse tag", "Target form", "Name attribute offset",
                    "Name instance", "Attribute offset", "Attribute instance", "Reparse value offset",
                    "Reparse bytes", "Reparse SHA-256", "Target SHA-256"):
            if key in data:
                fields[key] = data[key]
    for prefix in ("$SI ", "$FN "):
        for suffix in ("CreationTime", "LastModificationTime", "LastChangeTime", "LastAccessTime"):
            key = prefix + suffix
            if isinstance(data.get(key), str) and instants.canonical(data[key]):
                fields[key] = data[key]
    if shadow:
        fields.update({"Shadow store": shadow["id"], "Shadow creation FILETIME": shadow["filetime"]})
    return fields


def _lookup(exact, handles):
    """Filter on snapshot paths before reading large MFT details."""
    parents = set()
    remaining = 1 << 20
    for label in handles:
        parent = label.rpartition("\\")[0]
        while parent and parent not in parents:
            # Deep or numerous labels can have far more ancestor text than the
            # handles themselves. Fall back to scanning only reparse candidates.
            remaining -= len(parent) + 64
            if remaining < 0:
                return exact, True
            parents.add(parent)
            parent = parent.rpartition("\\")[0]
    return exact | parents, False


def _rows(db, disk, names, scan_points):
    columns = f"""e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,{inode_owners.DETAILS_SQL},"""
    source = "s.path,s.sha256,e.entity,s.id,s.bytes"
    if not disk:
        return db.execute(f"""SELECT {columns}NULL,NULL,{source}
            FROM sources s CROSS JOIN events e ON e.source_id=s.id
            WHERE s.kind=? AND e.action='Memory handle observed' ORDER BY s.id,e.id""",
                          (inode_owners.MAX_DETAILS, case.MEMORY))
    if not names:
        return ()
    # Bind all selected names in one array so the request stays below SQLite's parameter limit.
    extra = f"OR ({ntfs_links.SELECT})" if scan_points else ""
    return db.execute(f"""SELECT {columns}h.path,h.status,{source}
        FROM events e JOIN sources s ON s.id=e.source_id JOIN historical h ON h.event_id=e.id
        WHERE s.kind='MFT' AND e.action='File record snapshot' AND h.status='snapshot'
        AND (h.path COLLATE BINARY IN (SELECT value FROM json_each(?)) {extra}) ORDER BY e.id""",
                      (inode_owners.MAX_DETAILS, json.dumps(sorted(names), ensure_ascii=False)))


def _children(names, path):
    """Locate literal component prefixes without expanding every ancestor of long labels."""
    if not isinstance(path, str) or len(path) >= 4096:
        return range(0)
    # In Unicode code point order ] immediately follows the separator.
    return range(bisect_left(names, path+"\\"), bisect_left(names, path+"]"))


def _cite(row):
    return f"{chr(65+row['case_index'])} · R{row['id']}"


def _annotate(group):
    disk = [r for r in group if r["kind"] == "MFT"]
    refs = {(r["sha256"].lower(), r["reference"]) for r in disk}
    points = [r for r in disk if "Reparse status" in r["details"]]
    handles = len(group) - len(disk)
    prefixes = {r["details"]["Prefix removed"] for r in group if r["kind"] != "MFT"}
    if not group:
        return
    if len(refs) > 1:
        status = "Multiple MFT candidates"
    elif not disk:
        status = "No exact MFT candidate" if group[0]["details"].get("Reparse prefix rows") else "No MFT candidate"
    elif not handles:
        status = "No File handle"
    elif len(prefixes) > 1:
        status = "Different prefixes"
    else:
        status = "Path only"
    for row in group:
        if points and row["kind"] != "MFT":
            row["details"].update({"Exact reparse rows": len(points), "Exact reparse example": _cite(points[0])})
        row["details"].update({"Comparison": status, "File handle rows": handles, "MFT rows": len(disk),
                               "Distinct MFT hash and reference pairs": len(refs), "Distinct prefixes": len(prefixes)})


def compare(files, cases, key, progress, stopped, make_record, limit, budget):
    """Collect PID-selected names before reading any MFT, irrespective of case order."""
    groups = defaultdict(list)
    outside = []
    count = 0
    if isinstance(key, str):
        groups[key] = []
    prefixes = []
    for disk in (False, True):
        # Freeze the search set before looking at any disk. A prefix lead must never
        # become a new search path in this case or another selected case.
        exact = set(groups)
        handles = sorted(name for name, group in groups.items() if group)
        lookup, scan_points = _lookup(exact, handles)
        for index, path in enumerate(files):
            stats = cases[index]
            if not disk:
                stats.update(legacy_names=0, unnamed_handles=0, outside_paths=0, file_handles=0, mft_names=0,
                             reparse_names=0, reparse_prefixes=0)
                if stats.get("shadow") is not None:
                    stats["shadow"] = download_review._shadow(stats["shadow"])
            if stopped():
                raise jobs.Cancelled
            with closing(readonly(path)) as db:
                if disk and not case._has_paths(db):
                    stats["missing_mft_paths"] = bool(stats["inputs"].get("MFT"))
                    continue
                db.set_progress_handler(lambda: int(stopped()), 5000)
                try:
                    for n, row in enumerate(_rows(db, disk, lookup, scan_points)):
                        if n % 256 == 0:
                            if stopped():
                                raise jobs.Cancelled
                            progress(index+1, "Comparing MFT paths" if disk else "Checking File handles", n)
                        children = _children(handles, row[8]) if disk else range(0)
                        prefix_only = disk and row[8] not in exact
                        if prefix_only and not children:
                            continue
                        data = inode_owners.owner_metadata(row[7])
                        if (not data or not isinstance(row[6], str) or not isinstance(row[10], str)
                                or not row[10] or not row[10].isprintable() or not isinstance(row[11], str)
                                or not re.fullmatch("[0-9a-fA-F]{64}", row[11])
                                or type(row[14]) is not int or row[14] <= 0):
                            stats["ambiguous"] += 1
                            continue
                        if disk:
                            if prefix_only and "Reparse status" not in data:
                                continue
                            fields = _snapshot(row, data, stats.get("shadow"))
                            if not fields:
                                stats["ambiguous"] += 1
                                continue
                            if not fields["In use"]:
                                continue
                            if "Reparse status" not in fields or not fields["Directory"]:
                                children = range(0)
                            if prefix_only and not children:
                                continue
                        else:
                            fields = _handle(row, data, key, stats)
                            if not fields:
                                continue
                        name = fields.get("Volume-relative path")
                        if name and any(p != p.strip() for p in name.split("\\")):
                            fields["Spacing"] = "Leading or trailing space in name"
                        roles = {"PID": str(key)} if not disk and isinstance(key, int) else {"Volume-relative path": name}
                        if children:
                            roles["Reparse directory prefix"] = name
                            fields["Distinct handle paths below prefix"] = len(children)
                            fields["Handle example below prefix"] = _cite(groups[handles[children.start]][0])
                            stats["reparse_prefixes"] += 1
                        if prefix_only:
                            roles.pop("Volume-relative path")
                            fields["Comparison"] = "Directory prefix only"
                        record = make_record(index, row[:13], {}, roles, MODE)
                        record["details"] = fields
                        budget -= len(json.dumps(record))
                        if count >= limit or budget < 0:
                            raise ValueError("Over 2,000 rows or 12 MiB. Select fewer cases or one exact path.")
                        if children:
                            prefixes.append((record, children))
                        if not prefix_only:
                            (groups[name] if name else outside).append(record)
                            stats["mft_names" if disk else "file_handles"] += 1
                            if "Reparse status" in fields:
                                stats["reparse_names"] += 1
                        count += 1
                        stats["related" if prefix_only else "direct"] += 1
                        stats["undated"] += 1
                except sqlite3.OperationalError:
                    if stopped():
                        raise jobs.Cancelled from None
                    raise
    results = []
    for record, children in prefixes:
        if stopped():
            raise jobs.Cancelled
        if record["details"].get("Comparison") == "Directory prefix only":
            results.append(record)
        for i in children:
            for row in groups[handles[i]]:
                if row["kind"] == "MFT":
                    continue
                fields = row["details"]
                fields["Reparse prefix rows"] = fields.get("Reparse prefix rows", 0) + 1
                fields.setdefault("Reparse prefix example", _cite(record))
    for name in sorted(groups):
        _annotate(groups[name])
        results.extend(groups[name])
    return results + outside
