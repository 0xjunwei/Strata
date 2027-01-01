"""Compare FSEvents node IDs with APFS directory entries in a saved case."""
from collections import Counter
import re
import stat

from . import apfs, fsevents, inode_owners

MODE = "macos-nodes"
CONTEXT = ("Compare only logs indexed under /.fseventsd on the same volume and checkpoint in one case. "
           "The node ID is separate from the event ID and the log inode. APFS dates belong to directory entries. "
           "FSEvents are undated. IDs can recur and flags can combine changes. "
           "Matching fields cannot prove identity, a rename or execution.")
VOLUME = ("Container UUID", "Filesystem UUID", "Checkpoint XID", "Volume XID")
_LOG = re.compile(r"/\.fseventsd/[a-fA-F0-9]{16}")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_HASH = re.compile("[a-fA-F0-9]{64}")


def _decimal(v, bits=64, low=1):
    return isinstance(v, str) and re.fullmatch("0|[1-9][0-9]{0,19}", v) and low <= int(v) < 1 << bits


def volume_path(path):
    # Compare a volume-relative spelling only. Do not normalize case, Unicode,
    # repeated separators, dot components, link targets or path suffixes.
    if not path.isprintable() or any(p in ("", ".", "..") for p in path.removeprefix("/").split("/")):
        return None
    return "/" + path.removeprefix("/")


def query(value, start, end):
    if start or end:
        raise ValueError("Clear UTC bounds. FSEvents have no per-event timestamp.")
    if _decimal(value) or value.startswith("/") and volume_path(value):
        return value
    raise ValueError("Enter a positive decimal node ID or an exact path starting with /.")


def rows(db, key):
    # Read the directory first so the case can corroborate the *source* log
    # independently of the event's target ID. No path from a record is opened.
    sql = f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                     {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,e.entity
              FROM sources s CROSS JOIN events e ON e.source_id=s.id WHERE s.kind=?"""
    directory = sql+" AND e.action=?"
    args = [inode_owners.MAX_DETAILS, apfs.KIND, apfs.ENTRY]
    if key.startswith("/"):
        directory += " AND (e.path COLLATE BINARY=? OR e.path GLOB '/.fseventsd/*')"
        args.append(key)
    yield from db.execute(directory+" ORDER BY s.id,e.id", args)
    params = [inode_owners.MAX_DETAILS, fsevents.KIND]
    if key.startswith("/"):
        sql += " AND e.path COLLATE BINARY IN (?,?)"
        params.extend((key, key[1:]))
    yield from db.execute(sql+" ORDER BY s.id,e.id", params)


def _volume(d):
    container, volume, checkpoint, version = (d.get(k) for k in VOLUME)
    if (all(isinstance(v, str) and _UUID.fullmatch(v) and v.replace("-", "").strip("0")
            for v in (container, volume)) and _decimal(checkpoint) and _decimal(version)
            and int(version) <= int(checkpoint)):
        return {k: d[k] for k in VOLUME}


def _position(v):
    return type(v) is int and 0 < v < 2**63


def directory_entry(row, d):
    volume = _volume(d)
    parent, pos, raw = (d.get(k) for k in ("Parent inode", "Directory entry offset", "Directory time (raw)"))
    if (not volume or not re.fullmatch(r"APFS volume [1-9][0-9]* · "+volume["Filesystem UUID"], row[10])
            or not _decimal(parent, 60) or not _position(pos) or not _decimal(raw, low=0)
            or volume_path(row[3]) != row[3] or len(row[3]) > 4096
            or row[6] != f"Parent inode {parent} · directory record · container byte {pos} · date_added +8"):
        return
    when, clock = apfs._entry_clock(int(raw), pos)
    if (row[5] != when or any(type(d.get(k)) is not type(v) or d[k] != v for k, v in clock.items())
            or any(k in d and k not in clock for k in ("Time status", "Recorded timestamp", "Unix seconds", "Nanoseconds"))):
        return
    fields = {**volume, **clock, "Directory entry offset": pos, "Parent inode": parent,
              "Hash scope": "APFS container partition"}
    if d.get("Target status") == "Inode unavailable" and _decimal(d.get("Referenced file ID")):
        if not any(k in d for k in ("Inode", "Inode byte offset", "Directory", "Mode")):
            return {**fields, "Referenced file ID": d["Referenced file ID"], "Comparison": "Inode unavailable"}
        return
    inode, mode = d.get("Inode"), d.get("Mode")
    if (not _decimal(inode, 60) or not _position(d.get("Inode byte offset"))
            or "Target status" in d or "Referenced file ID" in d
            or not isinstance(row[12], str) or not re.fullmatch(r"apfs:[1-9][0-9]*:"+inode, row[12])
            or not isinstance(mode, str) or not re.fullmatch("0o[0-7]{5,6}", mode)
            or d.get("Directory") is not stat.S_ISDIR(int(mode, 8))):
        return
    kind = {stat.S_IFDIR: "Folder", stat.S_IFREG: "File", stat.S_IFLNK: "Symbolic link"}
    return {**fields, "Inode": inode, "Inode byte offset": d["Inode byte offset"], "Mode": mode,
            "Entry type": kind.get(stat.S_IFMT(int(mode, 8)), "Other")}


def _identity(fields):
    return (*(fields[k] for k in VOLUME), fields["Inode"], fields["Inode byte offset"])


def _event(row, d, logs):
    if row[5] is not None or not fsevents.valid_citation(row[3], row[4], row[6], d):
        return
    fields = {k: d[k] for k in (*fsevents.FIELDS, "Layout", "Entry bytes", "Time status") if k in d}
    types = {0x00400000: "Symbolic link", 0x00800000: "File", 0x01000000: "Folder"}
    fields["Flag type"] = types.get(int(d["Flags"], 16) & 0x01c00000, "Unresolved")
    volume = _volume(d)
    if volume and _decimal(d.get("Inode"), 60) and _position(d.get("Inode byte offset")):
        fields.update(volume)
        fields["Log inode"] = d["Inode"]
        fields["Log inode byte offset"] = d["Inode byte offset"]
        anchor = logs.get(row[10])
        if anchor and anchor[0] == _identity(d):
            fields.update(anchor[1])
    if not _decimal(d.get("Node ID"), 60):
        fields["Comparison"] = "No usable node" if d.get("Node ID") in (None, "0") else "Outside APFS range"
    elif "Path status" in fields or not volume_path(row[3]):
        fields["Comparison"] = "Path unavailable"
    elif "Container SHA-256" not in fields:
        fields["Comparison"] = "Volume unverified"
    return fields


def project(row, d, key, stats, logs):
    disk = row[1] == apfs.KIND
    path = row[3]
    if (not isinstance(path, str) or not isinstance(row[10], str) or not row[10]
            or not isinstance(row[11], str) or not _HASH.fullmatch(row[11])):
        stats["ambiguous"] += 1
        return
    number = d.get("Inode", d.get("Referenced file ID")) if disk else d.get("Node ID")
    selected = (key == volume_path(path) and "Path status" not in d) if key.startswith("/") else number == key
    log = disk and _LOG.fullmatch(path)
    if not selected and not log:
        return
    fields = directory_entry(row, d) if disk else _event(row, d, logs)
    if log:
        # Duplicate directory citations cannot be resolved by row order.
        if len(logs) >= apfs.MAX_NODES:
            raise ValueError("Too many APFS log names. Check the case input.")
        if path not in logs and fields and fields.get("Entry type") == "File":
            logs[path] = (_identity(fields), {"Log directory case record": row[0],
                                              "Log directory locator": row[6], "Container SHA-256": row[11]})
        else:
            logs[path] = None
    if not fields:
        stats["ambiguous"] += 1
        return
    if not selected:
        return
    stats["entries" if disk else "events"] += 1
    stats["unresolved"] += int("Comparison" in fields)
    if "Path status" not in fields and (spelling := volume_path(path)):
        fields["Volume path"] = spelling
    return fields


def annotate(records, key):
    """Compare only the selected observations, without constructing a Cartesian product."""
    counts = [Counter(), Counter()]

    def keys(r):
        d = r["details"]
        scope = (r["case_index"], d.get("Container SHA-256", r["sha256"]), *(d[k] for k in VOLUME))
        pair = (*scope, d.get("Node ID", d.get("Inode")), d["Volume path"])
        kind = d.get("Entry type", d.get("Flag type"))
        return r["kind"] == apfs.KIND, scope, pair, kind

    for r in records:
        d = r["details"]
        if "Comparison" not in d:
            disk, scope, pair, kind = keys(r)
            counts[disk].update([scope, pair])
            if kind not in ("Other", "Unresolved"):
                counts[disk][pair[:-1]] += 1
                counts[disk][pair[:-1], kind] += 1
    for r in records:
        d = r["details"]
        if "Comparison" in d:
            continue
        disk, scope, pair, kind = keys(r)
        opposite = counts[not disk]
        if kind not in ("Other", "Unresolved"):
            d["Same ID with conflicting type (rows)"] = opposite[pair[:-1]] - opposite[pair[:-1], kind]
        total, same = opposite[scope], opposite[pair]
        if not total:
            status = "No scoped events" if disk else "No resolved entries"
        elif same == total:
            status = "ID and path agree"
        elif same:
            status = "Mixed results"
        else:
            status = "ID differs" if key.startswith("/") else "Path differs"
        d.update({"Comparison": status, "Rows compared": total, "ID and path agree (rows)": same})
