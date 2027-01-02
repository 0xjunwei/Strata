"""Compare Linux lsof and ext4 fields without mapping devices to filesystems."""
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime
import ntpath
import re
import stat
import struct

from . import ext4, inode_owners, memory, owner_inventory

MODE = "linux-inodes"
CONTEXT = ("Regular files only. Each descriptor is compared with the selected ext4 names and vice versa. "
           "Verify host, mount namespace, device and filesystem independently. Inodes can be reused. "
           "Matching fields cannot prove identity or access. Each ext4 name cites its modification field. "
           "Compare size and modification separately for the same path and inode. Shared digits means UTC agrees "
           "through the shorter reading. No time zone is assumed. Descriptor snapshots stay undated.")
MODIFIED = ("ext4 modification time", "ext4 modification field")


def query(value, start, end):
    if start or end:
        raise ValueError("Clear the UTC range to compare descriptor snapshots and inode metadata.")
    if re.fullmatch(r"[0-9]{1,20}", value) and 0 < int(value) < 2**64:
        return int(value)
    if value.startswith("/") and value.isprintable() and len(value) > 1:
        return value
    raise ValueError("Enter an exact absolute Linux path or a positive decimal inode number.")


def rows(db, key, memory_kind):
    # One field per directory entry. Four different inode clocks must not count
    # as four separate names. Keep the original modification citation and clock.
    sql = f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                     {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,e.entity
              FROM sources s CROSS JOIN events e ON e.source_id=s.id
              WHERE ((s.kind=? AND e.action IN (?,?)) OR (s.kind=? AND e.action=?))"""
    args = [inode_owners.MAX_DETAILS, ext4.KIND, *MODIFIED, memory_kind, memory.DESCRIPTOR]
    if isinstance(key, str):
        sql += " AND e.path=? COLLATE BINARY"
        args.append(key)
    return db.execute(sql+" ORDER BY s.id,e.id", args)


def _uint(value, bits):
    return type(value) is int and 0 <= value < 1 << bits


def _decimal(value, bits=64):
    return isinstance(value, str) and re.fullmatch("[0-9]{1,20}", value) and int(value) < 1 << bits


def _disk(row, data):
    _, _, _, path, action, when, locator, _, _, _, source, _, entity = row
    identity = owner_inventory._identity(data)
    if not identity or identity[0][0] != ext4.KIND:
        return
    (_, uuid), inode, pos, _ = identity
    if (not re.fullmatch(r"ext4 volume [0-9]+ · "+uuid, source)
            or not isinstance(entity, str) or not re.fullmatch(r"ext4:[1-9][0-9]*:"+str(inode), entity)
            or not owner_inventory._disk_path(ext4.KIND, path, data)
            or data.get("Directory") is not False or "Directory status" in data
            or not _uint(data.get("Size"), 64) or not _uint(data.get("Links"), 16)
            or not _uint(data.get("Parent inode"), 32) or not data["Parent inode"]
            or not _uint(data.get("Directory entry offset"), 32) or data["Directory entry offset"] % 4):
        return
    # Rebuild the clock from the recorded words using the importer's precision rules.
    words = bytearray(140)
    width = data.get("i_extra_isize", 0)
    if not _uint(width, 16):
        return
    for key, offset in (("Seconds word", 16), ("Extra word", 136)):
        if offset == 136 and width < 12:
            break
        value = data.get(key)
        if not isinstance(value, str) or not re.fullmatch("0x[0-9a-f]{8}", value):
            return
        struct.pack_into("<I", words, offset, int(value, 16))
    expected, clock = ext4._time(words, 16, 136, width)
    label = f"Inode {inode} · volume byte {pos} · field +16" + (" · extra +136" if width >= 12 else "")
    if (when != expected or locator != label or action != MODIFIED[expected is None]
            or any(k in data and k not in clock for k in ("Recorded timestamp", "Extra word", "Nanoseconds", "Time status"))
            or any(type(data.get(k)) is not type(v) or data[k] != v for k, v in clock.items())):
        return
    keep = ("Filesystem UUID", "Inode", "Inode generation", "Inode byte offset", "Size",
            "Links", "Mode", "Parent inode", "Directory entry offset")
    return {**{k: data[k] for k in keep}, **clock, **ext4.name_citation(path, data)}


def _descriptor(row, data):
    plugin = memory._DESCRIPTOR_FILE.search(ntpath.basename(row[10]).casefold())
    if (not plugin or plugin[1] != "linux" or row[5] is not None or data.get("CSV method") != "lsof"
            or not memory.csv_citation(data) or row[6] != f"CSV row {data['CSV first line']}"
            or len(row[3]) > 4096
            or not _uint(data.get("PID"), 32) or not _uint(data.get("FD"), 31)
            or not _decimal(data.get("Inode")) or int(data["Inode"]) == 0
            or "Size (bytes)" in data and not _decimal(data["Size (bytes)"])):
        return
    if "Device" in data:
        device = data["Device"]
        if (not isinstance(device, str) or not re.fullmatch("[0-9]{1,10}:[0-9]{1,10}", device)
                or any(int(part) >= 2**32 for part in device.split(":"))):
            return
    # Restrict the projection to descriptor columns. Never infer an open time.
    keep = ("Platform", "Task name", "PID", "TID", "FD", "Device", "Inode", "Inode type",
            "File mode", "Size (bytes)", "CSV method", *memory.CSV_FIELDS)
    fields = {k: v for k, v in memory.citation({k: data[k] for k in keep if k in data}).items() if k in keep}
    for name in memory._INODE_CLOCKS:
        role = "inode "+name
        raw = data.get("Recorded "+role)
        status, utc = role.capitalize()+" time status", role.capitalize()+" (UTC)"
        if raw is not None:
            if not isinstance(raw, str) or len(raw) > 64 or not raw.isprintable():
                return
            stamp = memory._clock(raw, role, fields, nanoseconds=True)
            if stamp:
                fields[utc] = stamp
        elif data.get(status) == "Invalid clock (value omitted)":
            fields[status] = data[status]
        if fields.get(status) != data.get(status) or fields.get(utc) != data.get(utc):
            return
    return fields


def project(row, data, key, stats):
    disk = row[1] == ext4.KIND
    if disk:
        mode = data.get("Mode")
        if not isinstance(mode, str) or not re.fullmatch("0o[0-7]{5,6}", mode) or not stat.S_ISREG(int(mode, 8)):
            return
    elif data.get("Platform") != "Linux" or data.get("Inode type") != "REG":
        return
    if not isinstance(key, str):
        number = data.get("Inode")
        if (_uint(number, 32) if disk else _decimal(number)) and int(number) != key:
            return
    if (not isinstance(row[11], str) or not re.fullmatch("[a-fA-F0-9]{64}", row[11])
            or not isinstance(row[10], str) or not row[10]
            or not isinstance(row[3], str) or not row[3] or not row[3].isprintable()):
        fields = None
    else:
        fields = _disk(row, data) if disk else _descriptor(row, data)
    if not fields:
        stats["ambiguous"] += 1
        return
    if not fields.get("Recorded timestamp" if disk else "Inode modified (UTC)"):
        stats["modified_unresolved"] = stats.get("modified_unresolved", 0) + 1
    stats["disk_names" if disk else "descriptors"] += 1
    return fields


def _modified(row):
    """Return UTC at the source's own precision, without the Z, or an empty key."""
    data = row["details"]
    if row["kind"] == ext4.KIND:
        # Reconstructed from the validated inode words, including zero nanoseconds.
        return data.get("Recorded timestamp", "").removesuffix("Z")
    stamp = data.get("Inode modified (UTC)")
    if not stamp:
        return ""
    fraction = re.search(r"\.([0-9]+)", data["Recorded inode modified"])
    if not fraction:
        return stamp[:19]
    # Canonical UTC may trim trailing zeroes or pad a short fraction to seven digits.
    return stamp[:-1].ljust(29, "0")[:20+len(fraction[1])]


def _difference(lsof, disk):
    """Signed lsof minus ext4 in seconds. Both values have the same recorded width."""
    delta = datetime.fromisoformat(lsof[:19]) - datetime.fromisoformat(disk[:19])
    digits = len(lsof[20:])
    units = 10**digits
    ticks = (delta.days*86400 + delta.seconds)*units + int(lsof[20:] or 0) - int(disk[20:] or 0)
    seconds, fraction = divmod(abs(ticks), units)
    return ("-" if ticks < 0 else "") + str(seconds) + (f".{fraction:0{digits}d}" if digits else "")


def _compare_modified(row, peers):
    """Count opposite-source rows by precision without creating all pairs."""
    data = row["details"]
    stamp = _modified(row)
    if stamp:
        data["Modified UTC"] = stamp+"Z"
        data["Modified fraction digits"] = len(stamp[20:])
    else:
        data["Modification issue"] = data.get("Time status") or data.get("Inode modified time status", "Missing")

    counts, examples = Counter(), {}

    def include(outcome, count, citation):
        counts[outcome] += count
        examples.setdefault(outcome, citation)

    for width, readings in peers.items():
        if not width or not stamp:
            include("Unresolved", len(readings), readings[0][1])
            continue
        # ISO UTC fields consist of digits and punctuation. Search the interval
        # with the same leading digits, ignoring every unrecorded fractional place.
        prefix = stamp[:width]
        start = bisect_left(readings, (prefix,))
        end = bisect_left(readings, (prefix+"Z",))
        if end > start:
            label = "Same UTC" if width == len(stamp) else "Shared digits"
            include(label, end-start, readings[start][1])
        if end-start < len(readings):
            include("Different UTC", len(readings)-(end-start), readings[0 if start else end][1])

    total = sum(counts.values())
    data["Modification peers"] = total
    data["Modification comparison"] = ("No shared path and inode" if not total else
                                       next(iter(counts)) if len(counts) == 1 else "Mixed readings")
    for label in ("Same UTC", "Shared digits", "Different UTC", "Unresolved"):
        if counts[label]:
            data[label+" (rows)"] = counts[label]
            data[label+" example"] = examples[label]
    if total == 1 and stamp and len(stamp) in peers:
        other = peers[len(stamp)][0][0]
        lsof, disk = (other, stamp) if row["kind"] == ext4.KIND else (stamp, other)
        data["lsof minus ext4 (seconds)"] = _difference(lsof, disk)


def annotate(records, key):
    """Count opposite-side rows in linear space without assigning a unique partner."""
    mismatch = "Inode differs" if isinstance(key, str) else "Path differs"
    sides = [Counter(), Counter()]
    devices = defaultdict(set)
    clocks = [defaultdict(lambda: defaultdict(list)) for _ in sides]

    def source(row):
        return row["case_index"], row["source"], row["sha256"], int(row["details"]["Inode"])

    def keys(row):
        d = row["details"]
        size = d.get("Size", d.get("Size (bytes)"))
        # A percent-escaped disk label cannot equal a literal string in a CSV.
        pair = (row["path"], int(d["Inode"]), "Path display" in d)
        return row["kind"] == ext4.KIND, pair, (*pair, None if size is None else int(size))

    for row in records:
        disk, pair, triple = keys(row)
        sides[disk].update(["total", pair, triple])
        stamp = _modified(row)
        clocks[disk][pair][len(stamp)].append((stamp, f"{chr(65+row['case_index'])} · R{row['id']}"))
        if not disk and "Device" in row["details"]:
            devices[source(row)].add(tuple(map(int, row["details"]["Device"].split(":"))))
    for side in clocks:
        for group in side.values():
            for readings in group.values():
                readings.sort()
    for row in records:
        disk, pair, triple = keys(row)
        _compare_modified(row, clocks[not disk].get(pair, {}))
        if not disk:
            row["details"]["Devices for inode in selected export rows"] = len(devices[source(row)])
        other = sides[not disk]
        same = other[pair]
        unknown = same if triple[-1] is None else other[(*pair, None)]
        equal = 0 if triple[-1] is None else other[triple]
        different = same - unknown - equal
        unmatched = other["total"] - same
        counts = {"Size agrees": equal, "Size differs": different,
                  "Size unknown": unknown, mismatch: unmatched}
        labels = [label for label, count in counts.items() if count]
        comparison = "No descriptors" if disk else "No ext4 names"
        if labels:
            comparison = labels[0] if len(labels) == 1 else "Mixed results"
        row["details"].update({"Comparison": comparison, "Rows compared": other["total"],
                               **{label+" (rows)": n for label, n in counts.items()}})
