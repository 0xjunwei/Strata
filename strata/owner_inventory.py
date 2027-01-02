"""Summarize stored owner UIDs and cite same-volume local listings separately."""
from collections import defaultdict
import re
import stat

from . import apfs, ext4, ext4_links, inode_owners, instants, jobs, unix_accounts, unix_artifacts

MODE = "disk-uids"
ACTION = "Stored UID summary"
LIMITS = ("Undated inventory of indexed ext4 and APFS inodes. Hard links and clocks repeat an inode. "
          "Each summary cites one example. Use Inode ownership in the timeline for all matching clocks. "
          "Only standard root-relative account paths with matching volume and inode citations qualify. A listed name cannot "
          "establish identity, access or ownership time. A missing listing cannot establish absence.")
MAX_ROWS = 750_000
MAX_INODES = 100_001
MAX_FILES = 10_000
_UUID = re.compile("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_HASH = re.compile("[a-f0-9]{64}")


def _identity(data):
    """Match embedded sources to the inode carrying the listing, not an inode owned by that UID."""
    fs, pos = data.get("Filesystem UUID"), data.get("Inode byte offset")
    if (not isinstance(fs, str) or not _UUID.fullmatch(fs) or type(pos) is not int or not 0 <= pos < 2**63):
        return
    inode = data.get("Inode")
    if "Container UUID" in data:
        container, checkpoint, volume = (data.get(k) for k in ("Container UUID", "Checkpoint XID", "Volume XID"))
        if (isinstance(container, str) and _UUID.fullmatch(container)
                and all(isinstance(n, str) and re.fullmatch("[1-9][0-9]{0,19}", n)
                        for n in (inode, checkpoint, volume)) and int(volume) <= int(checkpoint) < 2**64
                and int(inode) < 2**60 and "Inode generation" not in data):
            return (apfs.KIND, fs, container, checkpoint, volume), inode, pos, None
    else:
        generation = data.get("Inode generation")
        if (type(inode) is int and 1 <= inode < 2**32 and type(generation) is int and 0 <= generation < 2**32
                and "Checkpoint XID" not in data and "Volume XID" not in data):
            return (ext4.KIND, fs), inode, pos, generation


def _disk_path(kind, path, data):
    if kind == ext4.KIND and "Path display" in data:
        return bool(ext4.name_citation(path, data))
    return isinstance(path, str) and path.startswith("/") and len(path) <= 4096


def _account_file(path, data):
    # Exclude nested copies such as /backups/etc/passwd, even on the same volume.
    mode = data.get("Mode")
    if (data.get("Directory") is not False or not isinstance(mode, str)
            or not re.fullmatch("0o[0-7]{5,6}", mode) or not stat.S_ISREG(int(mode, 8))):
        return
    parts = path.split("/")[1:]
    if parts and parts[0] == "private":
        parts = parts[1:]
    if len(parts) in (2, 7):
        family = unix_artifacts.identify(parts)
        if ((family == unix_accounts.PASSWD and len(parts) == 2)
                or (family == unix_accounts.DSLOCAL and len(parts) == 7)):
            return family


def _rows(db, kinds):
    marks = ",".join("?" for _ in kinds)
    return db.execute(f"""SELECT e.id,s.kind,NULL,e.path,e.action,e.time,e.locator,
                          {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,NULL,s.id
                          FROM sources s CROSS JOIN events e ON e.source_id=s.id
                          WHERE s.kind IN ({marks}) ORDER BY s.id,e.id""", (inode_owners.MAX_DETAILS, *kinds))


def inventory(db, selected, index, stats, progress, stopped, limit, max_bytes):
    """Yield one cited summary per source and UID, followed by qualifying account rows."""
    groups, files, volumes, inodes = {}, {}, {}, {}
    accounts = defaultdict(list)
    seen = retained = 0
    stats.update(checked_clocks=0, skipped_clocks=0, unverified_listings=0, owner_groups=0, account_rows=0,
                 owner_inodes=0, without_listing=0)

    def rows(kinds):
        nonlocal seen
        for row in _rows(db, kinds):
            if seen % 512 == 0:
                if stopped():
                    raise jobs.Cancelled
                progress(index + 1, "Checking inode and account citations", seen)
            seen += 1
            if seen > MAX_ROWS:
                raise ValueError("Disk UID inventory exceeds 750,000 rows in one case. Use the timeline.")
            yield row, inode_owners.owner_metadata(row[7])

    def reserve(row):
        nonlocal retained
        retained += len(row[7]) + sum(len(v.encode()) for v in row if isinstance(v, str))
        if retained > max_bytes or stats["owner_groups"] + stats["account_rows"] > limit:
            raise ValueError("Disk UID inventory is too large. Enter a single UID or use the timeline.")

    for row, data in rows(tuple(inode_owners.READERS)):
        _, kind, _, path, action, stamp, locator, _, _, _, _, digest, _, sid = row
        if kind == ext4.KIND and action == ext4_links.ACTION:
            continue
        if kind == apfs.KIND and action in (apfs.ENTRY, apfs.quarantine_attr.ACTION, apfs.where_froms.ACTION,
                                           apfs.apfs_links.ACTION):
            continue
        uid = data.get("Owner UID") if data else None
        identity = _identity(data) if data else None
        if (not identity or identity[0][0] != kind or type(uid) is not int or not 0 <= uid < 0xffffffff
                or not isinstance(digest, str) or not _HASH.fullmatch(digest)
                or not _disk_path(kind, path, data)
                or not isinstance(row[10], str) or not isinstance(locator, str)
                or (stamp is not None and not instants.canonical(stamp))
                or (kind == apfs.KIND and data.get("Ownership basis") != apfs.OWNER_BASIS)
                or not inode_owners.READERS[kind].owner_match(action, locator, data, "UID", uid)):
            stats["skipped_clocks"] += 1
            continue
        stats["checked_clocks"] += 1
        volume, inode, pos, generation = identity
        if volumes.setdefault(sid, volume) != volume:
            raise ValueError("Conflicting volume citations in one disk source. Check the original image.")
        key = sid, inode
        new = key not in inodes
        state = uid, pos, generation
        if inodes.setdefault(key, state) != state:
            raise ValueError("Conflicting stored UID or inode citations. Check the original image.")
        if len(inodes) > MAX_INODES:
            raise ValueError("Too many inodes for a disk UID inventory. Use the timeline.")
        # The account file commonly belongs to a different UID. Check it before filtering.
        if ("Directory status" not in data and path.startswith("/") and path.endswith(("/passwd", ".plist"))
                and (family := _account_file(path, data))):
            file_key = family, path, identity
            if file_key not in files:
                retained += len(path.encode())
            if files.setdefault(file_key, sid) != sid:
                files[file_key] = None
            if len(files) > MAX_FILES or retained > max_bytes:
                raise ValueError("Too many local account file citations. Use the timeline.")
        if selected is not None and uid != selected:
            continue
        key = sid, uid
        if key not in groups:
            stats["owner_groups"] += 1
            reserve(row)
            groups[key] = row, data, {"Distinct inodes": 0, "Inode clocks": 0}
        totals = groups[key][2]
        totals["Distinct inodes"] += int(new)
        totals["Inode clocks"] += 1
        stats["owner_inodes"] += int(new)

    for row, data in rows(unix_accounts.KINDS):
        _, kind, _, path, action, stamp, locator, _, _, _, source, digest, _, _ = row
        if (not data or not isinstance(source, str) or not unix_accounts.verified(kind, action, stamp, locator, path, data)
                or not isinstance(digest, str) or not _HASH.fullmatch(digest)):
            stats["unverified_listings"] += 1
            continue
        uid = data["UID"]
        if selected is not None and uid != selected:
            continue
        sid = files.get((kind, source, _identity(data)))
        if sid is None:
            stats["unverified_listings"] += 1
        elif (sid, uid) in groups:
            stats["account_rows"] += 1
            reserve(row)
            accounts[sid, uid].append((row, data))

    for key in sorted(groups):
        sid, uid = key
        row, data, totals = groups[key]
        listings = accounts[key]
        stats["without_listing"] += int(not listings)
        group = {"Disk source ID": str(sid), "Compared UID": str(uid)}
        summary = {**group, **totals, "Account listings": len(listings),
                   "Distinct listed names": len({r[3] for r, _ in listings}),
                   "Example action": row[4], "Example UTC": row[5] or "Undated"}
        yield row[:13], data, {"Stored owner UID": str(uid)}, summary
        for listing, details in listings:
            yield listing[:13], details, {"Listed account UID": details["Recorded UID"]}, group
