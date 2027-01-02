"""Cite sibling Trash entries from one saved ext4 index without reading item data."""
from dataclasses import dataclass
import re
import stat

from . import ext4, inode_owners, jobs, linux_inodes, linux_trash, owner_inventory, review

CONTEXT = ("An ext4 lead pairs exact sibling names in one case. Modification fields cite directory "
           "entries, not deletion times. Missing links cannot establish absence.")


@dataclass(frozen=True)
class Entry:
    record: int
    locator: str
    identity: tuple
    parent: int
    offset: int
    size: int
    directory: bool

    @property
    def inode(self):
        return self.identity[1]


def _entry(row, sid, size):
    data = review.unique_metadata(row[7])
    if not data or "Path display" in data or row[2] != row[3].rsplit("/", 1)[-1]:
        return
    mode = inode_owners.inode_mode(data.get("Mode"))
    if mode is None or not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        return
    directory = stat.S_ISDIR(mode)
    if (not linux_inodes.disk_entry(row, data, directory=directory)
            or row[12] != f"ext4:{sid}:{data['Inode']}" or not data["Links"]
            or data["Inode byte offset"] + 128 + data.get("i_extra_isize", 0) > size):
        return
    return Entry(row[0], row[6], owner_inventory._identity(data), data["Parent inode"],
                 data["Directory entry offset"], data["Size"], directory)


def _paths(source):
    # The info filename is literal. Only the Path field uses URI escapes.
    root, _, name = source.rsplit("/", 2)
    name = name.removesuffix(".trashinfo")
    if (not source.isprintable() or len(source) > 4096 or name in (".", "..")
            or any(p in ("", ".", "..") or len(p.encode()) > 255 for p in source[1:].split("/"))):
        return
    return root, root+"/info", root+"/files", source, root+"/files/"+name


def _index(db, paths, sid, size, stopped):
    # One pass over modification citations. Fetch details only for wanted paths.
    entries = {}
    rows = db.execute("""SELECT id,path FROM events WHERE source_id=? AND action IN (?,?)""",
                      (sid, *linux_inodes.MODIFIED))
    for i, (rid, path) in enumerate(rows):
        if i % 512 == 0 and stopped():
            raise jobs.Cancelled
        if path not in paths:
            continue
        if path in entries or not 0 < rid < 2**53:
            entries[path] = None
            continue
        row = db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                             {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,e.entity
                             FROM events e JOIN sources s ON e.source_id=s.id WHERE e.id=?""",
                         (inode_owners.MAX_DETAILS, rid)).fetchone()
        entries[path] = _entry(row, sid, size)
    return entries


def _pair(details, paths, entries, identity, length, volume, digest):
    if any(not entries.get(p) for p in paths):
        if paths[-1] not in entries:
            details["Item review"] = "No indexed item"
        return
    root, info, files, metadata, item = group = [entries[p] for p in paths]
    if (metadata.identity != identity or metadata.size != length or metadata.directory
            or not (root.directory and info.directory and files.directory)
            or info.parent != root.inode or files.parent != root.inode or info.offset == files.offset
            or metadata.parent != info.inode or item.parent != files.inode
            or len({e.inode for e in group}) != len(group)
            or len({e.identity[2] for e in group}) != len(group)):
        return
    details.update({
        "Item review": "Directory lead" if item.directory else "File lead",
        "Item path": paths[-1], "Item inode": str(item.inode), "Item generation": str(item.identity[3]),
        "Item size (bytes)": str(item.size), "Item parent inode": str(files.inode),
        "Item entry offset": str(item.offset), "Info parent inode": str(info.inode),
        "Info entry offset": str(metadata.offset), "Trash directory inode": str(root.inode),
        "Info record": str(metadata.record), "Info modification locator": metadata.locator,
        "Item record": str(item.record), "Item modification locator": item.locator,
        "Volume source": volume, "Volume SHA-256": digest,
        "Pairing basis": "Exact info and files names under one indexed Trash directory in this case",
    })


def annotate(db, records, citations, stopped):
    wanted = {}
    for record in records:
        source = record["source"]
        details = record["details"]
        if not source.startswith("/"):
            details["Item review"] = "Folder metadata only"
            continue
        details["Item review"] = "Unverified entry"
        if paths := _paths(source):
            wanted[source] = paths
    if not wanted:
        return
    # Embedded info records have inode citations but no volume source ID.
    # Never choose between multiple indexes, even when UUIDs agree.
    volumes = db.execute("SELECT id,path,bytes,sha256 FROM sources WHERE kind=? LIMIT 2", (ext4.KIND,)).fetchall()
    if len(volumes) != 1:
        return
    sid, volume, size, digest = volumes[0]
    if (type(size) is not int or size <= 0 or not isinstance(volume, str) or len(volume) > 80
            or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)):
        return
    sources = {}
    for number, path, length in db.execute("""SELECT s.id,s.path,s.bytes FROM sources s
                                             JOIN events e ON e.source_id=s.id WHERE s.kind=?""",
                                          (linux_trash.KIND,)):
        if path in wanted:
            sources[path] = None if path in sources else (f"artifact:{number}:0", length)
    entries = _index(db, {p for group in wanted.values() for p in group}, sid, size, stopped)
    for record in records:
        source = record["source"]
        if not sources.get(source):
            continue
        expected, length = sources[source]
        entity, identity = citations[record["id"]]
        if (entity == expected and identity and identity[0][0] == ext4.KIND
                and type(length) is int and 0 < length <= linux_trash.LIMIT):
            _pair(record["details"], wanted[source], entries, identity, length, volume, digest)
