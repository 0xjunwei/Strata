"""Search stored owner and group fields without resolving accounts or attributing actions."""
import re

from . import apfs, ext4, review

READERS = {apfs.KIND: apfs, ext4.KIND: ext4}
MODES = {"ext4-owner": (ext4.KIND,), "apfs-owner": (apfs.KIND,), "inode-owner": tuple(READERS)}
LIMITS = ("Stored IDs describe allocated inodes. They cannot identify an actor. Hard links and multiple clocks repeat IDs. "
          "Verify the host and namespace. Older cases may lack ownership data.")
APFS_LIMIT = " An APFS hash covers the shared container. Check the volume UUID and checkpoint."
MAX_DETAILS = 256 * 1024
DETAILS_SQL = """CASE WHEN typeof(e.details)='text' AND length(CAST(e.details AS BLOB))<=?
                 THEN CAST(e.details AS BLOB) END"""


def inode_mode(value):
    """Bound saved APFS and ext4 modes to their 16-bit field before host stat calls."""
    if isinstance(value, str) and re.fullmatch("0o1?[0-7]{5}", value):
        return int(value, 8)


def owner_query(value):
    m = re.fullmatch(r"(UID|GID) +([0-9]{1,10})", value, re.ASCII | re.I) if isinstance(value, str) else None
    if not m or int(m[2]) >= 0xffffffff:
        raise ValueError("Enter UID or GID followed by a decimal ID from 0 to 4294967294.")
    return m[1].upper(), int(m[2])


def owner_metadata(raw):
    if isinstance(raw, bytes):
        try:
            return review.unique_metadata(raw.decode("utf-8"))
        except UnicodeDecodeError:
            pass
    return None


def matches_raw(kind, action, locator, raw, role, number):
    reader = READERS.get(kind)
    return bool(reader and reader.owner_match(action, locator, owner_metadata(raw), role, number))


def filter_rows(db, args, clauses, params, conditions):
    if "inode_owner" in args and "ext4_owner" in args:
        raise ValueError("Choose one ownership filter.")
    key = "inode_owner" if "inode_owner" in args else "ext4_owner"
    role, number = owner_query(args[key])
    kinds = MODES["inode-owner" if key == "inode_owner" else "ext4-owner"]
    db.create_function("inode_owner_match", 6, matches_raw, deterministic=True)
    clauses.append("s.kind IN (" + ",".join("?" for _ in kinds) + ")")
    clauses.append(f"inode_owner_match(s.kind,e.action,e.locator,{DETAILS_SQL},?,?)")
    params.extend((*kinds, MAX_DETAILS, role, number))
    conditions[key] = f"{role} {number}"


def rows(db, mode):
    kinds = MODES[mode]
    marks = ",".join("?" for _ in kinds)
    return db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                          {DETAILS_SQL},NULL,NULL,s.path,s.sha256,e.entity
                          FROM sources s CROSS JOIN events e ON e.source_id=s.id
                          WHERE s.kind IN ({marks}) ORDER BY s.id,e.id""", (MAX_DETAILS, *kinds))
