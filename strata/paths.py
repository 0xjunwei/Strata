"""Reconstruct volume-relative paths from one MFT and one change journal.

A journal record supplies its own name and immediate parent. Directory names
are evidence about that directory reference (segment *and* sequence) only.
Walk backwards in USN order, never in timestamp order. Do not use these strings
as paths on the examiner's machine.
"""
from __future__ import annotations

import json
import re
from contextlib import closing
from dataclasses import dataclass

CREATE, DELETE, OLD, NEW, DIRECTORY = 0x100, 0x200, 0x1000, 0x2000, 0x10
REFERENCE = re.compile(r"(0|[1-9][0-9]{0,14}):([1-9][0-9]{0,4})")
ROOT = "5:"


def _valid(ref):
    m = REFERENCE.fullmatch(ref) if isinstance(ref, str) else None
    return bool(m and int(m[1]) < 1 << 48 and int(m[2]) < 1 << 16)


def _name_ok(name):
    return name and name not in (".", "..") and not any(x in name for x in ("\\", "/", "\0"))


def _number(value):
    try:
        return int(value, 0) if isinstance(value, str) else int(value)
    except (ValueError, TypeError, OverflowError):
        return 0


@dataclass(frozen=True, slots=True)
class Directory:
    name: str
    parent: str
    usn: int | None = None


def _mft(db):
    """Seed only unambiguous allocated folders. Never revive a freed parent by slot."""
    entries = {}
    for entity, name, data in db.execute("""
        SELECT e.entity, e.name, e.details FROM events e JOIN sources s ON e.source_id=s.id
        WHERE s.kind='MFT' AND json_extract(e.details,'$.Directory')=1
    """):
        meta = json.loads(data)
        ref = entity.removeprefix("ntfs:")
        if not meta["In use"] or not _valid(ref):
            continue
        node = Directory(name, meta["Parent reference"])
        if ref in entries and entries[ref] != node:
            entries[ref] = "Multiple MFT directory names"
        else:
            entries[ref] = node
    return entries


def _resolve(tree, roots, cache, ref, name, parent, *, journal=False, gap=False, free=False):
    """A broken chain keeps only the supported suffix, never a guessed drive letter."""
    if not _valid(ref):
        return None, "unresolved", "Invalid or unsupported file reference."
    if ref.startswith(ROOT) and name == "." and ref == parent:
        return "\\", "reconstructed" if journal else "snapshot", "NTFS root directory."
    if not _name_ok(name):
        return None, "unresolved", "Invalid NTFS name component."

    # Siblings commonly share a long parent chain. Cache only complete chains
    # between directory observations. Never shortcut cycle checks for directories.
    if not free and ref not in tree and parent in cache:
        prefix, status, note = cache[parent]
        return prefix + name, status, note
    immediate_parent = parent
    parts = [name]
    seen = {ref}
    evidence = []
    mft = False
    while True:
        if not _valid(parent):
            issue = "Invalid parent reference"
            break
        if parent in seen or len(seen) >= 256:
            issue = "Cycle or excessive directory depth"
            break
        if parent.startswith(ROOT):
            if roots and roots != {parent}:
                issue = "Root sequence mismatch"
                break
            prefix = "\\" + "".join(part + "\\" for part in reversed(parts[1:]))
            if free:
                return prefix + name, "partial", "Free MFT record. Parent names reflect the acquired snapshot only."
            if not journal or (mft and not evidence):
                status, note = "snapshot", "Parent chain from the MFT snapshot. Earlier names may differ."
            elif evidence:
                info = "Directory evidence from " + ", ".join(evidence)
                if mft:
                    info += " and the MFT snapshot"
                status, note = "reconstructed", info + "."
            else:
                status, note = "reconstructed", "The parent recorded by the journal is the NTFS root."
            if len(cache) >= 4096:
                cache.clear()
            cache[immediate_parent] = prefix, status, note
            return prefix + name, status, note

        node = tree.get(parent)
        if not isinstance(node, Directory):
            issue = node or ("Parent unknown across a journal gap" if gap else "Missing or mismatched directory")
            break
        if not _name_ok(node.name):
            issue = "Invalid directory name"
            break
        if node.usn is not None:
            evidence.append(f"{parent} at USN {node.usn}")
        else:
            mft = True
        parts.append(node.name)
        seen.add(parent)
        parent = node.parent

    note = f"{issue} ({parent})."
    if len(parts) == 1:
        return None, "unresolved", note
    return "…\\" + "\\".join(reversed(parts)), "partial", note


def _snapshot(db, tree, roots):
    cache = {}
    for eid, entity, name, data in db.execute("""
        SELECT e.id, e.entity, e.name, e.details FROM events e JOIN sources s ON e.source_id=s.id
        WHERE s.kind='MFT'
    """):
        meta = json.loads(data)
        yield (eid, *_resolve(tree, roots, cache, entity.removeprefix("ntfs:"), name,
                             meta["Parent reference"], free=not meta["In use"]))


def _continuous(previous, number, length):
    if previous is None:
        return True
    start, size = previous
    if number <= start:
        return False
    if not size:  # Older cases lack record length. Never infer it from a filename.
        return number - start <= 4096
    end = start + size
    if end == number:
        return True
    # An aligned page can end in padding when the next record would not fit.
    return number % 4096 == 0 and 0 < number - end < length


def _journal(db):
    """Numerically sort compact keys on disk instead of buffering events in Python."""
    db.execute("""CREATE TEMP TABLE path_order(
        usn INTEGER, event_id INTEGER, PRIMARY KEY(usn, event_id)) WITHOUT ROWID""")
    db.execute("""
        INSERT INTO path_order
        SELECT COALESCE(json_extract(e.details, '$.USN'),
                    CASE WHEN e.locator GLOB 'USN [0-9]*' THEN CAST(substr(e.locator,5) AS INTEGER) ELSE -1 END),
               e.id
        FROM events e JOIN sources s ON s.id=e.source_id WHERE s.kind='USN Journal'
    """)
    duplicates = {n for (n,) in db.execute(
        "SELECT usn FROM path_order GROUP BY usn HAVING count(*) > 1")}
    # Keep only the newest directory observation for each contiguous interval.
    # This also supports journals where the MFT is missing or a slot was reused.
    seeds = {}
    previous = None
    observations = {}
    for number, eid, entity, name, data in db.execute("""
        SELECT o.usn, o.event_id, e.entity, e.name, e.details FROM path_order o
        CROSS JOIN events e ON e.id=o.event_id ORDER BY o.usn, o.event_id
    """):
        meta = json.loads(data)
        length = _number(meta.get("Record length"))
        if previous and (not _continuous(previous, number, length)
                         or number in duplicates or previous[0] in duplicates):
            seeds[eid] = observations
            observations = {}
        previous = number, length
        if entity.startswith("usn3:"):
            # Never project v2 parent names through an opaque directory change.
            if observations:
                seeds[eid] = observations
                observations = {}
            continue
        if number in duplicates or number < 0:
            continue
        if _number(meta.get("Attributes")) & DIRECTORY:
            ref = entity.removeprefix("ntfs:")
            mask = _number(meta["Reason mask"])
            if mask & DELETE:
                observations[ref] = "Directory already deleted"
            elif mask & OLD and not mask & NEW:
                observations[ref] = "Missing new directory name"
            else:
                observations[ref] = Directory(name, meta["Parent reference"], number)
    return observations, seeds, duplicates


def _rewind(db, tree, roots):
    latest, seeds, duplicates = _journal(db)
    # An acquired directory and the last retained journal record can disagree.
    # The recorded directory name is a better anchor for the journal interval.
    tree.update(latest)
    del latest
    cache = {}
    gap = False
    for number, eid, entity, name, data in db.execute("""
        SELECT o.usn, o.event_id, e.entity, e.name, e.details FROM path_order o
        CROSS JOIN events e ON e.id=o.event_id ORDER BY o.usn DESC, o.event_id DESC
    """):
        ref = entity.removeprefix("ntfs:")
        meta = json.loads(data)
        parent = meta.get("Parent reference")
        if entity.startswith("usn3:"):
            yield eid, None, "unresolved", "USN v3 records opaque IDs. Only the recorded name is available."
            cache.clear()
            tree = {}
            gap = True
        elif number in duplicates:
            yield eid, None, "unresolved", "Duplicate USN. Journal order is ambiguous."
        elif number < 0:
            yield eid, None, "unresolved", "Missing or invalid journal sequence number."
        else:
            yield eid, *_resolve(tree, roots, cache, ref, name, parent, journal=True, gap=gap)
            if _number(meta["Attributes"]) & DIRECTORY:
                cache.clear()
                mask = _number(meta["Reason mask"])
                if mask & NEW:
                    # Do not project the new name through an unpaired rename.
                    tree[ref] = "Old directory name unknown at rename boundary"
                elif mask & CREATE:
                    tree[ref] = "Directory creation boundary"
                else:
                    # An OLD_NAME or DELETE observation restores the pre-change
                    # directory. Other observations record the name at this USN.
                    tree[ref] = Directory(name, parent, number)
        if eid in seeds:
            cache.clear()
            tree = seeds.pop(eid)
            gap = True
    db.execute("DROP TABLE path_order")


def build_paths(db, *, report=None):
    """Build one path result for each MFT and USN record in the current transaction."""
    db.execute("""CREATE TABLE IF NOT EXISTS historical(
        event_id INTEGER PRIMARY KEY, path TEXT, status TEXT, explanation TEXT)""")
    db.execute("DELETE FROM historical")
    tree = _mft(db)
    roots = {ref for ref in tree if ref.startswith(ROOT)}
    insert = "INSERT INTO historical VALUES (?,?,?,?)"

    def records():
        count = 0
        # A cancellation traceback can retain a suspended generator and its
        # SELECT statement. Release both before removing the staging database.
        for read in (_snapshot, _rewind):
            with closing(read(db, tree, roots)) as batch:
                for row in batch:
                    count += 1
                    if report is not None and count % 256 == 0:
                        report(count)
                    yield row

    with closing(records()) as stream, closing(db.cursor()) as writer:
        writer.executemany(insert, stream)
