"""Hash selected allocated NTFS files by record reference, never by host path."""
import hashlib
import json
import os
from contextlib import closing

from .paths import _valid

MAX_FILE = 64 * 1024**2
MAX_TOTAL = 2 * 1024**3
MAX_FILES = 10_000
EXTENSIONS = {"exe", "dll", "sys", "msi", "ps1", "vbs", "bat", "cmd", "zip", "7z"}
ROOTS = {"users", "tools", "shares", "programdata"}


def _selected(path, name):
    if not path or not path.startswith("\\") or any(c in path for c in ("/", ":", "\0")):
        return False
    parts = path[1:].split("\\")
    if len(parts) < 2 or parts[-1] != name or any(p in ("", ".", "..") for p in parts):
        return False
    root = parts[0].casefold()
    folder = root in ROOTS or (root == "windows" and len(parts) > 2 and parts[1].casefold() == "temp")
    return folder and name.rpartition(".")[2].casefold() in EXTENSIONS and "." in name


def _record(fs, entity):
    ref = entity.removeprefix("ntfs:")
    if ref == entity or not _valid(ref):
        return None, "Invalid file reference"
    segment, sequence = map(int, ref.split(":"))
    record = fs.mft.get(segment)
    if record.segment != segment or record.header.SequenceNumber != sequence:
        return None, "Stale file reference"
    if not (record.header.Flags & 1) or record.is_dir():
        return None, "Not an allocated file"
    if record.is_reparse_point():
        return None, "Reparse point"
    info = record.attributes.STANDARD_INFORMATION
    if not info:
        return None, "Missing standard information"
    flags = info[0].file_attributes
    if flags & (0x10 | 0x400 | 0x1000 | 0x4000):
        return None, "Directory, reparse, offline or encrypted file"
    if any(a.header.flags & 0x4000 for a in record.attributes.DATA if not a.header.name):
        return None, "Encrypted data stream"
    return record, None


def _digest(record, size, progress):
    digest = hashlib.sha256()
    with closing(record.open()) as stream:
        if stream.seek(0, os.SEEK_END) != size:
            raise ValueError("Unexpected stream size")
        stream.seek(0)
        remaining = size
        while remaining:
            progress.check()
            block = stream.read(min(1024**2, remaining))
            if not block or len(block) > remaining:
                raise ValueError("Incomplete unnamed data stream")
            digest.update(block)
            remaining -= len(block)
    return digest.hexdigest()


def collect(db, fs, progress):
    """Annotate only exact MFT snapshot rows after path reconstruction.

    Only the logical unnamed data stream is read. Reserve the declared size
    before any read, so a failed attempt cannot bypass the I/O budget.
    """
    progress("Hashing selected NTFS files")
    counts = {"hashed": 0, "skipped": 0, "errors": 0, "bytes": 0}
    reserved = 0
    attempted = 0
    hashes = {}
    rows = db.execute("""
        SELECT e.id, e.entity, e.name, e.details, h.path
        FROM events e JOIN historical h ON h.event_id=e.id JOIN sources s ON s.id=e.source_id
        WHERE s.kind='MFT' AND e.action='File record snapshot' AND h.status='snapshot'
          AND (substr(e.folded, -4, 1)='.' OR substr(e.folded, -3)='.7z')
        ORDER BY e.id
    """)
    for event_id, entity, name, raw, path in rows:
        progress.check()
        if not _selected(path, name):
            continue
        meta = json.loads(raw)
        for key in ("File SHA-256", "File hash reason", "File size"):
            meta.pop(key, None)
        status, reason = "Skipped", None
        try:
            if not meta.get("In use") or meta.get("Directory"):
                reason = "Not an allocated file"
            elif entity in hashes:
                meta["File size"], meta["File SHA-256"] = hashes[entity]
                status = "Hashed"
            elif attempted >= MAX_FILES:
                reason = "Case file count limit"
            elif reserved >= MAX_TOTAL:
                reason = "Case byte limit"
            else:
                record, reason = _record(fs, entity)
                if record is not None:
                    size = record.size()
                    if size < 0:
                        raise ValueError("Invalid stream size")
                    meta["File size"] = size
                    if size > MAX_FILE:
                        reason = "File exceeds 64 MiB"
                    elif reserved + size > MAX_TOTAL:
                        reason = "Case byte limit"
                    else:
                        attempted += 1
                        reserved += size
                        progress(f"Hashing selected NTFS files · {attempted:,}", force=False)
                        digest = _digest(record, size, progress)
                        hashes[entity] = size, digest
                        meta["File SHA-256"] = digest
                        counts["bytes"] += size
                        status = "Hashed"
        except Exception as exc:
            progress.check()  # Never hide an import cancellation.
            status, reason = "Error", f"Could not validate or read unnamed data ({type(exc).__name__})"
        meta["File hash status"] = status
        if reason:
            meta["File hash reason"] = reason
        counts[{"Skipped": "skipped", "Hashed": "hashed", "Error": "errors"}[status]] += 1
        db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(meta), event_id))
    return counts
