"""Explicit local comparison of a saved segment map with a selected memory capture."""
from contextlib import closing
import csv
from datetime import datetime, timezone
from hashlib import sha256
from io import StringIO
import json
import os
import sys
from pathlib import Path

from . import __version__, case, jobs, memory_layout
from .manager import readonly

CHUNK = 1 << 20


def _capture_path(value):
    # Reject network and device path syntax before querying the filesystem.
    if not isinstance(value, (str, Path)):
        raise ValueError("Select a local memory capture.")
    raw = str(value)
    if (not raw.strip() or "\0" in raw or raw.replace("\\", "/").startswith("//")
            or "://" in raw):
        raise ValueError("Select a local memory capture.")
    path = Path(raw)
    if os.name == "nt" and (path.drive and not path.is_absolute() or any(
            ":" in p or p.split(".")[0].upper() in ("CON", "AUX", "NUL", "PRN")
            for p in path.parts if p != path.anchor)):
        raise ValueError("Select a regular local file.")
    path = path.absolute()
    for parent in reversed(path.parents):
        if case._link(parent):
            # macOS uses these system aliases for local temporary folders.
            if (sys.platform == "darwin" and str(parent) in ("/var", "/tmp")
                    and os.readlink(parent) in ("private/"+parent.name, "/private/"+parent.name)):
                continue
            raise ValueError("Select a local capture outside linked directories.")
    return path


def _same_map(data, fresh):
    """Compare the indexed fields. A newer decoder may also expose previously unrecorded fields."""
    if fresh is None or len(fresh.ranges) != data["total"]:
        return False
    saved = data["coverage"]
    if any(saved[k] != value for k, value in fresh.summary().items() if k in saved):
        return False
    for old, region in zip(data["segments"], fresh.ranges, strict=True):
        row = region.row()
        if any(k not in row or row[k] != v for k, v in old.items()):
            return False
    return True


def _compare(data, value, progress, check):
    check()
    path = _capture_path(value)
    stat = path.lstat()
    if not case._regular(stat) or case._link(path):
        raise ValueError("Select a regular local capture file.")
    size = int(data["file_size"])
    if stat.st_size != size:
        return "Size differs", "Not checked", "Not checked"
    with case._verified_memory(path, case._memory_stamp(stat)) as stream:
        progress(1, "Hashing capture", 0)
        digest = sha256()
        done = last = 0
        while done < size:
            check()
            block = stream.read(min(CHUNK, size - done))
            if not block:
                raise ValueError("Short read.")
            digest.update(block)
            done += len(block)
            percent = 100 * done // size
            if percent != last:
                progress(1, "Hashing capture", percent)
                last = percent
        check()
        if stream.read(1):
            raise ValueError("Capture grew during verification.")
        if digest.hexdigest() != data["sha256"].lower():
            return "SHA-256 differs", "Different", "Not checked"
        progress(1, "Comparing segment headers", 100)
        # Reuse the same checked handle. Never extract strings or run external plugins.
        try:
            fresh = memory_layout.inspect(stream, check)
        except ValueError:
            return "Layout unreadable", "Matched", "Unreadable"
        if not _same_map(data, fresh):
            return "Map differs", "Matched", "Different"
        return "Matched", "Matched", "Matched"


def verify(path, capture, *, progress=lambda *args: None, stopped=lambda: False):
    """Neither a path from the case nor a path from the analyst belongs in the result."""
    def check():
        if stopped():
            raise jobs.Cancelled

    check()
    path = Path(path).absolute()
    try:
        before = jobs.identity(path)
        with closing(readonly(path)) as db:
            data = memory_layout.page(db, limit=memory_layout.LIMIT)
    except OSError:
        raise ValueError("Could not open the saved case.") from None
    try:
        result, hashed, decoded = _compare(data, capture, progress, check)
    except (ValueError, OSError, RuntimeError):
        raise ValueError("Cannot verify this file. Choose an unchanged local capture without links.") from None
    check()
    try:
        if jobs.identity(path) != before:
            raise ValueError("The case changed during verification. Reopen it and try again.")
    except OSError:
        raise ValueError("The case became unavailable during verification.") from None
    coverage = data["coverage"]
    return dict(version=__version__, checked_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                result=result, capture_sha256_check=hashed, segment_check=decoded,
                case_sha256=data["sha256"], case_bytes=data["file_size"], layout=coverage["Layout"],
                segments=data["total"], map_check=coverage["Map check"], map_sha256=coverage.get("Map SHA-256"))


def export(result, fmt):
    if fmt == "json":
        return json.dumps(result, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    out = StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(result)
    writer.writerow(result.values())
    return out.getvalue().encode("utf-8-sig")
