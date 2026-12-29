"""Recheck a single explicitly selected file against a saved disk import hash."""
from contextlib import closing
import csv
from datetime import datetime, timezone
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import re
import sqlite3
import sys

from . import __version__, case, jobs, review
from .manager import readonly

CHUNK = 1 << 20
MAX_MANIFEST = 4 << 20


def inventory(db):
    """Read at most one bounded case inventory. Never resolve its stored paths."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='provenance'").fetchone():
        return None
    rows = db.execute("""SELECT CASE WHEN typeof(image)='text' AND length(CAST(image AS BLOB))<=?
                         THEN image END FROM provenance LIMIT 2""", (MAX_MANIFEST,)).fetchall()
    if not rows:
        return None
    image = review.unique_metadata(rows[0][0]) if len(rows) == 1 else None
    parts = image.get("parts") if image else None
    if not isinstance(parts, list) or not parts:
        raise ValueError("The case has no unambiguous disk input inventory.")
    return image


def saved_hash(item):
    if (not isinstance(item, dict) or type(item.get("bytes")) is not int or not 0 < item["bytes"] < 2**63
            or not isinstance(item.get("sha256"), str) or not re.fullmatch("[a-fA-F0-9]{64}", item["sha256"])):
        raise ValueError("This input lacks a valid saved byte count or SHA-256.")
    return {"bytes": str(item["bytes"]), "sha256": item["sha256"].lower()}


def member_hash(image):
    item = image.get("member")
    if (len(image["parts"]) != 1 or image.get("format") not in ("ZIP (raw)", "ZIP (flat VMDK, inferred)")
            or not isinstance(item, dict) or type(image.get("disk_size")) is not int
            or item.get("bytes") != image["disk_size"]):
        raise ValueError("This case has no verifiable extracted ZIP member.")
    return saved_hash(item)


def _target(db, part):
    """Numbers follow import order. Never construct a path from saved names."""
    if part != "member" and (type(part) is not int or part < 1):
        raise ValueError("Choose a physical input number starting at 1 or the extracted ZIP member.")
    image = inventory(db)
    if not image:
        raise ValueError("The case has no disk input inventory.")
    parts = image["parts"]
    if part == "member":
        item = member_hash(image)
    elif part > len(parts):
        raise ValueError("The selected input number is outside the case inventory.")
    else:
        item = saved_hash(parts[part-1])
    return dict(scope="Extracted ZIP member" if part == "member" else "Physical input",
                input_number=None if part == "member" else part, physical_inputs=len(parts),
                expected_bytes=item["bytes"], expected_sha256=item["sha256"])


def _local(value):
    """Reject network syntax, special files and links before hashing."""
    if not isinstance(value, (str, Path)):
        raise ValueError
    raw = str(value)
    if (not raw.strip() or "\0" in raw or raw.replace("\\", "/").startswith("//")
            or "://" in raw or ".." in Path(raw).parts):
        raise ValueError
    path = Path(raw)
    if os.name == "nt" and (path.drive and not path.is_absolute() or any(
            ":" in p or p.endswith((" ", ".")) or re.fullmatch(
                r"con|aux|prn|nul|conin\$|conout\$|(?:lpt|com)[0-9¹²³]", p.split(".")[0].strip(), re.I)
            for p in path.parts if p != path.anchor)):
        raise ValueError
    path = path.absolute()
    for parent in reversed(path.parents):
        if case._link(parent):
            if (sys.platform == "darwin" and str(parent) in ("/tmp", "/var")
                    and os.readlink(parent) in ("private/"+parent.name, "/private/"+parent.name)):
                continue
            raise ValueError
    return path


def _compare(value, target, progress, check):
    path = _local(value)
    stat = path.lstat()
    if not case._regular(stat) or case._link(path):
        raise ValueError
    size = stat.st_size
    # Use the same handle and path identity checks as CSV imports on all three systems.
    with case._verified_memory(path, case._memory_stamp(stat)) as source:
        if size != int(target["expected_bytes"]):
            return "Size differs", str(size), None
        progress(1, "Hashing selected input", 0)
        done = percent = 0
        digest = sha256()
        while done < size:
            check()
            block = source.read(min(CHUNK, size-done))
            if not block:
                raise ValueError
            digest.update(block)
            done += len(block)
            if done * 100 // size > percent:
                percent = done * 100 // size
                progress(1, "Hashing selected input", percent)
        check()
        if source.read(1):
            raise ValueError
    actual = digest.hexdigest()
    return ("Matched" if actual == target["expected_sha256"] else "SHA-256 differs"), str(size), actual


def verify(path, selected, part, expected=None, *, progress=lambda *args: None, stopped=lambda: False):
    def check():
        if stopped():
            raise jobs.Cancelled

    check()
    path = Path(path).absolute()
    try:
        before = jobs.identity(path)
        with closing(readonly(path)) as db:
            target = _target(db, part)
    except (sqlite3.Error, OSError):
        raise ValueError("Cannot read a saved disk inventory from this case.") from None
    if expected is not None and expected != target["expected_sha256"]:
        raise ValueError("The displayed SHA-256 differs from the case. Reopen the case.")
    check()
    try:
        result, size, digest = _compare(selected, target, progress, check)
    except (OSError, ValueError, RuntimeError):
        raise ValueError("Cannot check this input. Choose an unchanged regular local file outside linked folders.") from None
    check()
    try:
        if jobs.identity(path) != before:
            raise ValueError("The case changed during the check. Reopen it and try again.")
    except OSError:
        raise ValueError("The case became unavailable during the check.") from None
    return dict(version=__version__, checked_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                **target, observed_bytes=size, observed_sha256=digest, result=result,
                limits="One input checked against the case. Other inputs and acquisition integrity are unverified.")


def export(data, fmt):
    if fmt == "json":
        return json.dumps(data, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    out = StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(data)
    writer.writerow(data.values())
    return out.getvalue().encode("utf-8-sig")
