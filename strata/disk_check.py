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
_MIN_VOLUME = {"NTFS": 512, "APFS": 4096, "ext4": 2048}
RAW = ("Raw", "VMDK (flat, inferred)")
ZIP = ("ZIP (raw)", "ZIP (flat VMDK, inferred)")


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
    if (len(image["parts"]) != 1 or image.get("format") not in ZIP
            or not isinstance(item, dict) or type(image.get("disk_size")) is not int
            or item.get("bytes") != image["disk_size"]):
        raise ValueError("This case has no verifiable extracted ZIP member.")
    return saved_hash(item)


def volume_details(image):
    number, offset, size, total = (image.get(k) for k in ("volume", "offset", "size", "disk_size"))
    if (any(type(n) is not int or not 0 <= n < 2**64 for n in (number, offset, size, total))
            or not number or not size or offset+size > total):
        return None
    fs = image.get("filesystem", "NTFS")
    if not isinstance(fs, str) or fs not in _MIN_VOLUME or size < _MIN_VOLUME[fs]:
        return None
    volume = dict(filesystem=fs, volume=str(number), offset=str(offset), volume_bytes=str(size),
                  view="Shadow copy" if "shadow" in image else "Imported volume")
    scheme = image.get("scheme")
    if fs == "APFS" and isinstance(scheme, str):
        # Only expose the slot, never arbitrary scheme text from a saved case.
        match = re.fullmatch(r"(?:Standalone|GPT|MBR|APM|BSD) [1-9][0-9]{0,9} · APFS slot (0|[1-9][0-9]?)", scheme)
        if match:
            volume["apfs_slot"] = match[1]
    return volume


def range_hash(image):
    """Validate the redundant span against the import, returning only exact public fields."""
    error = "No valid saved hash for the selected disk range."
    if not image:
        raise ValueError(error)
    volume = volume_details(image)
    item, fmt = image.get("range_hash"), image.get("format")
    if (not volume or not isinstance(item, dict) or item.get("scope") != "Base disk range"
            or type(item.get("offset")) is not int or item["offset"] != image["offset"]
            or item.get("bytes") != image["size"] or fmt not in (*RAW, *ZIP, "E01", "VMDK")
            or "shadow" in image and volume["filesystem"] != "NTFS"):
        raise ValueError(error)
    digest = saved_hash(item)
    disk = None
    if fmt in RAW:
        if len(image["parts"]) != 1 or "member" in image:
            raise ValueError(error)
        disk = saved_hash(image["parts"][0])
    elif fmt in ZIP:
        disk = member_hash(image)
    if disk and (disk["bytes"] != str(image["disk_size"]) or
                 (image["size"] == image["disk_size"] and disk != digest)):
        raise ValueError(error)
    basis = {"NTFS": "Base NTFS range before shadow replay", "APFS": "Shared APFS container",
             "ext4": "Base ext4 range"}[volume["filesystem"]]
    return dict(offset=volume["offset"], basis=basis, **digest)


def _target(db, part):
    """Numbers follow import order. Never construct a path from saved names."""
    if part not in ("member", "range") and (type(part) is not int or part < 1):
        raise ValueError("Choose a physical input number starting at 1, the extracted ZIP member or the selected range.")
    image = inventory(db)
    if not image:
        raise ValueError("The case has no disk input inventory.")
    parts = image["parts"]
    if part == "range":
        item = range_hash(image)
        return dict(scope="Selected disk range", input_number=None, physical_inputs=len(parts),
                    offset=item["offset"], basis=item["basis"],
                    expected_bytes=item["bytes"], expected_sha256=item["sha256"])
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
                limits=("Raw range only. A match cannot identify a host, APFS volume or shadow copy."
                        if part == "range" else
                        "One input checked against the case. Other inputs and acquisition integrity are unverified."))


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
