"""Compare saved input hashes and volume selections independently of timeline filters."""
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass
import csv
from hashlib import sha256
import io
from itertools import combinations
import json
from pathlib import Path
import re

from . import __version__, combined, disk_check, readers
from .manager import readonly

MAX_INPUTS = 1024
_MIN_VOLUME = {"NTFS": 512, "APFS": 4096, "ext4": 2048}
RAW = ("Raw", "VMDK (flat, inferred)")
ZIP = ("ZIP (raw)", "ZIP (flat VMDK, inferred)")
LIMITS = ("Saved metadata only. Each input occurrence counts. Disk hashes cover raw or flat images "
          "and extracted ZIP members. Selection compares ranges and identifiers only when disk hashes and sizes "
          "match. Volume numbers can change. A match cannot establish a common host or acquisition time. "
          "No files were rehashed and no records were removed.")


def _volume(image):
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


@dataclass(frozen=True)
class _SelectionKey:
    serial: str
    store: str | None = None
    size: int | None = None
    filetime: str | None = None


def _identifier(value, ntfs=False):
    pattern = r"[0-9a-f]{16}" if ntfs else r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    if not isinstance(value, str) or not re.fullmatch(pattern, value, re.I | re.ASCII):
        return None
    if set(value.lower().replace("-", "")) in ({"0"}, {"f"}):
        return None
    return value.lower()


def _selection_key(image, volume):
    """Private comparison data. Never put these values in a response or export."""
    if not volume:
        return None
    ntfs = volume["filesystem"] == "NTFS"
    serial = _identifier(image.get("serial"), ntfs)
    if not serial:
        return None
    if "shadow" not in image:
        return _SelectionKey(serial)
    shadow = image["shadow"]
    if not ntfs or not isinstance(shadow, dict):
        return None
    store = _identifier(shadow.get("id"))
    size, ticks = shadow.get("size"), shadow.get("filetime")
    if (not store or type(size) is not int or not 512 <= size <= image["size"]
            or not isinstance(ticks, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", ticks)):
        return None
    try:
        if readers.utc(int(ticks)) != shadow.get("created"):
            return None
    except OverflowError:
        return None
    return _SelectionKey(serial, store, size, ticks)


def _selection(disk, left, right, a, b):
    if disk != "Matched":
        return "Not compared", "Requires matching whole-disk hashes and sizes."
    if not left or not right:
        return "Unresolved", "Missing or invalid volume range."
    if left["offset"] != right["offset"] or left["volume_bytes"] != right["volume_bytes"]:
        return "Different ranges", "The start offset or byte count differs."
    fs = left["filesystem"]
    if fs != right["filesystem"]:
        return "Conflicting metadata", "Different filesystems recorded for one range."
    if not a or not b:
        return "Unresolved", "Missing or invalid volume identifier or shadow metadata."
    if fs == "APFS":
        if "apfs_slot" not in left or "apfs_slot" not in right:
            return "Unresolved", "Missing or invalid APFS slot."
        same_slot = left["apfs_slot"] == right["apfs_slot"]
        if same_slot != (a.serial == b.serial):
            return "Conflicting metadata", "APFS slot and UUID comparisons disagree."
        if not same_slot:
            return "Different APFS volumes", "Same container range, different slots and UUIDs."
        return "Same selection", "Container range, APFS slot and UUID match."
    if a.serial != b.serial:
        return "Conflicting metadata", "Different volume identifiers recorded for one range."
    if left["view"] != right["view"]:
        return "Different views", "Same NTFS range and serial, one shadow copy."
    if a.store and b.store:
        if a.store != b.store:
            return "Different shadow copies", "Same NTFS range and serial, different store IDs."
        if a != b:
            return "Conflicting metadata", "One shadow store ID has different sizes or creation times."
        return "Same selection", "NTFS range, serial, store ID, size and creation time match."
    return "Same selection", "Range and NTFS serial match." if fs == "NTFS" else "Range and ext4 UUID match."


def _inventory(db, letter):
    entry = dict(case=letter, inputs=[], disk=None, volume=None, format=None)
    try:
        image = disk_check.inventory(db)
        if image is None:
            return dict(entry, status="No disk inventory"), None
        if len(image["parts"]) > MAX_INPUTS:
            return dict(entry, status="More than 1,024 inputs"), None
        parts = [dict(input_number=i, **disk_check.saved_hash(p)) for i, p in enumerate(image["parts"], 1)]
    except ValueError:
        return dict(entry, status="Invalid disk inventory"), None
    fmt = image.get("format")
    entry.update(inputs=parts, volume=_volume(image), status="Physical inputs only",
                 format=fmt if fmt in (*RAW, *ZIP, "VMDK", "E01") else "Unknown")
    # Never manufacture an assembled-stream digest by combining segment digests.
    if fmt in RAW and len(parts) == 1 and "member" not in image:
        if type(image.get("disk_size")) is not int or str(image["disk_size"]) != parts[0]["bytes"]:
            return dict(entry, status="Invalid raw disk size"), None
        entry["disk"] = dict(basis="Physical input 1", bytes=parts[0]["bytes"], sha256=parts[0]["sha256"])
    elif fmt in ZIP:
        try:
            entry["disk"] = dict(basis="Extracted ZIP member", **disk_check.member_hash(image))
        except ValueError:
            return dict(entry, status="Invalid ZIP member metadata"), None
    if entry["disk"]:
        entry["status"] = "Disk hash available"
    return entry, _selection_key(image, entry["volume"]) if entry["disk"] else None


def _key(item):
    return item["sha256"], item["bytes"]


def _pair(a, b, keys):
    left, right = (list(map(_key, c["inputs"])) for c in (a, b))
    count = None
    physical = disk = "Unavailable"
    if left and right:
        sizes = {}
        for digest, size in left+right:
            if sizes.setdefault(digest, size) != size:
                physical = "Conflicting sizes for one hash"
                break
        else:
            count = sum((Counter(left) & Counter(right)).values())
            if left == right:
                physical = "All inputs match in order"
            elif count == len(left) == len(right):
                physical = "Same inputs in different order"
            else:
                physical = "Some inputs match" if count else "No shared inputs"
    if a["disk"] and b["disk"]:
        one, two = _key(a["disk"]), _key(b["disk"])
        disk = ("Matched" if one == two else
                "Conflicting sizes for one hash" if one[0] == two[0] else "Different")
    selection, basis = _selection(disk, a["volume"], b["volume"], keys[a["case"]], keys[b["case"]])
    return dict(left=a["case"], right=b["case"], physical=physical, shared_inputs=count, disk=disk,
                selection=selection, selection_basis=basis)


def compare(paths):
    if not 2 <= len(paths) <= combined.MAX_CASES:
        raise ValueError("Choose two to eight distinct cases.")
    paths = [Path(p).absolute() for p in paths]
    stamps = combined._stamps(paths)
    cases, keys = [], {}
    for i, path in enumerate(paths):
        with closing(readonly(path)) as db:
            if db.execute("SELECT 1 FROM info LIMIT 2").fetchall() != [(1,)]:
                raise ValueError("Invalid STRATA case information.")
            letter = chr(65+i)
            entry, key = _inventory(db, letter)
            keys[letter] = key
            cases.append(entry)
    if combined._stamps(paths) != stamps:
        raise ValueError("The cases changed. Compare the inputs again.")
    # Report peer cases, not a guessed segment-to-segment mapping when bytes repeat.
    groups = defaultdict(set)
    for entry in cases:
        for part in entry["inputs"]:
            groups[_key(part)].add(entry["case"])
    for entry in cases:
        for part in entry["inputs"]:
            part["peer_cases"] = sorted(groups[_key(part)] - {entry["case"]})
    pairs = [_pair(a, b, keys) for a, b in combinations(cases, 2)]
    fingerprint = sha256(json.dumps([stamps, cases, pairs], sort_keys=True).encode()).hexdigest()
    return dict(version=__version__, cases=cases, comparisons=pairs, limits=LIMITS, fingerprint=fingerprint)


def export(data, fmt):
    if fmt == "json":
        return json.dumps(data, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    # Flat rows keep every component independently citable without large list-valued cells.
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, ("row", "case", "format", "status", "filesystem", "volume", "offset",
                                "volume_bytes", "view", "input_number", "bytes", "sha256", "basis", "peer_cases",
                                "left", "right", "physical", "shared_inputs", "disk", "limits",
                                "selection", "selection_basis", "apfs_slot"))
    writer.writeheader()
    for pair in data["comparisons"]:
        writer.writerow(dict(row="Comparison", **pair, limits=data["limits"]))
    for entry in data["cases"]:
        letter = entry["case"]
        writer.writerow(dict(row="Case", case=letter, format=entry["format"], status=entry["status"],
                             **(entry["volume"] or {})))
        for part in entry["inputs"]:
            writer.writerow(dict(row="Physical input", case=letter, **part) |
                            {"peer_cases": ", ".join(part["peer_cases"])})
        if entry["disk"]:
            writer.writerow(dict(row="Disk", case=letter, **entry["disk"]))
    return out.getvalue().encode("utf-8-sig")
