"""Compare only saved disk hashes and sizes, separately from filtered artifact observations."""
from collections import Counter, defaultdict
from contextlib import closing
import csv
from hashlib import sha256
import io
from itertools import combinations
import json
from pathlib import Path

from . import __version__, combined, disk_check
from .manager import readonly

MAX_INPUTS = 1024
RAW = ("Raw", "VMDK (flat, inferred)")
ZIP = ("ZIP (raw)", "ZIP (flat VMDK, inferred)")
LIMITS = ("Saved hashes and byte counts only. Physical inputs count repeated components once per occurrence. "
          "A disk hash covers a raw input, inferred flat image or uncompressed ZIP member. "
          "Matching bytes cannot establish a common host, acquisition, selected volume or point in time. "
          "No files were rehashed and no records were removed.")


def _volume(image):
    number, offset, size, total = (image.get(k) for k in ("volume", "offset", "size", "disk_size"))
    if (any(type(n) is not int or not 0 <= n < 2**64 for n in (number, offset, size, total))
            or not number or not size or offset+size > total):
        return None
    fs = image.get("filesystem", "NTFS")
    if fs not in ("NTFS", "APFS", "ext4"):
        return None
    return dict(filesystem=fs, volume=str(number), offset=str(offset), volume_bytes=str(size),
                view="Shadow copy" if "shadow" in image else "Imported volume")


def _inventory(db, letter):
    entry = dict(case=letter, inputs=[], disk=None, volume=None, format=None)
    try:
        image = disk_check.inventory(db)
        if image is None:
            return dict(entry, status="No disk inventory")
        if len(image["parts"]) > MAX_INPUTS:
            return dict(entry, status="More than 1,024 inputs")
        parts = [dict(input_number=i, **disk_check.saved_hash(p)) for i, p in enumerate(image["parts"], 1)]
    except ValueError:
        return dict(entry, status="Invalid disk inventory")
    fmt = image.get("format")
    entry.update(inputs=parts, volume=_volume(image), status="Physical inputs only",
                 format=fmt if fmt in (*RAW, *ZIP, "VMDK", "E01") else "Unknown")
    # Never manufacture an assembled-stream digest by combining segment digests.
    if fmt in RAW and len(parts) == 1 and "member" not in image:
        if type(image.get("disk_size")) is not int or str(image["disk_size"]) != parts[0]["bytes"]:
            return dict(entry, status="Invalid raw disk size")
        entry["disk"] = dict(basis="Physical input 1", bytes=parts[0]["bytes"], sha256=parts[0]["sha256"])
    elif fmt in ZIP:
        try:
            entry["disk"] = dict(basis="Extracted ZIP member", **disk_check.member_hash(image))
        except ValueError:
            return dict(entry, status="Invalid ZIP member metadata")
    if entry["disk"]:
        entry["status"] = "Disk hash available"
    return entry


def _key(item):
    return item["sha256"], item["bytes"]


def _pair(a, b):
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
    return dict(left=a["case"], right=b["case"], physical=physical, shared_inputs=count, disk=disk)


def compare(paths):
    if not 2 <= len(paths) <= combined.MAX_CASES:
        raise ValueError("Choose two to eight distinct cases.")
    paths = [Path(p).absolute() for p in paths]
    stamps = combined._stamps(paths)
    cases = []
    for i, path in enumerate(paths):
        with closing(readonly(path)) as db:
            if db.execute("SELECT 1 FROM info LIMIT 2").fetchall() != [(1,)]:
                raise ValueError("Invalid STRATA case information.")
            cases.append(_inventory(db, chr(65+i)))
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
    pairs = [_pair(a, b) for a, b in combinations(cases, 2)]
    fingerprint = sha256(json.dumps([stamps, cases], sort_keys=True).encode()).hexdigest()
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
                                "left", "right", "physical", "shared_inputs", "disk", "limits"))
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
