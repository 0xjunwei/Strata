"""Bounded macOS installer receipt metadata. Never open a referenced path or BOM."""
import re
import struct
from xml.etree import ElementTree as ET

from . import plist_fields

KIND = "macOS package receipts"
ACTION = "Package receipt recorded"
MODE = "package-receipts"
CONTEXT = ("A receipt alone cannot establish the current installation, execution or responsible user. "
           "Compare the package identifier with install history and verify the volume independently.")
LIMIT = 1 << 20
_ID = re.compile(r"[A-Za-z0-9_+.-]{1,255}")
_KEYS = ("PackageIdentifier", "PackageVersion", "InstallDate")
_CLOCK = ("Time basis", "Recorded timestamp", "Date bits", "Precision", "Time status")
FIELDS = ("Encoding", "Package identifier", "Receipt version", "Version status", "Filename check",
          "Version location", "Date location", *_CLOCK, "Context")


def identify(parts):
    return (tuple(parts[-4:-1]) == ("var", "db", "receipts") and parts[-1].endswith(".plist")
            and len(parts[-1]) > 6)


def _selected(raw, binary):
    """Keep root key citations. Binary offsets point to the object marker."""
    if binary:
        reader = plist_fields.Binary(raw, 2*LIMIT)
        pairs = reader.pairs(reader.root)
    else:
        pairs = plist_fields.xml_pairs(plist_fields.xml_root(raw))
    fields = {}
    for key, ref in pairs:
        if key not in _KEYS:
            continue
        loc = "Root dictionary · " + key
        value = None
        if binary:
            obj = reader.obj(ref)
            loc += f" · object {ref} · byte offset {reader.offsets[ref]}"
            if key == "InstallDate":
                if obj[0] == 0x33 and len(obj) >= 9:
                    value = bytes(obj[1:9])
            elif obj[0] >> 4 in (5, 6):
                try:
                    value = reader.string(ref)
                except ValueError:
                    if key != "PackageVersion" or reader.remaining < 0:
                        raise
        elif not len(ref) and ref.tag == ("date" if key == "InstallDate" else "string"):
            value = ref.text
        fields[key] = value, loc
    return fields


def _clock(value, present):
    data = {}
    try:
        time = plist_fields.clock(value, data)
    except (ValueError, OverflowError):
        time = None
    if time is None:
        data["Time status"] = "Invalid or unsupported InstallDate" if present else "InstallDate absent"
    return time, data


def _version(value):
    return isinstance(value, str) and 0 < len(value) <= 255 and value.isprintable() and value == value.strip()


def _filename(filename, identifier):
    return "Matches identifier" if filename == identifier + ".plist" else "Filename differs from identifier"


def read(stream, emit, warn, *, check, filename):
    check()
    raw = stream.read(LIMIT+1)
    if len(raw) > LIMIT:
        raise ValueError("Package receipt exceeds 1 MiB")
    binary = raw.startswith(b"bplist00")
    try:
        fields = _selected(raw, binary)
    except (ET.ParseError, ValueError, struct.error, LookupError):
        raise ValueError("Malformed or unsupported package receipt or plist limit exceeded") from None
    identifier, loc = fields.get("PackageIdentifier", (None, None))
    if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
        raise ValueError("Missing or unsupported PackageIdentifier")
    data = {"Package identifier": identifier, "Encoding": "Binary plist" if binary else "XML plist",
            "Filename check": _filename(filename, identifier), "Context": CONTEXT}
    if filename != identifier + ".plist":
        warn(loc + " · filename differs from PackageIdentifier")
    if "PackageVersion" in fields:
        version, data["Version location"] = fields["PackageVersion"]
        if _version(version):
            data["Receipt version"] = version
        else:
            data["Version status"] = "Unsupported PackageVersion"
            warn(data["Version location"] + " · unsupported version omitted")
    value, date_loc = fields.get("InstallDate", (None, None))
    if date_loc:
        data["Date location"] = date_loc
    time, clock = _clock(value, bool(date_loc))
    if time is None:
        warn((date_loc or loc) + " · " + clock["Time status"])
    emit(identifier, ACTION, loc, {**data, **clock}, time=time)


def verified(action, time, locator, path, data, *, source):
    """Recheck saved roles and clock before using a receipt in a package comparison."""
    if (action != ACTION or not isinstance(source, str) or not identify(source.split("/"))
            or not isinstance(path, str) or not _ID.fullmatch(path) or data.get("Package identifier") != path
            or data.get("Filename check") != _filename(source.rsplit("/", 1)[-1], path)
            or data.get("Encoding") not in ("Binary plist", "XML plist")):
        return False
    binary = data["Encoding"] == "Binary plist"
    suffix = r" · object [0-9]{1,6} · byte offset [0-9]{1,7}" if binary else ""
    for key, loc in zip(_KEYS, (locator, data.get("Version location"), data.get("Date location"))):
        if loc is None and key != "PackageIdentifier":
            continue
        if not isinstance(loc, str) or not re.fullmatch("Root dictionary · "+key+suffix, loc):
            return False
    version = data.get("Receipt version")
    if (version is not None and not _version(version)
            or ("Version status" in data and (version is not None or data["Version status"] != "Unsupported PackageVersion"))
            or bool(data.get("Version location")) != (version is not None or "Version status" in data)):
        return False
    value = data.get("Date bits" if binary else "Recorded timestamp")
    if binary and value is not None:
        if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{16}", value):
            return False
        value = bytes.fromhex(value)
    if value is not None and not data.get("Date location"):
        return False
    expected, clock = _clock(value, "Date location" in data)
    return time == expected and {k: data[k] for k in _CLOCK if k in data} == clock


def annotate(records, history_kind):
    """Compare only exact identifiers in the same case and current result set."""
    receipts = {(r["case_index"], r["path"]): [] for r in records if r["kind"] == KIND}
    if not receipts:
        return
    for r in records:
        if (r["kind"] != history_kind or r["action"] != "Install history entry recorded"
                or not isinstance(r["source"], str) or r["source"].rsplit("/", 1)[-1] != "InstallHistory.plist"
                or not isinstance(r["locator"], str) or not isinstance(r["sha256"], str)
                or not re.fullmatch(r"Root array · index [0-9]{1,5}", r["locator"])
                or not re.fullmatch("[0-9a-fA-F]{64}", r["sha256"])):
            continue
        ids = r["details"].get("Package identifiers", "").split(", ", 128)
        if len(ids) > 128 or not all(_ID.fullmatch(v) for v in ids):
            continue
        for value in set(ids):
            group = receipts.get((r["case_index"], value))
            if group is not None:
                group.append(r["id"])
    for r in records:
        if r["kind"] == KIND:
            hits = receipts[r["case_index"], r["path"]]
            r["details"]["History rows in results"] = len(hits)
            if hits:
                r["details"]["History example"] = f"{chr(65+r['case_index'])} · R{hits[0]}"
