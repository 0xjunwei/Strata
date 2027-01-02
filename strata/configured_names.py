"""Undated machine name settings. Never resolve a name or expand a machine ID."""
import json
import re
import struct
from xml.etree import ElementTree as ET

from . import plist_fields, review

LINUX = "Linux hostname"
MACOS = "macOS computer names"
WINDOWS = "Windows computer names"
KINDS = (LINUX, MACOS, WINDOWS)
WINDOWS_KEYS = {
    r"Control\ComputerName\ComputerName": {"ComputerName": "ComputerName setting"},
    r"Control\ComputerName\ActiveComputerName": {"ComputerName": "ActiveComputerName setting"},
    r"Services\Tcpip\Parameters": {"Hostname": "TCP/IP Hostname", "NV Hostname": "TCP/IP NV Hostname"},
}
ACTION = "Computer name configured"
FIELDS = ("Configured name", "Name role", "Setting")
CONTEXT = ("Configuration only. Names can be reused or overridden. "
           "Verify the running system and device independently.")
_MAC = {
    "System/System/ComputerName": "Display name",
    "System/System/HostName": "Host name",
    "System/Network/HostNames/LocalHostName": "Local host name",
}
_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


# Describes only the spelling saved by the importer. A collected folder can
# start anywhere, and a volume can be an offline copy or a container.
LAYOUTS = ("Volume root", "Collection root", "Nested path", "Trash layout", "RegBack path",
           "Hive filename only", "Other path")
_LAYOUT_PATHS = {
    LINUX: ("etc", "hostname"),
    MACOS: ("Library", "Preferences", "SystemConfiguration", "preferences.plist"),
    WINDOWS: ("windows", "system32", "config", "system"),
}


def _trash_path(parents):
    for index, name in enumerate(parents):
        if name == ".Trash" or (name == ".Trashes" and index+1 < len(parents)
                                and re.fullmatch("[0-9]{1,10}", parents[index+1])):
            return True
        if (index+1 < len(parents) and parents[index+1] == "files"
                and (name == "Trash" or re.fullmatch(r"\.Trash-[0-9]{1,10}", name))):
            return True
        if name.isascii() and name.lower() == "$recycle.bin":
            return True
    return False


def source_layout(kind, source):
    """Classify a saved label without resolving, folding Unicode or rewriting separators."""
    if not isinstance(source, str) or not 0 < len(source) <= 16384 or not source.isprintable():
        return "Other path"
    windows = kind == WINDOWS
    volume = source.startswith("\\" if windows else "/")
    separator = "\\" if windows and volume else "/"
    parts = (source[1:] if volume else source).split(separator)
    if any(p in ("", ".", "..") or "\\" in p or "/" in p for p in parts):
        return "Other path"
    standard = _LAYOUT_PATHS[kind]
    original = parts
    if windows:
        parts = [p.lower() if p.isascii() else p for p in parts]
        if not volume and parts == ["system"]:
            return "Hive filename only"
    if tuple(parts) == standard:
        return "Volume root" if volume else "Collection root"
    suffix = standard[-1:] if windows else standard
    if len(parts) <= len(suffix) or tuple(parts[-len(suffix):]) != suffix:
        return "Other path"
    if _trash_path(original[:-len(suffix)]):
        return "Trash layout"
    if windows and parts[-2] == "regback":
        return "RegBack path"
    return "Nested path"


def review_text(kind, source, raw):
    """Add review context to a copy so older cases have the same path interpretation."""
    data = review.unique_metadata(raw)
    if data is None:
        raise ValueError("Invalid configured name metadata.")
    data["Source layout"] = source_layout(kind, source)
    return json.dumps(data)


def _dns(value):
    return len(value) <= 254 and all(_LABEL.fullmatch(label) for label in value.removesuffix(".").split("."))


def role(kind, key, value):
    if not isinstance(value, str) or not 1 <= len(value) <= 255 or value != value.strip() or not value.isprintable():
        return None
    if kind == LINUX and key == "hostname" and len(value) <= 64 and _dns(value.replace("?", "0")):
        return "Host name template" if "?" in value else "Static host name"
    if kind == MACOS and isinstance(key, str) and key in _MAC:
        if key.endswith("/LocalHostName") and not _LABEL.fullmatch(value):
            return None
        if key.endswith("/HostName") and not _dns(value):
            return None
        return _MAC[key]


def _emit(emit, value, label, key, encoding, locator):
    emit(value, ACTION, locator, {"Configured name": value, "Name role": label, "Setting": key,
                                 "Encoding": encoding, "Time status": "Undated", "Context": CONTEXT})


def windows_role(control, key, setting, value):
    if not all(isinstance(v, str) and v.isascii() for v in (control, key, setting, value)):
        return None
    if not re.fullmatch(r"ControlSet[0-9]{3}", control, re.I) or control.endswith("000"):
        return None
    for suffix, fields in WINDOWS_KEYS.items():
        if key.lower() != (control + "\\" + suffix).lower():
            continue
        for name, label in fields.items():
            if name.lower() != setting.lower():
                continue
            if name == "ComputerName":
                if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,14}", value):
                    return label
            elif _LABEL.fullmatch(value):
                return label


def verified_role(kind, action, time, locator, path, data):
    """Require the same field, label and location in case review and cross-case traces."""
    key = data.get("Setting")
    if kind == WINDOWS:
        control = data.get("Control set")
        registry_key = data.get("Registry key")
        label = windows_role(control, registry_key, key, path)
        if (not label or type(data.get("Select Current")) is not int
                or data["Select Current"] != int(control[-3:]) or locator != registry_key + " · " + key):
            return None
    else:
        label = role(kind, key, path)
    if (not label or label != data.get("Name role") or path != data.get("Configured name") or "Computer" in data
            or action != ACTION or time is not None or not isinstance(locator, str)):
        return None
    if kind == LINUX:
        if not re.fullmatch(r"Line [1-9][0-9]{0,4} · byte offset [0-9]{1,5}", locator):
            return None
    elif kind == MACOS and locator != key:
        return None
    return label


def linux(stream, emit, warn, *, check):
    check()
    data = stream.read(65537)
    if len(data) > 65536 or b"\0" in data:
        raise ValueError("Oversized or binary hostname file")
    offset, result = 0, None
    for number, line in enumerate(data.split(b"\n"), 1):
        check()
        start = offset
        offset += len(line) + 1
        text = line.removesuffix(b"\r").strip(b" \t")
        if not text or text.startswith(b"#"):
            continue
        if result:
            raise ValueError("Multiple hostname lines. Check the original file")
        value = text.decode("ascii", errors="replace")
        label = role(LINUX, "hostname", value)
        if not label:
            raise ValueError(f"Unsupported hostname at line {number}")
        result = (value, label, f"Line {number} · byte offset {start + line.index(text)}")
    if not result:
        raise ValueError("No configured hostname found")
    value, label, locator = result
    _emit(emit, value, label, "hostname", "ASCII", locator)


def macos(stream, emit, warn, *, check):
    check()
    limit = 2 << 20
    data = stream.read(limit+1)
    if len(data) > limit:
        raise ValueError("SystemConfiguration preferences exceed 2 MiB")
    binary = data.startswith(b"bplist00")
    try:
        if binary:
            reader = plist_fields.Binary(data, 2*limit)
            root, pairs, string = reader.root, reader.pairs, reader.string
        else:
            root = plist_fields.xml_root(data)
            pairs, string = plist_fields.xml_pairs, plist_fields.xml_string
        # Cache only dictionaries on the three documented paths. Check for cycles and
        # duplicate keys before emitting anything from a malformed dictionary.
        cache, found = {}, []
        for path in _MAC:
            check()
            parts = path.split("/")
            node, seen = root, set()
            for key in parts:
                if node in seen:
                    raise ValueError
                seen.add(node)
                if node not in cache:
                    cache[node] = dict(pairs(node))
                if key not in cache[node]:
                    break
                node = cache[node][key]
            else:
                try:
                    value = string(node)
                    label = role(MACOS, path, value)
                except ValueError:
                    label = None
                if not label:
                    warn("Unsupported value at " + path)
                    continue
                found.append((value, label, path))
    except (ET.ParseError, ValueError, struct.error, LookupError):
        raise ValueError("Malformed or unsupported SystemConfiguration preferences") from None
    if not found:
        warn("No supported configured computer names found")
    for value, label, path in found:
        _emit(emit, value, label, path, "Binary plist" if binary else "XML plist", path)
