"""Selected system version fields from regular files. No host probing or shell evaluation."""
import re
import struct
from xml.etree import ElementTree as ET

from . import plist_fields

_LINUX = {"ID": "Distribution ID", "NAME": "Product name", "VERSION_ID": "Version ID",
          "BUILD_ID": "Build ID", "VARIANT_ID": "Variant ID", "VERSION_CODENAME": "Version codename"}
_MAC = {"ProductName": "Product name", "ProductVersion": "Product version",
        "ProductBuildVersion": "Build version", "ProductVersionExtra": "Version extra",
        "ProductUserVisibleVersion": "User visible version"}
FIELDS = frozenset((*_LINUX.values(), *_MAC.values()))
_MAX = 128 * 1024
_IDENT = re.compile(r"[0-9a-z._-]{1,255}")
_VALUE = re.compile(r"""(?:[A-Za-z0-9_./:@+%,-]*|'[^']*'|"(?:[^"\\$`]|\\["\\$`])*")""")


def _read(stream, check):
    check()
    data = stream.read(_MAX+1)
    if len(data) > _MAX:
        raise ValueError("System version file exceeds 128 KiB")
    return data


def _valid(value):
    return 1 <= len(value) <= 255 and value.isprintable() and value == value.strip()


def linux(stream, emit, warn, *, check):
    raw = _read(stream, check)
    fields, locations, seen = {}, {}, set()
    offset = 0
    for number, line in enumerate(raw.split(b"\n"), 1):
        check()
        start = offset
        offset += len(line) + 1
        try:
            text = line.removesuffix(b"\r").decode("utf-8").strip(" \t")
        except UnicodeError:
            raise ValueError(f"Invalid UTF-8 at line {number}") from None
        if not text or text.startswith("#"):
            continue
        key, sep, value = text.partition("=")
        if (not sep or not re.fullmatch("[A-Za-z_][A-Za-z0-9_]*", key)
                or not _VALUE.fullmatch(value) or not value.isprintable()):
            raise ValueError(f"Unsupported os-release assignment at line {number}")
        if key not in _LINUX:
            continue
        label = _LINUX[key]
        if key in seen:
            warn(f"Line {number} · repeated {key}, using final assignment")
            fields.pop(label, None)
            locations.pop(key, None)
        seen.add(key)
        if value.startswith('"'):
            value = re.sub(r"\\(.)", r"\1", value[1:-1])
        elif value.startswith("'"):
            value = value[1:-1]
        if not value:
            continue
        if not _valid(value) or key not in ("NAME", "BUILD_ID") and not _IDENT.fullmatch(value):
            warn(f"Line {number} · invalid {key} omitted")
            continue
        fields[label] = value
        locations[key] = f"{key} line {number} · byte offset {start}"
    name = fields.get("Product name") or fields.get("Distribution ID")
    if not name:
        raise ValueError("Missing usable NAME or ID in os-release")
    fields.update({"Time status": "Undated", "Encoding": "UTF-8",
                   "Context": "One file declaration. Compare /etc and vendor files separately. Verify the booted OS."})
    emit(name, "Linux release declared", ", ".join(locations.values()), fields)


def macos(stream, emit, warn, *, check):
    raw = _read(stream, check)
    binary = raw.startswith(b"bplist00")
    try:
        if binary:
            reader = plist_fields.Binary(raw, 2 * _MAX)
            pairs, string = reader.pairs(reader.root), reader.string
        else:
            pairs = plist_fields.xml_pairs(plist_fields.xml_root(raw))
            string = plist_fields.xml_string
        fields, keys = {}, []
        for key, item in pairs:
            if key not in _MAC:
                continue
            value = string(item)
            if not _valid(value):
                raise ValueError
            fields[_MAC[key]] = value
            keys.append(key)
        if not re.fullmatch(r"[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}", fields.get("Product version", "")):
            raise ValueError
    except (ET.ParseError, ValueError, struct.error, LookupError):
        raise ValueError("Malformed or unsupported SystemVersion.plist or missing product version") from None
    fields.update({"Time status": "Undated", "Encoding": "Binary plist" if binary else "XML plist",
                   "Context": "Version declaration only. Verify the source volume and booted system separately."})
    emit(fields.get("Product name", fields["Product version"]), "macOS version declared",
         "Root dictionary · " + ", ".join(keys), fields)
