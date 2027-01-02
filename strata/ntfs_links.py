"""Resident NTFS reparse metadata. Never interpret either name as a path to open."""
from hashlib import sha256
import re
from struct import error as StructError, unpack_from

from dissect.ntfs.exceptions import Error as NtfsError
from dissect.ntfs.util import segment_reference

from . import zone_ntfs

BUDGET = 8 << 20

MODE = "ntfs-links"
ACTION = "File record snapshot"
SELECT = """e.action='File record snapshot' AND instr(e.details,'"Reparse status":')>0"""
SYMLINK, MOUNT = 0xA000000C, 0xA0000003
TYPES = {SYMLINK: "Symbolic link", MOUNT: "Mount point / junction"}
CONTEXT = ("Undated MFT snapshots. Compare substitute names by exact UTF-16LE bytes. Print names are display text. "
           "Counts include each matching name, including hard links. Check the parent and volume separately. "
           "A mount point tag alone cannot distinguish a junction from a volume mount. No target was opened. "
           "Equal bytes do not prove the same destination, access or execution. Older cases need a new import.")
ISSUES = ("Invalid FILE layout", "Unsupported FILE or attribute list", "Multiple reparse attributes",
          "Unsupported reparse storage", "Unsupported reparse tag", "Invalid reparse buffer",
          "Invalid name ranges", "Invalid UTF-16LE name", "Directory required for mount point",
          "Unknown symbolic link flags", "Missing reparse flag", "Reparse read limit reached")
FIELDS = ("Reparse status", "Name instance", "Name attribute offset", "FILE reference", "Reparse type", "Reparse tag", "FILE bytes", "Attribute instance",
          "Attribute offset", "Reparse value offset", "Reparse bytes", "Reparse SHA-256",
          "Path buffer offset", "Symlink flags", "Target form", "Substitute name", "Target display",
          "Substitute offset", "Target length (bytes)", "Target bytes (hex)", "Target SHA-256",
          "Print name", "Print display", "Print offset", "Print length (bytes)", "Print bytes (hex)")


def _name(raw):
    try:
        text = raw.decode("utf-16le")
    except UnicodeError:
        raise ValueError("Invalid UTF-16LE name") from None
    if "\0" in text:
        raise ValueError("Invalid UTF-16LE name")
    if text.isprintable() and text.strip() == text and "  " not in text:
        return text, "Literal UTF-16LE"
    return raw.hex(), "Hex bytes"


def _names(target, display, start, other, size):
    # Offsets are relative to PathBuffer, even when the print name comes first.
    if (not target or size % 2 or start % 2 or other % 2 or min(start, other) < 0
            or max(start+len(target), other+len(display)) > size
            or (display and start < other+len(display) and other < start+len(target)
                and (start != other or target != display))):
        raise ValueError("Invalid name ranges")
    sub, form = _name(target)
    label, style = _name(display) if display else ("", "Absent")
    return {"Substitute name": sub, "Target display": form, "Substitute offset": start,
            "Target length (bytes)": len(target), "Target bytes (hex)": target.hex(),
            "Target SHA-256": sha256(target).hexdigest(), "Print name": label, "Print display": style,
            "Print offset": other, "Print length (bytes)": len(display), "Print bytes (hex)": display.hex()}


def _decode(raw, directory):
    if len(raw) < 8:
        raise ValueError("Invalid reparse buffer")
    tag, size, reserved = unpack_from("<IHH", raw)
    if tag not in TYPES:
        raise ValueError("Unsupported reparse tag")
    base = 20 if tag == SYMLINK else 16
    if reserved or size+8 != len(raw) or base > len(raw):
        raise ValueError("Invalid reparse buffer")
    if tag == MOUNT and not directory:
        raise ValueError("Directory required for mount point")
    flags = unpack_from("<I", raw, 16)[0] if tag == SYMLINK else None
    if flags not in (0, 1, None):
        raise ValueError("Unknown symbolic link flags")
    start, length, other, count = unpack_from("<4H", raw, 8)
    buf = raw[base:]
    if start+length > len(buf) or other+count > len(buf):
        raise ValueError("Invalid name ranges")
    fields = _names(buf[start:start+length], buf[other:other+count], start, other, len(buf))
    return {**fields, "Reparse type": TYPES[tag], "Reparse tag": f"0x{tag:08X}",
            "Reparse bytes": len(raw), "Reparse SHA-256": sha256(raw).hexdigest(),
            "Symlink flags": flags if flags is not None else "Not applicable",
            "Target form": "Relative" if flags else "Absolute" if tag == SYMLINK else "Mount point"}


def _read(record, points, index, identity):
    h = record.header
    base = h.BaseFileRecordSegment
    if (not h.Flags & 1 or not h.SequenceNumber or base.SequenceNumber or segment_reference(base)
            or identity != f"{index}:{h.SequenceNumber}" or record.attributes.ATTRIBUTE_LIST):
        raise ValueError("Unsupported FILE or attribute list")
    if len(points) != 1:
        raise ValueError("Multiple reparse attributes")
    attr = points[0].header
    if attr.header.FormCode or attr.flags or attr.header.NameLength:
        raise ValueError("Unsupported reparse storage")
    # Reuse the full FILE walk, including the update sequence and end marker checks.
    headers = zone_ntfs._record_bounds(record)
    if len({a.header.Instance for a in headers}) != len(headers):
        raise ValueError("Invalid FILE layout")
    info = record.attributes.STANDARD_INFORMATION
    if (len(info) != 1 or not info[0].resident or info[0].header.size < 36
            or not info[0].file_attributes & 0x400):
        raise ValueError("Missing reparse flag")
    start = attr.header.Form.Resident.ValueOffset
    if start % 8:
        raise ValueError("Invalid FILE layout")
    pos = attr.offset + start
    raw = bytes(record.data[pos:pos+attr.size])
    fields = _decode(raw, record.is_dir())
    offset = index * len(record.data) + pos
    base_size = 20 if fields["Reparse type"] == TYPES[SYMLINK] else 16
    return {"Reparse status": "Stored", "FILE reference": identity, "FILE bytes": len(record.data),
            "Attribute instance": attr.header.Instance, "Attribute offset": attr.offset,
            "Reparse value offset": str(offset), "Path buffer offset": str(offset + base_size),
            **fields}


def snapshot(record, index, identity, warn):
    points = record.attributes.get(0xC0)  # $REPARSE_POINT
    if not points:
        return None
    try:
        return _read(record, points, index, identity)
    except (ValueError, StructError, NtfsError, EOFError, OverflowError, IndexError, AttributeError) as exc:
        issue = str(exc) if str(exc) in ISSUES else "Invalid FILE layout"
        if issue != "Unsupported reparse tag":
            warn(f"FILE {index} · {issue} · target omitted")
        return {"Reparse status": issue}


def query(value):
    if not value or re.fullmatch("[a-fA-F0-9]{64}", value):
        return value.lower()
    match = re.fullmatch(r"(0|[1-9][0-9]{0,14}):([1-9][0-9]{0,4})", value)
    if match and int(match[1]) < 2**48 and int(match[2]) < 2**16:
        return "ntfs:" + value
    raise ValueError("Enter a FILE reference including its sequence, such as 32:3, or a substitute SHA-256.")


def _hex(value, size=8192):
    return isinstance(value, str) and len(value) <= size and not len(value) % 2 and re.fullmatch("[0-9a-f]*", value)


def verified(row, data):
    """Recheck stored metadata for comparisons. This does not authenticate a case."""
    if not isinstance(row[12], str):
        return False
    match = re.fullmatch(r"ntfs:([0-9]{1,15}):([0-9]{1,5})", row[12])
    if (not match or row[4] != ACTION or row[5] is not None or not isinstance(row[11], str)
            or not re.fullmatch("[0-9a-f]{64}", row[11]) or type(data.get("Directory")) is not bool):
        return False
    name, instance = data.get("Name attribute offset"), data.get("Name instance")
    if (type(name) is not int or name % 8 or not 48 <= name < 4096
            or type(instance) is not int or not 0 <= instance <= 65535):
        return False
    if data.get("Reparse status") in ISSUES:
        return not any(k in data for k in FIELDS[3:])
    if (data.get("Reparse status") != "Stored" or data.get("In use") is not True
            or any(type(data.get(k)) is not int for k in ("FILE bytes", "Attribute instance", "Attribute offset",
                                                          "Reparse bytes", "Substitute offset", "Print offset"))
            or not _hex(data.get("Target bytes (hex)")) or not _hex(data.get("Print bytes (hex)"))
            or not isinstance(data.get("Reparse SHA-256"), str) or not re.fullmatch("[0-9a-f]{64}", data["Reparse SHA-256"])
            or not isinstance(data.get("Reparse value offset"), str)
            or not re.fullmatch("[1-9][0-9]{0,18}", data["Reparse value offset"])):
        return False
    index, seq = map(int, match.groups())
    size, attr, value = data["FILE bytes"], data["Attribute offset"], int(data["Reparse value offset"])
    pos = index*size
    if (data.get("FILE reference") != f"{index}:{seq}"
            or size not in (1024, 2048, 4096) or index >= 2**48 or not 0 < seq < 65536
            or row[6] != f"FILE {index} · offset {pos}" or not 0 <= data["Attribute instance"] <= 65535
            or name+24 > size or name == attr or instance == data["Attribute instance"]
            or attr % 8 or value % 8 or attr < 48 or not pos+attr+24 <= value
            or value + data["Reparse bytes"] > pos+size-4):
        return False
    flags = data.get("Symlink flags")
    if data.get("Reparse tag") == f"0x{SYMLINK:08X}" and type(flags) is int and flags in (0, 1):
        tag, base, form = SYMLINK, 20, "Relative" if flags else "Absolute"
    elif data.get("Reparse tag") == f"0x{MOUNT:08X}" and data["Directory"] and flags == "Not applicable":
        tag, base, form = MOUNT, 16, "Mount point"
    else:
        return False
    try:
        names = _names(bytes.fromhex(data["Target bytes (hex)"]), bytes.fromhex(data["Print bytes (hex)"]),
                       data["Substitute offset"], data["Print offset"], data["Reparse bytes"]-base)
    except ValueError:
        return False
    expected = {**names, "Reparse type": TYPES[tag], "Path buffer offset": str(value+base), "Target form": form}
    return all(type(data.get(k)) is type(v) and data[k] == v for k, v in expected.items())
