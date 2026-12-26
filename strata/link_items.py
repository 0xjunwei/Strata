"""Decode complete drive-rooted Shell Link IDLists without resolving names.

Framing follows MS-SHLLINK 2.2.1. Item and extension layouts follow
libyal/libfwsi, Windows Shell Item format sections 3.2–3.4 and 7.5.
"""
import re
import struct


_THIS_PC = bytes.fromhex("e04fd020ea3a6910a2d808002b30309d")
_HEADERS = {3: 20, 7: 38, 8: 42, 9: 46}
_MAX_ITEMS = 512


class _Unsupported(Exception):
    """A different namespace or layout. Do not invent a partial target."""


def _items(data):
    if len(data) > 65535:
        raise ValueError("List exceeds its 16-bit size limit")
    items = []
    start = 0
    while start + 2 <= len(data):
        size = struct.unpack_from("<H", data, start)[0]
        if not size:
            if start + 2 != len(data):
                raise ValueError("Data after the terminal item")
            return items
        if size < 3 or start + size > len(data):
            raise ValueError(f"Invalid item length at list byte {start}")
        if len(items) >= _MAX_ITEMS:
            raise ValueError(f"More than {_MAX_ITEMS} items")
        items.append((start, data[start:start + size]))
        start += size
    raise ValueError("Missing terminal item")


def _name(data, start, wide):
    width = 2 if wide else 1
    for end in range(start, min(start + 256 * width, len(data) - width + 1), width):
        if data[end:end + width] != bytes(width):
            continue
        name = data[start:end].decode("utf-16-le" if wide else "cp1252")
        if (not name or not name.isprintable() or name.endswith((" ", "."))
                or any(c in name for c in '\\/:*?"<>|')):
            raise ValueError("Invalid file name component")
        return name, end + width
    raise ValueError("Unterminated or oversized file name component")


def _entry(item, offset):
    """Return one component plus metadata belonging only to this item."""
    if len(item) < 15:
        raise ValueError("Truncated file entry")
    if item[3]:
        raise _Unsupported
    primary, end = _name(item, 14, bool(item[2] & 4))
    start = end + end % 2
    if len(item) - end <= 3 and not any(item[end:]):
        return primary, {}
    block = item[start:]
    if len(block) < 8:
        raise _Unsupported
    size, version, signature = struct.unpack_from("<HHI", block)
    if signature != 0xbeef0004 or version not in _HEADERS:
        raise _Unsupported
    header = _HEADERS[version]
    if size < header + 2 or size > len(block):
        raise ValueError("Invalid file entry extension length")
    if size != len(block):
        raise _Unsupported  # Additional extensions may redirect this item.
    if any(item[end:start]) or struct.unpack_from("<H", block, size - 2)[0] != start:
        raise ValueError("Invalid first extension offset or padding")
    long_at = struct.unpack_from("<H", block, 16)[0]
    localized = struct.unpack_from("<H", block, 18 if version == 3 else 36)[0]
    if localized and not header <= localized < size - 2:
        raise ValueError("Invalid localized name offset")
    details = {"IDList extension version": version}
    name = primary
    if long_at:
        if long_at != header:
            raise ValueError("Invalid long name offset")
        name, _ = _name(block[:localized or size - 2], long_at, True)
        if name != primary:
            details["IDList primary name"] = primary
    if version >= 7:
        entry = int.from_bytes(block[20:26], "little")
        sequence = struct.unpack_from("<H", block, 26)[0]
        if 16 <= entry < (1 << 48) - 1 and sequence:
            details["IDList NTFS reference"] = f"{entry}:{sequence}"
            details["IDList reference offset"] = offset + start + 20
            details["IDList reference note"] = "Shell item value. Verify the original volume before comparing."
    return name, details


def parse(data, pos, meta, warn):
    """Read IDList bytes excluding IDListSize. pos is the first item's offset."""
    try:
        items = _items(data)
        meta.update({"IDList items": len(items), "IDList offset": pos})
        if len(items) < 2:
            return ""
        root, volume = items[0][1], items[1][1]
        if root[2] != 0x1f or root[4:] != _THIS_PC:
            return ""
        if (len(volume) != 25 or volume[2] not in (0x23, 0x25, 0x29, 0x2f)
                or not re.fullmatch(rb"[a-zA-Z]:\\", volume[3:6]) or any(volume[6:23])):
            return ""
        parts = []
        details = {}
        target = "Volume"
        for i, (start, item) in enumerate(items[2:], 2):
            if item[2] not in (0x31, 0x32, 0x35, 0x36):
                return ""
            target = "File" if item[2] & 2 else "Directory"
            if target == "File" and i < len(items) - 1:
                return ""  # May be a virtual folder such as an archive.
            name, details = _entry(item, pos + start)
            parts.append(name)
        path = volume[3:6].decode("ascii") + "\\".join(parts)
        if len(path.encode("utf-16-le")) > 65534:
            raise ValueError("Target exceeds the path size limit")
    except _Unsupported:
        return ""
    except ValueError as exc:
        warn(f"IDList at offset {pos}: {exc}")
        return ""
    meta.update({"IDList path": path, "IDList target type": target,
                 "IDList target offset": pos + items[-1][0], **details})
    return path
