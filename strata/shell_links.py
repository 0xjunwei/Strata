"""Shell Link and Jump List observations. All paths are inert evidence."""
from collections import Counter
from io import BytesIO
import re
import struct

import olefile

from . import destlist, link_extra, link_info, link_items, observables
from .readers import LIMIT, LINK, bounded, target_name, utc


_STRINGS = ((4, "Link description"), (8, "Relative path"), (16, "Working directory"),
            (32, "Link arguments"), (64, "Icon location"))
_ERRORS = (ValueError, OverflowError, struct.error, OSError, IndexError)
_ICON_ONLY = "Icon reference only"


def _strings(data, pos, flags, meta, warn):
    wide = bool(flags & 128)
    for bit, field in _STRINGS:
        if not flags & bit:
            continue
        if pos + 2 > len(data):
            raise ValueError(f"Missing {field} length")
        length, = struct.unpack_from("<H", data, pos)
        pos += 2
        end = pos + length * (2 if wide else 1)
        if end > len(data):
            raise ValueError(f"Truncated {field}")
        try:
            value = data[pos:end].decode("utf-16-le" if wide else "cp1252")
            # Some writers pad the recorded character count with NULs.
            # Retain the count and offset. Never use a truncated prefix if
            # any non-NUL data follows the first terminator.
            if value.endswith("\0"):
                meta[field + " trailing NULs"] = len(value)-len(value.rstrip("\0"))
                value = value.rstrip("\0")
            if "\0" in value:
                warn(f"{field} at offset {pos} contains a null character. Field omitted.")
            elif value:
                meta[field] = value
                if field == "Icon location":
                    meta["Icon location offset"] = pos
        except UnicodeDecodeError:
            warn(f"Invalid {field} encoding at offset {pos}. Field omitted.")
        pos = end
    if flags & 124:
        meta["StringData encoding"] = "UTF-16LE" if wide else "Windows-1252 (assumed)"
    return pos


def decode(data, warn):
    if not data.startswith(LINK) or len(data) < 76:
        raise ValueError("Invalid Shell Link header")
    flags, attributes, created, accessed, written, size, icon, show, hotkey = struct.unpack_from(
        "<IIQQQIiIH", data, 20)
    meta = {"Link flags": hex(flags), "Target attributes": hex(attributes),
            "Target size (low 32 bits)": size, "Show command": show}
    if hotkey:
        meta["Hot key"] = hex(hotkey)
    if flags & 64:
        meta["Icon index"] = icon
    for field, ticks in (("Target creation", created), ("Target access", accessed),
                         ("Target modification", written)):
        try:
            meta[field] = utc(ticks)
        except OverflowError:
            warn(f"Out-of-range {field} FILETIME omitted")
    pos = 76
    items = path = ""
    if flags & 1:
        if pos + 2 > len(data):
            raise ValueError("Missing LinkTargetIDList size")
        length, = struct.unpack_from("<H", data, pos)
        pos += 2
        if pos + length > len(data):
            raise ValueError("Truncated LinkTargetIDList")
        items = link_items.parse(data[pos:pos+length], pos, meta, warn)
        pos += length
    if flags & 2:
        try:
            path, pos = link_info.parse(data, pos, meta, warn)
        except ValueError as exc:
            if pos + 8 > len(data):
                raise
            length, header = struct.unpack_from("<II", data, pos)
            if not 28 <= header <= length <= len(data)-pos:
                raise
            warn(f"LinkInfo omitted at offset {pos}: {exc}")
            pos += length
    try:
        pos = _strings(data, pos, flags, meta, warn)
    except ValueError as exc:
        warn(f"{exc}. ExtraData not parsed.")
    else:
        link_extra.parse(data, pos, meta, warn)

    # Never expand environment variables, join a working directory to a
    # relative path, fetch an icon or execute arguments. Preserve all fields.
    for field, candidate in (("LinkInfo", path), ("IDList", items),
                             ("Environment target", meta.get("Environment target")),
                             ("Relative path", meta.get("Relative path")),
                             (_ICON_ONLY, meta.get("Icon location"))):
        if candidate and "\0" not in candidate and target_name(candidate):
            meta["Target source"] = field
            if field != "LinkInfo":
                meta["Path type"] = {"Relative path": "Relative", "IDList": "Shell items",
                                     "Environment target": "Unexpanded", _ICON_ONLY: "Icon only"}[field]
            if field == _ICON_ONLY:
                warn("No supported target. Only the icon reference was recovered.")
            return candidate, meta
    raise ValueError("No supported target in LinkInfo, IDList, environment block or relative path")


def shortcut(data, emit, where, jump=False, *, warn=lambda message: None, context=None):
    path, meta = decode(data, warn)
    action = "Jump List reference" if jump else "Shortcut reference"
    if meta["Target source"] == _ICON_ONLY:
        action = "Shortcut icon reference"
    emit(path, action, where, {**(context or {}), **meta})


def _number(stream):
    if len(stream) == 1 and re.fullmatch("[0-9a-fA-F]{1,16}", stream[0]):
        return int(stream[0], 16)


def _entry_locator(entry):
    return f"OLE stream DestList · entry {entry['DestList entry']} · offset {entry['DestList offset']}"


def _automatic(compound, emit, warn, context):
    streams = compound.listdir()
    if len(streams) > destlist.MAX_ENTRIES + 1:
        raise ValueError("Too many Jump List streams")
    remaining = LIMIT

    def read(stream, limit=LIMIT):
        nonlocal remaining
        size = compound.get_size(stream)
        if not 0 <= size <= min(limit, remaining):
            raise ValueError("Oversized Jump List stream or aggregate")
        remaining -= size
        raw = compound.openstream(stream).read()
        if len(raw) != size:
            raise ValueError("Truncated Jump List stream")
        return raw

    indexes = [s for s in streams if len(s) == 1 and s[0].casefold() == "destlist"]
    entries = {}
    if len(indexes) == 1:
        try:
            entries = destlist.parse(read(indexes[0], destlist.LIMIT), warn)
        except _ERRORS as exc:
            warn(f"Cannot read DestList: {exc}")
    elif indexes:
        warn("Multiple DestList streams. No entries paired.")
    numbers = Counter(_number(s) for s in streams)
    names = Counter(tuple(n.casefold() for n in s) for s in streams)
    conflicts = set()
    for stream in streams:
        if stream in indexes or (len(stream) == 1 and stream[0].casefold() == "destlistpropertystore"):
            continue
        where = "OLE stream " + "/".join(stream)
        if names[tuple(n.casefold() for n in stream)] != 1 or any("/" in n or "\\" in n for n in stream):
            warn("Ambiguous OLE stream name. Link skipped.")
            continue
        try:
            path, meta = decode(read(stream), lambda message: warn(f"{where}: {message}"))
        except _ERRORS as exc:
            warn(f"{where}: {exc}")
            continue
        if meta["Target source"] == _ICON_ONLY:
            emit(path, "Shortcut icon reference", where, {**context, **meta})
            continue
        number = _number(stream)
        stamp = None
        if number is not None and numbers[number] > 1:
            warn(f"{where}: duplicate numeric stream identifier. No entry paired.")
        elif number in entries:
            entry = entries[number]
            # A broad Unicode fold can collapse distinct targets and put
            # the index timestamp on the wrong Shell Link.
            target = observables.windows_key(path.replace("/", "\\"))
            same = target == observables.windows_key(entry["DestList path"].replace("/", "\\"))
            meta.update(entry)
            meta["DestList path match"] = "Same" if same else "Different"
            where += " · " + _entry_locator(entry)
            if same:
                stamp = entry.get("DestList last modified")
                del entries[number]
                if stamp:
                    meta["Time source"] = "DestList entry modification"
            else:
                # A differing index path gets its own observation and timestamp.
                conflicts.add(number)
                meta["DestList pairing"] = "Different paths"
        emit(path, "Jump List reference", where, {**context, **meta}, time=stamp)

    for number, entry in entries.items():
        path = entry["DestList path"]
        if not target_name(path):
            warn(f"{_entry_locator(entry)}: no usable target name")
            continue
        status = "Different paths" if number in conflicts else "No unique resolved Shell Link"
        meta = {**context, **entry, "DestList pairing": status}
        if stamp := entry.get("DestList last modified"):
            meta["Time source"] = "DestList entry modification"
        emit(path, "DestList reference", _entry_locator(entry), meta, time=stamp)


def jumps(f, emit, warn, *, filename=""):
    data = bounded(f)
    context = {}
    match = re.fullmatch(r"([0-9a-f]{1,16})\.(?:automatic|custom)Destinations-ms", filename, re.I)
    if match:
        context["AppID (filename)"] = match[1]
    if data.startswith(olefile.MAGIC):
        with olefile.OleFileIO(BytesIO(data)) as compound:
            _automatic(compound, emit, warn, context)
        return
    pos = data.find(LINK)
    if pos < 0:
        raise ValueError("No embedded Shell Links found")
    for _ in range(destlist.MAX_ENTRIES):
        end = data.find(LINK, pos+len(LINK))
        where = f"Embedded signature · offset {pos}"
        try:
            shortcut(data[pos:end if end >= 0 else None], emit, where, True, context=context,
                     warn=lambda message: warn(f"{where}: {message}"))
        except _ERRORS as exc:
            warn(f"{where}: {exc}")
        if end < 0:
            return
        pos = end
    warn("Embedded Shell Link limit reached")
