"""Recorded timezone settings. Never load rules or apply these values to evidence."""
import re
import struct

from dissect.regf.regf import REG_DWORD

from .registry_common import (MALFORMED, current_control_set, key_time_fields, literal_sz,
                              open_hive, selected_entries)

WINDOWS = "Windows timezone settings"
LINUX = "Linux timezone declaration"
KINDS = (WINDOWS, LINUX)
ACTION = "Timezone declared"
CONTEXT = ("Configuration only. A setting can be stale or overridden. Verify the host and applicable "
           "rules independently. No timestamps were converted using this declaration.")
LIMITS = ("Clear UTC bounds to include undated declarations. Windows keys and Linux names are separate "
          "label systems. A key last write cannot date a timezone change. " + CONTEXT)
MAX_BYTES = 65536
_NAME = "TimeZoneKeyName"
_BIASES = ("Bias", "StandardBias", "DaylightBias", "ActiveTimeBias")
_DST = "DynamicDaylightTimeDisabled"
# Preserve exact spelling, including e.g. Etc/GMT+5. This is syntax, not a rule lookup.
_ZONE = re.compile(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*")
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,126}")
FIELDS = ("Declared timezone", "Setting", "Line", "Byte offset", "Encoding", "Time status", "Context",
          "Control set", "Select Current", "Registry key", "Bias convention", _DST,
          *(key + " (minutes)" for key in _BIASES))


def linux(stream, emit, warn, *, check):
    check()
    raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        warn("Timezone declaration exceeds 64 KiB. File skipped.")
        return
    found = None
    offset = 0
    for number, line in enumerate(raw.split(b"\n"), 1):
        check()
        text = line.removesuffix(b"\r").strip(b" \t")
        if text and not text.startswith(b"#"):
            if found or not text.isascii() or len(text) > 128 or not _ZONE.fullmatch(text.decode("ascii")):
                warn("Expected a single ASCII timezone name on its own line. File skipped.")
                return
            found = (text.decode("ascii"), number, offset + line.index(text))
        offset += len(line) + 1
    if not found:
        warn("Missing timezone name. File skipped.")
        return
    name, number, start = found
    emit(name, ACTION, f"Line {number} · byte offset {start}", {
        "Declared timezone": name, "Setting": "etc/timezone", "Line": number, "Byte offset": start,
        "Encoding": "ASCII name", "Time status": "Undated", "Context": CONTEXT,
    })


def windows(stream, emit, warn, *, check):
    check()
    try:
        hive = open_hive(stream, warn)
        if hive is None:
            return
        node, current = current_control_set(hive, check)
        control = path = node.name
        for key in ("Control", "TimeZoneInformation"):
            node = selected_entries(node, (key,), check, children=True)[key.lower()]
            if node is None:
                return
            path += "\\" + node.name
        values = selected_entries(node, (_NAME, *_BIASES, _DST), check)
        value = values[_NAME.lower()]
        if value is None:
            warn("Missing TimeZoneKeyName. No timezone inferred from bias values.")
            return
        # Some systems store a padded fixed-width string. Embedded NULs are invalid.
        name = literal_sz(value, 256).rstrip("\0")
        if not _KEY.fullmatch(name) or name.endswith(" "):
            raise ValueError
        meta = key_time_fields(node, path, warn)
        meta["Key last write FILETIME"] = str(node.cell.LastWriteTime & ((1 << 64) - 1))
    except MALFORMED:
        warn(r"Invalid or ambiguous SYSTEM selection or TimeZoneInformation key. Check Select\Current and TimeZoneKeyName.")
        return

    meta.update({"Declared timezone": name, "Setting": value.name, "Control set": control,
                 "Select Current": current, "Registry key": path, "Encoding": "REG_SZ · UTF-16LE",
                 "Time status": "Undated", "Context": CONTEXT})
    for key in (*_BIASES, _DST):
        field = values[key.lower()]
        if field is None:
            continue
        try:
            if field.type != REG_DWORD or field.size != 4:
                raise ValueError
            number, = struct.unpack("<i", field.data)
            if key == _DST:
                if number not in (0, 1):
                    raise ValueError
                meta[key] = number
            else:
                meta[key + " (minutes)"] = number
                meta["Bias convention"] = "Signed Windows minutes. UTC equals local time plus applicable bias."
        except MALFORMED:
            warn(f"Invalid {key} DWORD. Field omitted.")
    emit(name, ACTION, path + " · " + value.name, meta)


def verified(kind, action, time, locator, path, data):
    """Reject inconsistent declarations before comparing cases."""
    if (action != ACTION or time is not None or data.get("Time status") != "Undated"
            or not isinstance(path, str) or data.get("Declared timezone") != path):
        return False
    if kind == LINUX:
        line, offset = data.get("Line"), data.get("Byte offset")
        return (data.get("Setting") == "etc/timezone" and len(path) <= 128 and bool(_ZONE.fullmatch(path))
                and type(line) is int and type(offset) is int and 0 <= line - 1 <= offset <= MAX_BYTES - len(path)
                and locator == f"Line {line} · byte offset {offset}")
    current, control = data.get("Select Current"), data.get("Control set")
    key, field = data.get("Registry key"), data.get("Setting")
    return (kind == WINDOWS and bool(_KEY.fullmatch(path)) and not path.endswith(" ")
            and type(current) is int and 1 <= current <= 999 and isinstance(control, str)
            and control.isascii() and control.lower() == f"controlset{current:03d}"
            and isinstance(key, str) and key.isascii() and key.startswith(control + "\\")
            and key.lower() == control.lower() + r"\control\timezoneinformation"
            and isinstance(field, str) and field.isascii() and field.lower() == _NAME.lower()
            and locator == key + " · " + field)


def citation(kind, data):
    from .report import hive_fields
    fields = {k: data[k] for k in FIELDS if type(data.get(k)) in (str, int)}
    if kind == WINDOWS:
        fields.update(hive_fields(data, "SYSTEM"))
    return fields
