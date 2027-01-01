"""Shell Link target metadata and Automatic Destinations entry clocks.

Offsets are byte positions within the named stream or relative to a link
header, never physical positions within a compound file.
"""
import re

from . import destlist
from .readers import utc


BASIS = "Unsigned 100 ns ticks since 1601-01-01 00:00:00 UTC"
TARGET_OFFSETS = "From Shell Link start in bytes · creation +28 · access +36 · modification +44"
TARGETS = ("Target creation", "Target access", "Target modification")
ENTRY = "DestList last modified"


def _reading(ticks):
    if not ticks:
        return None, "Zero · unavailable"
    if ticks == 2**64 - 1:
        return None, "All bits set · unavailable"
    try:
        return utc(ticks), "Converted to UTC"
    except OverflowError:
        return None, "Outside supported UTC range"


def record(data, field, ticks, warn, *, entry_offset=None):
    """Capture all 64 bits before converting, including reserved values."""
    data["FILETIME basis"] = BASIS
    if field == ENTRY:
        prefix = "DestList"
        data["DestList FILETIME offset"] = entry_offset + 100
    else:
        prefix = field
        data["Target FILETIME offsets"] = TARGET_OFFSETS
    value, status = _reading(ticks)
    data[prefix + " FILETIME"] = str(ticks)
    data[prefix + " FILETIME status"] = status
    if value or (field != ENTRY and not ticks):
        data[field] = value
    elif ticks and (ticks != 2**64 - 1 or field != ENTRY):
        warn(f"{prefix} FILETIME {status.lower()}. Raw value retained.")


def citation(kind, data):
    """Copy only consistent clock fields into compact cross-case and lead views."""
    if kind not in ("Shortcuts", "Jump Lists") or not isinstance(data, dict):
        return {}
    fields = {}
    for field in ((ENTRY,) if kind == "Jump Lists" else ()) + TARGETS:
        prefix = "DestList" if field == ENTRY else field
        key = prefix + " FILETIME"
        raw = data.get(key)
        if key not in data:
            continue  # Older cases do not record ticks. Never reconstruct them.
        if not isinstance(raw, str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", raw) or int(raw) >= 2**64:
            fields[key + " status"] = "Invalid raw value · verify source"
            continue
        expected = {}
        offset = data.get("DestList offset")
        if field == ENTRY and (type(offset) is not int or not 32 <= offset <= destlist.LIMIT - 114):
            fields[key + " status"] = "Invalid entry offset · verify source"
            continue
        record(expected, field, int(raw), lambda _: None, entry_offset=offset)
        if data.get(field) != expected.get(field) or any(
                type(data.get(k)) is not type(v) or data.get(k) != v for k, v in expected.items()):
            fields[key + " status"] = "Inconsistent clock fields · verify source"
            continue
        if field == ENTRY:
            fields["DestList offset"] = offset
            if data.get("DestList path match") == "Different":
                fields["DestList path match"] = "Different"
                fields["DestList clock role"] = "Different destination · see separate entry"
            else:
                fields["DestList clock role"] = "Entry modification"
        fields.update((k, v) for k, v in expected.items() if v is not None)
    return fields
