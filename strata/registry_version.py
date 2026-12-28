"""Read version declarations from the offline SOFTWARE hive without inferring a Windows release."""
import re
import struct

from dissect.regf.regf import REG_DWORD

from .registry_common import MALFORMED, key_time_fields, literal_sz, open_hive, selected_entries

KIND = "Windows OS version"
ACTION = "Windows version declared"
KEY = r"Microsoft\Windows NT\CurrentVersion"
# Preserve the raw names next to the values. Do not copy other CurrentVersion fields.
VALUES = ("ProductName", "DisplayVersion", "EditionID", "InstallationType",
          "CurrentBuild", "CurrentBuildNumber", "UBR")
BUILDS = ("CurrentBuild", "CurrentBuildNumber")
CONTEXT = ("Windows product labels can be stale. Check both build values and UBR separately. "
           "The key last write cannot date installation or identify the booted system.")


def _valid(field, value):
    if field == "UBR":
        return type(value) is int and 0 <= value <= 0xffffffff
    if not isinstance(value, str) or not 1 <= len(value) <= 128:
        return False
    if field in BUILDS:
        return bool(re.fullmatch("[0-9]{1,10}", value))
    return value.isprintable() and value == value.strip()


def _target(fields):
    return fields.get("ProductName") or fields.get("CurrentBuild") or fields.get("CurrentBuildNumber")


def verified_fields(action, time, locator, path, data):
    """Keep exact comparisons scoped to supported fields from one undated declaration."""
    if (action != ACTION or time is not None or not isinstance(locator, str) or not locator.isascii()
            or locator.lower() != KEY.lower() or data.get("Registry key") != locator
            or data.get("Time status") != "Undated" or "Computer" in data):
        return {}
    fields = {k: data[k] for k in VALUES if k in data}
    raw = data.get("Value names")
    if (not _target(fields) or path != _target(fields) or not isinstance(raw, str) or not raw.isascii()
            or raw.lower() != ", ".join(fields).lower()
            or not all(_valid(k, v) for k, v in fields.items())):
        return {}
    return fields


def read(stream, emit, warn, *, check):
    check()
    try:
        hive = open_hive(stream, warn)
        if hive is None:
            return
        node, parts = hive.root(), []
        for part in KEY.split("\\"):
            node = selected_entries(node, (part,), check, children=True)[part.lower()]
            if node is None:
                return
            parts.append(node.name)
        key = "\\".join(parts)
        values = selected_entries(node, VALUES, check)
        clock = key_time_fields(node, key, warn)
        clock["Key last write FILETIME"] = str(node.cell.LastWriteTime & ((1 << 64) - 1))
    except MALFORMED:
        warn("Unreadable or ambiguous SOFTWARE CurrentVersion key or values. Version omitted.")
        return

    fields, labels = {}, []
    for name in VALUES:
        check()
        value = values[name.lower()]
        if value is None:
            continue
        try:
            if name == "UBR":
                if value.type != REG_DWORD or value.size != 4:
                    raise ValueError
                item, = struct.unpack("<I", value.data)
            else:
                item = literal_sz(value, 258)
            if not _valid(name, item):
                raise ValueError
        except MALFORMED:
            warn(f"Invalid or unsupported CurrentVersion value omitted · {name}")
            continue
        fields[name] = item
        labels.append(value.name)
    target = _target(fields)
    if not target:
        if fields:
            warn("No usable ProductName or build number. Version omitted.")
        return
    if all(k in fields for k in BUILDS) and fields["CurrentBuild"] != fields["CurrentBuildNumber"]:
        warn("CurrentBuild and CurrentBuildNumber differ. Verify both in the original SOFTWARE hive.")
    emit(target, ACTION, key, {
        **fields, "Registry key": key, "Value names": ", ".join(labels), "Time status": "Undated",
        "Context": CONTEXT, **clock,
    })
