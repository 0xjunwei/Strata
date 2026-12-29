r"""Offline SYSTEM\ControlSetNNN\Control\Windows\ShutdownTime observation."""
import struct

from dissect.regf.regf import REG_BINARY

from .readers import _filetime
from .registry_common import MALFORMED, current_control_set, key_time_fields, open_hive, selected_entries

KIND = "Windows shutdown clock"
ACTION = "ShutdownTime value recorded"


def _data(hive, value):
    """An eight-byte FILETIME must occupy an allocated, external data cell."""
    if value.type != REG_BINARY or value.cell.DataLength != 8:
        raise ValueError
    offset = value.cell.Data
    if offset % 8 or offset + 16 > hive.header.Length:
        raise ValueError
    allocated, data = hive._cell_data(offset)
    if not allocated or len(data) < 8:
        raise ValueError
    return data[:8], hive._hbin_offset + offset + 4


def read(stream, emit, warn, *, check):
    check()
    try:
        hive = open_hive(stream, warn)
        if hive is None:
            return
        node, current = current_control_set(hive, check)
    except MALFORMED:
        warn(r"Missing, invalid or ambiguous SYSTEM Select\Current or selected control set. ShutdownTime omitted.")
        return

    control = path = node.name
    try:
        for key in ("Control", "Windows"):
            node = selected_entries(node, (key,), check, children=True)[key.lower()]
            if node is None:
                return
            path += "\\" + node.name
        value = selected_entries(node, ("ShutdownTime",), check)["shutdowntime"]
        if value is None:
            return
        raw, offset = _data(hive, value)
        fields = key_time_fields(node, path, warn)
        fields["Key last write FILETIME"] = str(node.cell.LastWriteTime & ((1 << 64) - 1))
    except MALFORMED:
        warn(rf"Invalid or ambiguous {control}\Control\Windows · ShutdownTime. Expected one 8-byte REG_BINARY.")
        return

    locator = path + " · " + value.name
    ticks, = struct.unpack("<Q", raw)
    when = _filetime(ticks, fields, warn, locator)
    if not ticks:
        warn(locator + " · Unset FILETIME. Raw value retained.")
    fields.update({
        "Select Current": current, "Control set": control, "Registry key": path,
        "Value name": value.name, "Encoding": "REG_BINARY · little-endian FILETIME",
        "Value bytes (hex)": raw.hex(), "Data offset in hive view": offset,
        "Time basis": "ShutdownTime · 100 ns ticks since 1601-01-01 UTC",
        "Time status": "Decoded" if when else "Outside supported UTC range" if ticks else "Unset",
        "Context": "The key last write covers the whole key. Verify the hive view and host separately. "
                   "This value alone cannot establish a clean shutdown or the computer's next start.",
    })
    emit("ShutdownTime", ACTION, locator, fields, time=when)
