r"""Read only the name settings selected by SYSTEM\Select\Current in the offline hive."""
import struct

from dissect.regf.regf import KEY, VALUE, REG_DWORD, REG_SZ

from . import configured_names as names
from .registry_common import MALFORMED, key_time_fields, open_hive


def _selected(key, wanted, check, *, children=False):
    """Only use unique literal ASCII matches from a complete, bounded list."""
    limit = 65536 if children else 4096
    count = key.cell.SubKeyCounts[0] if children else key.cell.ValueList.Count
    if count > limit:
        raise ValueError
    selected = {name.lower(): None for name in wanted}
    entries = key.subkeys() if children else key.values()
    n = 0
    for n, item in enumerate(entries, 1):
        check()
        if n > count:
            raise ValueError
        name = item.name
        if not isinstance(name, str):
            raise ValueError
        if name.isascii() and name.lower() in selected:
            # The decoder can ignore an odd trailing byte in a wide name.
            compressed = (KEY if children else VALUE).COMP_NAME in item.cell.Flags
            if item.cell.NameLength != len(name) * (1 if compressed else 2) or selected[name.lower()] is not None:
                raise ValueError
            selected[name.lower()] = item
    if n != count:
        raise ValueError
    return selected


def _setting(value):
    if value.type != REG_SZ or not 2 <= value.size <= 128 or value.size % 2:
        raise ValueError
    raw = value.data
    if len(raw) != value.size:
        raise ValueError
    return raw.decode("utf-16-le").removesuffix("\0")


def read(stream, emit, warn, *, check):
    check()
    try:
        hive = open_hive(stream, warn)
        if hive is None:
            return
        root = hive.root()
        select = _selected(root, ("Select",), check, children=True)["select"]
        value = _selected(select, ("Current",), check)["current"]
        if value.type != REG_DWORD or value.size != 4:
            raise ValueError
        current, = struct.unpack("<I", value.data)
        if not 1 <= current <= 999:
            raise ValueError
        control = f"ControlSet{current:03d}"
        base = _selected(root, (control,), check, children=True)[control.lower()]
        if base is None:
            raise ValueError
    except MALFORMED:
        warn(r"Missing, invalid or ambiguous SYSTEM Select\Current or selected control set. Names omitted.")
        return

    for suffix, fields in names.WINDOWS_KEYS.items():
        check()
        node, path = base, base.name
        try:
            for part in suffix.split("\\"):
                node = _selected(node, (part,), check, children=True)[part.lower()]
                if node is None:
                    break
                path += "\\" + node.name
            if node is None:
                continue
            values = _selected(node, fields, check)
            clock = key_time_fields(node, path, warn)
            clock["Key last write FILETIME"] = str(node.cell.LastWriteTime & ((1 << 64) - 1))
        except MALFORMED:
            warn(f"Unreadable or ambiguous name settings at {control}\\{suffix}")
            continue
        for field, value in values.items():
            if value is None:
                continue
            try:
                text = _setting(value)
                label = names.windows_role(base.name, path, value.name, text)
                if not label:
                    raise ValueError
            except MALFORMED:
                warn(f"Invalid or unsupported REG_SZ at {path} · {field}")
                continue
            emit(text, names.ACTION, path + " · " + value.name, {
                "Configured name": text, "Name role": label, "Setting": value.name,
                "Control set": base.name, "Select Current": current, "Registry key": path,
                "Encoding": "REG_SZ · UTF-16LE", "Time status": "Undated", **clock,
                "Context": "A key last write can reflect other changes. A setting alone cannot date a rename "
                           "or establish which name was in use.",
            })
