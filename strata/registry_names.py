r"""Read only the name settings selected by SYSTEM\Select\Current in the offline hive."""
import struct

from dissect.regf.regf import REG_DWORD

from . import configured_names as names
from .registry_common import MALFORMED, key_time_fields, literal_sz, open_hive, selected_entries


def read(stream, emit, warn, *, check):
    check()
    try:
        hive = open_hive(stream, warn)
        if hive is None:
            return
        root = hive.root()
        select = selected_entries(root, ("Select",), check, children=True)["select"]
        value = selected_entries(select, ("Current",), check)["current"]
        if value.type != REG_DWORD or value.size != 4:
            raise ValueError
        current, = struct.unpack("<I", value.data)
        if not 1 <= current <= 999:
            raise ValueError
        control = f"ControlSet{current:03d}"
        base = selected_entries(root, (control,), check, children=True)[control.lower()]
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
                node = selected_entries(node, (part,), check, children=True)[part.lower()]
                if node is None:
                    break
                path += "\\" + node.name
            if node is None:
                continue
            values = selected_entries(node, fields, check)
            clock = key_time_fields(node, path, warn)
            clock["Key last write FILETIME"] = str(node.cell.LastWriteTime & ((1 << 64) - 1))
        except MALFORMED:
            warn(f"Unreadable or ambiguous name settings at {control}\\{suffix}")
            continue
        for field, value in values.items():
            if value is None:
                continue
            try:
                text = literal_sz(value, 128)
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
