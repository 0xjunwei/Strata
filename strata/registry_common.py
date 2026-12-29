"""Defensive, read-only helpers for offline Registry inventory."""
import re
import struct

from dissect.regf.regf import KEY, VALUE, REG_DWORD, REG_SZ, Error, RegistryHive

from .readers import _filetime

MALFORMED = (Error, EOFError, ValueError, OverflowError, IndexError, AttributeError,
             TypeError, struct.error, NotImplementedError, RecursionError)


class _BoundedHive(RegistryHive):
    def _cell_data(self, offset):
        # A corrupt size of zero would otherwise become a read to EOF.
        self.fh.seek(self._hbin_offset + offset)
        raw, = struct.unpack("<i", self.fh.read(4))
        size = abs(raw)
        if size < 8 or size > 16 * 1024 * 1024:
            raise ValueError("Invalid or oversized Registry cell")
        data = self.fh.read(size - 4)
        if len(data) != size - 4:
            raise ValueError("Truncated Registry cell")
        return raw < 0, data


def checksum(block):
    result = 0
    for value in struct.unpack_from("<127I", block):
        result ^= value
    return result ^ 1 if result in (0, 0xffffffff) else result


def open_hive(stream, warn):
    stream.seek(0)
    block = stream.read(512)
    if len(block) != 512 or block[:4] != b"regf":
        warn("Expected a REGF hive")
        return None
    if checksum(block) != struct.unpack_from("<I", block, 508)[0]:
        warn("Registry base block checksum mismatch. Check the hive against the acquisition")
    try:
        hive = _BoundedHive(stream)
    except (Error, ValueError, EOFError, OverflowError, IndexError, struct.error, NotImplementedError):
        warn("Could not decode Registry hive")
        return None
    if hive.in_transaction:
        warn("Hive has pending transactions. LOG files were not replayed")
    return hive


def key_time_fields(key, location, warn, *, include_missing=False):
    """Shared key metadata only. Preserve invalid ticks and warn before comparing hives."""
    fields = {}
    written = _filetime(key.cell.LastWriteTime, fields, warn, location, "Key last write")
    if written or include_missing:
        fields["Key last write (UTC)"] = written
    return fields


def selected_entries(key, wanted, check, *, children=False):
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


GUID = re.compile(r"\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}")


def guid_keys(parent, check, warn, label, limit):
    """Collect unique GUID keys before trusting any of their values."""
    count = parent.cell.SubKeyCounts[0]
    if count > limit:
        raise ValueError
    nodes = {}
    n = 0
    for n, child in enumerate(parent.subkeys(), 1):
        check()
        if n > count:
            raise ValueError
        guid = child.name
        if not isinstance(guid, str) or not GUID.fullmatch(guid):
            warn(f"Unsupported {label} key omitted")
            continue
        key = guid.lower()
        width = 1 if KEY.COMP_NAME in child.cell.Flags else 2
        if child.cell.NameLength != width*len(guid) or key in nodes:
            nodes[key] = None
            warn(f"Malformed or duplicate {label} GUID omitted")
        else:
            nodes[key] = child
    if n != count:
        raise ValueError
    return [child for child in nodes.values() if child is not None]


def current_control_set(hive, check):
    """Require one literal SYSTEM selection. Never substitute another control set."""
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
    return base, current


def literal_sz(value, limit):
    if value.type != REG_SZ or not 2 <= value.size <= limit or value.size % 2:
        raise ValueError
    raw = value.data
    if len(raw) != value.size:
        raise ValueError
    return raw.decode("utf-16-le").removesuffix("\0")


def program(text):
    """Return only a bounded, unexpanded program token, never its arguments."""
    if not isinstance(text, str) or not text or len(text) > 4096:
        return None
    text = text.strip()
    if not text or any(ord(ch) < 32 for ch in text):
        return None
    if text.startswith('"'):
        path, close, remainder = text[1:].partition('"')
        # Whitespace inside the quotes belongs to the token. Trimming it
        # on a later pass could manufacture a different absolute path.
        if not close or path != path.strip() or (remainder and not remainder[0].isspace()):
            return None
    else:
        path = text.split(maxsplit=1)[0]
    if not re.search(r"\.(?:exe|com|dll|sys|scr|bat|cmd|vbs|ps1|msi)$", path, re.I):
        return None
    # Accept an NT object path or DOS drive without accepting arbitrary URIs,
    # alternate streams, shell operators, options or environment assignments.
    body = re.sub(r"^(?:\\\?\?\\|\\\\\?\\)?(?:[A-Za-z]:[\\/])?", "", path)
    if not body or path.startswith(("-", "/")) or re.search(r'[":*?<>|;&=]', body):
        return None
    return path
