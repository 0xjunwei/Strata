"""Walk a single Shell Link's ExtraData, starting after all StringData.

MS-SHLLINK sections 2.5, 2.5.4, 2.5.6, 2.5.9 and 2.5.10. Each DROID
has a volume GUID followed by an object GUID (MS-DLTW FileLocation).
All offsets refer to this Shell Link except the explicitly labelled child
offsets, which are unverified IDList-relative values. Never resolve them.
"""
import struct
from uuid import UUID


MAX_BLOCKS = 128
_GUID_FIELDS = ("Tracker volume ID", "Tracker file ID", "Birth volume ID", "Birth file ID")


def _string(raw, wide=False):
    unit = 2 if wide else 1
    terminator = bytes(unit)
    for end in range(0, len(raw), unit):
        if raw[end:end+unit] == terminator:
            try:
                value = raw[:end].decode("utf-16-le" if wide else "cp1252")
            except UnicodeDecodeError as exc:
                raise ValueError("invalid string encoding") from exc
            if value and (not value.isprintable() or not value.strip()):
                raise ValueError("invalid control or blank string")
            return value
    raise ValueError("unterminated fixed-length string")


def _tracker(block, pos):
    if struct.unpack_from("<II", block, 8) != (0x58, 0):
        raise ValueError("invalid length or version")
    machine = _string(block[16:32])
    result = {"Tracker offset": pos}
    if machine:
        result["Tracker machine"] = machine
    for index, key in enumerate(_GUID_FIELDS):
        raw = block[32+16*index:48+16*index]
        if any(raw):
            result[key] = str(UUID(bytes_le=raw))
    return result


def _environment(block, pos):
    ansi = _string(block[8:268])
    wide = _string(block[268:], wide=True)
    if not (ansi or wide):
        raise ValueError("empty target")
    result = {"Environment target": wide or ansi, "Environment offset": pos}
    if wide and ansi and ansi != wide:
        result["Environment target ANSI"] = ansi
    return result


def _known(block, pos):
    folder = UUID(bytes_le=block[8:24])
    if not folder.int:
        raise ValueError("empty folder GUID")
    return {"Known folder ID": str(folder), "Known folder offset": pos,
            "Known folder child offset": struct.unpack_from("<I", block, 24)[0]}


def _special(block, pos):
    folder, child = struct.unpack_from("<II", block, 8)
    return {"Special folder ID": folder, "Special folder offset": pos,
            "Special folder child offset": child}


_BLOCKS = {
    0xA0000001: ("EnvironmentVariableDataBlock", 0x314, _environment),
    0xA0000003: ("TrackerDataBlock", 0x60, _tracker),
    0xA0000005: ("SpecialFolderDataBlock", 0x10, _special),
    0xA000000B: ("KnownFolderDataBlock", 0x1C, _known),
}


def parse(data, pos, meta, warn):
    """Add unique, bounded blocks. Never scan for a signature after damage."""
    if type(pos) is not int or not 0 <= pos <= len(data):
        warn("Invalid Shell Link ExtraData offset")
        return
    start = pos
    found, repeated = {}, set()
    count = 0
    while pos < len(data):
        if len(data) - pos < 4:
            if any(data[pos:]):
                warn(f"Truncated ExtraData header at offset {pos}. ExtraData omitted")
                return
            break
        size, = struct.unpack_from("<I", data, pos)
        if size < 4:  # TerminalBlock. A custom Jump List can continue after this.
            break
        if size < 8 or size > len(data) - pos:
            warn(f"Invalid ExtraData size at offset {pos}. ExtraData omitted")
            return
        count += 1
        if count > MAX_BLOCKS:
            warn("Too many Shell Link ExtraData blocks. ExtraData omitted")
            return
        signature, = struct.unpack_from("<I", data, pos+4)
        if signature in _BLOCKS:
            label, expected, reader = _BLOCKS[signature]
            if signature in found:
                if signature not in repeated:
                    warn(f"Duplicate {label} at offset {pos}. All copies omitted")
                    repeated.add(signature)
            else:
                # Count even a malformed copy when establishing uniqueness.
                found[signature] = {}
                if size != expected:
                    warn(f"Invalid {label} size at offset {pos}. Block omitted")
                else:
                    try:
                        found[signature] = reader(data[pos:pos+size], pos)
                    except ValueError as exc:
                        warn(f"Invalid {label} at offset {pos} ({exc}). Block omitted")
        pos += size
    if pos == len(data) and pos != start:
        warn("Shell Link ExtraData ends without a terminal block")
    for signature, values in found.items():
        if signature not in repeated:
            meta.update(values)
