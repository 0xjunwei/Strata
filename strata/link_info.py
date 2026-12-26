"""Read MS-SHLLINK 2.2 LinkInfo, VolumeID and CommonNetworkRelativeLink.

All offsets are relative to the enclosing structure. Strings, network
resources and paths are evidence only. Never resolve them on the examiner's
machine. ANSI text uses Windows-1252 as the source code page is not recorded.
"""
import ntpath
import struct


_DRIVES = ("Unknown", "No root directory", "Removable", "Fixed", "Remote", "CD-ROM", "RAM disk")


class _Block:
    def __init__(self, data, header):
        self.data, self.header = data, header
        self.used = []

    def _claim(self, start, end, field, terminator=0):
        if not self.header <= start < end <= len(self.data):
            raise ValueError(f"Invalid {field} bounds in LinkInfo")
        for previous, stop, width in self.used:
            if previous < end and start < stop:
                # Some writers reuse an existing final NUL for an empty suffix.
                if terminator and start == stop - width and width == terminator and end == stop:
                    continue
                raise ValueError(f"Overlapping {field} in LinkInfo")
        self.used.append((start, end, terminator))

    def structure(self, pos, minimum, label):
        if not self.header <= pos <= len(self.data) - minimum:
            raise ValueError(f"Invalid {label} offset in LinkInfo")
        size, = struct.unpack_from("<I", self.data, pos)
        if size < minimum:
            raise ValueError(f"Invalid {label} size in LinkInfo")
        self._claim(pos, pos + size, label)
        return self.data[pos:pos+size]

    def text(self, pos, wide, label, warn):
        if not self.header <= pos < len(self.data):
            raise ValueError(f"Invalid {label} offset in LinkInfo")
        width = 2 if wide else 1
        # UTF-16 fields can start at odd offsets. Look for aligned code
        # units relative to this field, never a zero byte across two units.
        limit = min(len(self.data), pos + 32768 * width)
        end = self.data.find(b"\0" * width, pos, limit)
        while end >= 0 and (end - pos) % width:
            end = self.data.find(b"\0\0", end + 1, limit)
        if end < 0:
            raise ValueError(f"Unterminated or oversized {label} in LinkInfo")
        self._claim(pos, end + width, label, width)
        raw = self.data[pos:end]
        if wide:
            return raw.decode("utf-16-le")
        try:
            return raw.decode("cp1252")
        except UnicodeDecodeError:
            warn(f"Undefined Windows-1252 bytes in LinkInfo {label}")
            return raw.decode("cp1252", "replace")

    def pair(self, ansi, wide, label, fields, warn):
        text = self.text(ansi, False, label, warn)
        if wide:
            unicode_value = self.text(wide, True, label, warn)
            if text and text != unicode_value:
                fields[label + " (ANSI)"] = text
            text = unicode_value
        fields[label] = text
        return text


def _volume(data, fields, warn):
    size, drive, serial, offset = struct.unpack_from("<4I", data)
    fields["Volume serial"] = f"{serial:08X}"
    fields["Drive type code"] = drive
    fields["Drive type"] = _DRIVES[drive] if drive < len(_DRIVES) else "Unknown"
    if drive >= len(_DRIVES):
        warn("Unrecognized LinkInfo drive type")
    if offset == 0 and size == 16:
        # Retain independently delimited fields in a short unlabeled header.
        warn("VolumeID contains a serial and drive type but no volume label field")
        return
    wide = offset == 20
    if wide:
        if size < 20:
            raise ValueError("Truncated Unicode VolumeID header")
        offset, = struct.unpack_from("<I", data, 16)
    label = _Block(data, 20 if wide else 16).text(offset, wide, "volume label", warn)
    fields["Volume label"] = label


def _network(data, fields, warn):
    size, flags, share, device, provider = struct.unpack_from("<5I", data)
    mapped = bool(flags & 1)
    if flags & ~3:
        warn("Unrecognized CommonNetworkRelativeLink flags")
    if mapped != bool(device):
        raise ValueError("Inconsistent mapped device offset in LinkInfo")
    header = 20
    share_u = device_u = 0
    if share > 20:
        header = 24 if share == 24 and not mapped else 28
        if size < header or share < header:
            raise ValueError("Truncated Unicode network header in LinkInfo")
        share_u, = struct.unpack_from("<I", data, 20)
        if header == 28:
            device_u, = struct.unpack_from("<I", data, 24)
        if not share_u or mapped != bool(device_u):
            raise ValueError("Inconsistent Unicode network offsets in LinkInfo")
    block = _Block(data, header)
    name = block.pair(share, share_u, "Network share", fields, warn)
    if not name:
        raise ValueError("Empty network name in LinkInfo")
    if mapped and not block.pair(device, device_u, "Mapped drive", fields, warn):
        raise ValueError("Empty mapped device name in LinkInfo")
    if flags & 2:
        fields["Network provider type"] = f"0x{provider:08X}"
    elif provider:
        warn("Ignored network provider value without ValidNetType")
    return name


def _append(base, suffix):
    if not suffix:
        return base
    # Joining a drive-absolute suffix would silently discard the base.
    if ntpath.splitdrive(suffix)[0]:
        raise ValueError("LinkInfo common suffix contains a second drive or share")
    relative = suffix.lstrip("\\/")
    if ntpath.splitdrive(relative)[0]:
        raise ValueError("LinkInfo common suffix contains a drive")
    if base.endswith(("\\", "/")):
        return base + relative
    return base + "\\" + relative


def parse(data, pos, meta, warn):
    """Return the preferred path and the first byte after the full LinkInfo."""
    if type(pos) is not int or not 0 <= pos <= len(data) - 28:
        raise ValueError("Truncated LinkInfo header")
    size, header, flags, volume, base, network, suffix = struct.unpack_from("<7I", data, pos)
    if not header <= size <= len(data) - pos or (header != 28 and header < 36):
        raise ValueError("Invalid LinkInfo size or header")
    block = _Block(data[pos:pos+size], header)
    base_u, suffix_u = struct.unpack_from("<II", block.data, 28) if header >= 36 else (0, 0)
    fields = {"LinkInfo flags": hex(flags)}
    if flags & ~3:
        warn("Unrecognized LinkInfo flags")
    if not flags & 1 and (volume or base or base_u):
        raise ValueError("Unexpected local path or volume offset in LinkInfo")
    if not flags & 2 and network:
        raise ValueError("Unexpected network offset in LinkInfo")
    local = share = ""
    if flags & 1:
        _volume(block.structure(volume, 16, "VolumeID"), fields, warn)
        local = block.pair(base, base_u, "Local base path", fields, warn)
        if not local:
            raise ValueError("Empty local base path in LinkInfo")
    if flags & 2:
        share = _network(block.structure(network, 20, "CommonNetworkRelativeLink"), fields, warn)
    tail = block.pair(suffix, suffix_u, "Common suffix", fields, warn)
    if share:
        fields["Network path"] = _append(share, tail)
    path = _append(local, tail) if local else fields.get("Network path", "")
    if path:
        fields["Path type"] = "Local" if local else "Network"
    meta.update(fields)
    return path, pos + size
