"""Defensive, read-only helpers for offline Registry inventory."""
import re
import struct

from dissect.regf.regf import Error, RegistryHive

from .readers import utc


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


def timestamp(key):
    """Keep all seven fractional digits. A key time cannot date one value."""
    try:
        ticks = key.cell.LastWriteTime
        return utc(ticks) if ticks > 0 else None
    except (OverflowError, ValueError):
        return None


def program(text):
    """Return only a bounded, unexpanded program token, never its arguments."""
    if not isinstance(text, str) or not text or len(text) > 4096:
        return None
    text = text.strip()
    if not text or any(ord(ch) < 32 for ch in text):
        return None
    if text.startswith('"'):
        path, close, remainder = text[1:].partition('"')
        if not close or (remainder and not remainder[0].isspace()):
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
