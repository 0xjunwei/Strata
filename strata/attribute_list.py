"""Read one NTFS 3.x $ATTRIBUTE_LIST without following its FILE references.

The caller supplies a detached, sector-fixed MftRecord and verifies membership
against the base and extension records. The list bytes are independently
bounded and hashed here. See Microsoft's ATTRIBUTE_LIST_ENTRY and
ATTRIBUTE_RECORD_HEADER specifications and Linux fs/ntfs/layout.h.
"""
from dataclasses import dataclass
from hashlib import sha256
import os
import struct

from dissect.ntfs.exceptions import Error as NtfsError


LIMIT = 256 * 1024
MAX_ENTRIES = 4096
_ENTRY = struct.Struct("<IHBBqQH")


@dataclass(frozen=True, slots=True)
class Entry:
    type: int
    name: str
    lowest_vcn: int
    segment: int
    sequence: int
    instance: int
    offset: int


def _entries(data):
    if not 0 < len(data) <= LIMIT or len(data) % 8:
        raise ValueError("Invalid $ATTRIBUTE_LIST length")
    entries, initial, sequences, extents = [], set(), {}, {}
    pos = 0
    while pos < len(data):
        if len(entries) >= MAX_ENTRIES or pos + _ENTRY.size > len(data):
            raise ValueError("Excessive or truncated $ATTRIBUTE_LIST entries")
        kind, length, chars, start, vcn, ref, instance = _ENTRY.unpack_from(data, pos)
        expected = (_ENTRY.size + chars * 2 + 7) & ~7
        # Unnamed entries use either zero or the position after the header.
        if (length != expected or pos + length > len(data)
                or start != _ENTRY.size and (chars != 0 or start != 0)):
            raise ValueError("Invalid $ATTRIBUTE_LIST entry length or name offset")
        if (kind < 0x10 or kind > 0x100 or kind % 16 or kind == 0x20
                or entries and kind < entries[-1].type):
            raise ValueError("Invalid or unordered $ATTRIBUTE_LIST type")
        try:
            name = data[pos+start:pos+start+chars*2].decode("utf-16-le")
        except UnicodeDecodeError as exc:
            raise ValueError("Invalid $ATTRIBUTE_LIST name encoding") from exc
        if "\0" in name or (not name and entries and kind == entries[-1].type and entries[-1].name):
            raise ValueError("Invalid or unordered $ATTRIBUTE_LIST name")
        segment, sequence = ref & ((1 << 48) - 1), ref >> 48
        if not sequence or sequences.setdefault(segment, sequence) != sequence:
            raise ValueError("Invalid or conflicting $ATTRIBUTE_LIST sequence")
        # Distinct hard links can have multiple unnamed $FILE_NAME attributes.
        # Compare exact names. Reproducing volume collation requires $UpCase.
        key = kind, name
        if vcn == 0:
            if (segment, instance) in initial or (key in extents and key != (0x30, "")):
                raise ValueError("Duplicate $ATTRIBUTE_LIST entry")
            initial.add((segment, instance))
        elif (instance or key not in extents or vcn <= extents[key] or kind == 0x30
              or entries[-1].name != name):
            raise ValueError("Invalid $ATTRIBUTE_LIST continuation")
        extents[key] = vcn
        entries.append(Entry(kind, name, vcn, segment, sequence, instance, pos))
        pos += length
    return entries


def _runs(data, clusters, volume):
    """Validate every run including allocation beyond the logical end before I/O."""
    pos = lcn = count = 0
    runs = []
    while pos < len(data):
        code = data[pos]
        pos += 1
        if not code:
            if count != clusters:
                raise ValueError("Incomplete $ATTRIBUTE_LIST mapping")
            ordered = sorted(runs)
            if any(a + n > b for (a, n), (b, _) in zip(ordered, ordered[1:])):
                raise ValueError("Overlapping $ATTRIBUTE_LIST mapping")
            return runs
        size, delta = code & 15, code >> 4
        end = pos + size + delta
        if not (1 <= size <= 8 and 1 <= delta <= 8 and end <= len(data)):
            raise ValueError("Sparse or truncated $ATTRIBUTE_LIST mapping")
        length = int.from_bytes(data[pos:pos+size], "little", signed=True)
        lcn += int.from_bytes(data[pos+size:end], "little", signed=True)
        count += length
        if length < 1 or lcn < 1 or count > clusters or lcn + length > volume:
            raise ValueError("Invalid or out-of-volume $ATTRIBUTE_LIST mapping")
        runs.append((lcn, length))
        pos = end
    raise ValueError("Unterminated $ATTRIBUTE_LIST mapping")


def _nonresident(raw, fs):
    if fs is None:
        raise ValueError("Nonresident $ATTRIBUTE_LIST requires a disk image")
    low, high, start, compression, _, allocation, size, valid = struct.unpack_from("<qqHHIqqq", raw, 16)
    cluster, sector = fs.cluster_size, fs.sector_size
    if (not 512 <= sector <= 4096 or sector & (sector - 1) or not sector <= cluster <= 2**21
            or cluster & (cluster - 1)):
        raise ValueError("Invalid $ATTRIBUTE_LIST volume geometry")
    if (low or high < 0 or start < 64 or start % 8 or compression or not 0 < size <= LIMIT
            or size % 8 or not size <= valid <= allocation or allocation != (high + 1) * cluster):
        raise ValueError("Unsupported or incomplete nonresident $ATTRIBUTE_LIST")
    stream = fs.fh
    saved = stream.tell()
    try:
        volume = min(stream.seek(0, os.SEEK_END), fs.boot_sector.NumberSectors * sector)
        runs = _runs(raw[start:], high + 1, volume // cluster)
        out = bytearray()
        for lcn, count in runs:
            remaining = size - len(out)
            if not remaining:
                break
            stream.seek(lcn * cluster)
            wanted = min(remaining, count * cluster)
            block = stream.read(wanted)
            if len(block) != wanted:
                raise ValueError("Incomplete $ATTRIBUTE_LIST read")
            out.extend(block)
        if len(out) != size:
            raise ValueError("Incomplete $ATTRIBUTE_LIST value")
        return bytes(out)
    finally:
        stream.seek(saved)


def _header(record):
    # Walk the fixed-up bytes directly. Never ask an attached MFT parser to
    # resolve the very references this reader is supposed to authenticate.
    data, head = record.data, record.header
    pos, end = head.FirstAttributeOffset, head.BytesInUse
    if not 48 <= pos < end <= head.BytesAllocated == len(data) or pos % 8:
        raise ValueError("Invalid FILE bounds for $ATTRIBUTE_LIST")
    found = None
    while pos + 4 <= end:
        kind, = struct.unpack_from("<I", data, pos)
        if kind == 0xffffffff:
            if found is None:
                raise ValueError("Missing $ATTRIBUTE_LIST")
            return found
        if pos + 16 > end:
            break
        _, length, form, chars, _, flags, instance = struct.unpack_from("<IIBBHHH", data, pos)
        if (form not in (0, 1) or length < (64 if form else 24) or length % 8 or pos + length > end):
            raise ValueError("Invalid FILE attribute bounds for $ATTRIBUTE_LIST")
        if kind == 0x20:
            if found is not None or flags or chars:
                raise ValueError("Duplicate, named or flagged $ATTRIBUTE_LIST")
            found = (pos, instance, form, data[pos:pos+length])
        pos += length
    raise ValueError("Truncated FILE attributes for $ATTRIBUTE_LIST")


def read(record, fs=None):
    """Return (entries, provenance), or raise ValueError without partial results."""
    try:
        offset, instance, form, raw = _header(record)
        if form:
            data = _nonresident(raw, fs)
        else:
            size, start = struct.unpack_from("<IH", raw, 16)
            if start < 24 or start % 8 or start + size > len(raw):
                raise ValueError("Invalid resident $ATTRIBUTE_LIST value bounds")
            data = raw[start:start+size]
        entries = _entries(data)
    except (NtfsError, OSError, EOFError, OverflowError, IndexError, AttributeError, TypeError,
            struct.error) as exc:
        raise ValueError("Cannot verify $ATTRIBUTE_LIST") from exc
    return entries, {"Attribute list SHA-256": sha256(data).hexdigest(),
                     "Attribute list storage": "Nonresident" if form else "Resident",
                     "Attribute list instance": instance, "Attribute list bytes": len(data),
                     "Attribute list entries": len(entries), "Attribute list offset": offset}
