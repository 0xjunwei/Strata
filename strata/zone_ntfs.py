"""Collect Zone.Identifier from live FILE records without resolving a path.

The record supplied by readers.mft has already undergone NTFS sector fixups.
Keep each resident value or nonresident mapping inside its own $DATA attribute.
See https://learn.microsoft.com/en-us/windows/win32/devnotes/attribute-record-header
"""
from dataclasses import dataclass
from hashlib import sha256
import os
import struct

from dissect.ntfs.exceptions import Error as NtfsError
from dissect.ntfs.util import segment_reference

from . import zone


@dataclass(frozen=True, slots=True)
class Candidate:
    identity: str
    locator: str
    name: str
    size: int
    data: bytes | None = None
    error: str | None = None
    record_hash: bytes = b""
    runs: tuple[tuple[int, int], ...] = ()
    allocated: int = 0
    # Physical owner when an attribute list links this stream to a base
    # record. The base remains the file identity, even on an extension.
    listed_ref: str | None = None


def _mapping(raw, highest):
    """Read only complete, allocated mapping pairs up to the attribute boundary."""
    pos = lcn = vcn = 0
    runs = []
    while pos < len(raw):
        code = raw[pos]
        pos += 1
        if not code:
            if not runs or vcn != highest + 1:
                raise ValueError("Incomplete Zone.Identifier data runs")
            ordered = sorted(runs)
            if any(start + count > following for (start, count), (following, _) in zip(ordered, ordered[1:])):
                raise ValueError("Overlapping Zone.Identifier data runs")
            return tuple(runs)
        length_size, delta_size = code & 15, code >> 4
        end = pos + length_size + delta_size
        if not (1 <= length_size <= 8 and 1 <= delta_size <= 8 and end <= len(raw)):
            raise ValueError("Invalid or sparse Zone.Identifier data run")
        count = int.from_bytes(raw[pos:pos + length_size], "little", signed=True)
        lcn += int.from_bytes(raw[pos + length_size:end], "little", signed=True)
        pos = end
        vcn += count
        if count < 1 or lcn < 1 or vcn > highest + 1:
            raise ValueError("Invalid Zone.Identifier data run")
        runs.append((lcn, count))
    raise ValueError("Unterminated Zone.Identifier data runs")


def _validate(record, index, identity, name, stream):
    h = record.header
    if h.BaseFileRecordSegment.SequenceNumber or segment_reference(h.BaseFileRecordSegment):
        raise ValueError("Zone.Identifier in an extension FILE requires attribute list verification")
    if not h.SequenceNumber or identity != f"{index}:{h.SequenceNumber}":
        raise ValueError("Invalid Zone.Identifier file reference")
    if not (h.Flags & 1) or record.is_dir():
        raise ValueError("Zone.Identifier is not on an allocated file")
    if record.attributes.ATTRIBUTE_LIST:
        raise ValueError("Zone.Identifier requires attribute list verification")
    if record.is_reparse_point():
        raise ValueError("Skipped Zone.Identifier on a reparse point")
    info = record.attributes.STANDARD_INFORMATION
    if (len(info) != 1 or not info[0].resident or info[0].header.size < 36
            or info[0].file_attributes & (0x10 | 0x400 | 0x1000 | 0x4000)):
        raise ValueError("Missing or ambiguous file information, directory, reparse, offline or encrypted file")
    if not name or name in (".", "..") or any(c in name for c in ("/", "\\", ":", "\0")):
        raise ValueError("Missing or invalid Zone.Identifier target name")
    _record_bounds(record, stream)
    return _stream_value(record, stream)


def _record_bounds(record, stream=None):
    # Do not let a malformed size or offset direct us into record slack or
    # a different attribute. Require a complete walk through the end marker.
    h = record.header
    pos = h.FirstAttributeOffset
    usa = h.MultiSectorHeader
    if (not 48 <= pos < h.BytesInUse <= h.BytesAllocated == len(record.data)
            or usa.UpdateSequenceArraySize != len(record.data) // 512 + 1
            or not 42 <= usa.UpdateSequenceArrayOffset <= pos - 2 * usa.UpdateSequenceArraySize):
        raise ValueError("Invalid Zone.Identifier FILE record bounds")
    attrs = [a.header for values in record.attributes.values() for a in values]
    for attr in sorted(attrs, key=lambda a: a.offset):
        if (attr.offset != pos or pos % 8 or attr.record_length % 8
                or attr.record_length < (24 if attr.resident else 64)):
            raise ValueError("Invalid FILE attribute boundaries")
        if stream is not None and attr is not stream and attr.header.Instance == stream.header.Instance:
            raise ValueError("Ambiguous Zone.Identifier attribute instance")
        if attr.resident and attr is not stream:
            start = attr.header.Form.Resident.ValueOffset
            if start < 24 or start + attr.size > attr.record_length:
                raise ValueError("Invalid resident FILE attribute bounds")
        pos += attr.record_length
    if pos + 4 > h.BytesInUse or record.data[pos:pos+4] != b"\xff" * 4:
        raise ValueError("Invalid FILE attribute end marker")
    return attrs


def _stream_value(record, stream):
    if stream.header.FormCode not in (0, 1) or stream.flags:
        raise ValueError("Unsupported Zone.Identifier attribute form, compression, encryption or sparse flags")
    if not 0 < stream.size <= zone.LIMIT:
        raise ValueError("Empty, invalid or oversized Zone.Identifier (limit 64 KiB)")
    offset = stream.header.NameOffset
    after_name = offset + stream.header.NameLength * 2
    if offset < (24 if stream.resident else 64) or offset % 2:
        raise ValueError("Invalid Zone.Identifier name offset")
    raw = record.data[stream.offset:stream.offset + stream.record_length]
    if stream.resident:
        start = stream.header.Form.Resident.ValueOffset
        if start < after_name or start + stream.size > len(raw):
            raise ValueError("Invalid resident Zone.Identifier value bounds")
        return bytes(raw[start:start + stream.size]), (), 0
    form = stream.header.Form.Nonresident
    start = form.MappingPairsOffset
    if (start < after_name or stream.lowest_vcn != 0 or stream.compression_unit
            or not stream.size <= form.ValidDataLength <= form.AllocatedLength):
        raise ValueError("Invalid, partial or uninitialized nonresident Zone.Identifier")
    return None, _mapping(raw[start:], stream.highest_vcn), form.AllocatedLength


def find(record, index, identity):
    """Return at most one candidate per FILE record, independent of hard links."""
    matches = []
    for attr in record.attributes.DATA:
        header = attr.header
        if header.header.NameLength == len(zone.KIND):
            label = header.name
            if label.isascii() and label.lower() == zone.KIND.lower():
                matches.append(header)
    if not matches:
        return None
    stream = matches[0]
    locator = (f"FILE {index} · offset {index * len(record.data)} · "
               f"$DATA:{stream.name} · instance {stream.header.Instance} · attribute +{stream.offset}")
    name = next((a.file_name for a in record.attributes.FILE_NAME if a.flags != 2), "")
    try:
        if len(matches) != 1:
            raise ValueError("Duplicate Zone.Identifier attributes on the same file")
        data, runs, allocated = _validate(record, index, identity, name, stream)
    except ValueError as exc:
        base = record.header.BaseFileRecordSegment
        if base.SequenceNumber or segment_reference(base) or record.attributes.ATTRIBUTE_LIST:
            return Candidate(identity, locator, name, stream.size, error=str(exc),
                             record_hash=sha256(record.data).digest(),
                             listed_ref=f"{index}:{record.header.SequenceNumber}")
        return Candidate(identity, locator, name, stream.size, error=str(exc))
    return Candidate(identity, locator, name, stream.size, data, record_hash=sha256(record.data).digest(),
                     runs=runs, allocated=allocated)


def _read(candidate, fs):
    if candidate.error:
        raise ValueError(candidate.error)
    if not 0 < candidate.size <= zone.LIMIT:
        raise ValueError("Invalid Zone.Identifier stream size")
    if fs is not None:
        index, seq = map(int, (candidate.listed_ref or candidate.identity).split(":"))
        current = fs.mft.get(index)
        if (current.segment != index or current.header.SequenceNumber != seq
                or sha256(current.data).digest() != candidate.record_hash):
            raise ValueError("Stale or changed Zone.Identifier FILE record")
    if candidate.data is not None:
        if len(candidate.data) != candidate.size:
            raise ValueError("Incomplete resident Zone.Identifier")
        return candidate.data
    if fs is None:
        raise ValueError("Nonresident Zone.Identifier requires a disk image")
    cluster = fs.cluster_size
    if (cluster < 512 or cluster & (cluster - 1)
            or sum(count for _, count in candidate.runs) * cluster != candidate.allocated):
        raise ValueError("Zone.Identifier allocation does not match the volume geometry")
    limit = min(fs.fh.seek(0, os.SEEK_END), fs.boot_sector.NumberSectors * fs.sector_size)
    if any((start + count) * cluster > limit for start, count in candidate.runs):
        raise ValueError("Zone.Identifier data run outside NTFS volume")
    # Read only initialized logical bytes. Never read allocation slack or
    # implicitly fall back to opening the unnamed stream of this file.
    out = bytearray()
    for start, count in candidate.runs:
        amount = min(count * cluster, candidate.size - len(out))
        if not amount:
            break
        fs.fh.seek(start * cluster)
        block = fs.fh.read(amount)
        if len(block) != amount:
            raise ValueError("Incomplete nonresident Zone.Identifier")
        out.extend(block)
    if len(out) != candidate.size:
        raise ValueError("Incomplete Zone.Identifier mapping")
    return bytes(out)


def read_bytes(candidate, fs=None):
    """Return the exact named stream bytes, or a coverage warning via ValueError."""
    try:
        return _read(candidate, fs)
    except (NtfsError, OSError, EOFError, IndexError, OverflowError, AttributeError, struct.error) as exc:
        raise ValueError("Cannot verify or read Zone.Identifier from this volume") from exc
