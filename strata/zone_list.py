"""Authenticate one Zone.Identifier attribute across a bounded set of FILEs.

Use the observed inventory in both directions. A list alone cannot establish
that its references still belong to this file. Never ask an attached MFT to
expand an attribute list or open the file's unnamed stream.
https://learn.microsoft.com/en-us/windows/win32/devnotes/attribute-list-entry
https://learn.microsoft.com/en-us/windows/win32/devnotes/file-record-segment-header
"""
from dataclasses import replace
from hashlib import sha256
import struct

from dissect.ntfs.exceptions import Error as NtfsError
from dissect.ntfs.mft import MftRecord
from dissect.ntfs.util import segment_reference

from . import attribute_list, zone, zone_ntfs


MAX_RECORDS = 128


def _check_image(record, index, fs):
    """Recheck physical FILE bytes without using a cached or attached record."""
    length = len(record.data)
    if fs._record_size != length:
        raise ValueError("Zone.Identifier FILE size differs from the volume")
    mft = fs.mft.fh
    saved = mft.tell()
    try:
        if mft.seek(index * length) != index * length:
            raise ValueError("Cannot locate listed FILE in this volume")
        raw = mft.read(length)
        if len(raw) != length or MftRecord.from_bytes(raw).data != record.data:
            raise ValueError("Stale or changed FILE in Zone.Identifier attribute list")
    finally:
        mft.seek(saved)


def _attributes(record, ref, base, size, fs):
    """Verify the physical record and its backlink before using any attribute."""
    if record.ntfs is not None:
        raise ValueError("Expected a detached FILE record")
    index, sequence = map(int, ref.split(":"))
    h = record.header
    back = h.BaseFileRecordSegment
    owner = segment_reference(back), back.SequenceNumber
    expected = (0, 0) if ref == base else tuple(map(int, base.split(":")))
    if (not 0 <= index < 2**48 or not 0 < sequence < 2**16 or ref != f"{index}:{sequence}"
            or h.SequenceNumber != sequence or owner != expected or h.Flags != 1
            or len(record.data) != size or size not in (1024, 2048, 4096)
            or h.MultiSectorHeader.Signature != b"FILE"):
        raise ValueError("Invalid or stale Zone.Identifier FILE reference")
    if h.MultiSectorHeader.UpdateSequenceArrayOffset >= 48:
        # NTFS 3.1 stores the low 32 bits of the segment number at byte 44.
        if struct.unpack_from("<I", record.data, 44)[0] != index & 0xffffffff:
            raise ValueError("Zone.Identifier FILE segment number mismatch")
    if fs is not None:
        _check_image(record, index, fs)
    attributes = zone_ntfs._record_bounds(record)
    if not attributes or record.is_reparse_point():
        raise ValueError("Empty or reparse FILE in Zone.Identifier attribute list")
    if len(record.attributes.ATTRIBUTE_LIST) != int(ref == base):
        raise ValueError("Missing or misplaced Zone.Identifier attribute list")
    if len(record.attributes.STANDARD_INFORMATION) != int(ref == base):
        raise ValueError("Missing or misplaced Zone.Identifier file information")
    instances = set()
    for attr in attributes:
        code, length, header = int(attr.type), attr.record_length, attr.header
        if header.Instance in instances or header.FormCode not in (0, 1) or attr.flags:
            raise ValueError("Ambiguous or flagged attribute in listed FILE")
        instances.add(header.Instance)
        if code == 0x20:
            continue  # The attribute list does not describe itself.
        if attr.resident:
            start = header.Form.Resident.ValueOffset
        else:
            start = header.Form.Nonresident.MappingPairsOffset
            if (start < 64 or start >= length or attr.lowest_vcn < 0
                    or attr.highest_vcn < attr.lowest_vcn):
                raise ValueError("Invalid nonresident attribute in listed FILE")
        if (start % 8 or (header.NameLength and (
                header.NameOffset < (24 if attr.resident else 64) or header.NameOffset % 2
                or header.NameOffset + 2 * header.NameLength > start))):
            raise ValueError("Invalid attribute name or value offset in listed FILE")
        if code in (0x10, 0x30) and (header.NameLength or not attr.resident):
            raise ValueError("Invalid file metadata attribute in listed FILE")
        if code == 0x30:
            if attr.size < 66 or 66 + 2 * record.data[attr.offset + start + 64] != attr.size:
                raise ValueError("Invalid FILE_NAME value in listed FILE")
        yield attr


def _resolve(candidate, records, fs):
    base, physical = candidate.identity, candidate.listed_ref
    if (not physical or not 1 <= len(records) <= MAX_RECORDS
            or base not in records or physical not in records):
        raise ValueError("Missing or excessive Zone.Identifier FILE records")
    root = records[base]
    refs = [base] + sorted(ref for ref in records if ref != base)
    fields, names, streams = {}, [], []
    for ref in refs:
        record = records[ref]
        for attr in _attributes(record, ref, base, len(root.data), fs):
            code, label = int(attr.type), attr.name
            # Continuation entries identify extents by VCN and carry zero
            # instead of a physical attribute instance in the list.
            low = attr.lowest_vcn or 0
            key = (code, label, low, ref, 0 if low else attr.header.Instance)
            if key in fields:
                raise ValueError("Duplicate attribute in listed FILEs")
            fields[key] = attr
            if code == 0x80 and label.isascii() and label.lower() == zone.KIND.lower():
                streams.append(key)
        names.extend(a.file_name for a in record.attributes.FILE_NAME if a.flags != 2)

    info = root.attributes.STANDARD_INFORMATION[0]
    if (info.header.size < 36 or info.file_attributes & (0x10 | 0x400 | 0x1000 | 0x4000)
            or not names or any(not n or n in (".", "..") or any(c in n for c in ("/", "\\", ":", "\0"))
                                for n in names)):
        raise ValueError("Invalid or unavailable Zone.Identifier target")
    if len(streams) != 1 or streams[0][2] or streams[0][3] != physical:
        raise ValueError("Missing, duplicate or split listed Zone.Identifier stream")

    entries, context = attribute_list.read(root, fs)
    ends = {}
    for entry in entries:
        key = (entry.type, entry.name, entry.lowest_vcn, f"{entry.segment}:{entry.sequence}", entry.instance)
        attr = fields.pop(key, None)
        if attr is None:
            raise ValueError("Unmatched reference in Zone.Identifier attribute list")
        if entry.lowest_vcn and ends.get(key[:2]) != entry.lowest_vcn:
            raise ValueError("Discontinuous attribute extents in Zone.Identifier attribute list")
        if not attr.resident:
            ends[key[:2]] = attr.highest_vcn + 1
        if key == streams[0]:
            stream, offset = attr, entry.offset
    if fields:
        raise ValueError("Unlisted attributes in Zone.Identifier FILEs")

    owner = records[physical]
    if (candidate.record_hash != sha256(owner.data).digest() or stream.size != candidate.size
            or candidate != zone_ntfs.find(owner, int(physical.split(":")[0]), base)):
        raise ValueError("Changed Zone.Identifier candidate in attribute list")
    data, runs, allocated = zone_ntfs._stream_value(owner, stream)
    context.update({"Stream FILE reference": physical, "Attribute list base": base,
                    "Attribute list FILEs": refs, "Attribute list entry offset": offset,
                    "Stream attribute instance": stream.header.Instance,
                    "Attribute list names": len(names)})
    locator = f"{candidate.locator} · $ATTRIBUTE_LIST {base} entry +{offset}"
    return replace(candidate, name=names[0], locator=locator, error=None, data=data,
                   runs=runs, allocated=allocated), context


def resolve(candidate, records, fs=None):
    """Return a validated physical stream and citations, or raise ValueError."""
    try:
        return _resolve(candidate, records, fs)
    except (NtfsError, OSError, EOFError, OverflowError, IndexError, KeyError, AttributeError,
            TypeError, struct.error) as exc:
        raise ValueError("Cannot verify Zone.Identifier attribute list") from exc
