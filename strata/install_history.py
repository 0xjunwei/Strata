"""Bounded projection of macOS InstallHistory.plist. No generic object deserialization."""
from datetime import datetime, timedelta
from decimal import Decimal
import math
import re
import struct
from xml.etree import ElementTree as ET

from . import instants

_MAX_BYTES = 8 << 20
_MAX_RECORDS = 20_000
_MAX_OBJECTS = 250_000
_MAX_IDS = 128
_LABELS = {"displayName": "Display name", "displayVersion": "Display version", "processName": "Installer label"}
_KEYS = {*_LABELS, "date", "packageIdentifiers"}
_XML_DATE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z")


class _Tree(ET.TreeBuilder):
    count = depth = 0

    def start(self, tag, attrs):
        self.count += 1
        self.depth += 1
        if self.count > _MAX_OBJECTS or self.depth > 32 or (attrs and tag != "plist"):
            raise ValueError
        return super().start(tag, attrs)

    def end(self, tag):
        self.depth -= 1
        return super().end(tag)


def _xml(raw):
    # Accept the ordinary Apple plist DOCTYPE, never entity declarations or UTF-16.
    if b"<!ENTITY" in raw or b"\0" in raw:
        raise ValueError
    root = ET.fromstring(raw, parser=ET.XMLParser(encoding="utf-8", target=_Tree()))
    if root.tag != "plist" or len(root) != 1 or root[0].tag != "array" or len(root[0]) > _MAX_RECORDS:
        raise ValueError
    return root[0]


def _string(node):
    if node.tag != "string" or len(node):
        raise ValueError
    return node.text or ""


def _xml_entry(node):
    if node.tag != "dict" or len(node) % 2 or len(node) > 128:
        raise ValueError
    keys, row = set(), {}
    for k, v in zip(node[::2], node[1::2]):
        key = k.text
        if k.tag != "key" or len(k) or not key or key in keys or len(key) > 255:
            raise ValueError
        keys.add(key)
        if key == "date":
            row[key] = v.text if v.tag == "date" and not len(v) else None
        elif key == "packageIdentifiers":
            if v.tag != "array" or len(v) > _MAX_IDS:
                raise ValueError
            row[key] = [_string(item) for item in v]
        elif key in _LABELS:
            row[key] = _string(v)
    return row


class _Binary:
    """Read just the array, dictionaries, selected strings and original CFDate bits.

    Apple CFBinaryPList.c describes the offset table, object references and markers.
    Fixed traversal depth avoids following cycles in unselected values.
    """
    def __init__(self, raw):
        width, self.ref, count, root, table = struct.unpack(">6xBBQQQ", raw[-32:])
        if (width not in (1, 2, 4, 8) or self.ref not in (1, 2, 4, 8)
                or not 1 <= count <= _MAX_OBJECTS or root >= count or table < 9
                or table + width * count != len(raw)-32):
            raise ValueError
        self.raw = memoryview(raw)
        self.offsets = [int.from_bytes(raw[i:i+width], "big") for i in range(table, len(raw)-32, width)]
        ordered = sorted(self.offsets)
        if ordered[0] < 8 or ordered[-1] >= table or len(set(ordered)) != count:
            raise ValueError
        self.ends = dict(zip(ordered, ordered[1:] + [table]))
        self.remaining = 2 * _MAX_BYTES
        self.entries = self.refs(root, 10, _MAX_RECORDS)

    def obj(self, index):
        if index >= len(self.offsets):
            raise ValueError
        pos = self.offsets[index]
        return self.raw[pos:self.ends[pos]]

    def payload(self, index, kind, width, limit):
        obj = self.obj(index)
        if obj[0] >> 4 != kind:
            raise ValueError
        n, start = obj[0] & 15, 1
        if n == 15:
            if len(obj) < 2 or not 0x10 <= obj[1] <= 0x13:
                raise ValueError
            start = 2 + (1 << (obj[1] & 15))
            n = int.from_bytes(obj[2:start], "big")
        size = n * width
        if n > limit or start + size > len(obj):
            raise ValueError
        # Cap work even when many entries refer to the same object.
        self.remaining -= start + size
        if self.remaining < 0:
            raise ValueError
        return obj[start:start+size]

    def refs(self, index, kind, limit):
        raw = self.payload(index, kind, self.ref * (2 if kind == 13 else 1), limit)
        return [int.from_bytes(raw[i:i+self.ref], "big") for i in range(0, len(raw), self.ref)]

    def string(self, index):
        kind = self.obj(index)[0] >> 4
        if kind == 5:
            return bytes(self.payload(index, kind, 1, 255)).decode("ascii")
        if kind == 6:
            return bytes(self.payload(index, kind, 2, 510)).decode("utf-16be")
        raise ValueError

    def entry(self, index):
        refs = self.refs(index, 13, 64)
        mid = len(refs)//2
        keys = [self.string(i) for i in refs[:mid]]
        if len(keys) != len(set(keys)) or "" in keys:
            raise ValueError
        row = {}
        for k, v in zip(keys, refs[mid:]):
            if k not in _KEYS:
                continue
            if k == "date":
                obj = self.obj(v)
                row[k] = bytes(obj[1:9]) if obj[0] == 0x33 and len(obj) >= 9 else None
            elif k == "packageIdentifiers":
                row[k] = [self.string(i) for i in self.refs(v, 10, _MAX_IDS)]
            else:
                row[k] = self.string(v)
        return row


def _clock(value, meta):
    if isinstance(value, bytes):
        seconds, = struct.unpack(">d", value)
        meta.update({"Time basis": "CFDate · seconds since 2001-01-01 UTC",
                     "Recorded timestamp": repr(seconds), "Date bits": value.hex(), "Precision": "Binary64"})
        if not math.isfinite(seconds) or not -63113904000 <= seconds < 252423993600:
            return
        # Use the shortest round-trip decimal representation. Keep the original bits.
        ns = Decimal(repr(seconds)) * 1_000_000_000
        if ns != int(ns):
            return
        whole, nanos = divmod(int(ns), 1_000_000_000)
        instant = datetime(2001, 1, 1) + timedelta(seconds=whole)
        fraction = f"{nanos:09d}"
    elif isinstance(value, str) and re.fullmatch(r"[0-9T:Z.+-]{1,48}", value):
        meta.update({"Time basis": "XML plist date", "Recorded timestamp": value})
        match = _XML_DATE.fullmatch(value)
        if not match:
            return
        instant = datetime.fromisoformat(match[1])
        fraction = match[2] or ""
        meta["Precision"] = f"{len(fraction)} fractional digits" if fraction else "Seconds"
    else:
        return
    if instant.year >= 1601:
        return instant.isoformat(timespec="seconds") + "." + instants.fraction(fraction) + "Z"


def read(stream, emit, warn, *, check):
    check()
    raw = stream.read(_MAX_BYTES+1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("Install history exceeds 8 MiB")
    binary = raw.startswith(b"bplist00")
    try:
        if binary:
            reader = _Binary(raw)
            entries, parse = reader.entries, reader.entry
        else:
            entries, parse = _xml(raw), _xml_entry
    except (ET.ParseError, ValueError, struct.error, LookupError):
        raise ValueError("Malformed or unsupported install history or limit exceeded") from None
    for i, item in enumerate(entries):
        check()
        loc = f"Root array · index {i}"
        if binary and reader.remaining < 0:
            warn("Install history reference limit reached")
            return
        meta = {"Encoding": "Binary plist" if binary else "XML plist",
                "Context": "History only. Verify installation outcome, current state and execution independently."}
        try:
            row = parse(item)
            for k, label in _LABELS.items():
                if value := row.get(k):
                    if len(value) > 255 or not value.isprintable() or not value.strip():
                        raise ValueError
                    meta[label] = value
            identifiers = row.get("packageIdentifiers", [])
            if not all(re.fullmatch(r"[a-zA-Z0-9_.+-]{1,255}", value) for value in identifiers):
                raise ValueError
            if identifiers:
                meta["Package identifiers"] = ", ".join(identifiers)
            name = meta.get("Display name") or (identifiers and identifiers[0])
            if not name:
                raise ValueError
        except ValueError:
            warn(loc + " · malformed install history entry or limit exceeded")
            continue
        try:
            when = _clock(row.get("date"), meta)
        except (ValueError, OverflowError):
            when = None
        if when is None:
            meta["Time status"] = "Absent, invalid, out of range or finer than 1 ns"
            warn(loc + " · unresolved install history date")
        emit(name, "Install history entry recorded", loc, meta, time=when)
