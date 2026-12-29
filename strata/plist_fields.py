"""Bounded access to selected plist fields without walking unselected values."""
from datetime import datetime, timedelta
from decimal import Decimal
import math
import re
import struct
from xml.etree import ElementTree as ET

from . import instants

_MAX_OBJECTS = 250_000
_XML_DATE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z")


def clock(value, meta):
    """Record the original date and return canonical UTC when representable."""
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


def xml_root(raw):
    # Accept the ordinary Apple plist DOCTYPE, never entity declarations or UTF-16.
    if b"<!ENTITY" in raw or b"\0" in raw:
        raise ValueError
    root = ET.fromstring(raw, parser=ET.XMLParser(encoding="utf-8", target=_Tree()))
    if root.tag != "plist" or len(root) != 1:
        raise ValueError
    return root[0]


def xml_string(node):
    if node.tag != "string" or len(node):
        raise ValueError
    return node.text or ""


def xml_pairs(node):
    if node.tag != "dict" or len(node) % 2 or len(node) > 128:
        raise ValueError
    keys = set()
    for k, v in zip(node[::2], node[1::2]):
        key = k.text
        if k.tag != "key" or len(k) or not key or key in keys or len(key) > 255:
            raise ValueError
        keys.add(key)
        yield key, v


class Binary:
    """Read just the array, dictionaries, selected strings and original CFDate bits.

    Apple CFBinaryPList.c describes the offset table, object references and markers.
    Fixed traversal depth avoids following cycles in unselected values.
    """
    def __init__(self, raw, budget):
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
        self.remaining = budget
        self.root = root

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

    def string(self, index, limit=255):
        kind = self.obj(index)[0] >> 4
        if kind == 5:
            return bytes(self.payload(index, kind, 1, limit)).decode("ascii")
        if kind == 6:
            return bytes(self.payload(index, kind, 2, limit * 2)).decode("utf-16be")
        raise ValueError

    def pairs(self, index):
        refs = self.refs(index, 13, 64)
        mid = len(refs)//2
        keys = [self.string(i) for i in refs[:mid]]
        if len(keys) != len(set(keys)) or "" in keys:
            raise ValueError
        return zip(keys, refs[mid:])
