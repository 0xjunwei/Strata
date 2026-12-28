"""Bounded projection of macOS InstallHistory.plist. No generic object deserialization."""
from datetime import datetime, timedelta
from decimal import Decimal
import math
import re
import struct
from xml.etree import ElementTree as ET

from . import instants, plist_fields

_MAX_BYTES = 8 << 20
_MAX_RECORDS = 20_000
_MAX_IDS = 128
_LABELS = {"displayName": "Display name", "displayVersion": "Display version", "processName": "Installer label"}
_KEYS = {*_LABELS, "date", "packageIdentifiers"}
_XML_DATE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z")


def _xml(raw):
    root = plist_fields.xml_root(raw)
    if root.tag != "array" or len(root) > _MAX_RECORDS:
        raise ValueError
    return root


def _xml_entry(node):
    row = {}
    for key, v in plist_fields.xml_pairs(node):
        if key == "date":
            row[key] = v.text if v.tag == "date" and not len(v) else None
        elif key == "packageIdentifiers":
            if v.tag != "array" or len(v) > _MAX_IDS:
                raise ValueError
            row[key] = [plist_fields.xml_string(item) for item in v]
        elif key in _LABELS:
            row[key] = plist_fields.xml_string(v)
    return row


class _Binary(plist_fields.Binary):
    def entry(self, index):
        row = {}
        for k, v in self.pairs(index):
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
            reader = _Binary(raw, 2 * _MAX_BYTES)
            entries, parse = reader.refs(reader.root, 10, _MAX_RECORDS), reader.entry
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
