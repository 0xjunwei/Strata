"""Generate an offline, synthetic EVTX sample with inline BinXML names."""
import struct
from datetime import datetime, timezone
from typing import NamedTuple
from zlib import crc32


DEMO = ((40, 4624, (("TargetUserName", "Casey"), ("TargetDomainName", "NORTHWIND"),
                    ("TargetLogonId", "0x5a"), ("LogonType", "3"), ("IpAddress", "192.0.2.18")),
         "2026-03-12T08:00:15.0000000Z"),)


class _Substitution(NamedTuple):
    type_id: int
    raw: bytes


def _ticks(timestamp):
    delta = datetime.fromisoformat(timestamp) - datetime(1601, 1, 1, tzinfo=timezone.utc)
    ticks = (delta.days * 86400 + delta.seconds) * 10000000 + delta.microseconds * 10
    if timestamp.endswith("Z") and timestamp[-9:-8] == ".":
        ticks += int(timestamp[-2])
    return ticks


def filetime(timestamp):
    return _Substitution(0x11, struct.pack("<Q", _ticks(timestamp)))


def uint32(value):
    return _Substitution(0x08, struct.pack("<I", value))


def _record(start, number, code, values, timestamp, entry_provider=None, *, provider, channel, computer):
    """Use a template for typed fields and string-array substitutions."""
    body = bytearray(b"\x0f\x01\x01\0")
    values = tuple(values)
    templated = any(isinstance(text, (list, _Substitution)) for _, text in values)
    substitutions = []
    if templated:
        # An inline template reference points at the following definition.
        body.extend(struct.pack("<BBII", 0x0c, 1, start, start + 24 + len(body) + 10))
        body.extend(struct.pack("<II12xI", 0, start, 0))
        template_start = len(body)
        body.extend(b"\x0f\x01\x01\0")

    def name(key):
        units = key.encode("utf-16-le")
        body.extend(struct.pack("<IIHH", start + 24 + len(body) + 4, 0, 0, len(units) // 2))
        body.extend(units + b"\0\0")

    def value(text):
        if isinstance(text, list):
            text = _Substitution(0x81, b"".join((item + "\0").encode("utf-16-le") for item in text))
        if isinstance(text, _Substitution):
            body.extend(struct.pack("<BHB", 0x0d, len(substitutions), text.type_id))
            substitutions.append(text)
            return
        units = str(text).encode("utf-16-le")
        body.extend(struct.pack("<BBH", 5, 1, len(units) // 2))
        body.extend(units)

    def tag(key, content=None, attrs=None):
        body.append(0x41 if attrs else 1)
        if templated:
            body.extend(b"\xff\xff")  # No optional-substitution dependency.
        size = len(body)
        body.extend(bytes(4))
        name(key)
        if attrs:
            length = len(body)
            body.extend(bytes(4))
            for attr, text in attrs.items():
                body.append(6)
                name(attr)
                value(text)
            struct.pack_into("<I", body, length, len(body) - length - 4)
        if content is None:
            body.append(3)
        else:
            body.append(2)
            if callable(content):
                content()
            else:
                value(content)
            body.append(4)
        struct.pack_into("<I", body, size, len(body) - size - 4)

    def system():
        tag("Provider", attrs={"Name": entry_provider or provider})
        tag("EventID", code)
        tag("TimeCreated", attrs={"SystemTime": timestamp})
        tag("EventRecordID", number)
        tag("Channel", channel)
        tag("Computer", computer)

    def data():
        for key, text in values:
            tag("Data", text, {"Name": key} if key is not None else None)

    def content():
        tag("System", system)
        tag("EventData", data)

    tag("Event", content)
    body.append(0)
    if templated:
        struct.pack_into("<I", body, template_start - 4, len(body) - template_start)
        body.extend(struct.pack("<I", len(substitutions)))
        for type_id, raw in substitutions:
            body.extend(struct.pack("<HBB", len(raw), type_id, 0))
        body.extend(b"".join(sub.raw for sub in substitutions))
        body.append(0)
    body.extend(bytes(-(len(body) + 28) % 8))
    length = len(body) + 28
    return struct.pack("<IIQQ", 0x2a2a, length, number, _ticks(timestamp)) + body + struct.pack("<I", length)


def generate(entries=DEMO, *, scheduler=False, provider="Microsoft-Windows-Security-Auditing", channel="Security",
             computer="demo.invalid"):
    """One synthetic EVTX chunk. An entry's optional fifth field overrides its provider."""
    if scheduler:
        provider, channel = "Microsoft-Windows-TaskScheduler", "Microsoft-Windows-TaskScheduler/Operational"
    header = bytearray(4096)
    header[:44] = struct.pack("<8sQQQIHHHH", b"ElfFile", 0, 0, entries[-1][0] + 1, 128, 2, 3, 4096, 1)
    struct.pack_into("<I", header, 124, crc32(header[:120]))
    chunk = bytearray(65536)
    offset = 512
    for entry in entries:
        item = _record(offset, *entry, provider=provider, channel=channel, computer=computer)
        last = offset
        offset += len(item)
        if offset > len(chunk):
            raise ValueError("Synthetic log exceeds one chunk")
        chunk[last:offset] = item
    chunk[:56] = struct.pack("<8sQQQQIIII", b"ElfChnk", 1, len(entries), entries[0][0], entries[-1][0],
                             128, last, offset, crc32(chunk[512:offset]))
    struct.pack_into("<I", chunk, 124, crc32(chunk[:120] + chunk[128:512]))
    return bytes(header + chunk)


def network_profile_events():
    """Synthetic profile transitions with both typed and string GUIDs."""
    from uuid import UUID
    from .sample_registry import NETWORK_KEY

    guid = UUID(NETWORK_KEY.rsplit("\\", 1)[1])
    common = [("Category", uint32(0)), ("Type", uint32(6)), ("State", uint32(1)),
              ("Description", "OMIT_TOKEN"), ("CommandLine", "OMIT_TOKEN")]
    return generate([
        (301, 10000, [("Name", "Example / <Guest>"), ("Guid", _Substitution(0x0f, guid.bytes_le)), *common],
         "2025-11-02T05:30:00.1234567Z"),
        (302, 10001, [("Name", "Example / Guest"), ("Guid", str(guid)), *common],
         "2025-11-02T06:30:00.1234567Z"),
    ], provider="Microsoft-Windows-NetworkProfile", channel="Microsoft-Windows-NetworkProfile/Operational")
