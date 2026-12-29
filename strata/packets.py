"""Offline packet metadata only. No socket use, payload retention or stream reconstruction."""
import hashlib
import ipaddress
import re
import struct
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import instants

KIND = "Packet capture"
LIMIT = 4 * 1024**2
SUPPORTED = {1, 101, 113, 228, 229, 276}
MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 10**6), b"\xa1\xb2\xc3\xd4": (">", 10**6),
         b"\x4d\x3c\xb2\xa1": ("<", 10**9), b"\xa1\xb2\x3c\x4d": (">", 10**9)}
SECTION = b"\x0a\x0d\x0d\x0a"


def _read(f, n):
    if not 0 <= n <= LIMIT:
        raise ValueError("Oversized capture record")
    data = f.read(n)
    if len(data) != n:
        raise ValueError("Truncated capture record")
    return data


@dataclass(frozen=True, slots=True)
class _Clock:
    block: str
    ticks: int | None = None
    units: int | None = None
    shift: int | None = None
    interface_offset: int | None = None
    resolution: int | None = None
    seconds: int | None = None
    fraction: int | None = None


def _time(clock, data):
    """Return a canonical UTC label and an exact integer key for flow boundaries."""
    data["Capture block"] = clock.block
    if clock.interface_offset is not None:
        data["Interface block offset"] = clock.interface_offset
    if clock.ticks is None:
        data["Time basis"] = "No clock field"
        data["Time status"] = "No timestamp in simple packet block"
        return None, None
    if clock.units is None:
        data.update({"Recorded ticks": str(clock.ticks), "Time basis": "Unresolved interface clock",
                     "Time status": "Invalid or ambiguous interface options"})
        return None, None
    if clock.seconds is not None:
        data.update({"Recorded seconds": str(clock.seconds), "Recorded fraction": str(clock.fraction),
                     "Resolution basis": "pcap magic"})
    else:
        data["Resolution basis"] = ("pcapng default" if clock.resolution is None
                                    else f"if_tsresol 0x{clock.resolution:02x}")
        data["Offset basis"] = "pcapng default" if clock.shift is None else "if_tsoffset"
    shift = clock.shift or 0
    data.update({"Ticks per second": str(clock.units), "Interface offset (s)": str(shift),
                 "Time basis": "Capture timestamp · Unix UTC"})
    if clock.fraction is not None and clock.fraction >= clock.units:
        # Two stored fields, not a carry into the next second.
        data["Time status"] = "Fraction outside recorded second"
        return None, None
    data["Recorded ticks"] = str(clock.ticks)
    ns, remainder = divmod(clock.ticks * 1_000_000_000, clock.units)
    if remainder:
        data["Time status"] = "Not an exact nanosecond"
        return None, None
    ns += shift * 1_000_000_000
    seconds, fraction = divmod(ns, 1_000_000_000)
    try:
        moment = datetime(1970, 1, 1) + timedelta(seconds=seconds)
        if moment.year < 1601:
            raise OverflowError
    except OverflowError:
        data["Time status"] = "Outside UTC range"
        return None, None
    stamp = moment.isoformat() + "." + instants.fraction(f"{fraction:09d}") + "Z"
    return stamp, ns


def _options(body, endian):
    units, shift, resolution = 10**6, None, None
    at = 8
    options = set()
    while at < len(body):
        tag, length = struct.unpack_from(endian+"HH", body, at)
        at += 4
        if tag == 0:
            if length:
                raise ValueError("Invalid interface option terminator")
            break
        if at + length > len(body) or (tag in (9, 14) and tag in options):
            raise ValueError("Ambiguous interface options")
        options.add(tag)
        if tag == 9:
            if length != 1:
                raise ValueError("Invalid timestamp resolution")
            resolution = body[at]
            units = (2 if resolution & 128 else 10) ** (resolution & 127)
        if tag == 14:
            if length != 8:
                raise ValueError("Invalid interface timestamp offset")
            shift, = struct.unpack_from(endian+"q", body, at)
        at += (length+3) & ~3
    return units, shift, resolution


def _frames(stream, warn, check):
    magic = _read(stream, 4)
    if magic in MAGIC:
        endian, units = MAGIC[magic]
        major, minor, _, _, snap, link = struct.unpack(endian+"HHIIII", _read(stream, 20))
        if (major, minor) != (2, 4) or not snap:
            raise ValueError("Unsupported pcap header")
        link &= 65535
        if link not in SUPPORTED:
            raise ValueError("Unsupported capture link type")
        while block := stream.read(16):
            check()
            start = stream.tell()-len(block)
            sec, frac, size, wire = struct.unpack(endian+"IIII", block)
            if not 0 < size <= min(wire, snap):
                raise ValueError(f"Invalid frame at offset {start}")
            clock = _Clock("pcap", sec*units+frac, units, seconds=sec, fraction=frac)
            yield start, "0:0", link, wire, _read(stream, size), clock
        return
    if magic != SECTION:
        raise ValueError("Expected pcap or pcapng")
    stream.seek(0)
    section, interfaces = -1, []
    while head := stream.read(8):
        check()
        start = stream.tell()-len(head)
        if head[:4] == SECTION:
            bom = _read(stream, 4)
            endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(bom)
            if not endian:
                raise ValueError("Invalid section byte order")
            section += 1
            interfaces = []
        else:
            bom = b""
        kind, length = struct.unpack(endian+"II", head)
        if length % 4 or length < 12+len(bom):
            raise ValueError("Invalid pcapng block length")
        body = bom + _read(stream, length-12-len(bom))
        if struct.unpack(endian+"I", _read(stream, 4))[0] != length:
            raise ValueError(f"Conflicting block lengths at offset {start}")
        if head[:4] == SECTION:
            if len(body) < 16 or struct.unpack_from(endian+"HH", body, 4) != (1, 0):
                raise ValueError("Unsupported pcapng section")
        elif kind == 1:
            if len(interfaces) >= 1024:
                raise ValueError("Interface limit exceeded")
            if len(body) < 8:
                interfaces.append(None)  # Never renumber subsequent interfaces.
                warn(f"Short interface description at offset {start}")
                continue
            link, _, snap = struct.unpack_from(endian+"HHI", body)
            try:
                units, shift, resolution = _options(body, endian)
            except (struct.error, ValueError):
                warn(f"Invalid or ambiguous interface options at offset {start}")
                units, shift, resolution = None, None, None
            interfaces.append((link, snap, start, units, shift, resolution))
        elif kind in (3, 6):
            # Both block lengths were checked. Do not search for headers inside a bad block.
            prefix = 4 if kind == 3 else 20
            if len(body) < prefix:
                warn(f"Short packet header at offset {start}")
                continue
            if kind == 3:
                index = 0
                wire, = struct.unpack_from(endian+"I", body)
            else:
                index, high, low, size, wire = struct.unpack_from(endian+"5I", body)
            if index >= len(interfaces) or interfaces[index] is None:
                warn(f"Missing packet interface {section}:{index} at offset {start}")
                continue
            link, snap, idb, units, shift, resolution = interfaces[index]
            if kind == 3:
                size = min(snap or wire, wire)
                clock = _Clock("pcapng simple", interface_offset=idb)
            else:
                clock = _Clock("pcapng enhanced", high<<32 | low, units, shift, idb, resolution)
            end = prefix + ((size+3) & ~3)
            if (not 0 < size <= min(snap or LIMIT, wire) or end > len(body)
                    or (kind == 3 and end != len(body))):
                warn(f"Invalid packet length at offset {start}")
                continue
            yield start, f"{section}:{index}", link, wire, body[prefix:prefix+size], clock
        elif kind == 2:
            warn(f"Unsupported legacy packet block at offset {start}")


def _question(data, tcp):
    if tcp:
        length, = struct.unpack_from(">H", data)
        if len(data) != length+2:
            raise ValueError
        data = data[2:]
    ident, flags, count, answers = struct.unpack_from(">HHHH", data)
    if count != 1 or flags & 0x7800:
        raise ValueError
    pos, parts = 12, []
    while data[pos]:
        n = data[pos]
        value = data[pos+1:pos+1+n]
        if pos+n > 266 or not 1 <= n <= 63 or not re.fullmatch(rb"[A-Za-z0-9_-]+", value):
            raise ValueError
        parts.append(value.decode("ascii"))
        pos += n+1
    qtype, qclass = struct.unpack_from(">HH", data, pos+1)
    if not parts or qclass != 1:
        raise ValueError
    response = bool(flags & 0x8000)
    meta = {"DNS ID": ident, "QueryName": ".".join(parts), "Question type": qtype,
            "DNS role": "Response" if response else "Request"}
    if response:
        meta.update({"Response code": flags & 15, "Answer count": answers})
        pos += 5
        resolved = []
        # Only direct owner pointers to this question, never chase untrusted compression chains.
        if not flags & 0x020f:
            for _ in range(min(answers, 32)):
                if data[pos:pos+2] != b"\xc0\x0c":
                    break
                kind, cls, ttl, size = struct.unpack_from(">HHIH", data, pos+2)
                pos += 12
                if pos+size > len(data):
                    raise ValueError
                if cls == 1 and (kind, size) in ((1, 4), (28, 16)):
                    resolved.append(str(ipaddress.ip_address(data[pos:pos+size])))
                pos += size
        if resolved:
            meta["DNS addresses"] = resolved
    return meta


def _share(payload):
    if len(payload) < 68 or payload[0] or payload[4:8] != b"\xfeSMB":
        return {}
    length = int.from_bytes(payload[1:4], "big")
    if length < 64 or length > len(payload)-4 or payload[8:10] != b"@\0":
        return {}
    data = payload[4:4+length]
    command, = struct.unpack_from("<H", data, 12)
    flags, = struct.unpack_from("<I", data, 16)
    response = bool(flags & 1)
    meta = {"SMB2 command": command, "SMB2 role": "Response" if response else "Request",
            "Message ID": str(int.from_bytes(data[24:32], "little"))}
    if response:
        meta["SMB2 status"] = hex(int.from_bytes(data[8:12], "little"))
    elif command == 3 and data[64:66] == b"\x09\0":
        start, size = struct.unpack_from("<HH", data, 68)
        if start >= 72 and size <= 1024 and start+size <= len(data):
            path = data[start:start+size].decode("utf-16-le")
            if path.isprintable() and re.fullmatch(r"\\\\[^\\/]+\\[^\\/]+", path):
                meta["ShareName"] = path
    return meta


def _packet(frame, link):
    if link == 1:
        kind, = struct.unpack_from(">H", frame, 12)
        pos = 14
    elif link in (113, 276):
        pos = 16 if link == 113 else 20
        kind, = struct.unpack_from(">H", frame, 14 if link == 113 else 0)
    elif link in (101, 228, 229):
        pos = 0
        kind = {4: 0x800, 6: 0x86dd}.get(frame[0]>>4)
        if link != 101 and (link == 228) != (kind == 0x800):
            raise ValueError
    else:
        raise ValueError
    vlans = []
    for _ in range(2):
        if kind not in (0x8100, 0x88a8):
            break
        tag, kind = struct.unpack_from(">HH", frame, pos)
        vlans.append(tag & 4095)
        pos += 4
    data = frame[pos:]
    if kind == 0x800:
        length, _, flags = struct.unpack_from(">HHH", data, 2)
        if data[0]>>4 != 4 or flags & 0x3fff:
            raise ValueError
        offset, proto = (data[0]&15)*4, data[9]
        if offset < 20:
            raise ValueError
        src, dst = data[12:16], data[16:20]
    elif kind == 0x86dd:
        if data[0]>>4 != 6:
            raise ValueError
        length = 40+int.from_bytes(data[4:6], "big")
        offset, proto = 40, data[6]
        src, dst = data[8:24], data[24:40]
    else:
        return
    if length > len(data) or offset > length:
        raise ValueError
    if proto not in (6, 17):
        if proto in (0, 43, 44, 60):
            raise ValueError
        return
    segment = data[offset:length]
    sport, dport = struct.unpack_from(">HH", segment)
    info = {"SourceIp": str(ipaddress.ip_address(src)), "SourcePort": sport,
            "DestinationIp": str(ipaddress.ip_address(dst)), "DestinationPort": dport,
            "Protocol": "TCP" if proto == 6 else "UDP", "IP bytes": length}
    if vlans:
        info["VLAN"] = ".".join(map(str, vlans))
    if proto == 6:
        header, flags = (segment[12]>>4)*4, segment[13]
        if not 20 <= header <= len(segment):
            raise ValueError
        info["TCP flags"] = hex(flags)
        body = segment[header:]
    else:
        size, = struct.unpack_from(">H", segment, 4)
        if size != len(segment) or size < 8:
            raise ValueError
        body = segment[8:]
    info["Transport payload bytes"] = len(body)
    if body:
        try:
            if 53 in (sport, dport):
                info.update(_question(body, proto == 6))
            if 445 in (sport, dport) and proto == 6:
                info.update(_share(body))
        except (IndexError, ValueError, struct.error):
            info["Decode warning"] = "Incomplete or unsupported application header"
    return info


def read(stream, emit, warn, *, check=lambda: None):
    """Keep packets independently citable. Never infer successful transfer from traffic."""
    flow_ids = OrderedDict()
    next_flow = 0
    for start, interface, link, wire, frame, clock in _frames(stream, warn, check):
        locator = f"Packet offset {start} · interface {interface}"
        try:
            data = _packet(frame, link)
        except (IndexError, struct.error, ValueError):
            warn(locator + " · invalid, fragmented, unsupported or truncated packet")
            continue
        if not data:
            continue
        data.update({"Interface": interface, "Captured bytes": len(frame), "Wire bytes": wire,
                     "Packet SHA-256": hashlib.sha256(frame).hexdigest()})
        when, ns = _time(clock, data)
        if not when and clock.ticks is not None:
            warn(locator + " · " + data["Time status"])
        if "Decode warning" in data:
            warn(locator + " · " + data["Decode warning"])
        src, dst = [(data[k+"Ip"], data[k+"Port"]) for k in ("Source", "Destination")]
        key = interface, data.get("VLAN"), data["Protocol"], tuple(sorted((src, dst)))
        prev = flow_ids.pop(key, None)
        if not prev or not when or not 0 <= ns-prev[0] <= 60_000_000_000 or data.get("TCP flags") == "0x2":
            next_flow += 1
            number, first = next_flow, src
        else:
            _, number, first = prev
        if when:
            flow_ids[key] = (ns, number, first)
        if len(flow_ids) > 65536:
            flow_ids.popitem(last=False)
        data.update({"Flow": number, "Direction": "A to B" if src == first else "B to A",
                     "Context": "A is first observed. Counts include retransmissions. Receipt is unconfirmed."})
        label = data.get("QueryName") or data.get("ShareName") or f"{src[0]} → {dst[0]}"
        action = ("DNS " + data["DNS role"].lower() if "DNS role" in data else
                  "SMB2 " + data["SMB2 role"].lower() if "SMB2 role" in data else data["Protocol"]+" packet")
        emit(label, action, locator, data, time=when)
