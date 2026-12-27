"""Recover complete, delimited Windows Firewall text rows from binary streams.

Recognize only the common 17-column layout ending in 'info path' and its
18-column variant ending in 'info path pid'. No file association, timezone,
socket ownership, process lifetime or distinct connection count is inferred.
"""
import hashlib
import ipaddress
import re
from datetime import datetime, timedelta
from heapq import merge


KIND = "Firewall records"
CHUNK = 4 * 1024 * 1024
LIMIT = 512
_ACTIONS = {b" ALLOW ": "Firewall allow", b" DROP ": "Firewall drop"}
_STAMP = re.compile(rb"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}")
_OFFSET = re.compile(r"([+-])([0-9]{2}):([0-5][0-9])")


def validate_offset(text):
    """A numeric local offset east (+) or west (-) of UTC, or unknown."""
    if text is None:
        return None
    match = _OFFSET.fullmatch(text) if isinstance(text, str) else None
    if match:
        sign, hours, minutes = match.groups()
        amount = int(hours) * 60 + int(minutes)
        if amount <= 840:
            return amount if sign == "+" else -amount
    raise ValueError("Use a UTC offset from -14:00 to +14:00, or leave it unspecified.")


def utc_second(instant):
    """Format a converted wall clock within the Windows timeline range."""
    if instant.year < 1601:
        raise OverflowError
    return instant.isoformat(timespec="seconds") + ".0000000Z"


def _decimal(text, maximum=0xffffffff):
    if not text.isascii() or not text.isdecimal() or len(text) > 10 or int(text) > maximum:
        raise ValueError
    return int(text)


def _endpoint(ip, port):
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def _parse(raw, start, offset, minutes):
    crlf = raw.endswith(b"\r\n")
    content = raw[:-2] if crlf else raw[:-1]
    fields = content.decode("ascii").split(" ")
    if (len(fields) not in (17, 18) or fields[3] not in ("TCP", "UDP")
            or fields[13:16] != ["-", "-", "-"] or fields[16] not in ("SEND", "RECEIVE", "FORWARD")):
        raise ValueError
    stamp = fields[0] + " " + fields[1]
    local = datetime.fromisoformat(stamp)
    if "%" in fields[4] or "%" in fields[5]:
        raise ValueError
    src, dst = (ipaddress.ip_address(v) for v in fields[4:6])
    if src.version != dst.version:
        raise ValueError
    sport, dport = (str(_decimal(v, 65535)) for v in fields[6:8])
    size = _decimal(fields[8])
    if fields[3] == "TCP":
        if not re.fullmatch(r"-|[FSRPAUCE]{1,8}", fields[9]):
            raise ValueError
        for i in range(10, 13):
            if fields[i] != "-":
                _decimal(fields[i], 65535 if i == 12 else 0xffffffff)
    elif fields[9:13] != ["-"] * 4:
        raise ValueError
    details = {"Recorded time": stamp, "Time basis": "Firewall wall time, UTC offset unknown",
               "SourceIp": fields[4], "DestinationIp": fields[5],
               "SourcePort": sport, "DestinationPort": dport, "Protocol": fields[3],
               "Direction": fields[16], "Size field": size, "Field count": len(fields),
               "Byte offset": start, "Record bytes": len(raw), "Line ending": "CRLF" if crlf else "LF",
               "Record SHA-256": hashlib.sha256(raw).hexdigest()}
    if len(fields) == 18 and fields[17] != "-":
        details["PID"] = _decimal(fields[17])
    time = None
    details.update({"Recorded precision": "second", "Local time status": "Undated"})
    if minutes is not None:
        details.update({"Time basis": "Firewall wall time with analyst-supplied fixed offset",
                        "UTC offset": offset, "Local time status": "Fixed offset"})
        try:
            time = utc_second(local - timedelta(minutes=minutes))
        except OverflowError:
            details["Local time status"] = "Outside UTC range"
    path = f"{fields[3]} {_endpoint(src, sport)} → {_endpoint(dst, dport)}"
    return path, details, time


def _anchors(data, marker):
    pos = 0
    while (pos := data.find(marker, pos)) != -1:
        yield pos, marker
        pos += len(marker)


def read(f, emit, warn, *, check=lambda: None, utc_offset=None):
    """Read from byte zero. Keep duplicate rows at distinct byte offsets."""
    minutes = validate_offset(utc_offset)
    tail = b""
    consumed = found = malformed = 0
    while True:
        check()
        block = f.read(CHUNK)
        if not block:
            break
        data = tail + block
        base = consumed - len(tail)
        # A row belongs to the chunk containing its LF. Preserve the preceding
        # byte as well so the overlap cannot manufacture a start-of-line.
        for n, (anchor, marker) in enumerate(merge(*(_anchors(data, key) for key in _ACTIONS))):
            if not n % 1024:
                check()
            begin = anchor - 19
            if begin < 0 or (base + begin and (not begin or data[begin-1] not in (10, 0))):
                continue
            if not _STAMP.fullmatch(data, begin, anchor):
                continue
            end = data.find(b"\n", anchor, begin + LIMIT)
            if end < len(tail):
                continue
            start = base + begin
            try:
                path, details, time = _parse(data[begin:end+1], start, utc_offset, minutes)
            except (ValueError, OverflowError):
                malformed += 1
                continue
            locator = f"Firewall text · byte offset {start}"
            if details["Local time status"] == "Outside UTC range":
                warn(f"{locator}: time outside the supported UTC range. Record kept undated.")
            emit(path, _ACTIONS[marker], locator, details, time=time)
            found += 1
        consumed += len(block)
        tail = data[-LIMIT-1:]
    if malformed:
        warn(f"Skipped {malformed:,} malformed or unsupported firewall text candidates")
    if not found:
        warn("No complete supported TCP or UDP firewall text records found")
