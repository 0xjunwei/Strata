"""Interpret the two remote fields in selected 384-byte Linux utmp records."""
from ipaddress import ip_address
import re

from . import gzip_logs, review

LAYOUT = "Linux utmp · 384 bytes · little-endian"
MODE = "linux-login-conflicts"
CONFLICT = "Different IP literals"
ACTIONS = {"Login recorded": (7,), "Failed login recorded": (6, 7)}
CAUTION = ("Compare ut_host text with the 16 bytes of ut_addr_v6. IPv4 uses the first four bytes. "
           "Twelve trailing zeros also allow an IPv6 reading. No DNS lookup is performed. "
           "Neither field proves a connection or identifies a person.")
CANDIDATES = ("IPv4 candidate", "IPv6 candidate")
FIELDS = (*CANDIDATES, "Address comparison", "Address bytes", "Address byte offset", "Host byte offset")
LOCATOR = re.compile(r"Record ([1-9][0-9]{0,5}) · byte offset ([0-9]{1,9})")


def literal(value):
    if isinstance(value, str) and len(value) <= 45 and "%" not in value:
        try:
            address = ip_address(value)
            return getattr(address, "ipv4_mapped", None) or address
        except ValueError:
            pass


def describe(raw, host, offset):
    """The slot holds network bytes without an address-family tag."""
    result = {"Host byte offset": offset+76, "Address byte offset": offset+348, "Address bytes": raw.hex()}
    if raw == bytes(16):
        status = "All address bytes zero"
    else:
        if raw[4:] == bytes(12):
            result["IPv4 candidate"] = str(ip_address(raw[:4]))
        result["IPv6 candidate"] = str(ip_address(raw))
        text = literal(host)
        if not host:
            status = "No usable host text"
        elif text is None:
            status = "Host text is not an IP literal"
        elif any(literal(result[k]) == text for k in CANDIDATES if k in result):
            status = "IP literal matches a candidate"
        else:
            status = CONFLICT
    result["Address comparison"] = status
    return result


def verified(action, locator, data):
    """Recompute candidate labels and offsets before using them for matches."""
    kind = data.get("Record type")
    if (type(kind) is not int or kind not in ACTIONS.get(action, ()) or data.get("Layout") != LAYOUT
            or not isinstance(locator, str)):
        return False
    compressed = locator.startswith(gzip_logs.PREFIX)
    loc = LOCATOR.fullmatch(locator.removeprefix(gzip_logs.PREFIX))
    if not loc or int(loc[1]) > 250_000 or int(loc[2]) != (int(loc[1])-1)*384:
        return False
    offset = int(loc[2])
    if compressed != ("Compression" in data):
        return False
    if compressed and (data.get("Compression") != "gzip" or type(data.get("Decoded bytes")) is not int
                       or not offset+384 <= data["Decoded bytes"] <= gzip_logs.MAX_LOG):
        return False
    host = data.get("Remote host")
    if host is not None and not (isinstance(host, str) and 0 < len(host) <= 256 and host.isprintable()):
        return False
    raw = data.get("Address bytes")
    if not isinstance(raw, str) or not re.fullmatch("[0-9a-f]{32}", raw):
        return False
    expected = describe(bytes.fromhex(raw), host, offset)
    return all((k in data) == (k in expected) and type(data.get(k)) is type(expected.get(k))
               and data.get(k) == expected.get(k) for k in FIELDS)


def conflict(action, locator, raw):
    data = review.unique_metadata(raw)
    return int(bool(data and data.get("Address comparison") == CONFLICT and verified(action, locator, data)))
