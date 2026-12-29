"""Offline inventory of selected NetworkInterfaces.plist declarations."""
from base64 import b64decode
import re
import struct
from xml.etree.ElementTree import ParseError

from . import plist_fields as plist

KIND = "macOS network interfaces"
MODE = "network-interfaces"
ACTION = "Network interface listed"
LOCATION = ("Library", "Preferences", "SystemConfiguration", "NetworkInterfaces.plist")
CONTEXT = ("Undated interface configuration. An address may be reused or differ from a private Wi-Fi address. "
           "Matches are leads only. They cannot establish host identity, network use or a connection time.")
FIELDS = ("Array index", "Encoding", "BSD Name", "MAC address", "Address type", "Context")
MAX_BYTES = 2 << 20
MAX_ITEMS = 1024
_BSD = re.compile(r"[A-Za-z][A-Za-z0-9]{0,13}[0-9]")
_ADDRESS = re.compile(r"[0-9a-fA-F]{2}([:-]?)[0-9a-fA-F]{2}(?:\1[0-9a-fA-F]{2}){4}")
_STATION = ("Locally administered", "Universally administered")


def _address(raw):
    if len(raw) != 6:
        raise ValueError
    status = ("All zero" if not any(raw) else "Broadcast" if raw == b"\xff"*6 else
              "Group address" if raw[0] & 1 else _STATION[0] if raw[0] & 2 else _STATION[1])
    return {"MAC address": raw.hex(":"), "Address type": status}


def query(value):
    if not value:
        return ""
    if _ADDRESS.fullmatch(value):
        return value.replace("-", "").replace(":", "").lower()
    if _BSD.fullmatch(value):
        return value
    raise ValueError("Enter a BSD name or a six-byte MAC address, or leave the filter empty.")


def _label(fields):
    return " · ".join(fields[k] for k in ("BSD Name", "MAC address") if k in fields)


def _locator(index):
    return f"Interfaces[{index}]"


def _xml_address(node):
    if node.tag != "data" or len(node) or not node.text or len(node.text) > 128:
        raise ValueError
    return b64decode(re.sub(rb"[ \r\n\t]", b"", node.text.encode("ascii")), validate=True)


def _open(raw):
    if raw.startswith(b"bplist00"):
        doc = plist.Binary(raw, 2 * MAX_BYTES)
        root = dict(doc.pairs(doc.root))
        items = doc.refs(root["Interfaces"], 10, MAX_ITEMS)
        return items, doc.pairs, doc.string, lambda i: bytes(doc.payload(i, 4, 1, 6)), "Binary plist"
    root = dict(plist.xml_pairs(plist.xml_root(raw)))
    items = root["Interfaces"]
    if items.tag != "array" or len(items) > MAX_ITEMS:
        raise ValueError
    return items, plist.xml_pairs, plist.xml_string, _xml_address, "XML plist"


def read(stream, emit, warn, *, check):
    check()
    raw = stream.read(MAX_BYTES+1)
    if len(raw) > MAX_BYTES:
        warn("NetworkInterfaces.plist exceeds 2 MiB. No entries indexed.")
        return
    try:
        items, pairs, string, address, encoding = _open(raw)
    except (KeyError, ValueError, ParseError, struct.error, LookupError, OverflowError):
        warn("Unsupported network interface plist. Check the Interfaces array and 1,024-entry limit.")
        return
    for index, item in enumerate(items):
        check()
        locator = _locator(index)
        try:
            values = dict(pairs(item))
        except ValueError:
            warn(locator + " · malformed or ambiguous interface dictionary omitted.")
            continue
        fields = {"Array index": index, "Encoding": encoding, "Context": CONTEXT}
        try:
            name = string(values["BSD Name"])
            if not _BSD.fullmatch(name):
                raise ValueError
            fields["BSD Name"] = name
        except (KeyError, ValueError):
            warn(locator + " · missing or unsupported BSD Name.")
        try:
            fields.update(_address(address(values["IOMACAddress"])))
        except (KeyError, ValueError):
            fields["Address type"] = "Missing" if "IOMACAddress" not in values else "Unsupported"
            warn(locator + " · missing or unsupported six-byte IOMACAddress.")
        if _label(fields):
            emit(_label(fields), ACTION, locator, fields, time=None)


def verified(action, time, locator, path, data):
    index = data.get("Array index")
    if (action != ACTION or time is not None or type(index) is not int or not 0 <= index < MAX_ITEMS
            or locator != _locator(index) or data.get("Encoding") not in ("Binary plist", "XML plist")
            or data.get("Context") != CONTEXT):
        return False
    fields = {k: data[k] for k in ("Array index", "Encoding", "Context")}
    if "BSD Name" in data:
        name = data["BSD Name"]
        if not isinstance(name, str) or not _BSD.fullmatch(name):
            return False
        fields["BSD Name"] = name
    if "MAC address" in data:
        mac = data["MAC address"]
        if not isinstance(mac, str) or not _ADDRESS.fullmatch(mac):
            return False
        fields.update(_address(bytes.fromhex(mac.replace(":", "").replace("-", ""))))
        if fields["MAC address"] != mac or fields["Address type"] != data.get("Address type"):
            return False
    elif data.get("Address type") in ("Missing", "Unsupported"):
        fields["Address type"] = data["Address type"]
    else:
        return False
    return bool(path and _label(fields) == path)


def match(fields, value):
    if not fields:
        return {}
    if not value:
        return {"Observation": ACTION}
    # Never match a compact address query against a coincidentally hex-like BSD name.
    if _ADDRESS.fullmatch(value):
        address = fields.get("MAC address", "")
        return {"MAC address": address} if address and query(value) == address.replace(":", "") else {}
    return {"BSD Name": value} if value == fields.get("BSD Name") else {}


def annotate(records):
    """Count case scopes, never hosts. Placeholders and group addresses cannot supply leads."""
    cases = {}
    for row in records:
        d = row["details"]
        if row["kind"] == KIND and d.get("Address type") in _STATION:
            cases.setdefault(d["MAC address"], set()).add(row["case_index"])
    for row in records:
        if row["kind"] == KIND:
            d = row["details"]
            peers = cases.get(d.get("MAC address"), set()) - {row["case_index"]}
            if peers:
                d["Same address in cases"] = ", ".join(chr(65+i) for i in sorted(peers))
