"""Undated, embedded com.apple.metadata:kMDItemWhereFroms on APFS."""
from hashlib import sha256
import re
import struct

from . import observables, plist_fields


NAME = b"com.apple.metadata:kMDItemWhereFroms\0"
ACTION = "APFS WhereFroms attribute"
CAUTION = ("WhereFroms string positions do not establish URL roles. The attribute is undated and can be copied "
           "or changed. Hard links share an inode. Confirm download, network contact and execution independently.")
SLOTS = ("Item 1", "Item 2")
FIELDS = ("Attribute flags", "Attribute bytes", "Attribute SHA-256", "Attribute value offset", "Payload offset",
          "Array marker offset", "Item count",
          *(slot + suffix for slot in SLOTS for suffix in (" host", " scheme", " status", " marker offset")))
PEER = ("Quarantine locator", "Quarantine attribute SHA-256")


def locator(number, pos):
    return f"Inode {number} · {NAME[:-1].decode()} · container byte {pos} · payload +4"


def decode(number, key, value, pos, warn):
    from .indicator_fields import url_host

    loc = locator(number, pos)
    if key[10:] != NAME or struct.unpack_from("<H", key, 8)[0] != len(NAME) or len(value) < 4:
        warn(f"{loc} · malformed WhereFroms record")
        return
    flags, size = struct.unpack_from("<HH", value)
    if flags != 2:
        warn(f"{loc} · unsupported WhereFroms storage flags {flags:#x}")
        return
    raw = value[4:]
    if len(raw) != size or not 40 < size <= 4096 or not raw.startswith(b"bplist00"):
        warn(f"{loc} · unsupported WhereFroms size or plist format")
        return
    base = pos + 4
    try:
        plist = plist_fields.Binary(raw, 8192)
        refs = plist.refs(plist.root, 10, len(SLOTS))
        if not refs:
            raise ValueError
        items = [(plist.string(i, 4096), str(base + plist.offsets[i])) for i in refs]
    except (ValueError, struct.error):
        warn(f"{loc} · expected a bounded binary plist with one or two strings")
        return
    data = {"Attribute flags": "0x0002", "Attribute bytes": size, "Attribute SHA-256": sha256(raw).hexdigest(),
            "Attribute value offset": str(pos), "Payload offset": str(base), "Item count": len(items),
            "Array marker offset": str(base + plist.offsets[plist.root])}
    for slot, (text, marker) in zip(SLOTS, items):
        data[slot + " marker offset"] = marker
        if not text:
            data[slot + " status"] = "Empty"
        elif not re.match(r"https?://", text, re.ASCII | re.I):
            data[slot + " status"] = "Outside HTTP and HTTPS scope"
        elif text.isprintable() and (host := url_host(text)):
            data[slot + " host"] = host
            data[slot + " scheme"] = text.partition(":")[0].lower()
        else:
            data[slot + " status"] = "Invalid web address"
            warn(f"{loc} · {slot} invalid web address")
    return loc, data


def _number(value):
    return isinstance(value, str) and re.fullmatch("[1-9][0-9]{0,18}", value)


def verified(data, stamp, loc):
    number, pos = data.get("Inode"), data.get("Attribute value offset")
    size, count = data.get("Attribute bytes"), data.get("Item count")
    digest = data.get("Attribute SHA-256")
    if (stamp is not None or not _number(number) or int(number) >= 1 << 60 or not _number(pos)
            or loc != locator(number, pos) or data.get("Attribute flags") != "0x0002"
            or type(size) is not int or not 40 < size <= 4096 or type(count) is not int or count not in (1, 2)
            or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)):
        return False
    base = int(pos) + 4
    markers = [data.get("Array marker offset"), *(data.get(k + " marker offset") for k in SLOTS[:count])]
    if (data.get("Payload offset") != str(base)
            or not all(_number(m) and base+8 <= int(m) < base+size-32 for m in markers)
            or markers[0] in markers[1:]):
        return False
    # Plists may reuse a string object. A single marker cannot describe different values.
    if count == 2 and markers[1] == markers[2] and any(
            data.get("Item 1 " + key) != data.get("Item 2 " + key) for key in ("host", "scheme", "status")):
        return False
    for slot in SLOTS[:count]:
        host = data.get(slot + " host")
        if slot + " status" in data:
            if (host is not None or slot + " scheme" in data or data[slot + " status"] not in
                    ("Empty", "Outside HTTP and HTTPS scope", "Invalid web address")):
                return False
        else:
            if (data.get(slot + " scheme") not in ("http", "https") or not isinstance(host, str)
                    or len(host) > 255 or not host.isprintable() or host.strip() != host):
                return False
            try:
                observables.key(host_kind(host), host)
            except ValueError:
                return False
    return count == 2 or not any(k in data for k in FIELDS if k.startswith("Item 2 "))


def host_kind(host):
    return "ip" if ":" in host or host.replace(".", "").isdigit() else "domain"


def hosts(data):
    for slot in SLOTS:
        label = slot + " host"
        if host := data.get(label):
            yield host_kind(host), host, label


def peer_key(row, data, source_id):
    """Require both saved citations on the same path inside one indexed APFS source."""
    number = data.get("Inode")
    if not _number(number) or row[12] != f"apfs:{source_id}:{number}":
        return
    loc, digest = ((data.get(PEER[0]), data.get(PEER[1])) if row[4] == ACTION
                   else (row[6], data.get("Attribute SHA-256")))
    fields = (row[12], row[3], row[10], row[11], loc, digest, data.get("Filesystem UUID"),
              data.get("Container UUID"), data.get("Checkpoint XID"), data.get("Volume XID"))
    offset = data.get("Inode byte offset")
    if type(offset) is int and offset > 0 and all(isinstance(v, str) and v for v in fields):
        return (*fields, offset)
