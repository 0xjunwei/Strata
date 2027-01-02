"""Embedded APFS symbolic links on the selected current volume."""
from hashlib import sha256
import re
from struct import unpack_from

from . import disk_links

NAME = b"com.apple.fs.symlink\0"
ACTION = "APFS symbolic link"
TYPE = 10  # DT_LNK in the low four bits of j_drec_val_t.flags
FLAGS = 0x0006  # XATTR_DATA_EMBEDDED | XATTR_FILE_SYSTEM_OWNED
FIELDS = ("Link status", "Directory type", "Link storage", "Attribute flags", "Attribute value offset",
          "Attribute bytes", "Attribute SHA-256", "Target container byte", "Target terminator",
          "Target length (bytes)", "Target form", "Target display", "Stored target",
          "Target bytes (hex)", "Target SHA-256")
ISSUES = ("Missing symlink attribute", "Duplicate symlink attributes", "Malformed symlink attribute",
          "Unsupported symlink storage", "Invalid symlink payload", "Directory type conflict", "Link read limit reached")


def locator(meta, attribute=None):
    base = (f"Inode {meta['Inode']} · container byte {meta['Inode byte offset']}"
            f" · parent inode {meta['Parent inode']} · directory record {meta['Directory entry offset']}")
    if attribute is None:
        return base
    return base + f" · com.apple.fs.symlink · container byte {attribute} · payload +4"


def _payload(raw, pos):
    # Preserve the hash of the entire embedded value, even when a final NUL
    # is separated for comparisons with targets from other filesystems.
    value = raw.removesuffix(b"\0")
    if not value or b"\0" in value:
        return
    return {**disk_links.target_bytes(value), "Link storage": "Embedded xattr",
            "Attribute flags": "0x0006", "Attribute value offset": str(pos),
            "Attribute bytes": len(raw), "Attribute SHA-256": sha256(raw).hexdigest(),
            "Target container byte": str(pos+4), "Target terminator": "NUL" if raw != value else "Absent"}


class Index:
    """Bound both collected attributes and expansion through multiple names."""
    def __init__(self, warn):
        self.warn = warn
        self.records = {}
        self.remaining = self.expansion = disk_links.BUDGET

    def add(self, number, key, val, pos):
        if number in self.records:
            issue = "Duplicate symlink attributes"
        elif key[10:] != NAME or unpack_from("<H", key, 8)[0] != len(NAME) or len(val) < 4:
            issue = "Malformed symlink attribute"
        elif unpack_from("<H", val)[0] != FLAGS:
            issue = "Unsupported symlink storage"
        elif not 0 < len(val)-4 == unpack_from("<H", val, 2)[0] < 3804:
            issue = "Malformed symlink attribute"
        elif len(val)-4 > self.remaining:
            issue = "Link read limit reached"
        else:
            raw = val[4:]
            self.remaining -= len(raw)
            if raw != b"\0" and b"\0" not in raw[:-1]:
                self.records[number] = (pos, raw)
                return
            issue = "Invalid symlink payload"
        self.records[number] = issue
        self.warn(f"Inode {number} · container byte {pos} · {issue}")

    def snapshot(self, number, dtype, meta):
        loc = locator(meta)
        fields = {"Directory type": dtype}
        record = self.records.get(number)
        if dtype != TYPE:
            issue = "Directory type conflict"
        elif record is None:
            issue = "Missing symlink attribute"
        elif isinstance(record, str):
            return loc, {**fields, "Link status": record}
        else:
            pos, raw = record
            if len(raw) <= self.expansion:
                self.expansion -= len(raw)
                return locator(meta, pos), {**fields, **_payload(raw, pos)}
            issue = "Link read limit reached"
        self.warn(f"{loc} · {issue}")
        return loc, {**fields, "Link status": issue}


def valid_locator(where, data):
    mode, parent, entry = (data.get(k) for k in ("Mode", "Parent inode", "Directory entry offset"))
    return (data.get("Directory") is False and isinstance(mode, str) and re.fullmatch("0o12[0-7]{4}", mode)
            and isinstance(parent, str) and re.fullmatch("[1-9][0-9]{0,18}", parent) and int(parent) < 2**60
            and type(entry) is int and 0 < entry < 2**63 and where == locator(data, data.get("Attribute value offset")))


def verified(row, data):
    from . import mac_nodes

    number, dtype = data.get("Inode"), data.get("Directory type")
    if (row[4] != ACTION or row[5] is not None or not isinstance(row[3], str) or not row[3].startswith("/")
            or len(row[3]) > 4096 or "\0" in row[3] or any(p in ("", ".", "..") for p in row[3][1:].split("/"))
            or not mac_nodes._volume(data) or not mac_nodes._decimal(number, 60)
            or not mac_nodes._position(data.get("Inode byte offset")) or not valid_locator(row[6], data)
            or not isinstance(row[10], str) or not re.fullmatch(r"APFS volume [1-9][0-9]* · "+data["Filesystem UUID"], row[10])
            or not isinstance(row[11], str) or not re.fullmatch("[0-9a-f]{64}", row[11])
            or not isinstance(row[12], str) or not re.fullmatch("apfs:[1-9][0-9]*:"+number, row[12])
            or type(dtype) is not int or not 0 <= dtype <= 15):
        return False
    if data.get("Link status") in ISSUES:
        return (not any(k in data for k in FIELDS[2:])
                and (dtype != TYPE) == (data["Link status"] == "Directory type conflict"))
    pos, text = data.get("Attribute value offset"), data.get("Target bytes (hex)")
    if (dtype != TYPE or not mac_nodes._decimal(pos, 63) or not isinstance(text, str)
            or not 0 < len(text) < 7608 or len(text) % 2 or not re.fullmatch("[0-9a-f]+", text)):
        return False
    raw = bytes.fromhex(text) + (b"\0" if data.get("Target terminator") == "NUL" else b"")
    if len(raw) >= 3804 or int(pos) < 4096 or not 56 <= int(pos) % 4096 <= 4096-4-len(raw):
        return False
    expected = _payload(raw, int(pos))
    return expected and all(type(data.get(k)) is type(v) and data[k] == v for k, v in expected.items())
