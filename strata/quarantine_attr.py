"""Embedded com.apple.quarantine values in current APFS file trees."""
from datetime import datetime, timedelta
from hashlib import sha256
import re
from struct import unpack_from

NAME = b"com.apple.quarantine\0"
ACTION = "APFS quarantine attribute"
MODE = "macos-quarantine"
BASIS = "com.apple.quarantine · hexadecimal Unix seconds · UTC"
CAUTION = ("The attribute belongs to an inode. Multiple names may share one value. "
           "A shared event UUID is a lead only. Attributes can be copied, changed or removed. "
           "Verify host, file identity, receipt and execution independently.")
FIELDS = ("Attribute flags", "Attribute bytes", "Attribute SHA-256", "Attribute value offset",
          "Payload offset", "Event UUID offset", "Quarantine flags (hex)", "Identifier status", "Clock byte offset")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def identifier(value):
    if isinstance(value, str) and _UUID.fullmatch(value) and value.replace("-", "").strip("0"):
        return value.lower()


def locator(number, pos):
    return f"Inode {number} · com.apple.quarantine · container byte {pos} · payload +4"


def _clock(raw):
    if not raw:
        return None, "Missing or malformed clock"
    seconds = int(raw, 16)
    if not seconds:
        return None, "Zero clock"
    if seconds >= 253402300800:
        return None, "Outside supported UTC range"
    return (datetime(1970, 1, 1) + timedelta(seconds=seconds)).isoformat() + ".0000000Z", None


def decode(number, key, value, pos, warn):
    # Apple File System Reference, j_xattr_key_t and j_xattr_val_t.
    loc = locator(number, pos)
    if key[10:] != NAME or unpack_from("<H", key, 8)[0] != len(NAME) or len(value) < 4:
        warn(f"{loc} · malformed quarantine record")
        return
    flags, length = unpack_from("<HH", value)
    if flags != 2:  # XATTR_DATA_EMBEDDED only. Never follow an external data stream.
        warn(f"{loc} · unsupported quarantine storage flags {flags:#x}")
        return
    raw = value[4:]
    if not 0 < length <= 1024 or len(raw) != length:
        warn(f"{loc} · invalid quarantine attribute size")
        return
    parts = raw.split(b";")
    if len(parts) not in (3, 4) or not re.fullmatch(rb"[0-9A-Fa-f]{4}", parts[0]) or b"\0" in raw:
        warn(f"{loc} · unsupported quarantine attribute format")
        return
    # Do not decode or retain the free-form agent string.
    fields = {"Attribute flags": "0x0002", "Attribute bytes": length, "Attribute SHA-256": sha256(raw).hexdigest(),
              "Attribute value offset": str(pos), "Payload offset": str(pos + 4), "Clock byte offset": str(pos + 9),
              "Quarantine flags (hex)": parts[0].decode("ascii"), "Time basis": BASIS, "Precision": "seconds"}
    if len(parts) == 4 and parts[3]:
        event = parts[3].decode("ascii", "replace")
        if identifier(event):
            fields["Event identifier"] = event
            fields["Event UUID offset"] = str(pos + 4 + length - 36)
        else:
            fields["Identifier status"] = "Invalid event UUID"
            warn(f"{loc} · invalid event UUID")
    else:
        fields["Identifier status"] = "No event UUID"
    if re.fullmatch(rb"[0-9a-fA-F]{1,16}", parts[1]):
        fields["Recorded timestamp"] = parts[1].decode("ascii")
    when, reason = _clock(fields.get("Recorded timestamp"))
    if reason:
        fields["Time status"] = reason
        warn(f"{loc} · {reason} · kept undated")
    return loc, fields, when


def verified(data, stamp, loc):
    number = data.get("Inode")
    raw = data.get("Recorded timestamp", "")
    pos = data.get("Attribute value offset")
    if (not isinstance(number, str) or not re.fullmatch("[1-9][0-9]{0,18}", number) or int(number) >= 1 << 60
            or not isinstance(pos, str) or not re.fullmatch("[1-9][0-9]{0,18}", pos)
            or not isinstance(raw, str) or not re.fullmatch("[0-9a-fA-F]{0,16}", raw)):
        return False
    when, reason = _clock(raw)
    length = data.get("Attribute bytes")
    flags = data.get("Quarantine flags (hex)")
    return (type(length) is int and 43 + len(raw) <= length <= 1024
            and data.get("Event UUID offset") == str(int(pos) + 4 + length - 36)
            and isinstance(flags, str) and re.fullmatch("[0-9a-fA-F]{4}", flags)
            and stamp == when and reason == data.get("Time status") and data.get("Time basis") == BASIS
            and loc == locator(number, pos) and data.get("Attribute flags") == "0x0002"
            and data.get("Payload offset") == str(int(pos)+4) and data.get("Clock byte offset") == str(int(pos)+9)
            and isinstance(data.get("Attribute SHA-256"), str)
            and re.fullmatch("[0-9a-f]{64}", data["Attribute SHA-256"]) and "Identifier status" not in data)
