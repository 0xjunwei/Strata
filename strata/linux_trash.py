"""Read one Freedesktop Trash info record. Never resolve the recorded path."""
from datetime import datetime
import re
from urllib.parse import unquote_to_bytes

KIND = "Linux Trash metadata"
MODE = "linux-trash"
ACTION = "Trash entry recorded"
CONTEXT = ("The local DeletionDate has no UTC offset. The path is a recorded claim. "
           "This metadata cannot establish who moved the item, its contents or permanent deletion.")
LIMIT = 65536
VALUE_LIMITS = {"Path": 12288, "DeletionDate": 64}
UNKNOWN = "Original path unresolved"
FIELDS = ("Trash layout", "Path basis", "Path value", "Path value hex", "Path location", "Path occurrences",
          "DeletionDate", "DeletionDate hex", "DeletionDate location", "DeletionDate occurrences",
          "Time status", "Time basis", "Precision", "Duplicate policy")


def scope(parts):
    if (len(parts) < 3 or parts[-2] != "info" or not parts[-1].endswith(".trashinfo")
            or len(parts[-1]) <= len(".trashinfo")):
        return None
    if parts[-3] == "Trash":
        return "Home trash"
    if re.fullmatch(r"\.Trash-[0-9]{1,10}", parts[-3]):
        return "Volume .Trash-UID"
    if len(parts) >= 4 and parts[-4] == ".Trash" and re.fullmatch("[0-9]{1,10}", parts[-3]):
        return "Volume .Trash/UID"
    return None


def _text(value):
    text = value.decode("utf-8", "surrogateescape")
    return text if text.isprintable() else None


def _path(value):
    if not value or len(value) > VALUE_LIMITS["Path"] or re.search(rb"%(?![0-9A-Fa-f]{2})", value):
        return None
    decoded = unquote_to_bytes(value)
    if len(decoded) > 4096 or decoded.endswith(b"/") or b".." in decoded.split(b"/"):
        return None
    return _text(decoded)


def _clock(value):
    # The specification's example uses a compact date. Neither form identifies a zone.
    match = re.fullmatch(rb"([0-9]{4})(-?)([0-9]{2})\2([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})", value)
    if match:
        try:
            datetime(*(int(match[i]) for i in (1, 3, 4, 5, 6, 7)))
            return True
        except ValueError:
            pass
    return False


def _duplicates(data):
    repeated = [k for k in ("Path", "DeletionDate") if data.get(k+" occurrences", 0) > 1]
    return "First "+" and ".join(repeated)+" used" if repeated else None


def _interpret(values, data):
    target = _path(values.get("Path", b""))
    fields = {"Path basis": "Unresolved", "Time basis": "No usable deletion clock"}
    if target is not None:
        fields["Path basis"] = "Absolute" if target.startswith("/") else "Relative to trash parent"
    if _clock(values.get("DeletionDate", b"")):
        fields.update({"Time status": "Local time only", "Precision": "Second",
                       "Time basis": "Recorded local clock without a UTC offset"})
    else:
        fields["Time status"] = "Invalid DeletionDate" if "DeletionDate location" in data else "Missing DeletionDate"
    if policy := _duplicates(data):
        fields["Duplicate policy"] = policy
    return target, fields


def read(stream, emit, warn, *, check, source):
    check()
    layout = scope(source.split("/"))
    raw = stream.read(LIMIT+1)
    if len(raw) > LIMIT:
        warn("Trash info exceeds 64 KiB. File skipped.")
        return
    lines = raw.split(b"\n")
    if not layout or lines[0].removesuffix(b"\r") != b"[Trash Info]":
        warn("Unrecognized Trash info location or first line. File skipped.")
        return
    fields = {}
    data = {"Trash layout": layout}
    offset = len(lines[0])+1
    for number, line in enumerate(lines[1:], 2):
        if number % 256 == 0:
            check()
        key, sep, value = line.removesuffix(b"\r").partition(b"=")
        if sep and key in (b"Path", b"DeletionDate"):
            label = key.decode("ascii")
            count = label+" occurrences"
            data[count] = data.get(count, 0)+1
            if data[count] == 1:
                fields[label] = value
                data[label+" location"] = f"Line {number} · byte offset {offset}"
                if len(value) <= VALUE_LIMITS[label]:
                    field = "Path value" if key == b"Path" else label
                    text = _text(value)
                    if text is not None:
                        data[field] = text
                    else:
                        data[field+" hex"] = value.hex()
                else:
                    warn(f"Line {number} · oversized {label} value omitted")
            elif data[count] == 2:
                warn(f"Line {number} · repeated {label}. Only the first occurrence is used.")
        offset += len(line)+1
    if not fields:
        warn("Missing Path and DeletionDate. No Trash observation.")
        return
    path, interpreted = _interpret(fields, data)
    data.update(interpreted)
    if path is None:
        warn("Missing or unsupported Trash path. Original location unresolved.")
    elif path.startswith("/") and layout != "Home trash":
        warn("Absolute path in volume Trash metadata. Verify the original location.")
    if data["Time status"] != "Local time only":
        warn(data["Time status"]+". No UTC time assigned.")
    locator = " · ".join(k+" "+data[k+" location"] for k in fields)
    emit(path or UNKNOWN, ACTION, locator, data)


def verified(row, data):
    """Require a coherent saved citation before matching labels across cases."""
    _, _, name, path, action, time, locator, _, _, _, source, digest, _ = row
    if (action != ACTION or time is not None or not isinstance(source, str)
            or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)
            or not isinstance(path, str) or name != path.rsplit("/", 1)[-1]
            or not (layout := scope(source.split("/"))) or layout != data.get("Trash layout")):
        return False
    positions = []
    values = {}
    for key, maximum in VALUE_LIMITS.items():
        field = "Path value" if key == "Path" else key
        location = data.get(key+" location")
        if location is not None:
            match = isinstance(location, str) and re.fullmatch(r"Line ([1-9][0-9]{0,4}) · byte offset ([1-9][0-9]{0,4})", location)
            count = data.get(key+" occurrences")
            if not match or type(count) is not int or not 1 <= count <= LIMIT//(len(key)+2):
                return False
            line, offset = map(int, match.groups())
            if not (2 <= line and line+11 <= offset and offset+len(key)+1 <= LIMIT):
                return False
            positions.append((line, offset, key+" "+location))
        elif any(k in data for k in (field, field+" hex", key+" occurrences")):
            return False
        if field in data:
            text = data[field]
            if (not isinstance(text, str) or not text.isprintable() or len(text.encode()) > maximum
                    or field+" hex" in data):
                return False
            values[key] = text.encode()
        elif field+" hex" in data:
            token = data[field+" hex"]
            if not isinstance(token, str) or len(token) > 2*maximum or not re.fullmatch(r"(?:[a-f0-9]{2})+", token):
                return False
            values[key] = bytes.fromhex(token)
            if _text(values[key]) is not None:
                return False
    positions.sort()
    if not positions or locator != " · ".join(p[2] for p in positions):
        return False
    if len(positions) == 2 and (positions[0][0] == positions[1][0] or positions[0][1] >= positions[1][1]):
        return False
    target, interpreted = _interpret(values, data)
    return (path == (target or UNKNOWN)
            and all(data.get(key) == interpreted.get(key) for key in
                    ("Path basis", "Time status", "Precision", "Time basis", "Duplicate policy")))


def match(key, row, data):
    if not key:
        return {"Observation": ACTION}
    fields = {"Source": row[10], "Trash layout": data["Trash layout"], "DeletionDate": data.get("DeletionDate")}
    if data["Path basis"] != "Unresolved":
        fields.update({"Name": row[2], "Original path": row[3]})
    return {k: v for k, v in fields.items() if v == key}
