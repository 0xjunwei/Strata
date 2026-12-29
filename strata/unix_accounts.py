"""Selected fields from local Unix account declarations. No identity resolution."""
import re
import struct
from xml.etree.ElementTree import ParseError

from . import plist_fields as plist

PASSWD = "Unix passwd entries"
DSLOCAL = "macOS local accounts"
KINDS = (PASSWD, DSLOCAL)
ACTION = "Local account listed"
CONTEXT = ("Undated account setting. Check the host, namespace and account history. "
           "A name or number can be reused and does not establish a login or file access.")
FIELDS = ("User", "UID", "Primary GID", "Recorded UID", "Recorded GID", "Line number", "Byte offset",
          "Line bytes", "Encoding", "Name count", "Context")
MAX_BYTES = 8 << 20
MAX_LINES = 250_000
MAX_LINE = 65536
MAX_PLIST = 1 << 20
PLIST_LOCATOR = "Default user record · name[0] · uid[0] · gid[0]"
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.$@+-]{0,254}")


def _number(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,10}", value) or int(value) >= 0xffffffff:
        raise ValueError
    return int(value)


def _fields(user, uid, gid):
    if not isinstance(user, str) or not _NAME.fullmatch(user):
        raise ValueError
    return {"User": user, "UID": _number(uid), "Primary GID": _number(gid),
            "Recorded UID": uid, "Recorded GID": gid, "Context": CONTEXT}


def _line(number, pos):
    return f"Line {number} · byte offset {pos}"


def passwd(stream, emit, warn, *, check):
    """Seven-field passwd(5) entries. Keep duplicate records independently."""
    if stream.seek(0, 2) > MAX_BYTES:
        warn("Account file exceeds 8 MiB. No entries indexed.")
        return
    stream.seek(0)
    for number in range(1, MAX_LINES + 1):
        check()
        pos = stream.tell()
        raw = stream.readline(MAX_LINE + 1)
        if not raw:
            return
        loc = _line(number, pos)
        if len(raw) > MAX_LINE:
            warn(loc + " · oversized entry omitted.")
            while raw and not raw.endswith(b"\n"):
                check()
                raw = stream.readline(MAX_LINE)
            continue
        line = raw.removesuffix(b"\r\n") if raw.endswith(b"\r\n") else raw.removesuffix(b"\n")
        if not line or line.startswith(b"#"):
            continue
        if line.count(b":") != 6 or b"\0" in line or b"\r" in line:
            warn(loc + " · unsupported account record structure.")
            continue
        # Do not decode or store password, comment, directory or shell fields.
        fields = line.split(b":", 4)
        try:
            data = _fields(*(fields[i].decode("ascii") for i in (0, 2, 3)))
        except ValueError:
            warn(loc + " · unsupported short name, UID or primary GID.")
            continue
        data.update({"Line number": number, "Byte offset": pos, "Line bytes": len(raw)})
        emit(data["User"], ACTION, loc, data, time=None)
    if stream.read(1):
        warn("Account line limit reached. Remaining entries omitted.")


def _selected(raw):
    if raw.startswith(b"bplist00"):
        doc = plist.Binary(raw, 2 * MAX_PLIST)
        values = dict(doc.pairs(doc.root))
        encoding = "Binary plist"

        def items(key):
            return doc.refs(values[key], 10, 64)

        string = doc.string
    else:
        values = dict(plist.xml_pairs(plist.xml_root(raw)))
        encoding = "XML plist"

        def items(key):
            node = values[key]
            if node.tag != "array" or len(node) > 64:
                raise ValueError
            return node

        string = plist.xml_string
    names = items("name")
    uid, = items("uid")
    gid, = items("gid")
    data = _fields(string(names[0]), string(uid), string(gid))
    return {**data, "Encoding": encoding, "Name count": len(names)}


def dslocal(stream, emit, warn, *, check):
    """Only name[0], uid[0] and gid[0]. Never use a filename to fill absent values."""
    check()
    raw = stream.read(MAX_PLIST + 1)
    if len(raw) > MAX_PLIST:
        warn("Local account plist exceeds 1 MiB. No entry indexed.")
        return
    try:
        data = _selected(raw)
    except (ValueError, ParseError, struct.error, LookupError, OverflowError):
        warn("Unsupported local account plist. Check name, uid and gid arrays.")
        return
    check()
    emit(data["User"], ACTION, PLIST_LOCATOR, data, time=None)


def verified(kind, action, time, locator, path, fields):
    """Check the stored declaration and its citation before using it in comparisons."""
    if kind not in KINDS or action != ACTION or time is not None or fields.get("User") != path:
        return False
    try:
        required = _fields(path, fields.get("Recorded UID"), fields.get("Recorded GID"))
    except ValueError:
        return False
    if any(type(fields.get(k)) is not type(v) or fields[k] != v for k, v in required.items()):
        return False
    if kind == PASSWD:
        line, pos, length = (fields.get(k) for k in ("Line number", "Byte offset", "Line bytes"))
        minimum = len(path) + len(fields["Recorded UID"]) + len(fields["Recorded GID"]) + 6
        return (all(type(n) is int for n in (line, pos, length)) and 1 <= line <= MAX_LINES
                and minimum <= length <= MAX_LINE and line - 1 <= pos <= MAX_BYTES - length
                and (line != 1 or pos == 0)
                and locator == _line(line, pos))
    count = fields.get("Name count")
    return (type(count) is int and 1 <= count <= 64 and locator == PLIST_LOCATOR
            and fields.get("Encoding") in ("Binary plist", "XML plist"))
