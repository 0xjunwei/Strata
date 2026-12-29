"""Selected Safari Downloads.plist fields. Never resolve paths, bookmarks or URLs."""
import re
import struct
from xml.etree import ElementTree as ET

from . import instants, plist_fields

KIND = "macOS Safari downloads"
ADDED = "DownloadEntryDateAddedKey"
FINISHED = "DownloadEntryDateFinishedKey"
ACTIONS = {ADDED: "Safari download added", FINISHED: "Safari download finish recorded",
           None: "Safari download entry recorded"}
FIELDS = ("Download index", "Destination name", "Progress bytes", "Expected bytes",
          "Clock key", "Entry clocks")
CAUTION = ("Safari download rows describe list entries. Two dates can refer to one entry. "
           "Verify the file and transfer independently. A host alone cannot establish a connection.")
_SIZES = {"DownloadEntryProgressBytesSoFar": "Progress bytes", "DownloadEntryProgressTotalToLoad": "Expected bytes"}
_URL, _PATH = "DownloadEntryURL", "DownloadEntryPath"
_MAX_BYTES = 8 << 20
_MAX_ENTRIES = 20_000


def _binary(reader, key, index):
    if key in (_PATH, _URL):
        return reader.string(index, 65536)
    obj = reader.obj(index)
    if key in _SIZES:
        if obj[0] not in range(0x10, 0x15):
            return None
        n = 1 << (obj[0] & 15)
        if len(obj) > n:
            return int.from_bytes(obj[1:n+1], "big", signed=n >= 8)
    elif obj[0] == 0x33 and len(obj) >= 9:
        return bytes(obj[1:9])


def _xml(key, node):
    if key in (_PATH, _URL):
        return plist_fields.xml_string(node)
    if len(node):
        return None
    if key in _SIZES:
        if node.tag == "integer" and re.fullmatch(r"-?[0-9]{1,20}", node.text or ""):
            return int(node.text)
    elif node.tag == "date":
        return node.text


def _project(pairs, reader):
    row = {}
    for key, value in pairs:
        if key in (_URL, _PATH, ADDED, FINISHED) or key in _SIZES:
            try:
                row[key] = _binary(reader, key, value) if reader else _xml(key, value)
            except ValueError:
                row[key] = None
    if not row:
        raise ValueError
    return row


def _details(row, index, encoding, warn, loc):
    from .indicator_fields import url_host

    meta = {"Download index": str(index), "Encoding": encoding, "Context": CAUTION}
    url = row.get(_URL)
    if _URL not in row:
        meta["Host status"] = "URL absent"
    elif not url or len(url) > 65536 or not url.isprintable():
        meta["Host status"] = "Invalid or oversized URL"
        warn(loc + " · URL omitted")
    elif not re.match(r"https?://", url, re.ASCII | re.I):
        meta["Host status"] = "Outside HTTP and HTTPS scope"
    elif host := url_host(url):
        meta.update({"Web host": host, "Scheme": url.partition(":")[0].lower()})
    else:
        meta["Host status"] = "Invalid HTTP or HTTPS host"
        warn(loc + " · URL host omitted")
    if _PATH in row:
        path = row[_PATH]
        name = path.rsplit("/", 1)[-1] if path and path.startswith("/") else ""
        if (0 < len(name) <= 255 and name not in (".", "..") and name.isprintable()
                and name == name.strip() and not any(c in path for c in "\\?#")):
            meta["Destination name"] = name
        else:
            warn(loc + " · destination name omitted")
    for key, label in _SIZES.items():
        if key in row:
            n = row[key]
            if n is not None and 0 <= n < 2**64:
                meta[label] = str(n)
            elif n == -1:
                meta[label] = "Unknown (-1)"
            else:
                warn(loc + " · invalid " + label.lower() + " omitted")
    return meta


def _events(row, meta, loc, warn):
    clocks = {}
    for key in (ADDED, FINISHED):
        if key not in row:
            continue
        details = {"Clock key": key}
        try:
            when = plist_fields.clock(row[key], details)
        except (ValueError, OverflowError):
            when = None
        if when is None:
            details["Time status"] = "Invalid, outside UTC range or finer than 1 ns"
            warn(loc + " · unresolved " + key)
        clocks[key] = (when, details)
    if not clocks:
        clocks[None] = (None, {"Time status": "No date keys recorded"})
    if len(clocks) == 2:
        start, end = clocks[ADDED][0], clocks[FINISHED][0]
        if start and end and instants.key(end) < instants.key(start):
            meta["Entry clocks"] = "Finish precedes addition"
            warn(loc + " · finish precedes addition")
        else:
            meta["Entry clocks"] = "Two date keys in this entry"
    for key, (when, details) in clocks.items():
        yield ACTIONS[key], loc + (" · " + key if key else ""), {**meta, **details}, when


def target(meta):
    """The searchable display label is separate from the literal host used for indicators."""
    host, name = meta.get("Web host"), meta.get("Destination name")
    if host and name:
        return f"{host} · {name}"
    return host or name or f'Safari download {meta["Download index"]}'


def read(stream, emit, warn, *, check):
    check()
    raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("Safari download history exceeds 8 MiB")
    reader = None
    try:
        if raw.startswith(b"bplist00"):
            reader = plist_fields.Binary(raw, 2 * _MAX_BYTES)
            root = dict(reader.pairs(reader.root))
            entries = reader.refs(root["DownloadHistory"], 10, _MAX_ENTRIES)
        else:
            root = dict(plist_fields.xml_pairs(plist_fields.xml_root(raw)))
            entries = root["DownloadHistory"]
            if entries.tag != "array" or len(entries) > _MAX_ENTRIES:
                raise ValueError
    except (KeyError, ValueError, ET.ParseError, struct.error, LookupError):
        raise ValueError("Malformed or unsupported Safari DownloadHistory or limit exceeded") from None
    for index, entry in enumerate(entries):
        check()
        loc = f"DownloadHistory[{index}]"
        try:
            row = _project(reader.pairs(entry) if reader else plist_fields.xml_pairs(entry), reader)
            if reader and reader.remaining < 0:
                raise ValueError
        except ValueError:
            if reader and reader.remaining < 0:
                warn(loc + " · reference limit reached")
                break
            warn(loc + " · malformed or unsupported entry")
            continue
        meta = _details(row, index, "Binary plist" if reader else "XML plist", warn, loc)
        for action, locator, details, when in _events(row, meta, loc, warn):
            emit(target(meta), action, locator, details, time=when)
