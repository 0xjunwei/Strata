"""Read modern Amcache file inventory from an offline REGF hive."""
import ntpath
import re
import struct

from dissect.regf.regf import Error, REG_DWORD, REG_QWORD, REG_SZ, RegistryKeyNotFoundError

from .registry_common import open_hive, timestamp


_INVENTORY = "InventoryApplicationFile"
_MAX_KEYS = 262_144
_MAX_VALUES = 128
_MAX_TEXT = 8192
_MALFORMED = (Error, EOFError, ValueError, OverflowError, IndexError, AttributeError,
              TypeError, struct.error, NotImplementedError, RecursionError)
_FIELDS = {
    "programid": "Program ID",
    "publisher": "Publisher",
    "version": "Version",
    "productname": "Product name",
    "productversion": "Product version",
    "binarytype": "Binary type",
    "originalfilename": "Original filename",
    "linkdate": "PE link date (raw)",
    "size": "Size (bytes)",
}
_WANTED = set(_FIELDS) | {"lowercaselongpath", "fileid"}


def _decode(name, value):
    if name == "size":
        width = {REG_DWORD: 4, REG_QWORD: 8}.get(value.type)
        if not width or value.size != width or len(value.data) != width:
            raise ValueError
        return int.from_bytes(value.data, "little")
    if value.type != REG_SZ or value.size % 2 or not 0 < value.size <= _MAX_TEXT:
        raise ValueError
    data = value.data
    if len(data) != value.size:
        raise ValueError
    text = data.decode("utf-16-le").rstrip("\0")
    if not text.isprintable():
        raise ValueError
    return text or None


def _record(key, parent):
    name = key.name
    if not name or len(name) > 255 or not name.isprintable() or "\\" in name:
        raise ValueError
    location = parent + "\\" + name
    count = key.cell.ValueList.Count
    if count > _MAX_VALUES:
        raise ValueError
    values, seen = {}, set()
    bad = False
    actual = 0
    for actual, value in enumerate(key.values(), 1):
        if actual > count:
            raise ValueError
        field = value.name.casefold()
        if field not in _WANTED:
            continue
        if field in seen:
            values.pop(field, None)
            bad = True
            continue
        seen.add(field)
        try:
            decoded = _decode(field, value)
        except _MALFORMED:
            bad = True
            continue
        if decoded is not None:
            values[field] = decoded
    if actual != count:
        raise ValueError

    path = values.get("lowercaselongpath", "")
    # Accept explicit drive, UNC and rooted NT paths on all Python versions.
    # Preserve the source spelling and never supply an examiner drive letter.
    if (not re.match(r"^(?:[A-Za-z]:)?[\\/]", path) or ntpath.basename(path) in ("", ".", "..")
            or re.search(r'["<>|*]', path)):
        return None
    details = {"Registry key": location}
    if modified := timestamp(key):
        details["Key last write (UTC)"] = modified
    for field, label in _FIELDS.items():
        if field in values:
            details[label] = values[field]
    # A key name or LongPathHash can be a hash of the *path*. Only FileId
    # supplies an inventory content digest, which can cover just a prefix.
    if file_id := values.get("fileid"):
        if re.fullmatch(r"0000[0-9a-fA-F]{40}", file_id):
            details["File ID"] = file_id
            details["Amcache SHA-1"] = file_id[4:].lower()
            details["Hash scope"] = "Amcache may hash only the beginning of a large file."
        else:
            bad = True
    return path, location, details, bad


def read(stream, emit, warn, *, check=lambda: None):
    """Emit inventory snapshots. Key writes cannot establish a file execution time."""
    check()
    try:
        hive = open_hive(stream, warn)
        if hive is None:
            return
        parent = _INVENTORY
        try:
            root = hive.open(parent)
        except RegistryKeyNotFoundError:
            parent = "Root\\" + _INVENTORY
            root = hive.open(parent)
        count = root.cell.SubKeyCounts[0]
        keys = iter(root.subkeys())
    except RegistryKeyNotFoundError:
        warn("No InventoryApplicationFile key. Legacy Amcache layouts are unsupported")
        return
    except _MALFORMED:
        warn("Unreadable Amcache file inventory")
        return
    if count > _MAX_KEYS:
        warn("Amcache file inventory exceeds the record limit")
        return
    for index in range(count + 1):
        check()
        try:
            key = next(keys)
        except StopIteration:
            if index != count:
                warn("Incomplete Amcache file inventory index")
            return
        except _MALFORMED:
            warn("Unreadable Amcache file inventory index")
            return
        if index == count:
            warn("Amcache inventory exceeds the declared key count")
            return
        try:
            record = _record(key, parent)
        except _MALFORMED:
            warn(f"Unreadable Amcache file record {index + 1}")
            continue
        if record is None:
            warn(f"Missing or invalid LowerCaseLongPath in Amcache record {index + 1}")
            continue
        path, location, details, bad = record
        if bad:
            warn(f"Ignored malformed, duplicate or oversized values in Amcache record {index + 1}")
        emit(path, "Amcache file inventory", location, details, time=None)
