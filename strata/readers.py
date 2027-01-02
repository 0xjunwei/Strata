"""Read extracted Windows artifacts. Never resolve a path stored in an artifact on the host."""
import ntpath
import re
import struct
from datetime import datetime, timedelta, timezone
from itertools import chain

from dissect.ntfs.exceptions import Error as NtfsError
from dissect.ntfs.mft import MftRecord
from dissect.ntfs.util import segment_reference
from dissect.regf.exceptions import Error as RegfError
from dissect.regf.regf import RegistryHive, RegistryKeyNotFoundError

from . import ntfs_links, zone_ntfs

EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
LINK = bytes.fromhex("4c0000000114020000000000c000000000000046")
RECENT = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
LIMIT = 32 * 1024 * 1024
AMBIGUOUS_BIN_PAIR = object()


def utc(ticks):
    if ticks:
        moment = EPOCH + timedelta(microseconds=ticks // 10)
        return moment.replace(tzinfo=None).isoformat(timespec="microseconds") + str(ticks % 10) + "Z"


def _filetime(ticks, details, warn, locator, field=None):
    """Isolate an unrepresentable FILETIME from the enclosing record."""
    # The MFT reader exposes signed LONGLONGs. Preserve all 64 bits and
    # never turn a sentinel such as all ones into a date before 1601.
    ticks &= (1 << 64) - 1
    if field is None:
        details["FILETIME"] = str(ticks)
    try:
        return utc(ticks)
    except OverflowError:
        label = f"{field} FILETIME" if field else "FILETIME"
        details[label] = str(ticks)
        details[label + " status"] = "Outside supported UTC range"
        warn(f"{locator} · {label} outside supported UTC range. Raw value retained.")
        return None


def ref(number):
    return f"{number & ((1 << 48) - 1)}:{number >> 48}"


def detached_file(raw):
    """Reparse a staged group member with no MFT or volume attached."""
    try:
        record = MftRecord.from_bytes(raw)
        # Force lazy parsing under the same exception boundary.
        for fn in record.attributes.FILE_NAME:
            _ = fn.flags, fn.file_name
        return record
    except (ValueError, EOFError, OverflowError, IndexError, AttributeError, struct.error, NtfsError) as exc:
        raise ValueError("Invalid FILE record in attribute group") from exc


def mft(f, emit, warn, *, check=lambda: None, zone_sink=None, list_sink=None):
    header = f.read(32)
    size = struct.unpack_from("<I", header, 28)[0]
    if header[:4] != b"FILE" or size not in (1024, 2048, 4096):
        raise ValueError("Expected a raw $MFT starting at record zero (1, 2 or 4 KiB records)")
    f.seek(0)
    budget = ntfs_links.BUDGET
    while block := f.read(size):
        check()
        index = f.tell() // size - 1
        if len(block) != size:
            warn("Truncated last MFT record")
            break
        if not any(block):
            continue
        try:
            r = MftRecord.from_bytes(block)
            seq = r.header.SequenceNumber
            base = r.header.BaseFileRecordSegment
            identity = (f"{segment_reference(base)}:{base.SequenceNumber}"
                        if base.SequenceNumber else f"{index}:{seq}")
            info = r.attributes.STANDARD_INFORMATION
            point = ntfs_links.snapshot(r, index, identity, warn)
            for fn in r.attributes.FILE_NAME:
                if fn.flags == 2:  # DOS 8.3 alias
                    continue
                parent = fn.attr.ParentDirectory
                meta = {"In use": bool(r.header.Flags & 1), "Directory": r.is_dir(),
                        "Parent reference": f"{segment_reference(parent)}:{parent.SequenceNumber}"}
                locator = f"FILE {index} · offset {index * size}"
                for prefix, attr in [("$FN", fn), ("$SI", info[0] if info else None)]:
                    if attr:
                        for key in ("CreationTime", "LastModificationTime", "LastChangeTime", "LastAccessTime"):
                            field = f"{prefix} {key}"
                            meta[field] = _filetime(getattr(attr.attr, key), meta, warn, locator, field)
                if point:
                    # Charge each copy, including hard links.
                    if point.get("Reparse bytes", 0) > budget:
                        point = {"Reparse status": "Reparse read limit reached"}
                        warn(f"{locator} · Reparse read limit reached · target omitted")
                    budget -= point.get("Reparse bytes", 0)
                    meta.update(point)
                    meta["Name attribute offset"] = fn.header.offset
                    meta["Name instance"] = fn.header.header.Instance
                emit(fn.file_name, "File record snapshot", locator, meta, identity=identity)
            if list_sink is not None:
                related = bool(r.header.Flags & 1 and (base.SequenceNumber or r.attributes.ATTRIBUTE_LIST))
            if zone_sink is not None:
                stream = zone_ntfs.find(r, index, identity)
        except (ValueError, EOFError, OverflowError, IndexError, AttributeError, struct.error, NtfsError) as exc:
            warn(f"FILE {index}: {str(exc) or 'Incomplete or invalid FILE record or attribute'}")
        else:
            if list_sink is not None and related:
                list_sink(identity, f"{index}:{seq}", block)
            if zone_sink is not None and stream is not None:
                zone_sink(stream)


REASONS = {
    0x100: "File created", 0x1000: "Rename · old name", 0x2000: "Rename · new name",
    0x200: "File deleted", 1: "Data overwritten", 2: "Data extended", 4: "Data truncated",
    0x10: "Named data overwritten", 0x20: "Named data extended", 0x40: "Named data truncated",
    0x400: "Extended attributes changed", 0x800: "Security changed",
    0x4000: "Indexing state changed", 0x8000: "Basic information changed",
    0x10000: "Hard link changed", 0x20000: "Compression changed", 0x40000: "Encryption changed",
    0x80000: "Object ID changed", 0x100000: "Reparse point changed", 0x200000: "Stream changed",
    0x80000000: "Close",
}


# FILE_ID_128 is a byte array, not an NTFS segment/sequence or a GUID.
_USN_HEADERS = {2: struct.Struct("<QQqQIIIIHH"), 3: struct.Struct("<16s16sqQIIIIHH")}
UNUSABLE_IDS = ("00" * 16, "ff" * 16)


def usn(f, emit, warn, *, check=lambda: None):
    """Read USN v2 and v3. Stop at the page boundary if a record length cannot be trusted."""
    last_usn = None
    gap_start = None
    # NTFS retains logical offsets when old journal pages roll off.
    # Skip the sparse prefix only. Interior gaps are still recorded.
    prefix = 0
    for cluster, count in getattr(f, "runlist", ()):
        if cluster is not None:
            break
        prefix += count * f.block_size
    if prefix:
        f.seek(prefix - prefix % 4096)
    while page := f.read(4096):
        check()
        if page == bytes(4096):
            if last_usn is not None and gap_start is None:
                gap_start = f.tell() - len(page)
            continue
        if gap_start is not None:
            warn(f"Zero-filled journal pages from offset {gap_start} to {f.tell()-len(page)-1}")
            gap_start = None
        pos = 0
        while pos < len(page):
            offset = f.tell() - len(page) + pos
            if not any(page[pos:pos+8]):
                if any(page[pos:]):
                    warn(f"Unexpected padding at offset {offset}")
                break
            try:
                length, version, minor = struct.unpack_from("<IHH", page, pos)
                if length < 8 or length % 8 or pos + length > len(page):
                    raise ValueError("Invalid or truncated record length")
                data = page[pos:pos+length]
                header = _USN_HEADERS.get(version)
                if header is None:
                    warn(f"Unsupported USN v{version} at offset {offset}")
                    pos += length
                    continue
                if length < 8 + header.size:
                    raise ValueError(f"Truncated USN v{version} header")
                file_id, parent, number, ticks, mask, source, sid, attrs, n, start = header.unpack_from(data, 8)
                locator = f"USN {number} · offset {offset}"
                # The complete fixed header and aligned length fit this page. A bad
                # filename cannot justify scanning inside the record for a new one.
                try:
                    if start < 8 + header.size or start % 2 or not n or n % 2 or start + n > length:
                        raise ValueError("Invalid filename bounds")
                    name = data[start:start+n].decode("utf-16-le")
                    if version == 3 and any(c in name for c in ("\\", "/", "\0")):
                        raise ValueError("Invalid filename component")
                except ValueError as exc:
                    reason = "Invalid UTF-16 filename" if isinstance(exc, UnicodeDecodeError) else str(exc)
                    warn(f"{locator} · {reason}. Skipped record of {length} bytes")
                    pos += length
                    continue
                if last_usn is not None and number <= last_usn:
                    warn(f"Non-increasing USN at offset {offset}. Verify journal order")
                last_usn = number
                actions = [label for bit, label in REASONS.items() if mask & bit]
                if mask & ~sum(REASONS):
                    actions.append("Other change")
                meta = {"Reason mask": hex(mask), "Attributes": hex(attrs), "Source info": hex(source),
                        "Security ID": sid, "Record length": length, "USN": number}
                if version == 3:
                    identity = file_id.hex()
                    meta.update({"USN version": f"3.{minor}", "File ID bytes": identity,
                                 "Parent ID bytes": parent.hex(), "USN": str(number),
                                 "Filename offset": start, "Filename bytes": n,
                                 "ID basis": "128-bit IDs in stored byte order. No MFT or parent path inference."})
                    if identity in UNUSABLE_IDS:
                        warn(f"{locator} · Unusable USN v3 file ID. Observation kept separately.")
                        meta["ID status"] = "All zero or all ones. No grouping."
                else:
                    identity = ref(file_id)
                    meta["Parent reference"] = ref(parent)
                time = _filetime(ticks, meta, warn, locator)
                emit(name, " + ".join(actions) or "Journal record", locator, meta, identity=identity, time=time)
                pos += length
            except (ValueError, OverflowError, struct.error) as exc:
                warn(f"Offset {offset}: {exc}. Skipped remainder of page")
                break


def bounded(f):
    data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Exceeds 32 MiB parser limit")
    return data


BIN_FIELDS = ("$I version", "Original path status", "Path field offset", "Declared UTF-16 units",
              "Path field bytes", "Terminator offset", "Trailing bytes", "Time basis", "Time status",
              "Precision", "FILETIME status")


def _bin_path(data, version, meta):
    """Check the declared UTF-16LE field separately from the 24-byte header."""
    start = 24 if version == 1 else 28
    meta["Path field offset"] = start
    if len(data) < start:
        return "", "Truncated length field"
    units = 260
    if version == 2:
        units = struct.unpack_from("<I", data, 24)[0]
        meta["Declared UTF-16 units"] = units
    end = start + units*2
    meta["Path field bytes"] = min(end, len(data))-start
    if len(data) > end:
        meta["Trailing bytes"] = len(data)-end
    if units > 32768:
        return "", "Path exceeds review limit"
    if end > len(data):
        return "", "Truncated path field"
    if not units:
        return "", "Empty path field"
    # Look for an aligned terminator. Never treat the prefix before an
    # embedded NUL as a complete filename or export the discarded suffix.
    stop = next((i for i in range(start, end, 2) if not data[i] and not data[i+1]), None)
    if stop is None:
        return "", "Missing path terminator"
    meta["Terminator offset"] = stop
    if stop == start:
        return "", "Empty path field"
    if version == 2 and stop+2 != end:
        return "", "Early path terminator"
    if data.count(b"\0", stop+2) != len(data)-stop-2:
        return "", "Data after path terminator"
    try:
        path = data[start:stop].decode("utf-16-le")
    except UnicodeDecodeError:
        return "", "Invalid UTF-16LE"
    if not path.isprintable() or not target_name(path):
        return "", "Unusable path text"
    return path, "Recorded"


def recycle(f, emit, warn, partner=None):
    data = bounded(f)
    if len(data) < 24:
        raise ValueError("Truncated $I header")
    version, size, ticks = struct.unpack_from("<QQQ", data)
    if version not in (1, 2):
        raise ValueError(f"Unsupported $I version {version}")
    locator = f"$I v{version} · offset 16"
    if partner is AMBIGUOUS_BIN_PAIR:
        warn(f"{locator}: multiple matching $I or $R entries in this folder. No unique pairing.")
        partner = "Ambiguous · no pairing assigned"
    meta = {"$I version": version, "Original size": size, "Paired $R in folder": partner or "Not collected",
            "Time basis": "Recycle Bin FILETIME · UTC", "Precision": "100 ns"}
    time = _filetime(ticks, meta, warn, locator)
    meta["Time status"] = "Recorded UTC" if time else meta.get("FILETIME status", "Zero FILETIME")
    if not ticks:
        warn(f"{locator} · zero FILETIME. Record kept undated.")
    path, status = _bin_path(data, version, meta)
    meta["Original path status"] = status
    if not path:
        warn(f"$I v{version} · offset {meta['Path field offset']} · {status}. Original path unresolved.")
    emit(path, "Sent to Recycle Bin", locator, meta, time=time)


def shortcut(data, emit, where, jump=False, *, warn=lambda message: None):
    from .shell_links import shortcut as parse
    parse(data, emit, where, jump, warn=warn)


def lnk(f, emit, warn):
    shortcut(bounded(f), emit, "Shell Link · offset 0", warn=warn)


def jumps(f, emit, warn, *, filename=""):
    from .shell_links import jumps as parse
    parse(f, emit, warn, filename=filename)


def target_name(path):
    """A volume root or UNC share may itself be the recorded target."""
    name = ntpath.basename(path.rstrip("\\/"))
    if not name and re.fullmatch(r"(?:[A-Za-z]:[\\/]|\\\\[^\\/:]+\\[^\\/:]+\\?)", path):
        return path
    return name


_MRU_SLOTS = 1024


def _recent_values(values):
    # KeyValue caches its payload on first access. Release each descriptor
    # before loading the next, including when falling back to hive order.
    values.reverse()
    while values:
        yield values.pop()


def _recent_order(key, path, warn):
    """Join by exact value name within this key. Never compress a missing slot."""
    values = iter(key.values())
    pending = []
    orders = []
    names = set()
    duplicate = False
    budget = 65536
    for value in values:
        budget -= len(value.name)
        if len(pending) == 2048 or budget < 0:
            warn(f"{path} · MRUListEx lookup limit reached")
            return chain(_recent_values(pending), (value,), values), {}, {"MRU order": "Lookup limit reached"}
        pending.append(value)
        if value.name.lower() == "mrulistex":
            orders.append(value)
        elif value.name.isdecimal():
            duplicate |= value.name in names
            names.add(value.name)
    if not orders:
        return _recent_values(pending), {}, {"MRU order": "No MRUListEx"}

    def invalid(reason):
        warn(f"{path} · MRUListEx · {reason}")
        return _recent_values(pending), {}, {"MRU order": reason}

    if len(orders) != 1 or duplicate:
        return invalid("Ambiguous value names")
    order, = orders
    if order.type != 3 or not 4 <= order.size <= 4 * (_MRU_SLOTS + 1) or order.size % 4:
        return invalid("Unsupported type or length")
    try:
        raw = order.data
    except (RegfError, EOFError, struct.error, ValueError, OverflowError):
        return invalid("Unreadable list")
    if len(raw) != order.size:
        return invalid("Truncated list")
    *slots, end = struct.unpack(f"<{len(raw) // 4}I", raw)
    if end != 0xffffffff or 0xffffffff in slots:
        return invalid("Invalid terminator")
    positions = {str(number): i for i, number in enumerate(slots, 1)}
    if len(positions) != len(slots):
        return invalid("Duplicate slots")
    info = {"MRUListEx value": order.name, "MRU slots": len(slots)}
    missing = len(positions.keys() - names)
    if missing:
        info["MRU missing values"] = missing
        warn(f"{path} · MRUListEx references {missing} missing value(s)")
    pending.sort(key=lambda v: positions.get(v.name, len(slots) + 1))
    return _recent_values(pending), positions, info


def recent(f, emit, warn):
    if f.read(4) != b"regf":
        raise ValueError("Expected a REGF hive")
    f.seek(0)
    hive = RegistryHive(f)
    if hive.in_transaction:
        warn("Hive has pending transactions. LOG files were not replayed")
    try:
        root = hive.open(RECENT)
    except RegistryKeyNotFoundError:
        warn("RecentDocs key absent")
        return
    for key in chain([root], root.subkeys()):
        path = RECENT if key is root else RECENT + "\\" + key.name
        # The key clock is shared. A datetime conversion drops the seventh
        # digit and can hide a change between main and replayed hive views.
        ticks = key.cell.LastWriteTime & ((1 << 64) - 1)
        clock = {"Key last write FILETIME": str(ticks)}
        clock["Key last write (shared)"] = _filetime(ticks, clock, warn, path, "Key last write")
        values, positions, info = _recent_order(key, path, warn)
        info["RecentDocs list"] = "RecentDocs" + path[len(RECENT):]
        for value in values:
            if value.name in positions and value.type != 3:
                warn(f"Unsupported RecentDocs type in {path} / {value.name}")
            if value.name.isdecimal() and value.type == 3:
                if value.size > 1024 * 1024:
                    warn(f"Oversized RecentDocs value in {path} / {value.name}")
                    continue
                try:
                    data = value.data
                except (RegfError, EOFError, struct.error, ValueError, OverflowError):
                    warn(f"Unreadable RecentDocs value in {path} / {value.name}")
                    continue
                if len(data) != value.size:
                    warn(f"Truncated RecentDocs value in {path} / {value.name}")
                    continue
                stop = next((i for i in range(0, len(data)-1, 2) if data[i:i+2] == b"\0\0"), None)
                if not stop:
                    warn(f"Invalid RecentDocs string in {path} / {value.name}")
                    continue
                try:
                    target = data[:stop].decode("utf-16-le")
                except UnicodeDecodeError:
                    warn(f"Invalid RecentDocs encoding in {path} / {value.name}")
                    continue
                if not target_name(target):
                    warn(f"Invalid RecentDocs target in {path} / {value.name}")
                    continue
                details = {**clock, **info, "Value name": value.name}
                if position := positions.get(value.name):
                    details.update({"MRU order": "Listed", "MRU position": position,
                                    "MRUListEx byte offset": (position - 1) * 4})
                else:
                    details.setdefault("MRU order", "Not listed")
                emit(target, "RecentDocs reference", path + " / " + value.name, details)
