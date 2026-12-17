"""Read extracted Windows artifacts. Never resolve a path stored in an artifact on the host."""
import ntpath
import re
import struct
from datetime import datetime, timedelta, timezone
from itertools import chain

import olefile
from dissect.ntfs.exceptions import Error as NtfsError
from dissect.ntfs.mft import MftRecord
from dissect.ntfs.util import segment_reference
from dissect.regf.regf import RegistryHive, RegistryKeyNotFoundError

from . import zone_ntfs

EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
LINK = bytes.fromhex("4c0000000114020000000000c000000000000046")
RECENT = r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
LIMIT = 32 * 1024 * 1024


def utc(ticks):
    if ticks:
        moment = EPOCH + timedelta(microseconds=ticks // 10)
        return moment.replace(tzinfo=None).isoformat(timespec="microseconds") + str(ticks % 10) + "Z"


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
            for fn in r.attributes.FILE_NAME:
                if fn.flags == 2:  # DOS 8.3 alias
                    continue
                parent = fn.attr.ParentDirectory
                meta = {"In use": bool(r.header.Flags & 1), "Directory": r.is_dir(),
                        "Parent reference": f"{segment_reference(parent)}:{parent.SequenceNumber}"}
                for prefix, attr in [("$FN", fn), ("$SI", info[0] if info else None)]:
                    if attr:
                        for key in ("CreationTime", "LastModificationTime", "LastChangeTime", "LastAccessTime"):
                            meta[f"{prefix} {key}"] = utc(getattr(attr.attr, key))
                emit(fn.file_name, "File record snapshot", f"FILE {index} · offset {index * size}",
                     meta, identity=identity)
            if list_sink is not None:
                related = bool(r.header.Flags & 1 and (base.SequenceNumber or r.attributes.ATTRIBUTE_LIST))
            if zone_sink is not None:
                stream = zone_ntfs.find(r, index, identity)
        except (ValueError, EOFError, OverflowError, IndexError, AttributeError, struct.error, NtfsError) as exc:
            warn(f"FILE {index}: {exc}")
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


def usn(f, emit, warn, *, check=lambda: None):
    """Only USN v2. Read bounded pages and recover at page boundaries after corrupt data."""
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
                if version != 2:
                    warn(f"Unsupported USN v{version} at offset {offset}")
                    pos += length
                    continue
                file_id, parent, number, ticks, mask, source, sid, attrs, n, start = struct.unpack_from(
                    "<QQqQIIIIHH", data, 8)
                if start < 60 or not n or n % 2 or start + n > length:
                    raise ValueError("Invalid filename bounds")
                name = data[start:start+n].decode("utf-16-le")
                if last_usn is not None and number <= last_usn:
                    warn(f"Non-increasing USN at offset {offset}. Verify journal order")
                last_usn = number
                actions = [label for bit, label in REASONS.items() if mask & bit]
                if mask & ~sum(REASONS):
                    actions.append("Other change")
                emit(name, " + ".join(actions) or "Journal record", f"USN {number} · offset {offset}",
                     {"Parent reference": ref(parent), "Reason mask": hex(mask), "FILETIME": str(ticks),
                      "Attributes": hex(attrs), "Source info": hex(source), "Security ID": sid,
                      "Record length": length, "USN": number},
                     identity=ref(file_id), time=utc(ticks))
                pos += length
            except (ValueError, OverflowError, struct.error) as exc:
                warn(f"Offset {offset}: {exc}. Skipped remainder of page")
                break


def bounded(f):
    data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Exceeds 32 MiB parser limit")
    return data


def recycle(f, emit, warn, partner=None):
    data = bounded(f)
    version, size, ticks = struct.unpack_from("<QQQ", data)
    if version == 2:
        n = struct.unpack_from("<I", data, 24)[0]
        start, end = 28, 28 + n * 2
    elif version == 1:
        start, end = 24, 544
    else:
        raise ValueError(f"Unsupported $I version {version}")
    if end > len(data):
        raise ValueError("Truncated $I path")
    path = data[start:end].decode("utf-16-le").split("\0")[0]
    emit(path, "Sent to Recycle Bin", f"$I v{version} · offset 16",
         {"Original size": size, "FILETIME": str(ticks),
          "Paired $R in folder": partner or "Not collected"}, time=utc(ticks))


def string_at(data, offset, wide):
    if not 0 < offset < len(data):
        raise ValueError("Invalid LinkInfo offset")
    if wide:
        return data[offset:offset + (len(data) - offset) // 2 * 2].decode(
            "utf-16-le", "replace").split("\0")[0]
    return data[offset:].split(b"\0")[0].decode("cp1252", "replace")


def shortcut(data, emit, where, jump=False):
    if not data.startswith(LINK) or len(data) < 76:
        raise ValueError("Invalid Shell Link header")
    flags = struct.unpack_from("<I", data, 20)[0]
    created, accessed, written = struct.unpack_from("<QQQ", data, 28)
    meta = {"Target creation": utc(created), "Target access": utc(accessed),
            "Target modification": utc(written), "Link flags": hex(flags)}
    pos = 76
    if flags & 1:
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    path = ""
    if flags & 2:
        size, header, kind, volume, base, network, suffix = struct.unpack_from("<7I", data, pos)
        if not 28 <= header <= size <= len(data) - pos:
            raise ValueError("Invalid LinkInfo size")
        info = data[pos:pos+size]
        ub, us = struct.unpack_from("<II", info, 28) if header >= 36 else (0, 0)
        tail = string_at(info, us or suffix, bool(us)) if us or suffix else ""
        if kind & 1:
            path = string_at(info, ub or base, bool(ub))
            if volume:
                meta["Volume serial"] = f"{struct.unpack_from('<I', info, volume+8)[0]:08X}"
        elif kind & 2:
            net = info[network:]
            name = struct.unpack_from("<I", net, 8)[0]
            uname = struct.unpack_from("<I", net, 20)[0] if name > 20 else 0
            path = string_at(net, uname or name, bool(uname))
        if path and tail:
            path = ntpath.join(path, tail.lstrip("\\"))
        pos += size
    if not path and flags & 8:
        wide = bool(flags & 128)
        for bit in (4, 8):
            if flags & bit:
                length = struct.unpack_from("<H", data, pos)[0] * (1 + int(wide))
                pos += 2
                if pos + length > len(data):
                    raise ValueError("Truncated StringData")
                path = data[pos:pos+length].decode("utf-16-le" if wide else "cp1252")
                pos += length
        meta["Path type"] = "Relative"
    if not path:
        raise ValueError("No supported shortcut target (LinkInfo or RelativePath required)")
    emit(path, "Jump List reference" if jump else "Shortcut reference", where, meta)


def lnk(f, emit, warn):
    shortcut(bounded(f), emit, "Shell Link · offset 0")


def jumps(f, emit, warn):
    def parse(data, where):
        try:
            shortcut(data, emit, where, True)
        except (ValueError, OverflowError, struct.error) as exc:
            warn(f"{where}: {exc}")

    if f.read(8) == olefile.MAGIC:
        f.seek(0)
        with olefile.OleFileIO(f) as compound:
            for stream in compound.listdir():
                if stream[-1].lower() == "destlist":
                    continue
                if compound.get_size(stream) > LIMIT:
                    warn("Oversized embedded link")
                    continue
                parse(compound.openstream(stream).read(), "OLE stream " + "/".join(stream))
    else:
        f.seek(0)
        data = bounded(f)
        pos = data.find(LINK)
        if pos < 0:
            raise ValueError("No embedded Shell Links found")
        while pos >= 0:
            end = data.find(LINK, pos+len(LINK))
            parse(data[pos:end if end >= 0 else None], f"Embedded signature · offset {pos}")
            pos = end


def target_name(path):
    """A volume root or UNC share may itself be the recorded target."""
    name = ntpath.basename(path.rstrip("\\/"))
    if not name and re.fullmatch(r"(?:[A-Za-z]:[\\/]|\\\\[^\\/:]+\\[^\\/:]+\\?)", path):
        return path
    return name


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
        for value in key.values():
            if value.name.isdecimal() and value.type == 3:
                if value.size > 1024 * 1024:
                    warn(f"Oversized RecentDocs value in {path} / {value.name}")
                    continue
                data = value.data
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
                emit(target, "RecentDocs reference", path + " / " + value.name,
                     {"Key last write (shared)": key.timestamp.isoformat()})
