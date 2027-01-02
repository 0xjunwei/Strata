"""Read-only subset of the Apple File System Reference (June 2020).

Only plain 4 KiB containers, linear checkpoint areas and current unsealed
volume trees. Never open a keybag or interpret encrypted file contents.
"""
from collections import defaultdict, deque
from datetime import datetime, timedelta
import re
import stat
from struct import unpack_from
from uuid import UUID

from . import apfs_links, quarantine_attr, unix_artifacts, where_froms

KIND = unix_artifacts.APFS
ENTRY = "APFS directory entry added"
ENTRY_FIELDS = ("Clock field", "Directory time (raw)", "Clock byte offset", "Target status", "Referenced file ID")
SCOPE = ("Current APFS records only. A target inode can be unavailable. "
         "Source hash covers the shared container partition. Only embedded quarantine, WhereFroms and symlink attributes are reviewed. "
         "Directory entry clocks describe individual names. They cannot prove file creation, a move or execution. "
         "No snapshots, sealed or encrypted volumes, "
         "firmlink merging, symlink traversal, compressed content or deleted-file recovery. "
         "Check the selected volume UUID and checkpoint before correlating paths.")
BLOCK = 4096
MAX_RECORDS = 500_000
MAX_NODES = 100_000
MAX_BYTES = 1 << 30
_MASK = (1 << 60) - 1


def _u32(data, pos):
    return unpack_from("<I", data, pos)[0]


def _u64(data, pos):
    return unpack_from("<Q", data, pos)[0]


# Apple File System Reference, j_inode_val_t. These offsets are relative
# to the start of the inode value, never the directory record or key.
_CLOCKS = (("creation", 16), ("modification", 24), ("metadata change", 32), ("access", 40))
_IDS = {"UID": ("Owner UID", "UID bytes (+72)", 72), "GID": ("Group GID", "GID bytes (+76)", 76)}
OWNER_FIELDS = {"Ownership basis", "Owner UID", "Group GID", "UID bytes (+72)", "GID bytes (+76)"}
OWNER_BASIS = "Stored APFS inode, little-endian. Ownership time and actor unknown."


def _ownership(inode, number, pos, warn):
    fields = {"Ownership basis": OWNER_BASIS}
    for role, (label, raw, offset) in _IDS.items():
        value = _u32(inode, offset)
        fields[raw] = inode[offset:offset+4].hex()
        if value == 0xffffffff:
            warn(f"Inode {number} · container byte {pos} · {role} +{offset} all ones · raw bytes only")
        else:
            fields[label] = value
    return fields


def owner_match(action, locator, fields, role, number):
    if not fields or (action != apfs_links.ACTION and fields.get("Time basis") != "APFS inode · Unix UTC"):
        return False
    for key in ("Container UUID", "Filesystem UUID"):
        value = fields.get(key)
        if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", value):
            return False
    for key in ("Checkpoint XID", "Volume XID"):
        value = fields.get(key)
        if not isinstance(value, str) or not re.fullmatch("[1-9][0-9]{0,19}", value) or int(value) >= 2**64:
            return False
    if int(fields["Volume XID"]) > int(fields["Checkpoint XID"]):
        return False
    inode, pos = fields.get("Inode"), fields.get("Inode byte offset")
    if (not isinstance(inode, str) or not re.fullmatch("[1-9][0-9]{0,18}", inode)
            or int(inode) > _MASK or type(pos) is not int or not 0 <= pos < 2**63):
        return False
    if action == apfs_links.ACTION:
        if not apfs_links.valid_locator(locator, fields):
            return False
    elif not any(action == f"APFS {clock} time" and locator == f"Inode {inode} · container byte {pos} · field +{offset}"
               for clock, offset in _CLOCKS):
        return False
    label, raw, _ = _IDS[role]
    return (type(fields.get(label)) is int and fields[label] == number
            and fields.get(raw) == number.to_bytes(4, "little").hex())


def _uuid(data, pos):
    return str(UUID(bytes=data[pos:pos+16]))


def checksum(block):
    """APFS object Fletcher-64, excluding the stored checksum."""
    a = b = 0
    for word in unpack_from("<1022I", block, 8):
        a += word
        b += a
    mod = 0xffffffff
    low = mod - (a+b) % mod
    return low | ((mod - (a+low) % mod) << 32)


class Reader:
    def __init__(self, stream, check=lambda: None):
        self.stream = stream
        self.check = check
        self.blocks = stream.seek(0, 2)//BLOCK
        self.remaining = 65536
        self.bytes_left = MAX_BYTES
        base = self.block(0)
        if base[32:36] != b"NXSB" or _u32(base, 36) != BLOCK or not 0 < _u64(base, 40) <= self.blocks:
            raise ValueError("Invalid APFS container or unsupported block size")
        self.blocks = _u64(base, 40)
        count, start = _u32(base, 104), _u64(base, 112)
        if not start or not 1 <= count <= 4096 or start+count > self.blocks:
            raise ValueError("Unsupported APFS checkpoint descriptor area")
        self.uuid = _uuid(base, 72)
        self.sb = base
        for i in range(start, start+count):
            buf = self.block(i, verify=False)
            if buf[32:36] != b"NXSB":
                continue
            if (_u64(buf, 0) != checksum(buf) or _uuid(buf, 72) != self.uuid
                    or _u32(buf, 36) != BLOCK or _u64(buf, 40) != self.blocks):
                raise ValueError("Invalid APFS checkpoint or inconsistent geometry")
            if _u64(buf, 16) >= _u64(self.sb, 16):
                self.sb = buf
        self.xid = _u64(self.sb, 16)
        if (not self.xid or _u32(self.sb, 24) != 0x80000001 or _u64(self.sb, 64) & ~3
                or not 1 <= _u32(self.sb, 180) <= 100):
            raise ValueError("Unsupported APFS container features or volume count")
        self.mapping = self.omap(_u64(self.sb, 160), self.xid)

    def block(self, address, verify=True):
        self.check()
        if not 0 <= address < self.blocks or self.remaining < 1:
            raise ValueError("APFS metadata block outside container or read limit")
        self.remaining -= 1
        self.stream.seek(address*BLOCK)
        buf = self.stream.read(BLOCK)
        if len(buf) != BLOCK or (verify and _u64(buf, 0) != checksum(buf)):
            raise ValueError("Short APFS metadata block or invalid checksum")
        return buf

    def tree(self, root, xid, mapping=None):
        """Walk physical object maps or a virtual file tree with bounded descent."""
        physical = mapping is None
        pending = [(root, None)]
        visited = set()
        remaining = MAX_RECORDS
        while pending:
            oid, level = pending.pop()
            address = oid if physical else mapping.get(oid)
            if not address or address in visited:
                raise ValueError("Missing or repeated APFS tree node")
            visited.add(address)
            node = self.block(address)
            expected = (0x40000000 if physical else 0) | (2 if level is None else 3)
            flags, height, n, table, length = unpack_from("<HHIHH", node, 32)
            leaf = height == 0
            if (_u32(node, 24) != expected or _u32(node, 28) != (11 if physical else 14)
                    or _u64(node, 8) != oid or not 0 < _u64(node, 16) <= xid or height > 12
                    or level is not None and level != height or bool(flags & 1) != (level is None)
                    or bool(flags & 2) != leaf or bool(flags & 4) != physical or flags & ~7):
                raise ValueError("Invalid or unsupported APFS tree node")
            end = BLOCK - (40 if level is None else 0)
            stride = 4 if physical else 8
            keys = 56+table+length
            if keys > end or n*stride > length or n > remaining or (not n and height):
                raise ValueError("Invalid APFS node table or record limit exceeded")
            remaining -= n
            children = []
            intervals = []
            rows = []
            for i in range(n):
                entry = 56+table+i*stride
                if physical:
                    ko, vo = unpack_from("<HH", node, entry)
                    kl, vl = 16, (16 if leaf else 8)
                else:
                    ko, kl, vo, vl = unpack_from("<4H", node, entry)
                k, v = keys+ko, end-vo
                if kl < 8 or not vl or not keys <= k < k+kl <= v < v+vl <= end:
                    raise ValueError("Invalid APFS tree record bounds")
                intervals.extend(((k, k+kl), (v, v+vl)))
                if leaf:
                    rows.append((node[k:k+kl], node[v:v+vl], address*BLOCK+v))
                elif vl == 8:
                    children.append((_u64(node, v), height-1))
                else:
                    raise ValueError("Unsupported APFS child pointer")
            intervals.sort()
            if any(a[1] > b[0] for a, b in zip(intervals, intervals[1:])):
                raise ValueError("Overlapping APFS tree records")
            pending.extend(reversed(children))
            yield from rows

    def omap(self, address, xid):
        om = self.block(address)
        if _u32(om, 24) != 0x4000000b or _u64(om, 8) != address or not 0 < _u64(om, 16) <= xid:
            raise ValueError("Invalid APFS object map")
        latest = {}
        for key, value, _ in self.tree(_u64(om, 48), xid):
            oid, version = unpack_from("<QQ", key)
            flags, size, block = unpack_from("<IIQ", value)
            if version > xid or latest.get(oid, (-1,))[0] > version:
                continue
            if oid in latest and version == latest[oid][0]:
                raise ValueError("Conflicting APFS object versions")
            # Deleted, encrypted, headerless or multi-block nodes cannot be dereferenced.
            latest[oid] = (version, block if size == BLOCK and not flags & 0xd else None)
        return {oid: pair[1] for oid, pair in latest.items()}

    def volumes(self, warn):
        seen = set()
        for slot in range(_u32(self.sb, 180)):
            oid = _u64(self.sb, 184+8*slot)
            if not oid:
                continue
            try:
                address = self.mapping.get(oid)
                if not address:
                    raise ValueError("Missing or unsupported volume mapping")
                buf = self.block(address)
                if (buf[32:36] != b"APSB" or _u32(buf, 24) != 13 or _u64(buf, 8) != oid
                        or not 0 < _u64(buf, 16) <= self.xid or _u32(buf, 36) != slot):
                    raise ValueError("Invalid volume superblock")
                if not _u64(buf, 264) & 1:
                    raise ValueError("Encrypted APFS volume omitted")
                if _u64(buf, 56) & ~0xb or _u64(buf, 160) or _u64(buf, 168):
                    raise ValueError("Sealed, reverting or unsupported APFS volume omitted")
            except ValueError as exc:
                warn(f"APFS slot {slot} · {exc}")
                continue
            uuid = _uuid(buf, 240)
            if uuid in seen:
                raise ValueError("Duplicate APFS volume UUID")
            seen.add(uuid)
            yield slot, uuid, buf

    def contents(self, inode, runs):
        # A regular file needs one inline dstream descriptor. No decmpfs,
        # sparse ranges, missing extents or per-file encryption.
        if _u32(inode, 68) & 0x20 or len(inode) < 96:
            raise ValueError("Compressed file or missing APFS data stream")
        count, used = unpack_from("<HH", inode, 92)
        pos = 96+4*count
        if pos+used > len(inode):
            raise ValueError("Invalid APFS extended field table")
        size = None
        for i in range(count):
            kind, _, length = unpack_from("<BBH", inode, 96+i*4)
            if pos+length > len(inode):
                raise ValueError("Truncated APFS extended field")
            if kind == 8:
                if size is not None or length != 40 or _u64(inode, pos+16):
                    raise ValueError("Unsupported APFS data stream")
                size = _u64(inode, pos)
            pos += (length+7) & ~7
        if size is None or size > min(64 << 20, self.bytes_left):
            raise ValueError("Missing APFS length or file read limit exceeded")
        self.bytes_left -= size
        raw = bytearray()
        for logical, flags_length, block, crypto in sorted(runs):
            self.check()
            if (logical != len(raw) or logical >= size or not block or crypto
                    or not 0 < flags_length < (1 << 56) or flags_length % BLOCK
                    or block+flags_length//BLOCK > self.blocks):
                raise ValueError("Unsupported, encrypted or invalid APFS extent")
            n = min(size-logical, flags_length)
            self.stream.seek(block*BLOCK)
            raw.extend(self.stream.read(n))
            if len(raw) != logical+n:
                raise ValueError("Short APFS file extent")
        if len(raw) != size:
            raise ValueError("Incomplete APFS file")
        return raw


def _clock(stamp, basis):
    seconds, ns = divmod(stamp, 1_000_000_000)
    prefix = (datetime(1970, 1, 1)+timedelta(seconds=seconds)).isoformat()
    fields = {"Time basis": basis, "Precision": "nanoseconds",
              "Unix seconds": seconds, "Nanoseconds": ns, "Recorded timestamp": f"{prefix}.{ns:09d}Z"}
    if ns % 100:
        return fields["Recorded timestamp"], fields
    return f"{prefix}.{ns//100:07d}Z", fields


def _entry_clock(raw, entry):
    # j_drec_val_t stores date_added as a uint64_t after file_id. Preserve
    # all bits as decimal text, including values beyond JavaScript's safe range.
    fields = {"Clock field": "date_added", "Directory time (raw)": str(raw),
              "Clock byte offset": str(entry+8), "Precision": "nanoseconds",
              "Time basis": "APFS directory entry · Unix UTC"}
    if raw == 0:
        fields["Time status"] = "Zero directory clock"
        return None, fields
    if raw >= 1 << 63:
        fields["Time status"] = "High bit set · verify clock interpretation"
        return None, fields
    stamp, decoded = _clock(raw, fields["Time basis"])
    return stamp, {**fields, **decoded}


def _index(fs, volume, warn):
    version = _u64(volume, 16)
    hashed = _u64(volume, 56) & 9
    mapping = fs.omap(_u64(volume, 128), version)
    inodes, links, runs = {}, defaultdict(list), defaultdict(list)
    names = set()
    attributes, origins = {}, {}
    symlinks = apfs_links.Index(warn)
    for key, val, pos in fs.tree(_u64(volume, 136), version, mapping):
        oid = _u64(key, 0)
        kind, num = oid >> 60, oid & _MASK
        if kind == 3:
            if len(key) != 8 or len(val) < 92 or num in inodes:
                raise ValueError("Invalid or duplicate APFS inode")
            inodes[num] = val, pos
        elif kind == 4:
            field = key[10:].split(b"\0", 1)[0]
            if field == apfs_links.NAME[:-1]:
                if num not in symlinks.records and len(symlinks.records) >= MAX_NODES:
                    raise ValueError("APFS symbolic link limit exceeded")
                symlinks.add(num, key, val, pos)
                continue
            if field == quarantine_attr.NAME[:-1]:
                table, reader, label = attributes, quarantine_attr, "quarantine"
            elif field == where_froms.NAME[:-1]:
                table, reader, label = origins, where_froms, "WhereFroms"
            else:
                continue
            if num in table:
                warn(f"Inode {num} · container byte {pos} · duplicate {label} attributes withheld")
                table[num] = None
            else:
                if len(table) >= MAX_NODES:
                    raise ValueError(f"APFS {label} attribute limit exceeded")
                table[num] = reader.decode(num, key, val, pos, warn)
        elif kind == 9 and num != 1:
            start = 12 if hashed else 10
            if len(key) < start or len(val) < 18:
                raise ValueError("Invalid APFS directory record")
            length = _u32(key, 8) & 0x3ff if hashed else unpack_from("<H", key, 8)[0]
            if len(key) != start+length or not 1 < length <= 1023 or key[-1]:
                raise ValueError("Invalid APFS name length")
            try:
                name = key[start:-1].decode("utf-8")
            except UnicodeError:
                warn(f"Container byte {pos} · invalid UTF-8 name omitted")
                continue
            if name in (".", "..") or "/" in name or "\0" in name or (num, name) in names:
                raise ValueError("Invalid or duplicate APFS name")
            names.add((num, name))
            dtype = unpack_from("<H", val, 16)[0] & 15
            links[num].append((name, _u64(val, 0), pos, _u64(val, 8), dtype))
        elif kind == 8:
            if len(key) != 16 or len(val) != 24:
                raise ValueError("Invalid APFS file extent record")
            runs[num].append((_u64(key, 8), *unpack_from("<QQQ", val)))
        if len(inodes) > MAX_NODES or len(names) > MAX_NODES:
            raise ValueError("APFS name or inode limit exceeded")
    return inodes, links, runs, attributes, origins, symlinks


def _sqlite_inputs(fs, inodes, runs, siblings, kind):
    """Restrict lazy sidecar reads to the same directory and selected volume."""
    from io import BytesIO
    from . import history_recovery

    def open_file(number, dtype):
        if dtype == apfs_links.TYPE:
            raise ValueError("APFS sidecar directory entry indicates a symbolic link")
        if number not in inodes:
            raise ValueError("Missing APFS sidecar inode")
        inode, _ = inodes[number]
        if not stat.S_ISREG(unpack_from("<H", inode, 80)[0]):
            raise ValueError("APFS sidecar is not a regular file")
        return BytesIO(fs.contents(inode, runs[_u64(inode, 8)]))

    main, allowed = (("history.db", history_recovery.SAFARI_NAMES) if kind == unix_artifacts.SAFARI
                     else (history_recovery.QUARANTINE, history_recovery.QUARANTINE_NAMES))
    members = []
    targets = set()
    mains = 0
    for name, child, offset, _, dtype in siblings:
        key = name.casefold()
        if key == main:
            mains += 1
        elif key in allowed:
            reference = f"APFS inode {child} · directory record · container byte {offset}"
            members.append(history_recovery.Companion(name, lambda n=child, d=dtype: open_file(n, d), reference))
        else:
            continue
        targets.add(child)
    return history_recovery.Inputs(members, mains == 1 and len(targets) == 1 + len(members))


def read(stream, emit, warn, *, check, artifact, volume_uuid):
    fs = Reader(stream, check)
    selected = [v for _, uuid, v in fs.volumes(warn) if uuid == volume_uuid]
    if len(selected) != 1:
        raise ValueError("Selected APFS volume is missing or unsupported")
    volume, = selected
    inodes, links, runs, attributes, origins, symlinks = _index(fs, volume, warn)
    seen_links = set()
    observed = set()
    queue = deque([(2, (), None, None, None, None)])
    visited = set()
    while queue:
        check()
        number, parts, parent, entry, added, dtype = queue.popleft()
        path = "/" + "/".join(parts)
        meta = {"Filesystem UUID": volume_uuid, "Container UUID": fs.uuid, "Checkpoint XID": str(fs.xid),
                "Volume XID": str(_u64(volume, 16))}
        resolved = number in inodes
        if resolved:
            inode, pos = inodes[number]
            mode = unpack_from("<H", inode, 80)[0]
            directory = stat.S_ISDIR(mode)
            if not parts and not directory:
                raise ValueError("Invalid APFS root")
            meta.update({"Inode": str(number), "Inode byte offset": pos, "Mode": oct(mode), "Directory": directory})
        elif not parts:
            raise ValueError("Missing APFS root")
        else:
            # file_id is a reference in the directory value, not a verified inode.
            meta.update({"Target status": "Inode unavailable", "Referenced file ID": str(number)})
            warn(f"Container byte {entry} · APFS inode unavailable · directory record only")
        if parts:
            meta.update({"Parent inode": str(parent), "Directory entry offset": entry})
            when, details = _entry_clock(added, entry)
            loc = f"Parent inode {parent} · directory record · container byte {entry} · date_added +8"
            if when is None:
                warn(f"{loc} · {details['Time status']} · kept undated")
            emit(path, ENTRY, loc, {**meta, **details}, identity=str(number) if resolved else None, time=when)
        if not resolved:
            continue
        if attribute := attributes.get(number):
            observed.add(number)
            loc, fields, when = attribute
            emit(path, quarantine_attr.ACTION, loc, {**meta, **fields}, identity=str(number), time=when)
        if origin := origins.get(number):
            observed.add(number)
            location, values = origin
            sibling = {}
            if attribute:
                sibling = {"Quarantine locator": attribute[0],
                           "Quarantine attribute SHA-256": attribute[1]["Attribute SHA-256"]}
            emit(path, where_froms.ACTION, location, {**meta, **values, **sibling}, identity=str(number))
        ownership = _ownership(inode, number, pos, warn)
        for field, base in _CLOCKS:
            when, details = _clock(unpack_from("<q", inode, base)[0], "APFS inode · Unix UTC")
            loc = f"Inode {number} · container byte {pos} · field +{base}"
            emit(path, "APFS " + field + " time", loc, {**meta, **ownership, **details},
                 identity=str(number), time=when)
        if stat.S_ISLNK(mode):
            seen_links.add(number)
            loc, fields = symlinks.snapshot(number, dtype, meta)
            emit(path, apfs_links.ACTION, loc, {**meta, **ownership, **fields}, identity=str(number))
            continue
        if dtype == apfs_links.TYPE:
            warn(f"Container byte {entry} · symlink directory type conflicts with inode · metadata only")
            continue
        if directory:
            if number in visited or len(parts) >= 64:
                warn(f"Inode {number} · repeated directory or depth limit")
                continue
            visited.add(number)
            for name, child, offset, raw_time, child_type in links[number]:
                if len(path)+len(name) > 4095:
                    warn(f"Container byte {offset} · oversized path omitted")
                    continue
                queue.append((child, (*parts, name), number, offset, raw_time, child_type))
        elif stat.S_ISREG(mode) and (kind := unix_artifacts.identify(parts)) in (
                *unix_artifacts.MACOS, unix_artifacts.hosts_file.KIND):
            try:
                raw = fs.contents(inode, runs[_u64(inode, 8)])
            except ValueError as exc:
                warn(f"Inode {number} · {exc}")
                continue
            inputs = None
            if kind in (unix_artifacts.SAFARI, unix_artifacts.QUARANTINE):
                inputs = _sqlite_inputs(fs, inodes, runs, links[parent], kind)
            if inputs and inputs.members:
                artifact(kind, path, raw, meta, partner=inputs)
            else:
                artifact(kind, path, raw, meta)
    if any(record and number not in observed for number, record in attributes.items()):
        warn("Some quarantine attributes had no reachable inode and were omitted.")
    if any(record and number not in observed for number, record in origins.items()):
        warn("Some WhereFroms attributes had no reachable inode and were omitted.")
    if symlinks.records.keys()-seen_links:
        warn("Some symlink attributes lacked a reachable symbolic link inode and were omitted.")
    if links.keys()-visited:
        warn("Some directory records were outside the reachable APFS root or omitted.")
