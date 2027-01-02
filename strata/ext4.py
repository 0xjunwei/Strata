"""Read a bounded subset of allocated ext4 directory trees from an image stream.

See https://docs.kernel.org/filesystems/ext4/ for disk structures. No mounts,
symlink traversal, deleted inode carving, journal replay or checksum repair.
"""
from collections import Counter, deque
from datetime import datetime, timedelta
from functools import lru_cache
from struct import unpack_from
from urllib.parse import quote_from_bytes, unquote_to_bytes
from uuid import UUID
import re
import stat

from . import ext4_links, unix_artifacts

KIND = unix_artifacts.EXT4
MAX_NODES = 100_000
MAX_DIRECTORY = 16 << 20
MAX_FILE = 64 << 20
MAX_TOTAL = 1024 << 20
EXTENTS = 0x80000
ENCRYPTED = 0x800
INLINE = 0x10000000
# File types, recovery, extents, 64-bit, MMP, flex_bg, EA inodes, checksum seed,
# large directories, inline data, encryption and case folding. Entries with
# inline or encrypted contents retain metadata only.
SUPPORTED_INCOMPAT = (0x2 | 0x4 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 |
                      0x2000 | 0x4000 | 0x8000 | 0x10000 | 0x20000)
SCOPE = ("Allocated ext4 entries only. No journal replay, ext4 checksum validation, deleted files or symlink traversal. "
         "Timestamps describe inode fields. A pathname may be one of several hard links.")


def _u16(data, pos):
    return unpack_from("<H", data, pos)[0]


def _u32(data, pos):
    return unpack_from("<I", data, pos)[0]


# s_creator_os lives at +72 in the superblock. The upper words are part of
# Linux i_osd2, inside the original 128 bytes even on larger inodes.
_OWNER_WORDS = {"UID": ("Owner UID", 2, 120), "GID": ("Group GID", 24, 122)}
OWNER_BASIS = "Stored inode snapshot. No ownership time or actor is established."
OWNER_FIELDS = {"Creator OS code", "Ownership basis", "Owner UID", "Group GID",
                "UID low (+2)", "UID high (+120)", "GID low (+24)", "GID high (+122)"}


def _ownership(inode, creator, loc, warn):
    fields = {"Creator OS code": creator}
    if creator != 0:
        fields["Ownership basis"] = "Unsupported creator OS. No Linux owner fields interpreted."
        return fields
    fields["Ownership basis"] = OWNER_BASIS
    for role, (name, low, high) in _OWNER_WORDS.items():
        lo, hi = _u16(inode, low), _u16(inode, high)
        fields[f"{role} low (+{low})"] = lo
        fields[f"{role} high (+{high})"] = hi
        value = lo | hi << 16
        if value == 0xffffffff:
            warn(f"{loc} · reserved {role} value · raw words retained")
        else:
            fields[name] = value
    return fields


def owner_match(action, locator, fields, role, number):
    """Require the stored ID, its two words and the inode citation to agree."""
    if not fields or type(fields.get("Creator OS code")) is not int or fields["Creator OS code"] != 0:
        return False
    if not isinstance(action, str) or not isinstance(locator, str):
        return False
    clock = re.fullmatch(r"ext4 (modification|metadata change|access|creation) (?:time|field)", action)
    if fields.get("Ownership basis") != OWNER_BASIS:
        return False
    if action == ext4_links.ACTION:
        if not ext4_links.valid_locator(locator, fields):
            return False
    elif clock:
        inode, pos = fields.get("Inode"), fields.get("Inode byte offset")
        if type(inode) is not int or type(pos) is not int or inode < 1 or pos < 0:
            return False
        base, extra = {"modification": (16, 136), "metadata change": (12, 132),
                       "access": (8, 140), "creation": (144, 148)}[clock[1]]
        prefix = f"Inode {inode} · volume byte {pos} · field +{base}"
        if locator not in (prefix, prefix + f" · extra +{extra}"):
            return False
    else:
        return False
    name, low, high = _OWNER_WORDS[role]
    for key, expected in ((name, number), (f"{role} low (+{low})", number & 0xffff),
                          (f"{role} high (+{high})", number >> 16)):
        if type(fields.get(key)) is not int or fields[key] != expected:
            return False
    return True


def probe(sb, size):
    if len(sb) < 1024 or sb[56:58] != b"\x53\xef" or not _u32(sb, 96) & 0x40:
        return None
    shift = _u32(sb, 24)
    blocks = _u32(sb, 4) + (_u32(sb, 336) << 32 if _u32(sb, 96) & 0x80 else 0)
    if shift > 6 or not blocks or blocks * (1024 << shift) > size:
        raise ValueError("Invalid or truncated ext4 filesystem")
    return str(UUID(bytes=sb[104:120]))


def _time(inode, pos, extra, extra_size):
    # Each word must fit separately. The bytes following i_extra_isize can
    # belong to extended attributes even in a physically larger inode.
    seconds = unpack_from("<i", inode, pos)[0]
    has_extra = 128 + extra_size >= extra+4
    encoded = _u32(inode, extra) if has_extra else 0
    seconds += (encoded & 3) << 32
    ns = encoded >> 2
    details = {"Unix seconds": seconds, "Time basis": "ext4 inode · Unix UTC",
               "Seconds word": f"0x{_u32(inode, pos):08x}", "Seconds offset in inode": pos,
               "Precision": "nanoseconds" if has_extra else "seconds"}
    if has_extra:
        details.update({"Extra word": f"0x{encoded:08x}", "Extra offset in inode": extra,
                        "Epoch bits": encoded & 3, "Nanoseconds": ns})
    if pos == 144 and not (seconds or ns):
        details["Time status"] = "All-zero creation field"
        return None, details
    if ns >= 1_000_000_000:
        details["Time status"] = "Invalid nanoseconds"
        return None, details
    dt = datetime(1970, 1, 1) + timedelta(seconds=seconds)
    prefix = dt.isoformat(timespec="seconds")
    details["Recorded timestamp"] = f"{prefix}.{ns:09d}Z" if has_extra else prefix+"Z"
    if ns % 100:
        return details["Recorded timestamp"], details
    return f"{prefix}.{ns//100:07d}Z", details


class _Reader:
    def __init__(self, stream, check):
        self.stream = stream
        self.check = check
        self.size = stream.seek(0, 2)
        s = self.read(1024, 1024)
        self.uuid = probe(s, self.size)
        self.creator = _u32(s, 72)
        flags = _u32(s, 96)
        if not self.uuid or not flags & 2 or flags & ~SUPPORTED_INCOMPAT:
            raise ValueError("Unsupported ext4 incompatible features or directory format")
        # Features that relocate group descriptor blocks or change allocation units.
        if _u32(s, 100) & 0x200 or _u32(s, 28) != _u32(s, 24):
            raise ValueError("Unsupported ext4 block group or cluster layout")
        self.bs = 1024 << _u32(s, 24)
        self.blocks = _u32(s, 4) + (_u32(s, 336) << 32 if flags & 0x80 else 0)
        self.count = _u32(s, 0)
        self.ipg = _u32(s, 40)
        self.inode_size = _u16(s, 88)
        self.desc_size = _u16(s, 254) if flags & 0x80 else 32
        self.table = 2 if self.bs == 1024 else 1
        self.dirty = flags & 4 or not _u16(s, 58) & 1
        if (self.bs > 4096 or self.desc_size not in (32, 64) or
                self.inode_size not in (128, 256, 512, 1024) or
                not 1 <= self.ipg <= self.bs*8 or not 2 <= self.count <= self.blocks*self.bs//self.inode_size):
            raise ValueError("Unsupported ext4 block, descriptor or inode geometry")
        self.size = self.blocks*self.bs
        self.group = lru_cache(maxsize=64)(self._group)
        self.budget = MAX_TOTAL
        self.link_budget = ext4_links.BUDGET
        self.first_data, self.bpg = _u32(s, 20), _u32(s, 32)

    def read(self, pos, size):
        if pos < 0 or size < 0 or pos+size > self.size:
            raise ValueError("Out-of-range filesystem offset")
        self.stream.seek(pos)
        data = self.stream.read(size)
        if len(data) != size:
            raise ValueError("Short filesystem read")
        return data

    def _group(self, group):
        desc = self.read(self.table*self.bs + group*self.desc_size, self.desc_size)
        bitmap, table = _u32(desc, 4), _u32(desc, 8)
        if self.desc_size == 64:
            bitmap |= _u32(desc, 36) << 32
            table |= _u32(desc, 40) << 32
        if not bitmap or not table or _u16(desc, 18) & 1:
            raise ValueError("Invalid or uninitialized inode group")
        return self.read(bitmap*self.bs, self.bs), table

    def inode(self, number):
        if not 1 <= number <= self.count:
            raise ValueError("Invalid inode number")
        group, index = divmod(number-1, self.ipg)
        bitmap, table = self.group(group)
        if not bitmap[index//8] & (1 << (index % 8)):
            raise ValueError("Directory points to an unallocated inode")
        pos = table*self.bs + index*self.inode_size
        raw = self.read(pos, self.inode_size)
        if _u32(raw, 20) or not _u16(raw, 26):
            raise ValueError("Deleted or unlinked inode")
        return raw, pos

    def _link_block(self, inode):
        """One initialized block at logical zero, allocated in its own block group."""
        if unpack_from("<4H", inode, 40) != (0xf30a, 1, 4, 0) or unpack_from("<IH", inode, 52) != (0, 1):
            return
        block = _u32(inode, 60) | (_u16(inode, 58) << 32)
        if (self.first_data != int(self.bs == 1024) or not self.first_data < block < self.blocks
                or not 1 <= self.bpg <= self.bs*8):
            return
        groups = (self.blocks-self.first_data+self.bpg-1)//self.bpg
        if block < self.table + (groups*self.desc_size+self.bs-1)//self.bs:
            return
        group, bit = divmod(block-self.first_data, self.bpg)
        desc = self.read(self.table*self.bs + group*self.desc_size, self.desc_size)
        bitmap, imap, table = unpack_from("<III", desc)
        if self.desc_size == 64:
            bitmap |= _u32(desc, 32) << 32
            imap |= _u32(desc, 36) << 32
            table |= _u32(desc, 40) << 32
        table_blocks = (self.ipg*self.inode_size+self.bs-1)//self.bs
        if (not 0 < bitmap < self.blocks or block in (bitmap, imap)
                or table <= block < table+table_blocks or _u16(desc, 18) & 2):
            return
        if self.read(bitmap*self.bs + bit//8, 1)[0] & (1 << (bit % 8)):
            return block*self.bs

    def symlink(self, inode, meta):
        size, flags = meta["Size"], _u32(inode, 32)
        if "Directory status" in meta or "Path display" in meta:
            raise ValueError("Uncertain directory entry")
        # i_blocks is in 512-byte sectors. Avoid huge-file units, EA blocks,
        # compressed, inline, encrypted and non-Linux inode layouts.
        if (self.creator or flags & (ENCRYPTED | INLINE | 0x40000 | 0x200000 | 0x4)
                or _u32(inode, 104) or _u16(inode, 118) or _u16(inode, 116)):
            raise ValueError("Unsupported inode flags or layout")
        short = size < 60
        if (not 0 < size < self.bs or bool(flags & EXTENTS) == short
                or _u32(inode, 28) != (0 if short else self.bs//512)):
            raise ValueError("Invalid size or block count")
        if size > self.link_budget:
            raise ValueError("Link read limit reached")
        self.link_budget -= size
        if short:
            offset = meta["Inode byte offset"] + 40
            raw = inode[40:40+size]
        else:
            offset = self._link_block(inode)
            if offset is None:
                raise ValueError("Invalid extent or allocation")
            raw = self.read(offset, size)
        if b"\0" in raw:
            raise ValueError("Target contains NUL")
        return ext4_links.target(raw, ext4_links.INODE if short else ext4_links.BLOCK, offset, self.bs)

    def content(self, inode, size, limit):
        if size > limit or size > self.budget:
            raise ValueError("File or directory exceeds read budget")
        flags = _u32(inode, 32)
        if flags & (INLINE | ENCRYPTED) or not flags & EXTENTS:
            raise ValueError("Inline, encrypted or non-extent data omitted")
        self.budget -= size
        visited = set()
        blocks = (size+self.bs-1)//self.bs
        remaining = 65536

        def walk(buf, low, high, depth=None):
            nonlocal remaining
            self.check()
            magic, n, capacity, level = unpack_from("<4H", buf)
            if (magic != 0xf30a or level > 5 or (depth is not None and level != depth)
                    or not n <= capacity <= (len(buf)-12)//12 or n > remaining):
                raise ValueError("Invalid extent header or extent budget exceeded")
            remaining -= n
            for i in range(n):
                pos = 12 + 12*i
                start = _u32(buf, pos)
                if not low <= start < high:
                    raise ValueError("Out-of-order extent")
                if level:
                    child = _u32(buf, pos+4) | (_u16(buf, pos+8) << 32)
                    if not 0 < child < self.blocks or child in visited or len(visited) >= 1024:
                        raise ValueError("Invalid or repeated extent index")
                    visited.add(child)
                    stop = _u32(buf, pos+12) if i+1 < n else high
                    if not start < stop <= high:
                        raise ValueError("Invalid extent boundary")
                    if start < blocks:
                        yield from walk(self.read(child*self.bs, self.bs), start, stop, level-1)
                    low = stop
                else:
                    length, upper, base = unpack_from("<HHI", buf, pos+4)
                    physical = base | (upper << 32)
                    count = length if length <= 32768 else length-32768
                    if not count or not physical or physical+count > self.blocks or start+count > high:
                        raise ValueError("Invalid data extent")
                    low = start+count
                    if length <= 32768 and start < blocks:
                        yield start, physical, min(count, blocks-start)

        data = bytearray(size)
        for start, physical, count in walk(inode[40:100], 0, 1 << 32):
            self.check()
            offset = start*self.bs
            length = min(count*self.bs, size-offset)
            data[offset:offset+length] = self.read(physical*self.bs, length)
        return data

    def children(self, inode, size):
        data = self.content(inode, size, MAX_DIRECTORY)
        pos = 0
        while pos < size:
            self.check()
            if pos+8 > size:
                raise ValueError("Short directory entry")
            ino, length, n, _ = unpack_from("<IHBB", data, pos)
            if (length < 8+n or length % 4 or pos+length > size or pos % self.bs+length > self.bs):
                raise ValueError("Invalid directory record length")
            raw = data[pos+8:pos+8+n]
            if ino and raw not in (b".", b".."):
                yield ino, raw, pos
            pos += length


def _name_format(name):
    if name.isprintable():
        return "UTF-8"
    if re.search(r"[\udc80-\udcff]", name):
        return "Non-UTF-8"
    return "Nonprinting UTF-8"


def _display(parts, offset):
    """Keep escaped labels disjoint from every literal absolute path."""
    path = "/" + "/".join(parts)
    if path.isprintable():
        return path, {}
    # Encode the entire path, including literal percent signs in ancestors.
    # Surrogate escapes stay inside the reader. No raw name enters a locator.
    name = parts[-1].encode("utf-8", "surrogateescape")
    escaped = quote_from_bytes(path.encode("utf-8", "surrogateescape"), safe="/")
    return "bytes " + escaped, {
        "Path display": "Percent-escaped bytes",
        "Name encoding": _name_format(parts[-1]),
        "Name offset in directory": offset + 8,
        "Name length (bytes)": len(name),
        "Name bytes (hex)": name.hex(),
    }


def name_citation(path, fields):
    """Expose the name bytes only in local investigation views, outside AI fields."""
    if (fields.get("Path display") != "Percent-escaped bytes" or not isinstance(path, str)
            or not path.startswith("bytes /") or len(path) > 6 + 12*4096 or not path.isascii()):
        return {}
    entry = fields.get("Directory entry offset")
    parent = fields.get("Parent inode")
    if (type(entry) is not int or not 0 <= entry < MAX_DIRECTORY or entry % 4
            or type(parent) is not int or not 1 <= parent < 2**32):
        return {}
    raw = unquote_to_bytes(path[7:]).split(b"/")
    if (len(raw) > 64 or entry + 8 + len(raw[-1]) > MAX_DIRECTORY
            or any(not part or len(part) > 255 or part in (b".", b"..") or b"\0" in part for part in raw)):
        return {}
    parts = [part.decode("utf-8", "surrogateescape") for part in raw]
    expected, citation = _display(parts, entry)
    if (path != expected or sum(len(part) + 1 for part in parts) > 4096
            or any(type(fields.get(k)) is not type(v) or fields[k] != v for k, v in citation.items())):
        return {}
    return {k: str(v) for k, v in citation.items()}


def _lastlog2_inputs(fs, entries, parent, main):
    """Use allocated regular siblings from one completely read directory."""
    from io import BytesIO
    from . import history_recovery

    def open_file(number):
        inode, _ = fs.inode(number)
        if not stat.S_ISREG(_u16(inode, 0)):
            raise ValueError("Lastlog2 sidecar is not a regular file")
        size = _u32(inode, 4) | (_u32(inode, 108) << 32)
        return BytesIO(fs.content(inode, size, MAX_FILE))

    members = []
    targets = {main}
    mains = 0
    for child, name, entry in entries:
        if name.casefold() == "lastlog2.db":
            mains += 1
        if name.casefold() not in history_recovery.LASTLOG2_NAMES:
            continue
        ref = f"ext4 inode {child} · parent inode {parent} · entry +{entry}"
        members.append(history_recovery.Companion(name, lambda n=child: open_file(n), ref))
        targets.add(child)
    return history_recovery.Inputs(members, mains == 1 and len(targets) == 1 + len(members))


def _enqueue(fs, queue, inode, size, parts, number, loc, seen, warn):
    # An entry near the end can invalidate the first pathname in the directory.
    # Count exact names before selecting any file parser or traversing a child.
    counts = Counter()
    pending = []
    prefix = sum(len(part) + 1 for part in parts) or 1
    complete = True
    try:
        for child, raw, entry in fs.children(inode, size):
            if seen >= MAX_NODES:
                warn("Directory entry limit reached. Remaining entries omitted.")
                return None
            seen += 1
            if not raw or b"/" in raw or b"\0" in raw:
                warn(f"{loc} · entry +{entry} · invalid component skipped")
                continue
            name = raw.decode("utf-8", "surrogateescape")
            if prefix+len(name) > 4095:
                warn(loc + " · oversized path skipped")
                continue
            if not name.isprintable():
                warn(f"{loc} · entry +{entry} · {_name_format(name)} name · escaped path, metadata only")
            pending.append((child, name, entry))
            counts[name] += 1
    except (ValueError, EOFError, OSError) as error:
        if not parts or not pending:
            raise
        complete = False
        warn(f"{loc} · {error} · incomplete directory, metadata only")
    for child, name, entry in pending:
        fs.check()
        count = counts[name]
        status = ""
        if count > 1:
            status = "Duplicate name"
            warn(f"{loc} · entry +{entry} · duplicate name · inode {child} · metadata only")
        elif not complete:
            status = "Incomplete directory"
        inputs = None
        if not status and name == "lastlog2.db" and unix_artifacts.identify((*parts, name)) == unix_artifacts.LASTLOG2:
            inputs = _lastlog2_inputs(fs, pending, number, child)
        queue.append((child, (*parts, name), number, entry, status, count, inputs))
    return seen


def read(stream, emit, warn, *, check, artifact):
    fs = _Reader(stream, check)
    if fs.creator:
        warn(f"ext4 creator OS code {fs.creator} · Linux inode ownership unavailable")
    if fs.dirty:
        warn("Unclean ext4 volume. No journal replay. Corroborate all metadata.")
    queue = deque([(2, (), 0, 0, "", 1, None)])
    directories = set()
    seen = 1
    while queue:
        check()
        number, parts, parent, offset, status, count, inputs = queue.popleft()
        loc = f"Inode {number}"
        try:
            inode, pos = fs.inode(number)
            loc += f" · volume byte {pos}"
            mode = _u16(inode, 0)
            size = _u32(inode, 4) | (_u32(inode, 108) << 32)
            directory = stat.S_ISDIR(mode)
            if not parts and not directory:
                raise ValueError("Root is not a directory")
            path, display = _display(parts, offset)
            extra = _u16(inode, 128) if len(inode) > 128 else 0
            if extra > len(inode)-128:
                raise ValueError("Invalid inode field size")
            meta = {"Filesystem UUID": fs.uuid, "Inode": number, "Inode generation": _u32(inode, 100),
                    "Inode byte offset": pos, "Size": size, "Mode": oct(mode), "Links": _u16(inode, 26),
                    "Directory": directory, **_ownership(inode, fs.creator, loc, warn)}
            if len(inode) > 128:
                meta["i_extra_isize"] = extra
                if extra % 4:
                    warn(f"{loc} · unaligned i_extra_isize {extra} · only complete clock words used")
            if parts:
                meta.update({"Parent inode": parent, "Directory entry offset": offset, **display})
            if status:
                meta["Directory status"] = status
                if count > 1:
                    meta["Observed name entries"] = count
            clocks = [("modification", 16, 136), ("metadata change", 12, 132), ("access", 8, 140)]
            # i_crtime ends at +148. Its optional extension ends at +152.
            if extra >= 20:
                clocks.append(("creation", 144, 148))
            for field, base, ext in clocks:
                when, details = _time(inode, base, ext, extra)
                locator = loc + f" · field +{base}"
                if "Extra word" in details:
                    locator += f" · extra +{ext}"
                if details.get("Time status") == "Invalid nanoseconds":
                    link = f" · parent inode {parent} entry +{offset}" if parts else ""
                    warn(f"{locator}{link} · invalid nanoseconds · {field} time kept undated")
                action = f"ext4 {field} time" if when else f"ext4 {field} field"
                emit(path, action, locator, {**meta, **details}, identity=str(number), time=when)
            if stat.S_ISLNK(mode):
                citation = ext4_links.locator(meta)
                try:
                    link_fields = fs.symlink(inode, meta)
                except (ValueError, EOFError, OSError) as exc:
                    reason = str(exc) if str(exc) in ext4_links.ISSUES else "Target read failed"
                    warn(f"{citation} · {reason} · symlink target omitted")
                    link_fields = {"Link status": reason}
                emit(path, ext4_links.ACTION, citation, {**meta, **link_fields}, identity=str(number))
                continue
            if status:
                continue
            if directory:
                if number in directories or len(parts) >= 64:
                    raise ValueError("Repeated directory or depth limit")
                directories.add(number)
                seen = _enqueue(fs, queue, inode, size, parts, number, loc, seen, warn)
                if seen is None:
                    return
            elif not display and stat.S_ISREG(mode) and (kind := unix_artifacts.identify(parts)):
                options = {"partner": inputs} if inputs and inputs.members else {}
                artifact(kind, path, fs.content(inode, size, MAX_FILE), meta, **options)
        except (ValueError, EOFError, OSError) as error:
            if not parts:
                raise ValueError("Cannot index ext4 root directory") from error
            warn(loc + " · " + str(error))
