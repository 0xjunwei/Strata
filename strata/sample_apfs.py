"""Small synthetic APFS structures for offline reader tests. Not a mountable filesystem."""
import plistlib
from struct import pack, pack_into
from uuid import UUID

from .apfs import BLOCK, checksum

UUID_TEXT = "00000000-0000-4000-8000-000000000024"
SECOND = "00000000-0000-4000-8000-000000000025"
PLIST = plistlib.dumps({"Label": "org.example.reader", "RunAtLoad": True,
                        "ProgramArguments": ["OMIT_TOKEN"]}, fmt=plistlib.FMT_BINARY)


def seal(raw, i):
    part = memoryview(raw)[i*BLOCK:(i+1)*BLOCK]
    pack_into("<Q", part, 0, checksum(part))


def mixed_disk():
    """An MBR with two APFS volumes on partition 1 and an unknown partition 2."""
    raw = image(second=True)
    disk = bytearray(BLOCK)
    disk[510:512] = b"\x55\xaa"
    for i, part in enumerate((raw, bytes(4*BLOCK))):
        pack_into("<B3xII", disk, 450+16*i, 7, len(disk)//512, len(part)//512)
        disk.extend(part)
    return disk


def image(second=False, *, hashed=False, directory="LaunchAgents", name="review.plist", payload=PLIST,
          added=1720000000000000000, other_link=None, target=17, attributes=(), sidecar=None,
          symbolic=False, entry_type=None):
    if len(payload) > BLOCK or (sidecar and len(sidecar[1]) > BLOCK):
        raise ValueError("Fixture exceeds its data block")
    data = bytearray(BLOCK*24)

    def obj(i, oid, kind, typ=0):
        buf = memoryview(data)[i*BLOCK:(i+1)*BLOCK]
        pack_into("<QQII", buf, 8, oid, 7, kind, typ)
        return buf

    def tree(i, oid, records, physical=False):
        buf = obj(i, oid, 0x40000002 if physical else 2, 11 if physical else 14)
        pack_into("<HHIHH", buf, 32, 7 if physical else 3, 0, len(records), 0, 256)
        k = 312
        end = v = BLOCK-40
        for j, (key, val) in enumerate(records):
            v -= len(val)
            buf[k:k+len(key)] = key
            buf[v:v+len(val)] = val
            if physical:
                pack_into("<HH", buf, 56+j*4, k-312, end-v)
            else:
                pack_into("<4H", buf, 56+j*8, k-312, len(key), end-v, len(val))
            k += len(key)
        pack_into("<6I2Q", buf, end, 16 if physical else 64, BLOCK,
                  16 if physical else 0, 16 if physical else 0, 40, 200, len(records), 1)
        seal(data, i)

    def omap(i, values):
        buf = obj(i, i, 0x4000000b)
        pack_into("<I", buf, 40, 0x40000002)
        pack_into("<Q", buf, 48, i+1)
        seal(data, i)
        tree(i+1, i+1, [(pack("<QQ", oid, 7), pack("<IIQ", 0, BLOCK, block))
                        for oid, block in values], True)

    def inode(num, parent, mode):
        buf = bytearray(92)
        t = 1720000000123456700
        pack_into("<6Q", buf, 0, parent, num, t, t+100, t+200, t+301)
        pack_into("<H", buf, 80, mode)
        if (num == 17 and not symbolic) or (num == 27 and sidecar):
            content = payload if num == 17 else sidecar[1]
            buf.extend(pack("<HHBBH5Q", 1, 40, 8, 0, 40, len(content), BLOCK, 0, 0, 0))
        return pack("<Q", (3 << 60) | num), buf

    def link(parent, num, name, stamp=1720000000000000000):
        text = name.encode()+b"\0"
        size = pack("<I", 0xabcdef00 & ~0x3ff | len(text)) if hashed else pack("<H", len(text))
        dtype = 8 if num in (17, 27) else 4
        if num == 17:
            dtype = entry_type if entry_type is not None else 10 if symbolic else 8
        return (pack("<Q", (9 << 60) | parent)+size+text,
                pack("<QQH", target if num == 17 else num, stamp, dtype))

    buf = obj(0, 1, 0x80000001)
    pack_into("<4sIQ", buf, 32, b"NXSB", BLOCK, 24)
    buf[72:88] = UUID("00000000-0000-4000-8000-000000000001").bytes
    pack_into("<IIQ", buf, 104, 1, 0, 1)
    pack_into("<Q", buf, 160, 2)
    pack_into("<IQQ", buf, 180, 2, 1025, 1026 if second else 0)
    seal(data, 0)
    data[BLOCK:2*BLOCK] = buf
    omap(2, [(1025, 4), (1026, 10)] if second else [(1025, 4)])
    for slot, uuid in enumerate((UUID_TEXT, SECOND) if second else (UUID_TEXT,)):
        i = 4+slot*6
        vol = obj(i, 1025+slot, 13)
        pack_into("<4sI", vol, 32, b"APSB", slot)
        pack_into("<Q", vol, 56, 1 if hashed else 0)
        pack_into("<I", vol, 116, 2)
        pack_into("<QQ", vol, 128, i+1, 2000+slot)
        vol[240:256] = UUID(uuid).bytes
        pack_into("<Q", vol, 264, 1)
        seal(data, i)
        omap(i+1, [(2000+slot, i+3)])
        rows = [inode(2, 1, 0o40755)]
        if slot == 0:
            parent = 2
            for num, component in enumerate(directory.split("/")[:-1], 12):
                if num >= 16:
                    num += 2  # The last directory and file use 16 and 17.
                rows.extend([link(parent, num, component), inode(num, parent, 0o40755)])
                parent = num
            rows.extend([link(parent, 16, directory.split("/")[-1]), inode(16, parent, 0o40755),
                         link(16, 17, name, added), inode(17, 16, 0o120777 if symbolic else 0o100600)])
            if not symbolic:
                rows.append((pack("<QQ", (8 << 60) | 17, 0), pack("<QQQ", BLOCK, 8, 0)))
            if sidecar:
                rows.extend([link(16, 27, sidecar[0]), inode(27, 16, 0o100600),
                             (pack("<QQ", (8 << 60) | 27, 0), pack("<QQQ", BLOCK, 22, 0))])
                data[22*BLOCK:22*BLOCK+len(sidecar[1])] = sidecar[1]
            for number, label, value in attributes:
                rows.append((pack("<QH", (4 << 60) | number, len(label)) + label, value))
            if other_link is not None:
                rows.append(link(2, 17, "alias.bin", other_link))
        tree(i+3, 2000+slot, rows)
    data[8*BLOCK:8*BLOCK+len(payload)] = payload
    return data


def symlink(raw=b"../example.service\0", **options):
    """An embedded APFS symbolic link attribute with no external data stream."""
    attribute = (17, b"com.apple.fs.symlink\0", pack("<HH", 6, len(raw)) + raw)
    return image(symbolic=True, payload=b"", attributes=[attribute], **options)
