"""Small ext4 parser fixture. No journal, checksums, host files or mounting."""
from struct import pack_into
from uuid import UUID

BLOCK = 4096
UUID_TEXT = "00000000-0000-4000-8000-000000000024"
AUTH = b"2025-01-02T01:01:01Z test sshd[5]: Failed password for Demo from 192.0.2.7 port 22 ssh2\r\n"


def image(*, payload=AUTH, name=b"auth.log", directory=None, sidecar=None, trash_item=None):
    if len(name) > (255 if directory else 8) or len(payload) > BLOCK:
        raise ValueError("Fixture exceeds its directory entry or data block")
    data = bytearray(32 * BLOCK)

    def put(offset, fmt, *values):
        pack_into("<" + fmt, data, offset, *values)

    put(1024, "II", 16, 32)
    put(1024+24, "IIIII", 2, 2, 32, 32, 16)
    put(1024+56, "HH", 0xef53, 1)
    put(1024+76, "I", 1)
    put(1024+88, "H", 256)
    put(1024+96, "I", 0x42)
    put(1024+104, "16s", UUID(UUID_TEXT).bytes)
    put(BLOCK, "III", 2, 3, 4)
    put(BLOCK*2, "H", 0x7f)
    put(BLOCK*3, "H", 0xfff)

    def inode(ino, mode, size, block):
        offset = BLOCK*4+(ino-1)*256
        put(offset, "H", mode)
        put(offset+4, "4I", size, 1720000000, 1720000001, 1720000002)
        put(offset+26, "HII", 2, 8, 0x80000)
        put(offset+40, "HHHHIIHHI", 0xf30a, 1, 4, 0, 0, 0, 1, 0, block)
        put(offset+100, "I", 101)
        put(offset+128, "H", 32)
        put(offset+136, "I", 123456700 << 2)
        put(offset+144, "II", 1719999999, 0)

    inode(2, 0o40755, BLOCK, 5)
    inode(11, 0o100600, len(payload), 6)

    def entries(block, current, items, parent=2):
        pos = BLOCK*block
        for ino, label, length, kind in [(current, b".", 12, 2), (parent, b"..", 12, 2), *items]:
            put(pos, "IHBB", ino, length, len(label), kind)
            data[pos+8:pos+8+len(label)] = label
            pos += length

    if directory:
        components = directory.split(b"/")
        if len(components) > 5 or any(not 1 <= len(part) <= 255 for part in components):
            raise ValueError("Unsupported fixture directory")
        put(BLOCK*2, "H", (1 << (7 + len(components))) - 1)
        put(BLOCK*3, "H", (1 << (11 + len(components))) - 1)
        block, current, parent = 5, 2, 2
        for i, component in enumerate(components):
            inode(12+i, 0o40755, BLOCK, 7+i)
            entries(block, current, [(12+i, component, BLOCK-24, 2)], parent)
            block, current, parent = 7+i, 12+i, current
        if trash_item:
            label, content = trash_item
            if (len(components) not in (2, 3) or components[-1] != b"info" or sidecar
                    or not 1 <= len(label) <= 255 or len(content) > BLOCK):
                raise ValueError("Unsupported Trash fixture")
            item, files = current+1, current+2
            put(BLOCK*2, "H", (1 << (block+3)) - 1)
            put(BLOCK*3, "H", (1 << files) - 1)
            entries(block-1, parent, [(current, b"info", 12, 2), (files, b"files", BLOCK-36, 2)],
                    2 if parent == 12 else parent-1)
            entries(block, current, [(11, name, BLOCK-24, 1)], parent)
            inode(files, 0o40755, BLOCK, block+2)
            entries(block+2, files, [(item, label, BLOCK-24, 1)], parent)
            inode(item, 0o100600, len(content), block+1)
            data[(block+1)*BLOCK:(block+1)*BLOCK+len(content)] = content
        elif sidecar:
            label, content = sidecar
            if len(components) > 4 or len(label) > 255 or len(content) > BLOCK:
                raise ValueError("Oversized sidecar fixture")
            put(BLOCK*2, "H", (1 << (8 + len(components))) - 1)
            put(BLOCK*3, "H", (1 << (12 + len(components))) - 1)
            ino = 12 + len(components)
            data_block = 7 + len(components)
            inode(ino, 0o100600, len(content), data_block)
            data[data_block*BLOCK:data_block*BLOCK+len(content)] = content
            length = (8+len(name)+3) & ~3
            entries(block, current, [(11, name, length, 1), (ino, label, BLOCK-24-length, 1)], parent)
        else:
            entries(block, current, [(11, name, BLOCK-24, 1)], parent)
    else:
        entries(5, 2, [(11, name, 16, 1), (11, b"linked.log", BLOCK-40, 1)])
    data[BLOCK*6:BLOCK*6+len(payload)] = payload
    return data


def symlink(target=b"../example.service", *, name=b"example.service", directory=b"etc/systemd/system/default.target.wants"):
    """One allocated link with exact target bytes, never a host filesystem link."""
    data = image(payload=target if len(target) >= 60 else b"", name=name, directory=directory)
    inode = BLOCK*4 + 10*256
    pack_into("<H", data, inode, 0o120777)
    pack_into("<I", data, inode+4, len(target))
    pack_into("<H", data, inode+26, 1)
    if len(target) < 60:
        pack_into("<II4x60s", data, inode+28, 0, 0, target)
        data[BLOCK*2] &= ~(1 << 6)
    last = 6 + len(directory.split(b"/"))
    data[BLOCK*last+24+7] = 7
    return data


def byte_name_image():
    """One inode under a non-UTF-8 name and a literal percent spelling."""
    data = image(name=b"\xff.log")
    start = BLOCK*5 + 40
    literal = b"%FF.log"
    data[start+6] = len(literal)
    data[start+8:start+8+len(literal)] = literal
    return data


def duplicate_name_image(*, reverse=False):
    """Two allocated inodes claim the same name. Only inode 11 has content."""
    data = image()
    pos = BLOCK*4 + 10*256
    data[pos+256:pos+512] = data[pos:pos+256]
    pack_into("<I", data, pos+256+4, 0)
    for entry, number in zip((24, 40), (12, 11) if reverse else (11, 12)):
        pos = BLOCK*5 + entry
        pack_into("<I", data, pos, number)
        data[pos+6] = 8
        data[pos+8:pos+16] = b"auth.log"
    return data


def clock_image():
    """Seconds-only creation, invalid modification fraction and an unset root clock."""
    data = image()
    root = 4*BLOCK + 256
    inode = 4*BLOCK + 10*256
    pack_into("<II", data, root+144, 0, 0)
    pack_into("<H", data, inode+128, 20)
    pack_into("<I", data, inode+136, 1_000_000_000 << 2)
    pack_into("<I", data, inode+148, 0xffffffff)  # Beyond i_extra_isize.
    return data
