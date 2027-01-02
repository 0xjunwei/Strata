"""Synthetic GPT with one supplied volume, two headers and two entry arrays."""
import struct
import zlib


def disk(part, sector=512, *, overlap=False):
    assert sector in (512, 4096) and len(part) % sector == 0
    sectors = 16384 // sector
    first = 2 + sectors
    last = first + len(part) // sector - 1
    backup = last + sectors + 1
    data = bytearray((backup+1)*sector)
    data[510:512] = b"\x55\xaa"
    struct.pack_into("<B3xII", data, 450, 0xee, 1, backup)
    table = bytearray(16384)
    struct.pack_into("<16s16sQQ", table, 0, b"T"*16, b"U"*16, first, last)
    if overlap:
        # Leave slot 2 unused. Slot 3 claims the final sector of slot 1.
        struct.pack_into("<16s16sQQ", table, 256, b"T"*16, b"V"*16, last, last)
    for where, other, entries in ((1, backup, 2), (backup, 1, last+1)):
        head = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, where, other,
                                     first, last, b"G"*16, entries, 128, 128, zlib.crc32(table)))
        struct.pack_into("<I", head, 16, zlib.crc32(head))
        data[where*sector:where*sector+92] = head
        data[entries*sector:entries*sector+len(table)] = table
    data[first*sector:(last+1)*sector] = part
    return data
