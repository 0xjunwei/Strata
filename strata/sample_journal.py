"""Synthetic systemd entry layouts for reader tests, without a writer or integrity seals."""
from struct import pack, pack_into

BOOT = "abcd0123456789abcdef0123456789ab"
ROWS = (
    (1735689600123456, 1000000, BOOT, (b"_SYSTEMD_UNIT=example-native.service", b"_TRANSPORT=journal",
                                       b"_SOURCE_REALTIME_TIMESTAMP=1735689600123450", b"MESSAGE=OMIT_TOKEN")),
    (1735689599123455, 3000000, BOOT, (b"_SYSTEMD_UNIT=example-native.service", b"_CMDLINE=OMIT_TOKEN")),
)


def build(entries=ROWS, *, compact=False, chained=False):
    """Return the file and independently captured offsets for synthetic assertions."""
    buf = bytearray(272)
    buf[:8] = b"LPKSHHRH"
    pack_into("<I", buf, 12, 16 if compact else 0)
    buf[24:88] = bytes(range(1, 65))
    items, data, arrays = [], [], []
    total = 0
    tail = 0

    def add(kind, payload):
        nonlocal total, tail
        total += 1
        tail = len(buf)
        buf.extend(pack("<B7xQ", kind, 16 + len(payload)))
        buf.extend(payload)
        buf.extend(bytes(-len(buf) % 8))
        return tail

    for i, kind in enumerate((4, 5)):
        start = add(kind, bytes(16))
        pack_into("<QQ", buf, 104 + i*16, start + 16, 16)
    for i, (wall, mono, boot, fields) in enumerate(entries, 1):
        first = len(data)
        refs = bytearray()
        for field in fields:
            offset = add(1, bytes(56 if compact else 48) + field)
            data.append(offset)
            refs.extend(pack("<I" if compact else "<Q8x", offset))
        items.append(add(3, pack("<QQQ16s8x", i, wall, mono, bytes.fromhex(boot)) + refs))
        for ref in data[first:]:
            pack_into("<Q", buf, ref + 40, items[-1])
            pack_into("<Q", buf, ref + 56, 1)
    width = "I" if compact else "Q"
    for group in ([[v] for v in items] if chained else [items]):
        at = add(6, bytes(8) + b"".join(pack("<"+width, v) for v in group))
        if arrays:
            pack_into("<Q", buf, arrays[-1]+16, at)
        arrays.append(at)
    buf[56:72] = bytes.fromhex(entries[-1][2])
    pack_into("<QQ", buf, 88, 272, len(buf)-272)
    pack_into("<9Q", buf, 136, tail, total, len(items), len(items), 1, arrays[0],
              entries[0][0], entries[-1][0], entries[-1][1])
    pack_into("<Q", buf, 208, len(data))
    pack_into("<Q", buf, 232, len(arrays))
    pack_into("<IIQ", buf, 256, arrays[-1], 1 if chained else len(items), items[-1])
    return bytes(buf), items, data, arrays
