"""AMD64 type 5 and 6 bitmap dump metadata. Never read stored page contents."""

import re
import struct

NAME = "Windows bitmap dump · x64"
SIGNATURES = {5: b"FDMPDUMP", 6: b"SDMPDUMP"}
HEADER = 8192
START = HEADER + 56
PAGE = 4096
MAX_BITS = 1 << 27  # At most 16 MiB of bitmap, processed in blocks.
BLOCK = 65536
# Skip long uniform stretches in C. Mixed bytes always cause a transition,
# so the segment limit also bounds the per-bit Python work.
_GROUP = re.compile(rb"\x00+|\xff+|.", re.DOTALL)


def _payload(bits):
    if not 1 <= bits <= MAX_BITS:
        raise ValueError("Invalid or excessive Windows crash dump bitmap length.")
    return (START + (bits + 7) // 8 + PAGE - 1) // PAGE * PAGE


def _groups(read, bits, check):
    """Yield one or more identical bits in ascending physical page order."""
    length = (bits + 7) // 8
    for start in range(0, length, BLOCK):
        check()
        block = read(START + start, min(BLOCK, length - start))
        if start + len(block) == length and bits % 8 and block[-1] >> (bits % 8):
            raise ValueError("Nonzero bits beyond the Windows crash dump bitmap.")
        for match in _GROUP.finditer(block):
            byte = block[match.start()]
            count = min(bits - 8 * (start + match.start()), 8 * (match.end() - match.start()))
            if byte in (0, 255):
                yield bool(byte), count
            else:
                for bit in range(count):
                    yield bool(byte & (1 << bit)), 1


def decode(read, kind, size, limit, check):
    """Validate the summary and return (base page, span, file offset or None) runs."""
    if size < START or read(HEADER, 8) != SIGNATURES[kind]:
        raise ValueError("Missing or inconsistent Windows crash dump bitmap signature.")
    first, present, bits = struct.unpack("<QQQ", read(HEADER + 32, 24))
    if not 1 <= present <= bits or first != _payload(bits) or first + present * PAGE != size:
        raise ValueError("Windows crash dump bitmap, payload offset and file size must agree.")
    runs = []
    cursor = first
    start = stop = 0
    state = offset = None
    for stored, count in _groups(read, bits, check):
        if stored != state:
            if state is not None:
                if len(runs) + 1 >= limit:
                    raise ValueError("Too many Windows crash dump bitmap ranges. No partial map imported.")
                runs.append((start, stop - start, offset))
                start = stop
            offset = cursor if stored else None
            state = stored
        stop += count
        if stored:
            cursor += count * PAGE
    if cursor != size or stop != bits:
        raise ValueError("Windows crash dump bitmap population disagrees with the page count.")
    runs.append((start, stop - start, offset))
    return runs


def summary(kind, ranges, size):
    """Recheck the entire saved run sequence, including leading and trailing clear bits."""
    if type(kind) is not int or kind not in SIGNATURES or not ranges:
        raise ValueError("Invalid Windows crash dump bitmap type or inventory.")
    bits = (ranges[-1].base + ranges[-1].size) // PAGE
    first = cursor = _payload(bits)
    previous = None
    end = 0
    for r in ranges:
        stored = bool(r.length)
        if (stored == previous or r.base != end or r.size <= 0 or r.size % PAGE
                or r.header != START + r.base // (8 * PAGE) or r.length not in (0, r.size)
                or r.file != (cursor if stored else 0)):
            raise ValueError("Inconsistent Windows crash dump bitmap run. Verify the case.")
        cursor += r.length
        end += r.size
        previous = stored
    if cursor != size or cursor == first:
        raise ValueError("Inconsistent Windows crash dump bitmap payload length.")
    present = (size - first) // PAGE
    return {"Dump signature": "PAGEDU64", "Machine type": "0x8664", "Dump type": kind,
            "Writer status": "0x00000000", "Required dump space": str(size),
            "Bitmap signature": SIGNATURES[kind].decode("ascii"), "Bitmap offset": str(START),
            "Bitmap bits": str(bits), "Page bytes": PAGE, "First page offset": str(first),
            "Stored pages": str(present), "Omitted pages": str(bits - present)}
