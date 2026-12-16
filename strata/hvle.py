"""Validate modern Windows Registry log entries, without selecting or applying logs.

Format reference: https://github.com/msuhanov/regf
"""

from dataclasses import dataclass
from itertools import chain
from struct import Struct
from typing import BinaryIO, Callable, Iterator


_SECTOR = 512
_HEADER = Struct("<4s5I2Q")
_PAGE = Struct("<II")
_WORD = Struct("<I")
_MASK = 0xFFFFFFFF
_SEED = 0x82EF4D887A4E55C5
_MAX_ENTRY = 32 * 1024 * 1024
_MAX_BINS = 512 * 1024 * 1024
_MAX_PAGES = 65_536
_CHUNK = 64 * 1024


@dataclass(frozen=True, slots=True)
class Entry:
    offset: int
    sequence: int
    flags: int
    size: int
    bins_size: int
    pages: tuple[tuple[int, bytes], ...]


class StaleEntry(ValueError):
    """A valid entry with a sequence earlier than its predecessor."""


def _marvin(data, seed, check):
    """Keep both 32-bit state words, as stored in the Registry log."""
    low, high = seed & _MASK, seed >> 32
    view = memoryview(data)
    end = len(view) & ~3
    tail = int.from_bytes(view[end:], "little") | (0x80 << (8 * (len(view) - end)))
    blocks = _WORD.iter_unpack(view[:end])
    for index, (word,) in enumerate(chain(blocks, ((tail,), (0,)))):
        if index % (_CHUNK // 4) == 0:
            check()
        low = (low + word) & _MASK
        high ^= low
        low = ((low << 20 | low >> 12) + high) & _MASK
        high = (high << 9 & _MASK | high >> 23) ^ low
        low = ((low << 27 | low >> 5) + high) & _MASK
        high = high << 19 & _MASK | high >> 13
    return high << 32 | low


def marvin32(data: bytes) -> int:
    """Return the 64-bit Registry Marvin32 digest with the Windows hive seed."""
    return _marvin(data, _SEED, lambda: None)


def _sequence(previous, sequence):
    # Unsigned serial arithmetic also permits 0xffffffff -> 0.
    delta = (sequence - previous) & _MASK
    if delta == 1:
        return
    if delta == 0:
        raise ValueError("HvLE sequence repeated.")
    if delta == 0x80000000:
        raise ValueError("Ambiguous HvLE sequence change.")
    if delta > 0x80000000:
        raise StaleEntry("HvLE sequence moved backward (possible stale entry).")
    raise ValueError("HvLE sequence gap.")


def _read(stream, size, check):
    buf = bytearray()
    while len(buf) < size:
        check()
        block = stream.read(min(size - len(buf), _CHUNK))
        if not block:
            break
        buf.extend(block)
    return buf


def _pages(stream, size, count, bins_size, digest, check):
    payload = memoryview(_read(stream, size, check))
    if len(payload) != size:
        raise ValueError("Truncated HvLE entry body.")
    # The digest covers descriptors, packed data and all trailing padding.
    if _marvin(payload, _SEED, check) != digest:
        raise ValueError("Invalid HvLE body checksum.")

    cursor = count * _PAGE.size
    pages, ranges = [], []
    for index in range(count):
        if index % 256 == 0:
            check()
        offset, length = _PAGE.unpack_from(payload, index * _PAGE.size)
        if not length or offset % _SECTOR or length % _SECTOR:
            raise ValueError("Invalid HvLE page alignment or length.")
        if offset + length > bins_size:
            raise ValueError("HvLE page exceeds hive bins.")
        if cursor + length > size:
            raise ValueError("HvLE page exceeds entry size.")
        ranges.append((offset, offset + length))
        pages.append((offset, bytes(payload[cursor:cursor + length])))
        cursor += length

    # Validate target ranges independently of the on-disk descriptor order.
    previous_end = 0
    for start, end in sorted(ranges):
        if start < previous_end:
            raise ValueError("Overlapping HvLE pages.")
        previous_end = end
    check()
    return tuple(pages)


def iter_entries(stream: BinaryIO, *, check: Callable[[], None] = lambda: None) -> Iterator[Entry]:
    """Read contiguous entries at sector 1. Page offsets are relative to hive bins.

    A non-HvLE sector ends the run. A backward sequence raises StaleEntry.
    Other damage, unsupported sizes or ambiguous continuity raise ValueError.
    The caller is responsible for validating the log base block and hive pairing.
    """
    offset = _SECTOR
    stream.seek(offset)
    previous = None
    while True:
        header = _read(stream, _HEADER.size, check)
        if not header:
            return
        if len(header) < 4 and b"HvLE".startswith(header):
            raise ValueError("Truncated HvLE entry header.")
        if header[:4] != b"HvLE":
            return
        if len(header) != _HEADER.size:
            raise ValueError("Truncated HvLE entry header.")
        _, size, flags, sequence, bins_size, count, body_hash, header_hash = _HEADER.unpack(header)
        if size < _SECTOR or size % _SECTOR or size > _MAX_ENTRY:
            raise ValueError("Invalid or unsupported HvLE entry size.")
        if marvin32(header[:32]) != header_hash:
            raise ValueError("Invalid HvLE header checksum.")
        if flags & ~1:
            raise ValueError("Unsupported HvLE flags.")
        if not bins_size or bins_size % 4096 or bins_size > _MAX_BINS:
            raise ValueError("Invalid or unsupported HvLE hive bins size.")
        if not 1 <= count <= _MAX_PAGES or count * _SECTOR > bins_size:
            raise ValueError("Invalid or unsupported HvLE page count.")
        body_size = size - _HEADER.size
        if count * (_PAGE.size + _SECTOR) > body_size:
            raise ValueError("HvLE page count exceeds entry size.")
        pages = _pages(stream, body_size, count, bins_size, body_hash, check)
        if previous is not None:
            _sequence(previous, sequence)
        yield Entry(offset, sequence, flags, size, bins_size, pages)
        del pages
        previous = sequence
        offset += size
