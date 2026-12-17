"""Reconstruct a SQLite WAL view from isolated copies, without invoking SQLite.

Format and reader rules: https://sqlite.org/fileformat2.html#walformat
WAL checksums link frames to one another, not to a particular main database.
The caller verifies acquisition scope and checks the resulting SQLite structure.
"""

from array import array
import os
from pathlib import Path
from struct import Struct


_LIMIT = 512 * 1024 * 1024
_WAL = Struct(">8I")
_FRAME = Struct(">6I")
_WORDS = {0x377F0682: Struct("<II"), 0x377F0683: Struct(">II")}


def _checksum(words, data, sums=(0, 0)):
    a, b = sums
    for first, second in words.iter_unpack(data):
        a = (a + first + b) & 0xFFFFFFFF
        b = (b + second + a) & 0xFFFFFFFF
    return a, b


def _db_header(header):
    if len(header) < 100 or header[:16] != b"SQLite format 3\x00":
        raise ValueError("Missing or incomplete SQLite database header")
    size = int.from_bytes(header[16:18], "big")
    size = 65536 if size == 1 else size
    if size < 512 or size & (size - 1) or size - header[20] < 480:
        raise ValueError("Invalid SQLite page size or reserved space")
    if header[18:20] != b"\x02\x02":
        raise ValueError("SQLite read and write versions must both indicate WAL mode")
    if header[21:24] != b"\x40\x20\x20":
        raise ValueError("Invalid SQLite payload fractions")
    count = int.from_bytes(header[28:32], "big")
    if not count or header[24:28] != header[92:96]:
        raise ValueError("Cannot verify SQLite header page count")
    return size, count


def _scan(wal, length, page_size, check, partial=None):
    """Validate in order. Never resynchronize or resume beyond a broken chain."""
    raw = wal.read(_WAL.size)
    if len(raw) != _WAL.size:
        raise ValueError("Incomplete WAL header")
    magic, version, size, sequence, salt1, salt2, a, b = _WAL.unpack(raw)
    if magic not in _WORDS or version != 3007000:
        raise ValueError("Unsupported WAL magic or format version")
    words = _WORDS[magic]
    sums = _checksum(words, raw[:24])
    if sums != (a, b):
        raise ValueError("Invalid WAL header checksum")
    if size != page_size:
        raise ValueError("WAL and main database page sizes differ")

    stride = _FRAME.size + size
    slots, remainder = divmod(length - _WAL.size, stride)
    # One-based frame positions. Store two words per frame instead of page
    # payloads, including for large logs full of repeated versions of one page.
    pages, markers = array("I", [0]), array("I", [0])
    previous = last = commits = 0
    page_one = None
    matches_main = False
    caveats = []
    for index in range(1, slots + 1):
        check()
        frame = wal.read(_FRAME.size)
        body = wal.read(size)
        if len(frame) != _FRAME.size or len(body) != size:
            raise ValueError("Incomplete read of WAL frame")
        page, count, x, y, a, b = _FRAME.unpack(frame)
        if (x, y) != (salt1, salt2):
            caveats.append(f"Salt mismatch at frame {index}, possibly from WAL reuse. Stopped there.")
            break
        sums = _checksum(words, body, _checksum(words, frame[:8], sums))
        if sums != (a, b):
            caveats.append(f"Checksum mismatch at frame {index}. Stopped there.")
            break
        if not page or page > _LIMIT // size or count > _LIMIT // size:
            raise ValueError(f"Invalid or oversized WAL page number or count at frame {index}")
        if page == 1:
            page_one = body
        if count:
            # The main copy may already reflect a later checkpoint. Only
            # compare earlier sizes if we have page one from this WAL cycle.
            # A spill before auto-vacuum can exceed the final length. It
            # cannot supply any bytes past the committed size (see _overlay).
            if page > count or (page_one and _db_header(page_one) != (size, count)):
                raise ValueError(f"Inconsistent WAL commit size at frame {index}")
            if partial is not None and page_one == partial:
                matches_main = True
            previous, last = last, index
            commits += 1
            highest = 0
        pages.append(page)
        markers.append(count)
    else:
        if remainder:
            caveats.append("Excluded an incomplete final WAL frame.")
    if not last:
        raise ValueError("No valid WAL commit. " + " ".join(caveats or ["No commit marker found."]))
    if partial is not None:
        if not matches_main:
            raise ValueError("SQLite main length disagrees with its header and no committed page one matches")
        caveats.append("Main length and header differ. A committed WAL page one matches, possibly a partial checkpoint.")
    valid = len(pages) - 1
    if valid > last:
        caveats.append(f"Uncommitted frames excluded: {valid - last}.")
    end = _WAL.size + last * stride
    report = {
        "Page size": size, "Checkpoint sequence": sequence, "WAL frames": slots,
        "Valid frames": valid, "Commit markers": commits, "Previous commit frame": previous,
        "Commit frame": last, "Commit end offset": end, "Database pages": markers[last],
        "Uncommitted frames": valid - last, "Excluded bytes": length - end,
    }
    if caveats:
        report["Caution"] = " ".join(caveats)
    return pages, markers, report


def _overlay(pages, markers, last, main_pages, check):
    # Work backwards from the last complete commit. A prior shrink is a
    # barrier: growing again must not revive old page contents from either file.
    limit = markers[last]
    chosen = array("I", [0]) * (limit + 1)
    for frame in range(last, 0, -1):
        if frame % 1024 == 0:
            check()
        if markers[frame]:
            limit = min(limit, markers[frame])
        page = pages[frame]
        if page <= limit and not chosen[page]:
            chosen[page] = frame
    if 0 in chosen[min(main_pages, limit) + 1:]:
        raise ValueError("WAL growth is missing one or more required pages")
    return chosen


def _write(main, wal, dest, chosen, size, check):
    count = 0
    for page in range(1, len(chosen)):
        if page == 1 or page % 64 == 0:
            check()
        frame = chosen[page]
        if frame:
            wal.seek(_WAL.size + (frame - 1) * (_FRAME.size + size) + _FRAME.size)
            data = wal.read(size)
            count += 1
        else:
            if page == 1 or chosen[page - 1]:
                main.seek((page - 1) * size)
            data = main.read(size)
        if len(data) != size:
            raise ValueError("Incomplete page while copying the WAL view")
        if page == 1 and _db_header(data) != (size, len(chosen) - 1):
            raise ValueError("SQLite page one disagrees with the WAL commit size")
        dest.write(data)
    return count


def _stamp(stream):
    stat = os.fstat(stream.fileno())
    if stat.st_size > _LIMIT:
        raise ValueError("SQLite input exceeds the 512 MiB WAL recovery limit")
    return stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def recover(main: Path, sidecar: Path, output: Path, check=lambda: None) -> dict:
    """Write exactly one committed view to a new private file.

    Frame numbers are one-based. Commit end is an exclusive byte offset.
    A repeated commit marker (e.g. sector padding) need not be a separate
    transaction. No shared memory, locks or SQLite connections are used.
    """
    check()
    for source in (main, sidecar):
        if source.is_symlink() or not source.is_file():
            raise ValueError("WAL recovery requires regular, isolated copies")
    with main.open("rb") as db, sidecar.open("rb") as wal:
        before = _stamp(db), _stamp(wal)
        header = db.read(100)
        size, main_pages = _db_header(header)
        physical, remainder = divmod(before[0][0], size)
        if remainder:
            raise ValueError("SQLite main length is not a whole number of pages")
        # A partial checkpoint can copy page one before later pages are
        # available in the main file. Require the exact page in a committed
        # WAL view and never source absent or out-of-range bytes from main.
        partial = None
        if physical != main_pages:
            db.seek(0)
            partial = db.read(size)
        pages, markers, report = _scan(wal, before[1][0], size, check, partial)
        chosen = _overlay(pages, markers, report["Commit frame"], min(physical, main_pages), check)
        check()
        dest = open(output, "xb", opener=lambda path, flags: os.open(path, flags, 0o600))
        try:
            with dest:
                report["Pages from WAL"] = _write(db, wal, dest, chosen, size, check)
                check()
                if before != (_stamp(db), _stamp(wal)):
                    raise ValueError("SQLite input changed during WAL recovery")
        except BaseException:
            output.unlink(missing_ok=True)
            raise
        return report
