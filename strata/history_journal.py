"""Build a conservative pre-transaction candidate from two isolated copies.

The SQLite journal has no database ID. Sparse page checksums, matching headers
and a compatible change counter cannot establish identity or journal hotness.
Never follow a super-journal pointer or let SQLite play back the input files.

https://www.sqlite.org/fileformat2.html#the_rollback_journal
https://github.com/sqlite/sqlite/blob/master/src/pager.c
"""
from array import array
from pathlib import Path
from struct import Struct


_MAGIC = bytes.fromhex("d9d505f920a163d7")
_HEADER = Struct(">8s5I")
_LIMIT = 512 * 1024 * 1024
_MASK = 0xFFFFFFFF


def _read(stream, count):
    raw = stream.read(count)
    if len(raw) != count:
        raise ValueError("Truncated SQLite database or journal")
    return raw


def _size(stream):
    length = stream.seek(0, 2)
    stream.seek(0)
    if length > _LIMIT:
        raise ValueError("SQLite recovery exceeds the 512 MiB per-file limit")
    return length


def _database_header(header, length):
    if header[:16] != b"SQLite format 3\0" or header[18:20] != b"\x01\x01":
        raise ValueError("Expected a SQLite database in rollback mode")
    page = int.from_bytes(header[16:18], "big")
    if page == 1:
        page = 65536
    if page < 512 or page & (page - 1) or page - header[20] < 480:
        raise ValueError("Invalid SQLite page size")
    if header[21:24] != bytes((64, 32, 32)) or any(header[72:92]):
        raise ValueError("Invalid SQLite header fields")
    if header[24:28] != header[92:96] or int.from_bytes(header[28:32], "big") * page != length:
        raise ValueError("Unconfirmed SQLite page count or change counter")
    return page, int.from_bytes(header[24:28], "big")


def _generation(current, before, length, counter):
    _, prior = _database_header(before, length)
    if before[:24] != current[:24] or before[56:60] != current[56:60] or before[68:72] != current[68:72]:
        raise ValueError("Incompatible SQLite journal database header")
    if counter not in (prior, (prior + 1) & _MASK):
        raise ValueError("Stale or unrelated SQLite journal change counter")
    if counter == prior and before != current:
        raise ValueError("Conflicting page 1 with the same change counter")
    # A schema migration can legitimately change this page. Decline that case
    # instead of joining unrelated layouts merely because sizes match.
    if before[40:48] != current[40:48] or before[100:] != current[100:]:
        raise ValueError("Changed or unrelated SQLite schema page")
    return prior


def _segment(journal, end, page, first):
    start = journal.tell()
    header = _read(journal, _HEADER.size)
    magic, count, nonce, pages, sector, size = _HEADER.unpack(header)
    if magic == bytes(8):
        raise ValueError("Zeroed or unsynced rollback journal header")
    if magic != _MAGIC:
        raise ValueError("Invalid rollback journal magic or stale tail")
    if size != page or not 32 <= sector <= 65536 or sector & (sector - 1):
        raise ValueError("Incompatible rollback journal page or sector size")
    if not pages or pages * page > _LIMIT:
        raise ValueError("Invalid or oversized original journal database size")
    if first is not None and (pages, sector) != first:
        raise ValueError("Inconsistent rollback journal segment sizes")
    padding = _read(journal, sector - _HEADER.size)
    if any(padding):
        # When the sector exceeds a page, SQLite writeJournalHdr can
        # repeat the initial header block. syncJournal patches only block 1.
        if sector <= page:
            raise ValueError("Unexpected rollback journal header padding")
        repeated = header if count == _MASK else bytes(12) + header[12:]
        expected = bytes(page - _HEADER.size) + repeated.ljust(page, b"\0") * (sector // page - 1)
        if padding != expected:
            raise ValueError("Unexpected rollback journal header padding")
    remainder = end - start - sector
    to_end = count == _MASK
    if to_end:
        count, extra = divmod(remainder, page + 8)
        if start or extra:
            raise ValueError("Incomplete or misplaced end-count journal segment")
    if not 0 < count <= pages or count * (page + 8) > remainder:
        raise ValueError("Invalid rollback journal record count or incomplete segment")
    return pages, sector, count, nonce, to_end


def _index(journal, end, first_page, counter, check):
    """Index only fully verified records, at most 4 MiB of page offsets."""
    page = len(first_page)
    dimensions = None
    prior = None
    segments = records = 0
    while True:
        check()
        pages, sector, count, nonce, to_end = _segment(journal, end, page, dimensions)
        if dimensions is None:
            dimensions = (pages, sector)
            offsets = array("I", [0]) * pages
        segments += 1
        for i in range(count):
            if i % 128 == 0:
                check()
            number = int.from_bytes(_read(journal, 4), "big")
            if not 1 <= number <= pages or offsets[number - 1]:
                raise ValueError("Duplicate or out-of-range rollback journal page")
            offsets[number - 1] = journal.tell()
            data = _read(journal, page)
            checksum = int.from_bytes(_read(journal, 4), "big")
            if ((nonce + sum(data[-200:0:-200])) & _MASK) != checksum:
                raise ValueError("Rollback journal page checksum mismatch")
            if number == 1:
                prior = _generation(first_page, data, pages * page, counter)
        records += count
        if journal.tell() == end:
            break
        if any(_read(journal, -journal.tell() % sector)):
            raise ValueError("Unexpected data between rollback journal segments")
    if prior is None:
        raise ValueError("Missing journal page 1. Cannot check the database generation")
    return offsets, {
        "Journal segments": segments,
        "Journal pages": records,
        "Original database pages": pages,
        "Page size": page,
        "Sector size": sector,
        "Main change counter": counter,
        "Journal change counter": prior,
        "Record count mode": "To end of file" if to_end else "Declared per segment",
        "Interpretation": "Pre-transaction candidate. Journal pairing and transaction outcome are unproven.",
    }


def recover(main: Path, sidecar: Path, output: Path, check=lambda: None) -> dict:
    """Read private copies and create a new file. The caller checks SQL integrity."""
    check()
    with main.open("rb") as database, sidecar.open("rb") as journal:
        end = _size(journal)
        if not end:
            raise ValueError("Empty rollback journal")
        if end >= _HEADER.size:
            journal.seek(end - 8)
            if _read(journal, 8) == _MAGIC:
                raise ValueError("Possible super-journal reference. Recovery unsupported")
            journal.seek(0)
        length = _size(database)
        page, counter = _database_header(_read(database, 100), length)
        database.seek(0)
        offsets, info = _index(journal, end, _read(database, page), counter, check)
        # Shrink transactions can remove pages from the main file. Never
        # synthesize missing data, even for possible free-list pages.
        if any(not offsets[i] for i in range(length // page, len(offsets))):
            raise ValueError("Rollback journal lacks pages missing from the main database")
        check()
        target = output.open("xb")
        try:
            with target:
                for i, offset in enumerate(offsets):
                    if i % 128 == 0:
                        check()
                    source = journal if offset else database
                    source.seek(offset or i * page)
                    target.write(_read(source, page))
                check()
        except BaseException:
            output.unlink(missing_ok=True)
            raise
        return info
