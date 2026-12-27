"""Read-only NTFS transaction metadata and volume shadow catalog inventory."""
import io
import struct
from uuid import UUID

from dissect.volume.vss import VSS_IDENTIFIER, VOLUME_HEADER_OFFSET, CATALOG_BLOCK_SIZE

from . import readers

LOG = "NTFS transaction log"
SHADOW = "Volume shadow copies"
PAGE = 4096
OPS = {0: "No operation", 2: "Initialize file record", 3: "Deallocate file record",
       5: "Create attribute", 6: "Delete attribute", 7: "Update resident value",
       8: "Update nonresident value", 9: "Update mapping pairs",
       12: "Add index entry (root)", 13: "Delete index entry (root)",
       14: "Add index entry (allocation)", 15: "Delete index entry (allocation)",
       25: "Prepare transaction", 26: "Commit transaction", 27: "Forget transaction"}


def _fixup(raw):
    offset, count = struct.unpack_from("<HH", raw, 4)
    if count != 9 or offset < 8 or offset % 2 or offset + 2*count > 510:
        raise ValueError("Unsupported update sequence array")
    page = bytearray(raw)
    for i in range(1, count):
        pos = i*512-2
        if raw[pos:pos+2] != raw[offset:offset+2]:
            raise ValueError("Torn log page")
        page[pos:pos+2] = raw[offset+i*2:offset+i*2+2]
    return page


def logfile(stream, emit, warn, *, check=lambda: None):
    # Parse only self-contained LFS client records. LSN order is not wall time.
    size = stream.seek(0, 2)
    if not 2*PAGE <= size <= 1024**3:
        raise ValueError("Unsupported $LogFile size")
    stream.seek(0)
    layouts = set()
    for offset in range(0, size, PAGE):
        check()
        raw = stream.read(PAGE)
        if len(raw) != PAGE:
            warn("Truncated final log page")
            break
        if raw[:4] not in (b"RSTR", b"RCRD"):
            if raw[:4] not in (bytes(4), b"\xff"*4):
                warn(f"Unrecognized log page at offset {offset}")
            continue
        try:
            page = _fixup(raw)
        except ValueError as exc:
            warn(f"{exc} at offset {offset}")
            continue
        if offset < 2*PAGE and raw[:4] == b"RSTR":
            system, log, restart = struct.unpack_from("<IIH", page, 16)
            if (system, log) != (PAGE, PAGE) or not 32 <= restart <= PAGE-40:
                warn("Unsupported restart area")
                continue
            header, first = struct.unpack_from("<HH", page, restart+36)
            if header == 48 and 40 <= first < PAGE and not first % 8:
                layouts.add((header, first))
            continue
        if raw[:4] != b"RCRD" or len(layouts) != 1:
            continue
        count, position, end = struct.unpack_from("<HHH", page, 20)
        header, cursor = next(iter(layouts))
        if count != 1 or position != 1 or not cursor <= end <= PAGE:
            warn(f"Skipped multi-page or invalid record page at offset {offset}")
            continue
        while cursor < end:
            check()
            loc = f"RCRD offset {offset} · record offset {offset+cursor}"
            if cursor+header > end:
                warn(loc + " · incomplete record header")
                break
            lsn, previous, undo, length, client, kind, txn, flags = struct.unpack_from("<QQQIIIIH", page, cursor)
            body = cursor+header
            if not lsn or body+length > end or flags & 1 or kind not in (1, 2):
                warn(loc + " · invalid or spanning record")
                break
            if kind == 1 and length >= 32:
                redo, reverse, ro, rl, uo, ul, attribute = struct.unpack_from("<7H", page, body)
                if (rl and (ro < 32 or ro+rl > length)) or (ul and (uo < 32 or uo+ul > length)):
                    warn(loc + " · invalid client data bounds")
                else:
                    meta = {"LSN": str(lsn), "Previous LSN": str(previous), "Undo next LSN": str(undo),
                            "Transaction": str(txn), "Client": str(client), "Target attribute": attribute,
                            "Redo": redo, "Undo": reverse, "Record length": length,
                            "Context": "Log metadata. Check for recycled pages and transaction outcome. No replay."}
                    emit("LSN " + str(lsn), "NTFS log · " + OPS.get(redo, f"Operation {redo}"), loc, meta)
            cursor = (body+length+7) & ~7
    if len(layouts) != 1:
        warn("No unique supported 4 KiB restart layout")


def shadow_data(volume, check):
    """Hash the header followed by the catalog pages in chain order."""
    size = volume.seek(0, 2)
    volume.seek(VOLUME_HEADER_OFFSET)
    header = volume.read(512)
    if header[:16] != VSS_IDENTIFIER:
        return
    if len(header) != 512 or struct.unpack_from("<I", header, 20)[0] != 1:
        raise ValueError("Invalid shadow volume header")
    offset, = struct.unpack_from("<Q", header, 48)
    if not offset:
        return
    pages = {}
    while offset:
        check()
        if offset in pages or len(pages) >= 256 or offset > size-CATALOG_BLOCK_SIZE or offset % 512:
            raise ValueError("Invalid or excessive shadow catalog chain")
        volume.seek(offset)
        page = volume.read(CATALOG_BLOCK_SIZE)
        if (len(page) != CATALOG_BLOCK_SIZE or page[:16] != VSS_IDENTIFIER or
                struct.unpack_from("<I", page, 20)[0] != 2 or struct.unpack_from("<Q", page, 32)[0] != offset):
            raise ValueError("Invalid shadow catalog page")
        pages[offset] = page
        offset, = struct.unpack_from("<Q", page, 40)
    return io.BytesIO(header + b"".join(pages.values()))


def shadows(stream, emit, warn, *, check=lambda: None):
    header = stream.read(512)
    seen = set()
    while page := stream.read(CATALOG_BLOCK_SIZE):
        check()
        offset, = struct.unpack_from("<Q", page, 32)
        for pos in range(128, CATALOG_BLOCK_SIZE, 128):
            kind, size, raw = struct.unpack_from("<QQ16s", page, pos)
            if kind == 0:
                break
            if kind != 2:
                continue
            locator = f"Volume offset {offset+pos} · catalog entry type 2"
            if not size or not any(raw) or raw in seen:
                warn(locator + " · invalid or duplicate store descriptor")
                continue
            seen.add(raw)
            ticks, = struct.unpack_from("<Q", page, pos+48)
            meta = {"Store ID": str(UUID(bytes_le=raw)), "Volume ID": str(UUID(bytes_le=header[64:80])),
                    "Volume bytes": str(size), "Time basis": "Shadow creation FILETIME",
                    "Hash scope": "512-byte VSS header and catalog pages in chain order",
                    "Context": "Catalog descriptor. Snapshot availability and contents require separate verification."}
            when = readers._filetime(ticks, meta, warn, locator)
            emit(meta["Store ID"], "Shadow copy catalog entry", locator, meta, time=when)


def store_id(value):
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError("Use the complete shadow store ID.")
    try:
        identifier = UUID(value)
    except ValueError:
        raise ValueError("Invalid shadow store ID.") from None
    if not identifier.int or str(identifier) != value.lower():
        raise ValueError("Invalid shadow store ID.")
    return str(identifier)


def snapshot(image, volume, identifier, stack, metadata):
    """Expose exactly one in-volume store to the existing read-only NTFS readers."""
    from .images import NTFS, RangeStream, _volume_at

    identifier = store_id(identifier)
    try:
        import pyvshadow
    except ImportError:
        raise ValueError("Snapshot import requires optional libvshadow-python in the STRATA Python runtime.") from None
    backing = RangeStream(image.stream, volume.offset, volume.size)
    shadow = pyvshadow.volume()
    try:
        shadow.open_file_object(backing, mode="r")
        stack.callback(shadow.close)
        if not 0 < shadow.number_of_stores <= 512:
            raise ValueError("Unsupported number of shadow stores.")
        matches = []
        for i in range(shadow.number_of_stores):
            store = shadow.get_store(i)
            if store.identifier.lower() == identifier:
                matches.append(store)
        if len(matches) != 1 or not matches[0].has_in_volume_data():
            raise ValueError("The selected store is unavailable, external or ambiguous.")
        store = matches[0]
        size = store.get_size()
        if not 512 <= size <= volume.size:
            raise ValueError("Invalid historical volume size.")
        previous = _volume_at(store, size, volume.number, 0, size, "VSS")
        if previous is None or previous.serial != volume.serial:
            raise ValueError("The shadow boot record lacks the selected NTFS volume identity.")
        ticks = store.get_creation_time_as_integer()
        metadata["shadow"] = {"id": identifier, "created": readers.utc(ticks), "filetime": str(ticks),
                              "size": size, "reader": "libvshadow " + pyvshadow.get_version()}
        store.seek(0)
        return NTFS(RangeStream(store, 0, size))
    except (OSError, RuntimeError, OverflowError) as error:
        raise ValueError("Could not read the selected shadow copy. Check its catalog and backing data.") from error
