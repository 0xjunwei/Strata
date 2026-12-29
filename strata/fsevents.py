"""Read volume-local macOS FSEvents pages from a verified gzip expansion."""
import struct

KIND = "macOS FSEvents"
FIELDS = ("FSEvent ID", "Node ID", "3SLD extra word", "Flags", "Uninterpreted flags", "Recorded flags",
          "Page offset", "Page bytes", "Page header word", "Gzip members", "Decoded SHA-256", "Decoded bytes",
          "Compression", "Hash scope", "Path status")
MAX_PAGE = 8 << 20
MAX_PATH = 4096
MAX_PAGES = 65536
MAX_RECORDS = 250000

# On-disk little-endian flags, distinct from the public FSEventStream API.
_FLAGS = {
    0x00000001: "Created", 0x00000002: "Removed", 0x00000004: "Inode metadata",
    0x00000008: "Renamed or moved", 0x00000010: "Modified", 0x00000020: "Exchanged",
    0x00000040: "Finder info", 0x00000080: "Folder created", 0x00000100: "Permissions",
    0x00000200: "Extended attribute modified", 0x00000400: "Extended attribute removed",
    0x00001000: "Document revision", 0x00004000: "Cloned", 0x00080000: "Last hard link removed",
    0x00100000: "Hard link", 0x00400000: "Symbolic link", 0x00800000: "File", 0x01000000: "Folder",
}
_KNOWN = sum(_FLAGS)
_HEADER = struct.Struct("<4sII")
_LAYOUTS = {b"1SLD": struct.Struct("<QI"), b"2SLD": struct.Struct("<QIQ"), b"3SLD": struct.Struct("<QIQI")}


def read(stream, emit, warn, *, check):
    """Respect page boundaries. No carving, inferred clocks, reconstructed moves or node joins."""
    pages = records = 0
    while True:
        check()
        start = stream.tell()
        header = stream.read(_HEADER.size)
        if not header:
            if not records:
                warn("No FSEvents records in the decoded stream.")
            return
        pages += 1
        if pages > MAX_PAGES:
            warn("FSEvents page limit reached. Remaining pages omitted.")
            return
        if len(header) != _HEADER.size:
            warn(f"Byte {start} · truncated FSEvents page header. Scan stopped.")
            return
        magic, reserved, size = _HEADER.unpack(header)
        layout = _LAYOUTS.get(magic)
        if layout is None or not _HEADER.size <= size <= MAX_PAGE:
            warn(f"Byte {start} · unsupported format or invalid FSEvents page size. Scan stopped.")
            return
        payload = size - _HEADER.size
        data = stream.read(payload)
        if len(data) != payload:
            warn(f"Byte {start} · incomplete FSEvents page omitted. Scan stopped.")
            return
        pos = 0
        # Skip zero padding only when the entire suffix is zero. An empty
        # path followed by nonzero event data still represents a record.
        limit = len(data.rstrip(b"\0"))
        while pos < limit:
            check()
            offset = start + _HEADER.size + pos
            loc = f"Page {pages} · byte offset {offset}"
            if records >= MAX_RECORDS:
                warn(f"{loc} · FSEvents record limit reached. Remaining records omitted.")
                return
            stop = data.find(b"\0", pos, pos + MAX_PATH + 1)
            if stop < 0 or stop + 1 + layout.size > payload:
                warn(f"{loc} · oversized path or truncated entry. Remaining page omitted.")
                break
            raw = data[pos:stop]
            event, flags, *values = layout.unpack_from(data, stop + 1)
            end = stop + 1 + layout.size
            labels = [name for mask, name in _FLAGS.items() if flags & mask]
            meta = {"Layout": magic.decode("ascii"), "Page offset": start, "Page bytes": size,
                    "Page header word": f"0x{reserved:08x}", "Entry bytes": end - pos,
                    "FSEvent ID": str(event), "Flags": f"0x{flags:08x}",
                    "Time status": "No per-event timestamp",
                    "Context": "Flags may combine changes. IDs are volume-local leads. No actor or move pairing inferred."}
            if flags & ~_KNOWN:
                meta["Uninterpreted flags"] = f"0x{flags & ~_KNOWN:08x}"
                labels.append("Other bits")
            if values:
                meta["Node ID"] = str(values[0])
            if len(values) == 2:
                meta["3SLD extra word"] = f"0x{values[1]:08x}"
            try:
                path = raw.decode("utf-8")
            except UnicodeDecodeError:
                path = ""
                meta["Path bytes (hex)"] = raw.hex()
                warn(f"{loc} · invalid UTF-8 path retained as hex.")
            if not path:
                meta["Path status"] = "Invalid UTF-8" if raw else "Empty"
                path = "[Invalid path encoding]" if raw else "[Empty path]"
            meta["Recorded flags"] = " · ".join(labels) or "None set"
            emit(path, "FSEvents flags · " + meta["Recorded flags"], loc, meta)
            records += 1
            pos = end
