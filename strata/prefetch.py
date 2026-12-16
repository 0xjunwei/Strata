"""Windows Prefetch (SCCA and XPRESS Huffman MAM) from an acquired stream."""
import io
import ntpath
import re
import struct

from dissect.util.compression import lzxpress_huffman as xpress

from .readers import utc


LIMIT = 16 * 1024 * 1024
# File information starts at byte 84. Windows 10 uses two v30 layouts.
# https://github.com/libyal/libscca/tree/main/documentation
LAYOUTS = {17: (120, 1, 144), 23: (128, 1, 152), 26: (128, 8, 208),
           30: (128, 8, 208), 31: (128, 8, 200)}


def supported(name):
    return ntpath.basename(str(name)).casefold().endswith(".pf")


class _Bits(xpress.BitString):
    """Consume buffered final symbols without synthesizing bits after EOF."""

    def skip(self, n):
        if self.source.tell() == self.end:
            if n > self.bits:
                raise ValueError("Truncated XPRESS code")
            self.mask = (self.mask << n) & 0xffffffff
            self.bits -= n
        else:
            super().skip(n)


def _inflate(payload, size, check):
    # Dissect's public decompress() has no output limit and stops on input EOF.
    # Use its code-tree and bit reader with the MAM length as a hard boundary.
    if size < 84 or size > LIMIT:
        raise ValueError("Prefetch MAM size outside supported range")
    src = io.BytesIO(payload)
    output = bytearray()
    bits = _Bits()
    bits.end = len(payload)
    while len(output) < size:
        check()
        tree = xpress._build_tree(src.read(256))
        if bits.end - src.tell() < 4:
            raise ValueError("Truncated Prefetch compression block")
        bits.init(src)
        boundary = min(size, len(output) + 65536)
        while len(output) < boundary:
            symbol = bits.decode(tree)
            if symbol < 256:
                output.append(symbol)
                continue
            width, length = divmod(symbol - 256, 16)
            distance = (1 << width) + bits.lookup(width)
            if distance > len(output):
                raise ValueError("Invalid XPRESS back-reference")
            if length == 15:
                length += struct.unpack("<B", src.read(1))[0]
                if length == 270:
                    length = struct.unpack("<H", src.read(2))[0]
            bits.skip(width)
            length += 3
            if length > size - len(output):
                raise ValueError("XPRESS match exceeds declared Prefetch size")
            # Repeat the preceding sequence for overlapping matches.
            start = len(output) - distance
            piece = output[start:start + length]
            if length > distance:
                piece = (piece * ((length + distance - 1) // distance))[:length]
            output.extend(piece)
    return output


def _candidate(raw, executable, warn, check):
    offset, size = struct.unpack_from("<II", raw, 100)
    if not size:
        return
    if offset < 84 or offset + size > len(raw) or size % 2:
        warn("Invalid Prefetch filename section")
        return
    try:
        names = raw[offset:offset + size].decode("utf-16-le")
    except UnicodeDecodeError:
        warn("Invalid UTF-16 in Prefetch filename section")
        return
    candidate = None
    # Avoid constructing a list of all paths from an untrusted file.
    for match in re.finditer(r"[^\0]+", names):
        check()
        path = match.group()
        if len(path) > 32767 or "\\" not in path:
            continue
        if ntpath.basename(path).casefold() == executable.casefold():
            if candidate and candidate.casefold() != path.casefold():
                warn("Multiple accessed paths match the Prefetch executable")
                return
            candidate = path
    return candidate


def read(stream, emit, warn, *, check=lambda: None, filename=None):
    """Each slot records an observation. A referenced path alone cannot identify a run."""
    check()
    stream.seek(0)
    raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT or len(raw) < 8:
        raise ValueError("Invalid Prefetch length or input exceeds 16 MiB")
    encoding = "SCCA"
    if raw[:3] == b"MAM":
        if raw[3] not in (4, 0x84):
            raise ValueError("Unsupported MAM compression")
        encoding = "MAM XPRESS Huffman"
        skip = 12 if raw[3] & 0x80 else 8
        if skip == 12:
            warn("MAM checksum present. Checksum verification unavailable")
        try:
            raw = _inflate(raw[skip:], struct.unpack_from("<I", raw, 4)[0], check)
        except (IndexError, AttributeError, struct.error) as exc:
            raise ValueError("Invalid Prefetch compressed data") from exc
    if raw[4:8] != b"SCCA" or len(raw) < 120:
        raise ValueError("Missing or truncated SCCA Prefetch header")
    version, = struct.unpack_from("<I", raw)
    if version not in LAYOUTS:
        raise ValueError(f"Unsupported Prefetch version {version}")
    start, slots, count_offset = LAYOUTS[version]
    metrics, = struct.unpack_from("<I", raw, 84)
    if version == 30 and metrics == 296:
        count_offset = 200
    elif version == 30 and metrics != 304:
        raise ValueError("Unknown Windows 10 Prefetch layout")
    if len(raw) < count_offset + 4:
        raise ValueError("Truncated Prefetch file information")
    declared, = struct.unpack_from("<I", raw, 12)
    if declared != len(raw):
        warn("Prefetch header size differs from decoded length")
    executable = raw[16:76].decode("utf-16-le").split("\0", 1)[0]
    if not executable.strip() or ntpath.basename(executable) != executable:
        raise ValueError("Invalid Prefetch executable name")
    count, = struct.unpack_from("<I", raw, count_offset)
    identifier = f"{struct.unpack_from('<I', raw, 76)[0]:08X}"
    meta = {"Executable": executable, "Version": version, "Format": encoding,
            "Run count": count, "Prefetch hash": identifier}
    if filename:
        suffix = re.search(r"-([0-9a-f]{8})\.pf$", str(filename), re.I)
        if suffix:
            meta["Filename hash suffix"] = suffix[1].upper()
            if suffix[1].upper() != identifier:
                warn("Prefetch filename suffix differs from its header hash")
    candidate = _candidate(raw, executable, warn, check)
    if candidate:
        meta["Candidate executable path"] = candidate
    dated = 0
    for slot in range(slots):
        check()
        offset = start + slot * 8
        ticks, = struct.unpack_from("<Q", raw, offset)
        if not ticks:
            continue
        try:
            when = utc(ticks)
        except OverflowError:
            warn(f"Invalid Prefetch FILETIME in slot {slot + 1}")
            continue
        dated += 1
        emit(executable, "Prefetch run", f"SCCA run {slot + 1} · decoded offset {offset}",
             {**meta, "Run slot": slot + 1, "FILETIME": str(ticks)}, time=when)
    if not dated:
        emit(executable, "Prefetch record", f"SCCA run count · decoded offset {count_offset}", meta)
