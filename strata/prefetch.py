"""Windows Prefetch (SCCA and XPRESS Huffman MAM) from an acquired stream."""
import io
import ntpath
import re
import struct

from dissect.util.compression import lzxpress_huffman as xpress

from .observables import windows_key
from .readers import _filetime, utc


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


_SINGLE = "One candidate"
_MULTIPLE = "Multiple paths"
_INVALID = "Invalid filename section"
_UNICODE = "Unicode mismatch"
_ABSENT = "No matching path"


def _candidate(raw, executable, minimum, warn, check):
    """Cite the first spelling in the decoded filename section, never a run path."""
    def reject(message, status=_INVALID):
        warn(message)
        return {"Path review": status}

    offset, size = struct.unpack_from("<II", raw, 100)
    if not size:
        return {}
    if offset < minimum or offset % 2 or offset + size > len(raw) or size % 2:
        return reject("Invalid Prefetch filename section")
    try:
        names = raw[offset:offset + size].decode("utf-16-le")
    except UnicodeDecodeError:
        return reject("Invalid UTF-16 in Prefetch filename section")
    if not names.endswith("\0"):
        return reject("Unterminated Prefetch filename section")

    key = windows_key(executable)
    folded = executable.casefold()
    candidate = None
    matches = 0
    mismatch = False
    for match in re.finditer(r"[^\0]+", names):
        check()
        path = match.group()
        if len(path) > 32767:
            return reject("Oversized Prefetch filename entry")
        if "\\" not in path:
            continue
        basename = ntpath.basename(path)
        if basename.casefold() != folded:
            continue
        if windows_key(basename) != key:
            mismatch = True
            continue
        if len(path.encode("utf-16-le")) > 65534:
            return reject("Oversized Prefetch candidate path")
        if candidate is None:
            candidate = path
            path_key = windows_key(path)
            # Python indexes code points. Supplementary characters take two UTF-16 units.
            start = offset + len(names[:match.start()].encode("utf-16-le"))
        elif windows_key(path) != path_key:
            return reject("Multiple accessed paths match the Prefetch executable", _MULTIPLE)
        matches += 1
    if candidate is None:
        if mismatch:
            return reject("Prefetch name differs under conservative Unicode comparison", _UNICODE)
        return {"Path review": _ABSENT}
    return {"Path review": _SINGLE, "Candidate executable path": candidate,
            "Decoded path offset": start, "Path bytes (UTF-16LE)": len(candidate.encode("utf-16-le")),
            "Matching entries": matches}


def _path_citation(details, minimum):
    """Only share bounded coordinates and known outcomes, even on re-citation."""
    status = details.get("Path review")
    if status in (_MULTIPLE, _UNICODE, _INVALID, _ABSENT):
        return {"Path review": status}
    start = details.get("Decoded path offset")
    length = details.get("Path bytes (UTF-16LE)")
    matches = details.get("Matching entries")
    if (status == _SINGLE and type(start) is int and minimum <= start < LIMIT and start % 2 == 0
            and type(length) is int and 4 <= length <= 65534 and length % 2 == 0
            and type(matches) is int and 1 <= matches <= (LIMIT - start) // (length + 2)):
        return {"Path review": status, "Decoded path offset": start,
                "Path bytes (UTF-16LE)": length, "Matching entries": matches}
    return {}


def matches_candidate(name, details):
    """Recheck legacy basenames and withhold contradictory path citations."""
    path = details.get("Candidate executable path")
    if (not isinstance(name, str) or not name or not isinstance(path, str) or len(path) > 32767
            or "\\" not in path or windows_key(ntpath.basename(path)) != windows_key(name)):
        return False
    if "Path review" not in details:
        return True
    fields = citation("Prefetch", details)
    return (fields.get("Path review") == _SINGLE
            and fields["Path bytes (UTF-16LE)"] == len(path.encode("utf-16-le", "surrogatepass")))


def citation(kind, details):
    """Select bounded SCCA coordinates for program, indicator and relationship review."""
    if kind != "Prefetch" or not isinstance(details, dict):
        return {}
    version, count = details.get("Version"), details.get("Run count")
    if type(version) is not int or version not in LAYOUTS or type(count) is not int or not 0 <= count < 1 << 32:
        return {}
    start, slots, count_offset = LAYOUTS[version]
    fields = {"Version": version, "Run count": count}
    if details.get("Format") in ("SCCA", "MAM XPRESS Huffman"):
        fields["Format"] = details["Format"]
    # v30 has two layouts. Older cases may not record which one was used.
    offset = details.get("Decoded run count offset")
    if type(offset) is int and (offset == count_offset or version == 30 and offset == 200):
        fields["Decoded run count offset"] = offset
    fields.update(_path_citation(details, fields.get("Decoded run count offset", count_offset) + 4))
    slot, ticks = details.get("Run slot"), details.get("FILETIME")
    if slot is None and ticks is None:
        if details.get("FILETIME status") == "No populated run slots":
            fields["FILETIME status"] = "No populated run slots"
        return fields
    if (type(slot) is not int or not 1 <= slot <= slots or not isinstance(ticks, str)
            or not re.fullmatch(r"[1-9][0-9]{0,19}", ticks) or int(ticks) >= 1 << 64):
        return {}
    try:
        utc(int(ticks))
        status = "Recorded UTC"
    except OverflowError:
        status = "Outside supported UTC range"
    fields.update({"Run slot": slot, "Decoded slot offset": start + (slot - 1) * 8,
                   "FILETIME": ticks, "FILETIME status": status})
    return fields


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
            "Run count": count, "Decoded run count offset": count_offset, "Prefetch hash": identifier}
    if filename:
        suffix = re.search(r"-([0-9a-f]{8})\.pf$", str(filename), re.I)
        if suffix:
            meta["Filename hash suffix"] = suffix[1].upper()
            if suffix[1].upper() != identifier:
                warn("Prefetch filename suffix differs from its header hash")
    meta.update(_candidate(raw, executable, max(metrics, count_offset + 4), warn, check))
    populated = False
    for slot in range(slots):
        check()
        offset = start + slot * 8
        ticks, = struct.unpack_from("<Q", raw, offset)
        if not ticks:
            continue
        populated = True
        locator = f"SCCA run {slot + 1} · decoded offset {offset}"
        fields = {**meta, "Run slot": slot + 1, "Decoded slot offset": offset,
                  "Time basis": "Windows FILETIME · 100 ns ticks since 1601-01-01 UTC"}
        when = _filetime(ticks, fields, warn, locator)
        if when is not None:
            fields["FILETIME status"] = "Recorded UTC"
        emit(executable, "Prefetch run" if when is not None else "Prefetch record", locator, fields, time=when)
    if not populated:
        emit(executable, "Prefetch record", f"SCCA run count · decoded offset {count_offset}",
             {**meta, "FILETIME status": "No populated run slots"})
