"""Bounded kernel banner observations in flat RAM and validated file-backed ranges."""
import hashlib
import re

ACTION = "Kernel banner observed"
PLATFORMS = {"linux": "Linux", "macos": "macOS"}
FIELDS = ("Platform", "Kernel release", "XNU build", "Build target", "File offset",
          "Banner bytes", "Banner SHA-256", "Capture SHA-256", "Context", "Layout",
          "Segment", "Header offset", "Segment file offset", "Segment file bytes",
          "Address role", "Recorded address", "ELF p_paddr", "ELF flags",
          "Mach-O initprot", "Mach-O maxprot", "Initial permissions", "Maximum permissions", "Protection warning")
LIMIT = 4096
CHUNK = 1024 * 1024
WIDTH = 512
_PREFIX = {"linux": b"Linux version ", "macos": b"Darwin Kernel Version "}
_RELEASE = r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}"
_PATTERNS = {
    "linux": re.compile(r"Linux version (" + _RELEASE + r"[A-Za-z0-9._+~-]{0,96}) "
                        r"\([^()\r\n]{1,128}\) [ -~]{1,320}#[0-9]{1,10}[ -~]*"),
    "macos": re.compile(r"Darwin Kernel Version (" + _RELEASE + r"): [ -~]{1,128}; "
                        r"root:(xnu-[A-Za-z0-9._~-]{1,80})/((?:RELEASE|DEVELOPMENT|DEBUG)_[A-Z0-9_]{1,48})"),
}


def validate(system, capture, offset):
    if system is None:
        return
    if not capture or not isinstance(system, str) or system not in ("windows", *PLATFORMS):
        raise ValueError("Choose windows, linux or macos only for a memory capture.")
    if system != "windows" and offset is not None:
        raise ValueError("A firewall offset applies only to Windows memory or firewall logs.")


def _blocks(stream, check, region):
    """Keep enough lookahead to decide termination even across a read boundary."""
    data = b""
    offset = region.file if region else 0
    remaining = region.length if region else None
    stream.seek(offset)
    while True:
        check()
        block = stream.read(CHUNK if remaining is None else min(CHUNK, remaining))
        if remaining is not None:
            if remaining and not block:
                raise ValueError("Short read in memory segment. Check the original file.")
            remaining -= len(block)
        data += block
        stop = max(0, len(data) - WIDTH) if block else len(data)
        yield offset, data, stop
        if not block:
            break
        offset += stop
        data = data[stop:]


def read(stream, emit, warn, *, system, digest, check, layout=None):
    """Only retain validated version fields, never compiler, user or host text."""
    prefix = _PREFIX[system]
    count = rejected = 0
    releases = set()
    # Restart lookahead at each boundary, even for adjacent addresses.
    blocks = ((region, *block) for region in (layout.ranges if layout else (None,))
              if not region or region.length for block in _blocks(stream, check, region))
    for region, offset, data, stop in blocks:
        start = 0
        while 0 <= (index := data.find(prefix, start)) < stop:
            start = index + len(prefix)
            if (count + rejected) % 128 == 0:
                check()
            if count >= LIMIT or rejected >= LIMIT:
                warn("Kernel banner scan stopped at the match or rejection limit. Coverage is partial.")
                return
            end = data.find(b"\0", start, index + WIDTH + 1)
            raw = data[index:end] if end != -1 else b""
            line = raw.removesuffix(b"\n")
            match = _PATTERNS[system].fullmatch(line.decode("ascii")) if line.isascii() else None
            if not match:
                rejected += 1
                continue
            platform = PLATFORMS[system]
            pos = offset + index
            meta = {"Platform": platform, "Kernel release": match[1], "File offset": str(pos),
                    "Banner bytes": len(raw), "Banner SHA-256": hashlib.sha256(raw).hexdigest(),
                    "Capture SHA-256": digest,
                    "Context": "String in memory. Copies, cached files and stale data can match. "
                               "Verify the active kernel and symbols independently."}
            if region:
                meta.update(layout.locate(region, pos))
            if system == "macos":
                meta.update({"XNU build": match[2], "Build target": match[3]})
            releases.add(match.groups())
            count += 1
            emit(f"{platform} {match[1]}", ACTION, f"File offset {pos} · {len(raw)} bytes", meta)
    if rejected:
        warn(f"Skipped {rejected} incomplete or unsupported kernel banner candidates.")
    if not count:
        warn("No supported kernel banner found. Verify platform, capture layout and completeness.")
    if len(releases) > 1:
        warn("Different kernel versions found. Verify the running kernel independently.")


def citation(details):
    fields = {k: v for k in FIELDS if (
        isinstance(v := details.get(k), str) and 0 < len(v) <= 256 and v.isprintable()
        or k == "Banner bytes" and type(v) is int and 0 < v <= WIDTH)}
    if fields.get("Layout", "").startswith(("ELF32 core", "ELF64 core")):
        fields.update(_elf_citation(details))
    if fields.get("Layout") in ("Mach-O core · arm64", "Mach-O core · x86_64"):
        fields.update(_mach_citation(details))
    return fields


def _mach_citation(details):
    from .memory_layout import LIMIT as COMMAND_LIMIT, MACH, MAX_COMMAND_BYTES, SEGMENT

    flags = details.get("Mach-O segment flags")
    values = [details.get(k) for k in ("Mach-O command index", "Segment", "Header offset")]
    if (not isinstance(flags, str) or not re.fullmatch(r"0x0000000[0145]", flags)
            or any(not isinstance(v, str) or not re.fullmatch(r"0|[1-9][0-9]{0,7}", v) for v in values)):
        return {}
    slot, segment, header = map(int, values)
    # Earlier segment commands have fixed size. Other commands are at least 16 bytes.
    prior = slot - segment + 1
    extra = header - MACH.size - (segment - 1) * SEGMENT.size
    if (not 1 <= segment <= slot + 1 <= COMMAND_LIMIT or header % 8 or extra < prior * 16
            or not prior and extra or header + SEGMENT.size > MACH.size + MAX_COMMAND_BYTES):
        return {}
    return {"Mach-O command index": str(slot), "Mach-O segment flags": flags}


def _elf_citation(details):
    """Cite new load fields together only when they agree with the original locator."""
    from .memory_layout import ELF_LAYOUTS, LIMIT as HEADER_LIMIT, PROGRAM32, PROGRAM64

    bits = ELF_LAYOUTS.get(details["Layout"])
    if not bits:
        return {}
    keys = ("ELF program header index", "ELF table offset", "ELF entry bytes", "ELF p_offset", "ELF p_align")
    values = [details.get(k) for k in keys]
    if any(not isinstance(v, str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", v) for v in values):
        return {}
    slot, table, width, file, align = map(int, values)
    header = table + slot * width
    if (slot >= HEADER_LIMIT or width != (PROGRAM32 if bits == 32 else PROGRAM64).size
            or header + width > 1 << bits or max(file, align) >= 1 << bits or align & (align-1)
            or details.get("Header offset") != str(header) or details.get("Segment file offset") != str(file)):
        return {}
    return dict(zip(keys, values, strict=True))
