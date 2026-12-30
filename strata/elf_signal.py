"""Bounded CORE note framing and opt-in NT_SIGINFO review on a verified capture handle."""
import struct

MAX_NOTES = 4096
NT_SIGINFO = 0x53494749
HEADER = struct.Struct("<III")
# Linux UAPI signal numbers for the supported x86 and ARM process core layouts.
# Do not use the examiner's native signal module or siginfo_t layout.
SIGNALS = {1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT",
           7: "SIGBUS", 8: "SIGFPE", 9: "SIGKILL", 10: "SIGUSR1", 11: "SIGSEGV", 12: "SIGUSR2",
           13: "SIGPIPE", 14: "SIGALRM", 15: "SIGTERM", 24: "SIGXCPU", 25: "SIGXFSZ", 31: "SIGSYS"}
CODES = {0: "SI_USER", 128: "SI_KERNEL", -1: "SI_QUEUE", -2: "SI_TIMER", -3: "SI_MESGQ",
         -4: "SI_ASYNCIO", -5: "SI_SIGIO", -6: "SI_TKILL"}
# Only these pairs authorize interpreting the first union field as a fault address.
FAULTS = {(11, 1): "SEGV_MAPERR", (11, 2): "SEGV_ACCERR",
          (7, 1): "BUS_ADRALN", (7, 2): "BUS_ADRERR", (7, 3): "BUS_OBJERR"}


def describe_address(layout, address):
    for region in layout.ranges:
        delta = address - region.base
        if 0 <= delta < region.size:
            source = dict(segment=region.index, load_index=region.slot, load_header_offset=str(region.header),
                          load_start=hex(region.base), load_end=hex(region.base + region.size - 1),
                          permissions=region.permissions)
            if delta >= region.length:
                return dict(source, mapping="Unbacked")
            return dict(source, mapping="File-backed", file_offset=str(region.file + delta))
    return {"mapping": "Outside declared ranges"}


def scan(stream, layout, check, note_type):
    """Return matching CORE locations only after checking every note boundary."""
    from .memory_layout import ELF_LAYOUTS, PROGRAM32, PROGRAM64, _read

    bits = ELF_LAYOUTS[layout.name]
    program = PROGRAM32 if bits == 32 else PROGRAM64
    result = dict(note_index_sha256=layout.summary()["PT_NOTE index SHA-256"], notes_checked=0,
                  matches_seen=0, address_bits=bits)
    matches = []
    for slot, start, length in layout.notes:
        check()
        if not length:
            continue
        header = layout.table + slot * layout.width
        source = dict(program_header_index=slot, header_offset=str(header), note_segment_offset=str(start),
                      note_segment_bytes=str(length))
        alignment = program.unpack(_read(stream, header, program.size))[-1]
        if alignment not in (0, 1, 4) or start % 4:
            return dict(result, **source, status="Unsupported note alignment"), []
        pos, end = start, start + length
        while pos < end:
            check()
            if result["notes_checked"] == MAX_NOTES:
                return dict(result, **source, status="Note limit reached", stopped_offset=str(pos)), []
            if end - pos < HEADER.size:
                return dict(result, **source, status="Incomplete note header", stopped_offset=str(pos)), []
            namesz, descsz, kind = HEADER.unpack(_read(stream, pos, HEADER.size))
            owner = pos + HEADER.size
            desc = owner + ((namesz + 3) & ~3)
            stop = desc + ((descsz + 3) & ~3)
            if stop > end:
                return dict(result, **source, status="Invalid note extent", stopped_offset=str(pos)), []
            result["notes_checked"] += 1
            if kind == note_type and namesz == 5 and _read(stream, owner, 5) == b"CORE\0":
                result["matches_seen"] += 1
                matches.append(dict(source, note_offset=str(pos), descriptor_offset=str(desc), descriptor_bytes=descsz))
            pos = stop
    return result, matches


def review(stream, layout, check):
    """Read a fixed subset only after checking uniqueness across all PT_NOTE headers."""
    from .memory_layout import _read

    result, matches = scan(stream, layout, check, NT_SIGINFO)
    if "status" in result:
        return result
    if len(matches) != 1:
        return dict(result, status="Multiple matching notes" if matches else "No matching note")
    match, = matches
    bits = result["address_bits"]
    result.update(match)
    if match["descriptor_bytes"] != 128:
        return dict(result, status="Unsupported descriptor size")
    check()
    pos = int(match["descriptor_offset"])
    signo, errno, code = struct.unpack("<iii", _read(stream, pos, 12))
    if not 1 <= signo <= 64:
        return dict(result, status="Invalid signal number")
    result.update(status="Recorded", si_signo=signo, si_errno=errno, si_code=code)
    if signo in SIGNALS:
        result["signal_name"] = SIGNALS[signo]
    if code in CODES:
        result["code_name"] = CODES[code]
    if (signo, code) in FAULTS:
        # Supported Linux siginfo_t ABIs align the fault pointer to its native width.
        offset = pos + (12 if bits == 32 else 16)
        address = int.from_bytes(_read(stream, offset, bits // 8), "little")
        result.update(code_name=FAULTS[signo, code], si_addr=hex(address), address_offset=str(offset),
                      **describe_address(layout, address))
    return result
