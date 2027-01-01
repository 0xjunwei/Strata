"""Two numeric fields common to supported x64 Windows physical dump headers.

Offsets follow Volatility 3's windows/crash64.json. A writer can synthesize
these values. They never create a timeline event or a host association.
"""
import re
import struct

from .readers import utc

MARKER = "Windows dump header"
CODE = 56
CLOCK = 4008
SCOPE = ("SystemTime is interpreted as Windows FILETIME. The writer may supply or omit it. "
         "Neither the clock nor the stop code establishes a crash, its time or its cause.")


def read(stream, read_at):
    code, = struct.unpack("<I", read_at(stream, CODE, 4))
    ticks, = struct.unpack("<Q", read_at(stream, CLOCK, 8))
    return code, ticks


def code_status(value):
    if value is None:
        return "Unavailable"
    if not value:
        return "Zero"
    if value in (0xffffffff, 0x45474150):  # All ones or literal PAGE padding.
        return "Possible fill"
    return "Recorded"


def summary(values):
    if values is None:
        return {}  # A pre-existing map has no header citation.
    code, ticks = values
    try:
        stamp = utc(ticks)
        status = "Interpreted" if stamp else "Zero"
    except OverflowError:
        stamp, status = None, "Outside UTC range"
    return {MARKER: {"BugCheckCode": str(code), "Stop code": f"0x{code:08X}",
                     "Code status": code_status(code), "Code offset": str(CODE),
                     "SystemTime": str(ticks), "Clock offset": str(CLOCK),
                     "Clock status": status, "Header UTC": stamp, "Scope": SCOPE}}


def validate(coverage, physical):
    if MARKER not in coverage:
        return
    raw = coverage[MARKER]
    if not physical or not isinstance(raw, dict):
        raise ValueError("Unexpected Windows dump header.")
    values = []
    for field, bits in (("BugCheckCode", 32), ("SystemTime", 64)):
        text = raw.get(field)
        if not isinstance(text, str) or not re.fullmatch("[0-9]{1,20}", text) or int(text) >= 1 << bits:
            raise ValueError("Invalid Windows dump header field.")
        values.append(int(text))
    if raw != summary(values)[MARKER]:
        raise ValueError("Inconsistent Windows dump header citation.")
