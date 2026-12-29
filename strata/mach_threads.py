"""Opt-in Mach-O core thread command framing. Never decode the state payload."""
import struct

from . import mach_file
from .memory_layout import MACH, _read

MAX_HEADERS = 4096
# XNU osfmk/mach/{arm,i386}/thread_status.h and _structs.h.
# Flavor numbers are CPU-specific. The x86 wrappers include a two-word state header.
FLAVORS = {
    "arm64": {6: ("ARM_THREAD_STATE64", 68), 7: ("ARM_EXCEPTION_STATE64", 4)},
    "x86_64": {
        4: ("x86_THREAD_STATE64", 42), 5: ("x86_FLOAT_STATE64", 131),
        6: ("x86_EXCEPTION_STATE64", 4),
        **mach_file.X86_WRAPPERS,
    },
}


def review(stream, layout, check):
    arch = layout.name.split(" · ")[-1]
    summary = mach_file.summary(layout.commands)
    result = dict(architecture=arch, command_index_sha256=summary[mach_file.MARKER],
                  thread_commands=summary["Thread commands"])
    if not result["thread_commands"]:
        return dict(result, status="No thread commands")
    pos = MACH.size
    rows = []
    complete = 0
    for index, command in enumerate(layout.commands):
        check()
        start, pos = pos, pos + command.width
        if command.code not in (4, 5):
            continue
        cursor = start + 8
        while cursor < pos:
            check()
            if len(rows) == MAX_HEADERS:
                return dict(result, status="Block limit reached", stopped_command=index,
                            stopped_offset=str(cursor), limit=MAX_HEADERS)
            row = dict(command_index=index, command_name=mach_file.COMMANDS[command.code],
                       command_offset=str(start), command_bytes=command.width, header_offset=str(cursor),
                       remaining_bytes=pos-cursor, flavor=None, flavor_name=None, words=None,
                       expected_words=None, state_offset=None, state_bytes=None, review=None)
            rows.append(row)
            if pos - cursor < 8:
                row["review"] = "Trailing bytes"
                break
            flavor, words = struct.unpack("<II", _read(stream, cursor, 8))
            name, expected = FLAVORS[arch].get(flavor, (None, None))
            row.update(flavor=flavor, flavor_name=name, words=words, expected_words=expected)
            cursor += 8
            if not words:
                row["review"] = "Zero words"
            elif words * 4 > pos - cursor:
                row["review"] = "Exceeds command"
            elif not name:
                row["review"] = "Unknown flavor"
            elif words != expected:
                row["review"] = "Count differs"
            if row["review"]:
                # An untrusted count could put the next header inside a register.
                # Resume only at the next independently bounded load command.
                break
            row.update(state_offset=str(cursor), state_bytes=words * 4)
            cursor += words * 4
        else:
            complete += 1
    flagged = result["thread_commands"] - complete
    return dict(result, status="Review required" if flagged else "Recorded",
                complete_commands=complete, flagged_commands=flagged, records=rows)
