"""Selected Linux CORE/NT_PRPSINFO fields on a verified process core.

See Linux include/linux/elfcore.h, the x86 and ARM UAPI posix_types
headers and fs/binfmt_elf.c (fill_psinfo). Use the file's little-endian
ABI. The 16-byte pr_fname and 80-byte pr_psargs are outside the read.
"""
import struct

from . import elf_signal
from .memory_layout import _read


NT_PRPSINFO = 3
# Descriptor size, start of pr_uid, width of each account ID.
LAYOUTS = {"ELF32 core · i386": (124, 8, 2), "ELF32 core · ARM": (124, 8, 2),
           "ELF64 core · x86_64": (136, 16, 4), "ELF64 core · AArch64": (136, 16, 4)}
FIELDS = ("pr_uid", "pr_gid", "pr_pid", "pr_ppid", "pr_pgrp", "pr_sid")
LIMITS = ("Namespace-relative identifiers can be reused or remapped. Account IDs can be overflow values. "
          "Compare journal reports independently. Matching numbers cannot identify a host or a crashing thread.")


def review(stream, layout, check, threads=None):
    """Require one fully framed, supported process note before decoding IDs."""
    result, matches = elf_signal.scan(stream, layout, check, NT_PRPSINFO)
    if "status" in result:
        return result
    if len(matches) != 1:
        return dict(result, status="Multiple matching notes" if matches else "No matching note")
    result.update(matches[0])
    size, start, width = LAYOUTS[layout.name]
    result["expected_descriptor_bytes"] = size
    if result["descriptor_bytes"] != size:
        return dict(result, status="Unsupported descriptor size")
    check()
    pos = int(result["descriptor_offset"]) + start
    ids = struct.Struct("<HHiiii" if width == 2 else "<IIiiii")
    values = ids.unpack(_read(stream, pos, ids.size))
    # Linux clears the descriptor before copying arguments. A failed copy
    # can leave zeros. Do not report account IDs from an invalid tuple.
    if values[2] <= 0 or any(value < 0 for value in values[3:]):
        return dict(result, status="Invalid process identifiers")
    result.update(status="Recorded", account_id_bits=8*width, limits=LIMITS)
    for name, value in zip(FIELDS, values, strict=True):
        result[name] = value
        result[name + "_offset"] = str(pos)
        pos += width if name in ("pr_uid", "pr_gid") else 4
    if threads and "records" in threads:
        tids = [row["tid"] for row in threads["records"] if row["tid"] is not None]
        result.update(tids_checked=len(tids), equal_tid_notes=tids.count(result["pr_pid"]))
    return result
