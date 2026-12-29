"""Opt-in Linux CORE/NT_PRSTATUS fields on an already verified process core."""
from collections import Counter

from . import elf_signal
from .memory_layout import _read

NT_PRSTATUS = 1
# Linux include/linux/elfcore.h: common prefix, arch-specific gregset, fpvalid and tail padding.
# Exact descriptor size and byte offset of pr_pid. Never use the examiner's native ABI.
LAYOUTS = {"ELF32 core · i386": (144, 24), "ELF32 core · ARM": (148, 24),
           "ELF64 core · x86_64": (336, 32), "ELF64 core · AArch64": (392, 32)}


def review(stream, layout, check, signal=None):
    """Keep one citation per matching note, including duplicates and unsupported sizes."""
    result, matches = elf_signal.scan(stream, layout, check, NT_PRSTATUS)
    if "status" in result:
        return result
    if not matches:
        return dict(result, status="No matching note")
    expected, pid = LAYOUTS[layout.name]
    counts = Counter()
    reference = (signal or {}).get("si_signo")
    for row in matches:
        check()
        flags = []
        row.update(tid=None, tid_offset=None, pr_cursig=None, cursig_offset=None,
                   pr_info_signo=None, signo_offset=None, review=flags)
        if row["descriptor_bytes"] != expected:
            flags.append("Unsupported descriptor size")
            continue
        pos = int(row["descriptor_offset"])
        row.update(tid_offset=str(pos + pid), cursig_offset=str(pos + 12), signo_offset=str(pos))
        tid = int.from_bytes(_read(stream, pos + pid, 4), "little", signed=True)
        if tid > 0:
            row["tid"] = tid
            counts[tid] += 1
        else:
            flags.append("Invalid TID")
        current = int.from_bytes(_read(stream, pos + 12, 2), "little", signed=True)
        info = int.from_bytes(_read(stream, pos, 4), "little", signed=True)
        if 0 <= current <= 64:
            row["pr_cursig"] = current
        else:
            flags.append("Invalid pr_cursig")
        if 0 <= info <= 64:
            row["pr_info_signo"] = info
        else:
            flags.append("Invalid pr_info.si_signo")
        if row["pr_cursig"] is not None and row["pr_info_signo"] is not None:
            if current != info:
                flags.append("Signal fields disagree")
            elif reference is not None and current != reference:
                flags.append("Differs from NT_SIGINFO")
    for row in matches:
        if counts[row["tid"]] > 1:
            row["review"].append("Repeated TID")
        row["review"] = " · ".join(row["review"]) or None
    flagged = sum(bool(row["review"]) for row in matches)
    return dict(result, status="Review required" if flagged else "Recorded",
                expected_descriptor_bytes=expected, distinct_tids=len(counts),
                duplicate_tids=sum(n > 1 for n in counts.values()), flagged_notes=flagged, records=matches)
