"""Read-only checks of an explicit input against its saved hash and any indexed segment map."""
from collections import deque
from contextlib import closing
import csv
from datetime import datetime, timezone
from hashlib import sha256
from io import StringIO
import json
import os
import sys
from pathlib import Path

from . import (__version__, case, elf_mapping, elf_process, elf_signal, elf_threads, jobs, mach_file, mach_threads,
               memory_layout, minidump_file, minidump_module, minidump_region, minidump_threads)
from .manager import readonly

CHUNK = 1 << 20
MAX_RANGE = 64 << 20
MAX_PARTS = 256


def validate_region(value):
    if value != "exception":
        memory_layout._number(value)


def validate_mapping(value, signal):
    if value == "fault":
        if not signal:
            raise ValueError("Fault lookup requires Linux signal review.")
    elif value != "entry":
        memory_layout._number(value)


def validate_selection(selection):
    if (not isinstance(selection, dict) or type(selection.get("whole_range", False)) is not bool
            or set(selection) - {"whole_range"} not in ({"address", "length"}, {"file_offset", "length"})):
        raise ValueError("Choose one address or file offset and a byte count.")
    start = memory_layout._number(selection.get("address", selection.get("file_offset")))
    count = memory_layout._number(selection["length"])
    if not 1 <= count <= MAX_RANGE or start + count > 1 << 64:
        raise ValueError("Select 1 to 67,108,864 bytes within 64 bits.")


class _RangeHashes:
    """Consume the exact bytes of the whole-file pass, even for out-of-order mappings."""

    def __init__(self, data, selection):
        validate_selection(selection)
        span = memory_layout.select(data, **{k: v for k, v in selection.items() if k != "whole_range"})
        parts = span["parts"]
        if len(parts) > MAX_PARTS:
            raise ValueError("Select a smaller range covering at most 256 parts.")
        stats = span["selection"]
        coverage = ("Complete" if stats["file_backed_bytes"] == stats["requested_bytes"] else
                    "Partial" if int(stats["file_backed_bytes"]) else "No mapped bytes")
        offset_kind = memory_layout.offset_kind(data["coverage"]).capitalize() + " offset"
        self.report = dict(**stats, address_role=data["coverage"]["Address role"], offset_kind=offset_kind,
                           coverage=coverage, parts=parts)
        self.whole = None
        self.reorder = False
        if selection.get("whole_range"):
            axis = self.report["address_role"].lower() if stats["axis"] == "address" else "file offset"
            self.report.update(range_order="Increasing "+axis, range_sha256=None, range_read="Not computed")
            if coverage == "Complete":
                self.whole = sha256()
                offsets = [int(p["file_offset"]) for p in parts]
                self.reorder = offsets != sorted(offsets)
        for part in parts:
            part["part_sha256"] = None
        self.pending = deque(sorted((p for p in parts if p["status"] == "File-backed"),
                                    key=lambda p: int(p["file_offset"])))
        self.digest = sha256()
        self.hashed = 0

    def update(self, offset, block):
        end = offset + len(block)
        while self.pending:
            part = self.pending[0]
            start = int(part["file_offset"])
            if start >= end:
                break
            stop = start + int(part["bytes"])
            lo, hi = max(offset, start), min(stop, end)
            if lo != start + self.hashed or hi <= lo:
                raise ValueError("Non-contiguous capture read.")
            selected = memoryview(block)[lo-offset:hi-offset]
            self.digest.update(selected)
            if self.whole is not None and not self.reorder:
                self.whole.update(selected)
            self.hashed += hi - lo
            if hi < stop:
                break
            part["part_sha256"] = self.digest.hexdigest()
            self.pending.popleft()
            self.digest = sha256()
            self.hashed = 0

    def finish(self, stream, progress, check):
        """Only a complete selection has a digest in the requested order."""
        if self.whole is None:
            return
        if self.reorder:
            # Virtual neighbors may be stored in reverse order. Use the same checked
            # handle and validate every reread against its first-pass digest.
            progress(1, "Checking range in address order", 100)
            for part in self.report["parts"]:
                check()
                stream.seek(int(part["file_offset"]))
                left = int(part["bytes"])
                digest = sha256()
                while left:
                    check()
                    block = stream.read(min(CHUNK, left))
                    if not block:
                        raise ValueError("Short range read.")
                    digest.update(block)
                    self.whole.update(block)
                    left -= len(block)
                if digest.hexdigest() != part["part_sha256"]:
                    raise ValueError("Range changed during verification.")
        self.report.update(range_sha256=self.whole.hexdigest(),
                           range_read="Verified reread" if self.reorder else "Capture pass")


def _capture_path(value):
    # Reject network and device path syntax before querying the filesystem.
    if not isinstance(value, (str, Path)):
        raise ValueError("Select a local memory capture.")
    raw = str(value)
    if (not raw.strip() or "\0" in raw or raw.replace("\\", "/").startswith("//")
            or "://" in raw):
        raise ValueError("Select a local memory capture.")
    path = Path(raw)
    if os.name == "nt" and (path.drive and not path.is_absolute() or any(
            ":" in p or p.split(".")[0].upper() in ("CON", "AUX", "NUL", "PRN")
            for p in path.parts if p != path.anchor)):
        raise ValueError("Select a regular local file.")
    path = path.absolute()
    for parent in reversed(path.parents):
        if case._link(parent):
            # macOS uses these system aliases for local temporary folders.
            if (sys.platform == "darwin" and str(parent) in ("/var", "/tmp")
                    and os.readlink(parent) in ("private/"+parent.name, "/private/"+parent.name)):
                continue
            raise ValueError("Select a local capture outside linked directories.")
    return path


def _same_map(data, fresh):
    """Compare the indexed fields. A newer decoder may also expose previously unrecorded fields."""
    if fresh is None or len(fresh.ranges) != data["total"]:
        return False
    saved = data["coverage"]
    if any(saved[k] != value for k, value in fresh.summary().items() if k in saved):
        return False
    rows = [region.row() for region in fresh.ranges]
    if isinstance(fresh, memory_layout.MachCore) and mach_file.MARKER in saved:
        mach_file.cite_segments(rows, fresh.commands)
    for old, row in zip(data["segments"], rows, strict=True):
        if any(k not in row or row[k] != v for k, v in old.items()):
            return False
    return True


def _compare(data, value, progress, check, ranges, reviews, mapping, region):
    check()
    path = _capture_path(value)
    stat = path.lstat()
    if not case._regular(stat) or case._link(path):
        raise ValueError("Select a regular local capture file.")
    size = int(data["file_size"])
    if stat.st_size != size:
        return "Size differs", "Not checked", "Not checked"
    with case._verified_memory(path, case._memory_stamp(stat)) as stream:
        progress(1, "Hashing capture", 0)
        digest = sha256()
        done = last = 0
        while done < size:
            check()
            block = stream.read(min(CHUNK, size - done))
            if not block:
                raise ValueError("Short read.")
            digest.update(block)
            if ranges:
                ranges.update(done, block)
            done += len(block)
            percent = 100 * done // size
            if percent != last:
                progress(1, "Hashing capture", percent)
                last = percent
        check()
        if ranges and ranges.pending:
            raise ValueError("Incomplete range read.")
        if stream.read(1):
            raise ValueError("Capture grew during verification.")
        if digest.hexdigest() != data["sha256"].lower():
            return "SHA-256 differs", "Different", "Not checked"
        if "mode" in data:
            return "Matched", "Matched", "Not applicable"
        progress(1, "Comparing segment headers", 100)
        # Reuse the same checked handle. Never extract strings or run external plugins.
        try:
            fresh = memory_layout.inspect(stream, check)
        except ValueError:
            return "Layout unreadable", "Matched", "Unreadable"
        if not _same_map(data, fresh):
            return "Map differs", "Matched", "Different"
        if "elf_signal" in reviews:
            progress(1, "Checking ELF signal notes", 100)
            reviews["elf_signal"] = elf_signal.review(stream, fresh, check)
        if mapping is not None:
            progress(1, "Checking ELF file mappings", 100)
            raw, basis = mapping, "Analyst"
            if mapping == "fault":
                raw, basis = reviews["elf_signal"].get("si_addr"), "NT_SIGINFO"
            elif mapping == "entry":
                reviews["elf_entry"] = elf_mapping.program_entry(stream, fresh, check)
                raw, basis = reviews["elf_entry"].get("address"), "NT_AUXV"
            if raw is None:
                reviews["elf_mapping"] = dict(status=f"No resolved {mapping} address", basis=basis)
            else:
                reviews["elf_mapping"] = elf_mapping.review(stream, fresh, check, memory_layout._number(raw), basis)
        if "elf_threads" in reviews:
            progress(1, "Checking ELF thread notes", 100)
            reviews["elf_threads"] = elf_threads.review(stream, fresh, check, reviews.get("elf_signal"))
        if "elf_process" in reviews:
            progress(1, "Checking ELF process note", 100)
            reviews["elf_process"] = elf_process.review(stream, fresh, check, reviews.get("elf_threads"))
        if region is not None:
            progress(1, "Checking minidump region metadata", 100)
            reviews["minidump_region"] = minidump_region.review(stream, fresh, check, region)
            progress(1, "Checking minidump module ranges", 100)
            reviews["minidump_module"] = minidump_module.review(stream, fresh, check, reviews["minidump_region"])
        if "minidump_threads" in reviews:
            progress(1, "Checking minidump threads", 100)
            reviews["minidump_threads"] = minidump_threads.review(stream, fresh, check)
        if "mach_threads" in reviews:
            progress(1, "Checking Mach-O thread commands", 100)
            reviews["mach_threads"] = mach_threads.review(stream, fresh, check)
        if ranges:
            ranges.finish(stream, progress, check)
        return "Matched", "Matched", "Matched"


def verify(path, capture, selection=None, review_signal=False, review_threads=False,
           review_minidump_threads=False, review_mach_threads=False, mapping=None, region=None, *,
           review_process=False, progress=lambda *args: None, stopped=lambda: False):
    """Neither a path from the case nor a path from the analyst belongs in the result."""
    def check():
        if stopped():
            raise jobs.Cancelled

    check()
    path = Path(path).absolute()
    try:
        before = jobs.identity(path)
        with closing(readonly(path)) as db:
            data = memory_layout.flat_input(db)
            if data is None:
                data = memory_layout.page(db, limit=memory_layout.LIMIT,
                                          file_regions=isinstance(selection, dict) and "file_offset" in selection)
            elif selection is not None:
                raise ValueError("Range hashes require an indexed segment map. Verify the whole file instead.")
    except OSError:
        raise ValueError("Could not open the saved case.") from None
    if type(review_signal) is not bool:
        raise ValueError("Invalid ELF signal review option.")
    if type(review_threads) is not bool:
        raise ValueError("Invalid ELF thread review option.")
    if type(review_process) is not bool:
        raise ValueError("Invalid ELF process review option.")
    if (review_signal or review_threads or review_process) and "PT_NOTE index SHA-256" not in data.get("coverage", {}):
        kind = "Signal" if review_signal else "Thread" if review_threads else "Process"
        raise ValueError(f"{kind} review requires an indexed ELF core with note coverage.")
    if mapping is not None:
        validate_mapping(mapping, review_signal)
        if "PT_NOTE index SHA-256" not in data.get("coverage", {}):
            raise ValueError("File mapping review requires an indexed ELF core with note coverage.")
    if region is not None:
        validate_region(region)
        if minidump_file.MARKER not in data.get("coverage", {}):
            raise ValueError("Region review requires an indexed minidump directory.")
    if type(review_minidump_threads) is not bool:
        raise ValueError("Invalid minidump thread review option.")
    if review_minidump_threads and minidump_file.MARKER not in data.get("coverage", {}):
        raise ValueError("Thread review requires an indexed minidump directory.")
    if type(review_mach_threads) is not bool:
        raise ValueError("Invalid Mach-O thread review option.")
    if review_mach_threads and mach_file.MARKER not in data.get("coverage", {}):
        raise ValueError("Thread review requires an indexed Mach-O command table.")
    options = dict(elf_signal=review_signal, elf_threads=review_threads, elf_process=review_process,
                   elf_mapping=mapping is not None, elf_entry=mapping == "entry",
                   minidump_region=region is not None, minidump_module=region is not None,
                   minidump_threads=review_minidump_threads,
                   mach_threads=review_mach_threads)
    reviews = {key: {"status": "Withheld"} for key, enabled in options.items() if enabled}
    ranges = _RangeHashes(data, selection) if selection is not None else None
    try:
        result, hashed, decoded = _compare(data, capture, progress, check, ranges, reviews, mapping, region)
    except (ValueError, OSError, RuntimeError):
        raise ValueError("Cannot verify this file. Choose an unchanged local capture without links.") from None
    check()
    try:
        if jobs.identity(path) != before:
            raise ValueError("The case changed during verification. Reopen it and try again.")
    except OSError:
        raise ValueError("The case became unavailable during verification.") from None
    report = dict(version=__version__, checked_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  result=result, capture_sha256_check=hashed, segment_check=decoded,
                  case_sha256=data["sha256"], case_bytes=data["file_size"])
    if "mode" in data:
        report.update(layout=data["mode"], parser_platform=data["platform"], source_id=data["source_id"],
                      segment_check="Not applicable",
                      segments=None, map_check="Not applicable", map_sha256=None)
    else:
        coverage = data["coverage"]
        report.update(layout=coverage["Layout"], segments=data["total"], map_check=coverage["Map check"],
                      map_sha256=coverage.get("Map SHA-256"))
        if mach_file.MARKER in coverage:
            report["command_index_sha256"] = coverage[mach_file.MARKER]
    report.update(reviews)
    if ranges:
        report["range"] = ranges.report if result == "Matched" else None
    return report


def export(result, fmt):
    if fmt == "json":
        return json.dumps(result, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    out = StringIO(newline="")
    writer = csv.writer(out)
    result = result.copy()
    for section in ("elf_signal", "elf_process", "elf_entry", "elf_mapping", "minidump_region", "minidump_module"):
        fields = result.pop(section, {})
        result.update({section + "_" + key: value for key, value in fields.items()})
    from .timeline import _spreadsheet
    kinds = {"elf_threads": "Thread note", "minidump_threads": "Minidump thread", "mach_threads": "Mach-O block"}
    thread_key = next((k for k in kinds if k in result), None)
    if thread_key:
        # Thread notes and address ranges are independent lists. Never pair their rows.
        common = {k: v for k, v in result.items() if k not in ("range", thread_key)}
        fields = result[thread_key]
        common.update({thread_key + "_" + k: v for k, v in fields.items() if k != "records"})
        selection = result.get("range") or {}
        common.update({k: v for k, v in selection.items() if k != "parts"})
        kind = kinds[thread_key]
        rows = [{"record_type": kind, **{"thread_" + k: v for k, v in note.items()}}
                for note in fields.get("records", [])]
        rows.extend(dict(part, record_type="Range part") for part in selection.get("parts", []))
        if not rows:
            rows.append({"record_type": "Capture"})
        columns = dict.fromkeys(k for row in rows for k in row)
        writer.writerow([*common, *columns])
        for row in rows:
            writer.writerow(_spreadsheet(str(v).lower() if isinstance(v, bool) else v)
                            for v in (*common.values(), *(row.get(k) for k in columns)))
    elif result.get("range"):
        common = {k: v for k, v in result.items() if k != "range"}
        common.update({k: v for k, v in result["range"].items() if k != "parts"})
        parts = result["range"]["parts"]
        writer.writerow([*common, *parts[0]])
        for part in parts:
            writer.writerow(_spreadsheet(str(v).lower() if isinstance(v, bool) else v)
                            for v in (*common.values(), *part.values()))
    else:
        writer.writerow(result)
        writer.writerow(_spreadsheet(v) for v in result.values())
    return out.getvalue().encode("utf-8-sig")
