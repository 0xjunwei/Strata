"""Conservative reconstruction of modern REGF transaction logs, in memory only.

Format and partial-reconciliation notes by Maxim Suhanov:
https://github.com/msuhanov/regf
https://github.com/msuhanov/regf-samples/tree/master/10-missing_log_entries
"""
from __future__ import annotations

import hashlib
import io
import os
import struct

from . import hvle
from .registry_common import checksum


MAX_HIVE = 512 * 1024 * 1024
MAX_LOG = 64 * 1024 * 1024
MASK = 0xffffffff
HALF = 0x80000000
BASE = 4096


class _Reject(ValueError):
    """A decision to retain the main hive, safe to include in the report."""


def _word(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def _block(block, *, log=False):
    if len(block) != 512 or block[:4] != b"regf" or checksum(block) != _word(block, 508):
        raise _Reject("Invalid log base block or checksum." if log else "Invalid primary base block or checksum.")
    major, minor, kind, fmt, root, size, cluster = struct.unpack_from("<7I", block, 20)
    if kind != (6 if log else 0):
        raise _Reject("Only type 6 transaction logs and primary REGF hives are supported.")
    if major != 1 or minor not in (3, 4, 5, 6) or fmt != 1 or cluster != 1:
        raise _Reject("Unsupported Registry base block format.")
    if not size or size % BASE or size > MAX_HIVE or root % 8 or root < 32 or root + 80 > size:
        raise _Reject("Invalid Registry root offset or hive length.")
    if log and _word(block, 4) != _word(block, 8):
        raise _Reject("Unfinished transaction log header.")


def _match(hive, log):
    _block(log, log=True)
    if not any(hive[112:128]) or hive[164:168] != b"rmtm" or not any(hive[48:112]):
        raise _Reject("Missing hive identifiers. Cannot reliably pair this log.")
    # Resource IDs may be reused by several profiles on the same system.
    # Require the embedded filename as well as matching version, format,
    # root, resource manager, log and transaction manager fields.
    for start, end in ((20, 28), (32, 40), (48, 144), (148, 168)):
        if hive[start:end] != log[start:end]:
            raise _Reject("Log and hive identification fields differ.")


def _capture(stream, size, check):
    stream.seek(0)
    result = io.BytesIO()
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        check()
        chunk = stream.read(min(remaining, 1024 * 1024))
        if not chunk or len(chunk) > remaining:
            raise _Reject("Incomplete input while reading the hive or log.")
        digest.update(chunk)
        result.write(chunk)
        remaining -= len(chunk)
    if stream.read(1):
        raise _Reject("Input grew while reading the hive or log.")
    result.seek(0)
    return result, digest.hexdigest()


def _read_log(opener, info, check, local):
    info["status"] = "unreadable"
    try:
        with opener() as source:
            before = os.fstat(source.fileno()) if local else None
            info["size"] = size = source.seek(0, 2)
            if size > MAX_LOG or size < 0:
                raise _Reject("Log exceeds the 64 MiB recovery limit.")
            log, info["sha256"] = _capture(source, size, check)
            if before:
                after = os.fstat(source.fileno())
                if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                    raise _Reject("Transaction log changed during import.")
    except InterruptedError:
        raise
    except _Reject:
        raise
    except (OSError, ValueError) as exc:
        raise _Reject("Cannot open the original transaction log.") from exc
    return log


def _verify_view(view, bins, root, check):
    # Every bin in the derived logical hive must be structurally reachable.
    offset = 0
    found = False
    while offset < bins:
        check()
        view.seek(BASE + offset)
        head = view.read(12)
        if len(head) != 12 or head[:4] != b"hbin" or _word(head, 4) != offset:
            raise _Reject("Invalid recovered hive bin header.")
        length = _word(head, 8)
        if length == 0 or length % BASE or length > bins - offset:
            raise _Reject("Invalid recovered hive bin length.")
        if offset <= root < offset + length:
            view.seek(BASE + root)
            cell = view.read(6)
            if (root < offset + 32 or len(cell) < 6 or cell[4:] != b"nk"
                    or not 80 <= -struct.unpack_from("<i", cell)[0] <= offset + length - root):
                raise _Reject("Invalid recovered root key.")
            found = True
        offset += length
    if not found:
        raise _Reject("Recovered root key outside the hive.")


def _apply(view, header, sources, check):
    bins = _word(header, 40)
    expected = None
    last = None
    for distance, log, info in sources:
        start = info["first"]
        if expected is not None and start != expected:
            raise _Reject("The active log ranges overlap or have a sequence gap.")
        expected = start
        try:
            for entry in hvle.iter_entries(log, check=check):
                check()
                if entry.sequence != expected:
                    raise _Reject("Transaction sequence differs from the expected log sequence.")
                if entry.bins_size < bins or entry.bins_size > MAX_HIVE:
                    raise _Reject("Unverified hive shrink or growth outside the supported limit.")
                # Do not promote unallocated trailing bytes into a larger hive.
                covered = bins
                for offset, data in sorted(entry.pages, key=lambda page: page[0]):
                    if offset > covered:
                        raise _Reject("Transaction pages leave a gap while growing the hive.")
                    covered = max(covered, offset + len(data))
                    view.seek(BASE + offset)
                    view.write(data)
                if covered != entry.bins_size:
                    raise _Reject("Transaction pages do not cover the declared hive length.")
                bins = entry.bins_size
                info["last"] = entry.sequence
                info["entries"] += 1
                last = entry
                expected = (entry.sequence + 1) & MASK
        except hvle.StaleEntry:
            info["reason"] = "Stopped before older transactions left in the log."
        except _Reject:
            raise
        except ValueError as exc:
            raise _Reject(str(exc)) from exc
        if not info["entries"]:
            raise _Reject("No valid transactions at the log start.")
        info["status"] = "applied"
    if last is None:
        raise _Reject("No applicable transaction sequence.")
    _verify_view(view, bins, _word(header, 36), check)
    block = bytearray(header)
    struct.pack_into("<II", block, 4, last.sequence, last.sequence)
    struct.pack_into("<I", block, 40, bins)
    struct.pack_into("<I", block, 144, (_word(block, 144) & ~1) | (last.flags & 1))
    struct.pack_into("<I", block, 508, checksum(block))
    view.seek(0)
    view.write(block)
    view.truncate(BASE + bins)
    view.seek(0)


def _log_info(name):
    return dict(name=name, size=None, sha256=None, first=None, last=None,
                entries=0, status="ignored", reason="")


def prepare(stream, size, digest, logs, *, enabled=True, check=lambda: None, local=False):
    """Return the analysis stream and provenance. Never write to the supplied stream.

    Logs is a list of (basename, context-manager opener) pairs selected from
    the primary file's directory. Multiple readers reuse the same result.
    """
    info = dict(state="main", reason="", primary=None, secondary=None, derived_sha256=None,
                applied=0, logs=[_log_info(name) for name, _ in logs])
    check()
    stream.seek(0)
    head = stream.read(512)
    stream.seek(0)
    try:
        _block(head)
        primary, secondary = struct.unpack_from("<II", head, 4)
        info.update(primary=primary, secondary=secondary)
        if primary == secondary:
            info.update(state="clean", reason="Main hive sequences agree. No replay needed.")
            return stream, info
        if not enabled:
            info["reason"] = "Main hive selected at import. Transaction logs were not read."
            return stream, info
        if not logs:
            info["reason"] = "No adjacent transaction logs found."
            return stream, info
        if primary != (secondary + 1) & MASK:
            raise _Reject("Unexpected primary hive sequence pair.")
        if size < BASE + _word(head, 40) or size > MAX_HIVE + BASE:
            raise _Reject("Main hive is truncated or exceeds the 512 MiB recovery limit.")
        names = [name.casefold() for name, _ in logs]
        if (len(logs) > 2 or len(set(names)) != len(names)
                or len(logs) > 1 and any(n.endswith(".log") for n in names)):
            raise _Reject("Ambiguous transaction log set in the hive directory.")
        candidates = []
        for record, (_, opener) in zip(info["logs"], logs):
            check()
            log = _read_log(opener, record, check, local)
            record["status"] = "ignored"
            if record["size"] == 0:
                record["reason"] = "Empty log."
                continue
            block = log.read(512)
            record["status"] = "rejected"
            _match(head, block)
            record["first"] = start = _word(block, 4)
            distance = (start - secondary) & MASK
            if distance == HALF:
                raise _Reject("Ambiguous transaction sequence order.")
            if distance > HALF:
                record.update(status="ignored", reason="The log predates the main hive sequence.")
                continue
            candidates.append((distance, log, record))
        candidates.sort(key=lambda item: item[0])
        if not candidates:
            raise _Reject("No matching current transaction logs.")
        if len(candidates) == 2 and candidates[0][0] == candidates[1][0]:
            raise _Reject("Two logs claim the same starting sequence.")
        distance = candidates[0][0]
        if distance and len(candidates) < 2:
            raise _Reject("Missing earlier sequences and no second log to confirm continuity.")
        view, current = _capture(stream, size, check)
        if current != digest or view.read(512) != head:
            raise _Reject("Main hive changed between verification and replay.")
        _apply(view, head, candidates, check)
        applied = sum(record["entries"] for record in info["logs"])
        with view.getbuffer() as data:
            derived = hashlib.sha256(data).hexdigest()
        info.update(state="partial" if distance else "replayed", applied=applied,
                    derived_sha256=derived, first=candidates[0][2]["first"], last=candidates[-1][2]["last"])
        if distance:
            unit = "sequence" if distance == 1 else "sequences"
            info["reason"] = (f"The logs begin {distance:,} {unit} after the main hive counter. "
                              "Earlier changes may already be in the hive. Compare with a main-only import.")
        else:
            info["reason"] = "The applied transactions form a continuous sequence from the main hive counter."
        return view, info
    except _Reject as exc:
        for record in info["logs"]:
            if record["status"] in ("applied", "rejected", "unreadable"):
                if record["status"] != "unreadable":
                    record["status"] = "rejected"
                record.update(reason=str(exc), entries=0, last=None)
        info.update(state="skipped", reason=str(exc))
        stream.seek(0)
        return stream, info
