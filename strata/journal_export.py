"""Selected metadata from systemd Journal Export Format. Never parse message bodies."""
from datetime import datetime, timedelta
import re

from . import core_report

KIND = "Linux journal export"
ACTION = "Journal entry recorded"
BASIS = "__REALTIME_TIMESTAMP · journal reception · Unix microseconds UTC"
CONTEXT = "Verify the source and boot independently. A journal entry alone cannot establish execution."
_SEQUENCE = {b"__SEQNUM": "Sequence number", b"__SEQNUM_ID": "Sequence ID"}
SEQUENCE_FIELDS = ("Sequence status", *(label + suffix for label in _SEQUENCE.values()
                                        for suffix in ("", " fields", " offset")))
# FIELDS also feeds optional AI detail previews. Keep local sequence citations separate.
FIELDS = ("System unit", "Boot ID", "Transport", "Monotonic microseconds", "Source Unix microseconds",
          "Entry bytes", "Reception fields", "Reception samples")
MAX_ENTRIES = 250_000
MAX_FIELDS = 1024
MAX_LINE = 64 * 1024
MAX_ENTRY = 8 * 1024 * 1024
MAX_BYTES = 256 * 1024 * 1024
_REALTIME = b"__REALTIME_TIMESTAMP"
_SOURCE = b"_SOURCE_REALTIME_TIMESTAMP"
_CLOCKS = {_REALTIME, b"__MONOTONIC_TIMESTAMP", _SOURCE}
_SELECTED = _CLOCKS | set(_SEQUENCE) | {b"_SYSTEMD_UNIT", b"_BOOT_ID", b"_TRANSPORT"}
_UNIT = re.compile(rb"[A-Za-z0-9_@.:-]{1,247}\.(?:service|scope|slice|socket|timer|mount|automount|path|target|device|swap)")
_TRANSPORTS = {b"audit", b"driver", b"syslog", b"journal", b"stdout", b"kernel"}


class _FramingError(ValueError):
    """Only constant, non-evidence messages may be displayed."""


def _entry(stream, start, check):
    # Bound memory even for repeated fields. Retain at most two samples for each realtime field.
    values, counts, offsets, report = {}, {}, {}, core_report.Fields()
    for index in range(MAX_FIELDS + 1):
        check()
        remaining = min(start + MAX_ENTRY, MAX_BYTES) - stream.tell()
        if remaining <= 0:
            if not index and not stream.read(1):
                return None
            raise _FramingError("Entry or input byte limit reached")
        line = stream.readline(min(MAX_LINE + 1, remaining))
        if not line and not index:
            return None
        if not line.endswith(b"\n") or len(line) > MAX_LINE:
            raise _FramingError("Incomplete or oversized field")
        end = stream.tell()
        if line == b"\n":
            return values, counts, end - start, report, offsets
        if index == MAX_FIELDS:
            raise _FramingError("Field count limit reached")
        name, delimiter, value = line[:-1].partition(b"=")
        if not re.fullmatch(rb"[A-Z_][A-Z0-9_]{0,63}", name):
            raise _FramingError("Invalid field name")
        if not delimiter:
            # A binary payload may itself contain complete, plausible journal entries.
            # Never search its contents for delimiters or attempt to resynchronize.
            if remaining - len(line) < 8:
                raise _FramingError("Binary length exceeds the byte limit")
            size = stream.read(8)
            if len(size) != 8:
                raise _FramingError("Truncated binary length")
            length = int.from_bytes(size, "little")
            stop = stream.tell() + length + 1
            if stop - start > MAX_ENTRY or stop > MAX_BYTES:
                raise _FramingError("Binary field exceeds the byte limit")
            while length:
                check()
                chunk = stream.read(min(length, MAX_LINE))
                if not chunk:
                    raise _FramingError("Truncated binary field")
                length -= len(chunk)
            if stream.read(1) != b"\n":
                raise _FramingError("Missing binary terminator")
        if name in core_report.KEYS:
            report.note(name, value if delimiter else None, end - len(line))
        if name in _SEQUENCE:
            offsets[name] = end - len(line)
        if name in _SELECTED:
            counts[name] = counts.get(name, 0) + 1
            if counts[name] <= (2 if name in (_REALTIME, _SOURCE) else 1):
                values.setdefault(name, []).append(value if delimiter and len(value) <= 255 else None)


def _number(raw):
    if raw and re.fullmatch(rb"[0-9]{1,20}", raw) and int(raw) < 1 << 64:
        return raw.decode("ascii")


def _sequence(meta, values, counts, offsets, loc, warn):
    if not any(name in counts for name in _SEQUENCE):
        return
    for name, label in _SEQUENCE.items():
        meta[label + " fields"] = counts.get(name, 0)
        if counts.get(name) == 1:
            raw = values[name][0]
            if raw and (_number(raw) if name == b"__SEQNUM" else re.fullmatch(rb"[0-9a-fA-F]{32}", raw)):
                meta[label] = raw.decode("ascii")
                meta[label + " offset"] = offsets[name]
    status = sequence_status(meta)
    meta["Sequence status"] = status
    if status != "Recorded":
        warn(loc + " · " + status + " sequence metadata. No sequence comparison.")


def sequence_status(meta):
    """Check the two independent addressing fields without consulting the opaque cursor."""
    if not any(k in meta for k in SEQUENCE_FIELDS):
        return "Unavailable"
    start, length = meta.get("Byte offset"), meta.get("Entry bytes")
    if type(start) is not int or type(length) is not int:
        return "Inconsistent"
    spans = []
    counts = []
    invalid = False
    for name, label in _SEQUENCE.items():
        count = meta.get(label + " fields")
        if type(count) is not int or not 0 <= count <= MAX_FIELDS:
            return "Inconsistent"
        counts.append(count)
        if label not in meta and label + " offset" not in meta:
            invalid |= count == 1
            continue
        value, pos = meta.get(label), meta.get(label + " offset")
        if count != 1 or not isinstance(value, str) or type(pos) is not int:
            return "Inconsistent"
        if name == b"__SEQNUM":
            if not re.fullmatch("[0-9]{1,20}", value) or int(value) >= 1 << 64:
                return "Inconsistent"
        elif not re.fullmatch("[0-9a-fA-F]{32}", value):
            return "Inconsistent"
        invalid |= not value.strip("0")
        end = pos + len(name) + len(value) + 2
        if pos < start or end >= start + length:
            return "Inconsistent"
        spans.append((pos, end))
    spans.sort()
    if not 1 <= sum(counts) <= MAX_FIELDS or len(spans) == 2 and spans[0][1] > spans[1][0]:
        return "Inconsistent"
    if max(counts) > 1:
        return "Repeated"
    if invalid:
        return "Invalid"
    return "Recorded" if min(counts) else "Incomplete"


def _timestamp(meta, samples, count, *, source=False):
    prefix = "Source timestamp" if source else "Reception"
    meta[prefix + " fields"] = count
    if count == 0:
        return None, "Missing"
    if count > 1:
        recorded = [n for raw in samples if (n := _number(raw)) is not None]
        if recorded:
            meta[prefix + " samples"] = ", ".join(recorded)
        return None, "Repeated"
    raw = _number(samples[0])
    if raw is None:
        return None, "Invalid"
    meta["Source Unix microseconds" if source else "Recorded timestamp"] = raw
    return unix_utc(raw)


def unix_utc(raw):
    """Convert a validated decimal count without using the examiner clock."""
    seconds, micros = divmod(int(raw), 1_000_000)
    try:
        moment = datetime(1970, 1, 1) + timedelta(seconds=seconds)
    except OverflowError:
        return None, "Outside UTC range"
    return moment.isoformat(timespec="seconds") + f".{micros:06d}0Z", "Recorded UTC"


def add_fields(meta, values, counts, loc, warn):
    """Apply the shared field allowlist after each format validates its own framing."""
    _, origin = _timestamp(meta, values.get(_SOURCE, ()), counts.get(_SOURCE, 0), source=True)
    meta["Source timestamp status"] = origin
    if origin not in ("Recorded UTC", "Missing"):
        warn(loc + " · " + origin + " source timestamp. Source comparison unresolved.")
    for key, label in ((b"_SYSTEMD_UNIT", "System unit"), (b"_TRANSPORT", "Transport"),
                       (b"_BOOT_ID", "Boot ID"), (b"__MONOTONIC_TIMESTAMP", "Monotonic microseconds")):
        if key not in values:
            continue
        raw = values[key][0] or b""
        if counts[key] == 1 and (
                key in _CLOCKS and _number(raw) is not None
                or key == b"_SYSTEMD_UNIT" and _UNIT.fullmatch(raw)
                or key == b"_TRANSPORT" and raw in _TRANSPORTS
                or key == b"_BOOT_ID" and re.fullmatch(rb"[0-9a-fA-F]{32}", raw) and int(raw, 16)):
            meta[label] = raw.decode("ascii")
        else:
            warn(loc + " · repeated or unsupported " + label + " omitted")


def read(stream, emit, warn, *, check):
    for index in range(1, MAX_ENTRIES + 1):
        start = stream.tell()
        loc = f"Entry {index} · byte offset {start}"
        try:
            entry = _entry(stream, start, check)
        except _FramingError as error:
            warn(f"{loc} · {error}. Stopped before this entry.")
            return
        if entry is None:
            return
        values, counts, size, report, offsets = entry
        core = report.selected(loc, warn)
        if not counts and not core:
            warn(loc + " · no supported journal metadata. Entry skipped.")
            continue
        meta = {"Time basis": BASIS, "Precision": "Microseconds", "Record number": index,
                "Byte offset": start, "Entry bytes": size, "Context": CONTEXT}
        when, status = _timestamp(meta, values.get(_REALTIME, ()), counts.get(_REALTIME, 0))
        meta["Time status"] = status
        if when is None:
            warn(loc + " · " + status + " reception timestamp. Entry undated.")
        _sequence(meta, values, counts, offsets, loc, warn)
        add_fields(meta, values, counts, loc, warn)
        if core:
            report.apply(meta, when, loc, warn, native=False)
        emit(meta.get("System unit", f"Journal entry {index}"), core_report.ACTION if core else ACTION,
             loc, meta, time=when)
    if stream.read(1):
        warn("Journal entry limit reached. Remaining entries omitted.")
