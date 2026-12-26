"""Index framed English PowerShell transcript metadata without command text.

A frame describes what the transcript records. Application output could mimic
even a complete frame. Neither a marker nor the session host proves execution
of a given command. Never evaluate any input or resolve artifact paths.
"""
import ntpath
import re
from datetime import datetime, timedelta

from .firewall import validate_offset


KIND = "PowerShell transcripts"
_CHUNK = 64 * 1024
_MAX_LINE = 128 * 1024
_MAX_FIELDS = 32
_MAX_EVENTS = 100_000
_FRAME = "*" * 22
_STARTS = ("Windows PowerShell transcript start", "PowerShell transcript start")
_ENDS = ("Windows PowerShell transcript end", "PowerShell transcript end")
_COMMAND = "Command start time:"
_CLOCK = re.compile(r"[0-9]{14}")
_SKIP = frozenset(("Configuration Name", "PSCompatibleVersions", "BuildVersion", "CLRVersion",
                   "WSManStackVersion", "PSRemotingProtocolVersion", "SerializationVersion",
                   "GitCommitId", "OS", "Platform"))
_FIELDS = {"Username": "User", "RunAs User": "RunAs user", "Machine": "Machine",
           "Process ID": "PID", "Host Application": "Host executable",
           "PSVersion": "PSVersion", "PSEdition": "PSEdition"}
_HOST = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
_ACCOUNT = re.compile(r"[\w.$'-]{1,128}")
_VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,10}){1,3}(?:-(?:preview|rc)\.[0-9]{1,4})?")


def supported(filename):
    """Match standard transcript names without treating their dates as clocks."""
    return bool(re.fullmatch(r"powershell_transcript\.[^\\/:*?\"<>|\x00-\x1f]{1,255}\.txt",
                             ntpath.basename(filename), re.IGNORECASE | re.ASCII))


def _machine(value):
    return len(value) <= 253 and all(_HOST.fullmatch(part) for part in value.split("."))


def _account(value):
    domain, sep, name = value.rpartition("\\")
    if sep and domain not in (".", "NT AUTHORITY", "NT SERVICE", "IIS APPPOOL") and not _machine(domain):
        return False
    user, at, suffix = name.partition("@")
    return (user not in (".", "..") and _ACCOUNT.fullmatch(user)
            and (not at or (not sep and _machine(suffix))))


def _executable(raw):
    # Consume only a quoted path, a bare process or an absolute path ending
    # at the first standalone .exe suffix. Never retain the argument tail.
    quoted = raw.startswith('"')
    bare = ("powershell", "powershell_ise", "pwsh")
    if quoted:
        path, quote, extra = raw[1:].partition('"')
        if not quote or (extra and not extra.startswith((" ", "\t"))):
            return None
    else:
        token = re.split("[ \\t]", raw, maxsplit=1)[0]
        if token.casefold() in bare:
            return token
        match = re.search(r"\.exe(?=[ \t]|$)", raw, re.IGNORECASE | re.ASCII)
        path = raw[:match.end()] if match else raw.split(" ", 1)[0]
    if path.casefold() in bare:
        return path
    if len(path) > 1024 or not path.isprintable() or not path.lower().endswith(".exe"):
        return None
    if re.fullmatch(r"[\w.+-]+\.exe", path, re.IGNORECASE) and path[0] not in ".-":
        return path
    parts = path.replace("/", "\\")
    if re.match(r"[A-Za-z]:\\", parts):
        parts = parts[3:].split("\\")
    elif parts.startswith("\\\\"):
        parts = parts[2:].split("\\")
        if len(parts) < 3 or not _machine(parts[0]):
            return None
    else:
        return None
    # Unquoted text could be a host with a positional argument ending in
    # .exe. Keep ordinary Program Files directories, but do not use a spaced
    # basename or a preceding explicit non-EXE application as a candidate.
    if not quoted and (" " in parts[-1] or re.search(r"\.(?:com|bat|cmd|dll|ps1|vbs) ", path, re.IGNORECASE)):
        return None
    if any(not part or len(part) > 255 or part.strip() != part or part.endswith(".")
           or re.search(r'[:*?"<>|]|(?:^| )[-/]', part) for part in parts):
        return None
    return path


def _value(key, value):
    if key in ("Username", "RunAs User") and _account(value):
        return value
    if key == "Machine":
        machine, sep, suffix = value.partition(" (")
        if _machine(machine) and (not sep or (suffix.endswith(")") and suffix.isprintable())):
            return machine
    if key == "Process ID" and re.fullmatch("[0-9]{1,10}", value) and 0 < int(value) <= 0xffffffff:
        return int(value)
    if key == "Host Application":
        return _executable(value)
    if key == "PSVersion" and _VERSION.fullmatch(value):
        return value
    if key == "PSEdition" and value in ("Desktop", "Core"):
        return value


def _lines(stream, check):
    """Yield raw lines with physical locators. Ignore unaligned UTF-16 LF bytes."""
    prefix = b""
    while len(prefix) < 3:
        part = stream.read(3-len(prefix))
        if not part:
            break
        prefix += part
    encoding, bom = "utf-8", b""
    for mark, name in ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        if prefix.startswith(mark):
            encoding, bom = name, mark
            break
    newline, cr = "\n".encode(encoding), "\r".encode(encoding)
    unit = len(newline)
    offset = start = len(bom)
    # Another session appended to a BOM-less UTF-8 file may carry its own BOM.
    bom = bom or b"\xef\xbb\xbf"
    line = 1
    tail = prefix[offset:]
    while True:
        check()
        block = stream.read(_CHUNK)
        data = tail + block
        pos = 0
        while (end := data.find(newline, pos)) >= 0:
            if end % unit:
                pos = end + 1
                continue
            check()
            begin = start - offset
            raw = data[begin:end].removesuffix(cr) if 0 <= begin and end-begin <= _MAX_LINE else None
            yield line, start, raw, encoding, bom
            line += 1
            pos = end + unit
            start = offset + pos
        if not block:
            if start < offset + len(data):
                begin = start - offset
                raw = data[begin:] if 0 <= begin and len(data)-begin <= _MAX_LINE else None
                yield line, start, raw, encoding, bom
            break
        keep = start - offset
        if keep < 0 or len(data) - keep > _MAX_LINE:
            keep = len(data) - len(data) % unit
        tail = data[keep:]
        offset += keep


def _clock(raw, minutes):
    if not _CLOCK.fullmatch(raw):
        raise ValueError
    local = datetime.strptime(raw, "%Y%m%d%H%M%S")
    if minutes is not None:
        return (local - timedelta(minutes=minutes)).isoformat() + ".0000000Z"


def read(stream, emit, warn, *, check=lambda: None, utc_offset=None):
    """Scan for bounded, delimited metadata blocks. Body text stays opaque."""
    minutes = validate_offset(utc_offset)
    session = frame = None
    emitted = 0
    for line, offset, raw, encoding, bom in _lines(stream, check):
        if raw is not None and raw.removeprefix(bom) == _FRAME.encode(encoding):
            if frame is None:
                frame = (line, offset + (len(bom) if raw.startswith(bom) else 0), [])
                continue
            first, start, fields = frame
            frame = None
            if not fields:
                frame = (line, offset, [])
                continue
            locator = f"Line {first} · byte offset {start}"
            title = fields[0]
            is_start = title in _STARTS
            is_end = title in _ENDS
            if not is_start and session is None:
                warn(f"{locator}: marker outside a recognized transcript")
                continue
            try:
                if is_start or is_end:
                    label = "Start time:" if is_start else "End time:"
                    if (len(fields) < 2 or not fields[1].startswith(label)
                            or (is_end and len(fields) != 2)):
                        raise ValueError
                    stamp = fields[1][len(label):].strip()
                else:
                    if len(fields) != 1:
                        raise ValueError
                    stamp = title[len(_COMMAND):].strip()
                time = _clock(stamp, minutes)
            except (ValueError, OverflowError):
                warn(f"{locator}: invalid transcript time or frame")
                if is_end:
                    session = None
                continue
            if is_start:
                values = {}
                seen = set()
                ambiguous = False
                for field in fields[2:]:
                    key, sep, value = field.partition(":")
                    if sep and key in _SKIP:
                        continue
                    if not sep or key not in _FIELDS:
                        ambiguous = True
                        break
                    name = _FIELDS[key]
                    checked = _value(key, value.strip())
                    if key in seen or checked is None:
                        values.pop(name, None)
                        warn(f"{locator}: invalid or duplicate {name} omitted")
                    else:
                        values[name] = checked
                    seen.add(key)
                if ambiguous:
                    warn(f"{locator}: unrecognized or ambiguous transcript header skipped")
                    continue
                if not {"PID", "Host executable", "User", "Machine"} <= values.keys():
                    warn(f"{locator}: partial transcript metadata")
                session = {**values, "Session offset": start, "Transcript header": title}
                action = "Transcript started"
            elif is_end:
                if _ENDS.index(title) != _STARTS.index(session["Transcript header"]):
                    warn(f"{locator}: mismatched transcript end")
                    session = None
                    continue
                action = "Transcript ended"
            else:
                action = "Command time recorded"
            details = {**session, "Line": first, "Byte offset": start, "Encoding": encoding,
                       "Recorded time": stamp, "Time basis": "Transcript wall time, UTC offset unknown",
                       "Interpretation": "Text marker only. Corroborate session identity and activity independently."}
            if minutes is not None:
                details.update({"UTC offset": utc_offset,
                                "Time basis": "Transcript wall time with analyst-supplied fixed offset"})
            emit(session.get("Host executable", "PowerShell transcript"), action, locator, details, time=time)
            if is_end:
                session = None
            emitted += 1
            if emitted >= _MAX_EVENTS:
                warn("Transcript marker limit reached. Remaining input omitted.")
                return
        elif frame is not None:
            first, start, fields = frame
            if raw is None or len(fields) >= _MAX_FIELDS:
                warn(f"Line {first} · byte offset {start}: oversized transcript frame")
                frame = None
                continue
            if not fields and not any(raw.startswith(tag.encode(encoding)) for tag in (*_STARTS, *_ENDS, _COMMAND)):
                frame = None
                continue
            try:
                field = raw.decode(encoding)
            except UnicodeDecodeError:
                warn(f"Line {first} · byte offset {start}: invalid transcript encoding")
                frame = None
                continue
            if not fields and field not in (*_STARTS, *_ENDS) and not field.startswith(_COMMAND):
                frame = None
                continue
            if not fields and field in _STARTS and session:
                # Discard the old association even if this next header later
                # proves truncated. Do not assign new markers to an old PID.
                warn(f"Line {first} · byte offset {start}: new header before previous transcript end")
                session = None
            fields.append(field)
    if frame and frame[2]:
        warn("Incomplete transcript frame at end of input")
    if session:
        warn("No matching transcript end. The session may be incomplete.")
    if not emitted:
        warn("No supported PowerShell transcript metadata found")
