"""Index framed English PowerShell transcript metadata without command text.

A frame describes what the transcript records. Application output could mimic
even a complete frame. Neither a marker nor the session host proves execution
of a given command. Never evaluate any input or resolve artifact paths.
"""
import ntpath
import re
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from importlib import resources
from struct import error as StructError

from .firewall import utc_second, validate_offset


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
    # An extensionless host may be followed by a relative argument such as
    # subdir\\tool.exe. Whitespace anywhere in the unquoted path is therefore
    # ambiguous, except within a conventional drive-root Program Files name.
    if not quoted:
        components = parts
        if (path[1:2] == ":"
                and parts[0].casefold() in ("program files", "program files (x86)")):
            components = parts[1:]
        if any(re.search(r"\s", part) for part in components):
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


_RULE_ERRORS = (ImportError, OSError, ValueError, EOFError, AttributeError, StructError)


def _zone_index():
    import tzdata
    root = resources.files(tzdata)
    keys = root.joinpath("zones").read_text(encoding="ascii").splitlines()
    if not keys or any(not re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*", key) for key in keys):
        raise ValueError("Invalid timezone index")
    return root, keys, tzdata.IANA_VERSION


def zone_names():
    """Offer only packaged names. Missing rules must not block other import modes."""
    try:
        from zoneinfo import ZoneInfo  # Check the runtime as well as the data package.
        return sorted(_zone_index()[1])
    except _RULE_ERRORS:
        return []


@lru_cache(maxsize=16)
def _rules(name):
    # Only open keys listed in the pinned wheel. In particular, never accept a
    # path or use a machine-specific TZPATH, localtime file or system fallback.
    try:
        from zoneinfo import ZoneInfo
        root, keys, version = _zone_index()
        if name in keys:
            with root.joinpath("zoneinfo", *name.split("/")).open("rb") as stream:
                return ZoneInfo.from_file(stream, key=name), version
    except _RULE_ERRORS as error:
        raise ValueError("Transcript timezone data unavailable. Restore the packaged tzdata or "
                         "leave the clock unset to import undated markers.") from error
    raise ValueError("Unknown transcript zone. Use an exact IANA name such as America/New_York.")


def validate_clock(utc_offset, zone):
    if zone is None:
        return validate_offset(utc_offset), None
    if utc_offset is not None:
        raise ValueError("Choose either a transcript offset or an IANA zone.")
    if not isinstance(zone, str) or not 0 < len(zone) <= 128:
        raise ValueError("Use an IANA transcript zone such as America/New_York.")
    return None, _rules(zone)


def _offset(delta):
    # Some historical zone offsets have second precision.
    seconds = int(delta.total_seconds())
    hours, rest = divmod(abs(seconds), 3600)
    minutes, seconds_part = divmod(rest, 60)
    sign = "-" if seconds < 0 else "+"
    return f"{sign}{hours:02}:{minutes:02}" + (f":{seconds_part:02}" if seconds_part else "")


def _clock(raw, minutes, utc_offset, rules):
    if not _CLOCK.fullmatch(raw):
        raise ValueError
    local = datetime.strptime(raw, "%Y%m%d%H%M%S")
    if rules is None and minutes is None:
        return None, {"Local time status": "Undated", "Time basis": "Transcript wall time, UTC offset unknown"}
    if rules:
        zone, version = rules
        fields = {"IANA zone": zone.key, "Timezone database": "IANA " + version + " (tzdata)",
                  "Time basis": "Transcript wall time with analyst-supplied IANA zone"}
    else:
        fields = {"UTC offset": utc_offset, "Time basis": "Transcript wall time with analyst-supplied fixed offset"}
    try:
        if minutes is not None:
            fields["Local time status"] = "Fixed offset"
            return utc_second(local - timedelta(minutes=minutes)), fields
        candidates = _candidates(local, zone)
        if len(candidates) == 1:
            instant, fields["UTC offset"] = candidates.popitem()
            fields["Local time status"] = "Unique"
            return utc_second(instant), fields
    except OverflowError:
        # The UTC instant must fit both datetime and the combined timeline.
        fields["Local time status"] = "Outside UTC range"
        return None, fields
    fields["Local time status"] = "Ambiguous" if candidates else "Skipped"
    if candidates:
        fields["UTC candidates"] = [{"UTC": key.isoformat() + ".0000000Z", "UTC offset": candidates[key]}
                                    for key in sorted(candidates)]
    return None, fields


def _candidates(local, zone):
    candidates = {}
    # Both folds map to the same instant for an ordinary time. Neither
    # round-trips through UTC for a skipped time, even for non-hour shifts.
    for fold in (0, 1):
        aware = local.replace(tzinfo=zone, fold=fold)
        utc = aware.astimezone(timezone.utc)
        if utc.astimezone(zone).replace(tzinfo=None) == local:
            candidates[utc.replace(tzinfo=None)] = _offset(aware.utcoffset())
    return candidates


def _boundary_hint(raw, encoding):
    # Only a hint to stop attribution. Never accept a normalized title as
    # evidence. Limit decoding even when an output line follows a border.
    prefix = raw[:256].decode(encoding, errors="replace").lstrip("\ufeff \t")
    return re.match(r"(?:Windows\s+)?PowerShell\s+transcript\s+(?:start|end)",
                    prefix, re.ASCII | re.IGNORECASE)


def read(stream, emit, warn, *, check=lambda: None, utc_offset=None, zone=None):
    """Scan for bounded, delimited metadata blocks. Body text stays opaque."""
    minutes, rules = validate_clock(utc_offset, zone)
    session = frame = previous_border = pending_boundary = None
    titles = None
    emitted = 0
    for line, offset, raw, encoding, bom in _lines(stream, check):
        if titles is None:  # The file encoding is fixed by its initial BOM.
            titles = {title.encode(encoding): label.encode(encoding)
                      for group, label in ((_STARTS, "Start time:"), (_ENDS, "End time:"))
                      for title in group}
        # A truncated marker may have consumed the next header's opening
        # border. Recover session boundaries only, never unframed commands.
        if previous_border and raw and _boundary_hint(raw, encoding):
            warn(f"Line {previous_border[0]} · byte offset {previous_border[1]}: shared transcript frame border")
            frame = previous_border
        previous_border = None
        # A damaged opening border can leave a title and matching time
        # label outside a frame. Stop attributing later markers to the old
        # header, but never import the unframed text as a new observation.
        if pending_boundary:
            first, start, label = pending_boundary
            pending_boundary = None
            if raw and raw.startswith(label):
                warn(f"Line {first} · byte offset {start}: unframed transcript boundary. "
                     "Session association cleared.")
                session = frame = None
                continue
        unmarked = raw.removeprefix(bom) if raw is not None else None
        if session and (frame is None or frame[2]) and unmarked in titles:
            pending_boundary = (line, offset, titles[unmarked])
        if unmarked == _FRAME.encode(encoding):
            border = (line, offset + (len(bom) if raw.startswith(bom) else 0), [])
            if frame is None or not frame[2]:
                frame = border
                continue
            first, start, fields = frame
            frame = None
            previous_border = border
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
                time, clock = _clock(stamp, minutes, utc_offset, rules)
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
                       "Recorded time": stamp, "Recorded precision": "second",
                       **clock,
                       "Interpretation": "Text marker only. Corroborate session identity and activity independently."}
            status = clock["Local time status"]
            if status == "Outside UTC range":
                warn(f"{locator}: time outside the supported UTC range. Marker kept undated.")
            elif rules and time is None:
                warn(f"{locator}: {status} local time in {zone}. Marker kept undated.")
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
                if not fields or fields[0] in _ENDS:
                    session = None
                warn(f"Line {first} · byte offset {start}: oversized transcript frame")
                frame = None
                continue
            if not fields and raw not in titles and not raw.startswith(_COMMAND.encode(encoding)):
                if _boundary_hint(raw, encoding):
                    warn(f"Line {first} · byte offset {start}: malformed transcript boundary")
                    session = None
                frame = None
                continue
            try:
                field = raw.decode(encoding)
            except UnicodeDecodeError:
                if fields and fields[0] in _ENDS:
                    session = None
                warn(f"Line {first} · byte offset {start}: invalid transcript encoding")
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
