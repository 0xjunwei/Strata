"""Read selected systemd.timer assignments offline. Never evaluate a schedule or load a unit."""
from io import BytesIO
import re

KIND = "Linux systemd timers"
MODE = "systemd-timers"
ACTION = "Timer setting recorded"
RESET = "Timer schedule list reset"
CONTEXT = ("Undated unit file. A setting does not establish enablement, execution or a trigger time. "
           "Check drop-ins, overrides and the manager version separately.")
MAX_FILE = 1 << 20
MAX_LINES = 16384
MAX_LINE = 8192
MAX_SETTINGS = 256
MAX_SERVICES = 4096
SCHEDULES = ("OnCalendar", "OnActiveSec", "OnBootSec", "OnStartupSec", "OnUnitActiveSec", "OnUnitInactiveSec")
DURATIONS = ("AccuracySec", "RandomizedDelaySec", "RandomizedOffsetSec")
FLAGS = ("OnClockChange", "OnTimezoneChange", "Persistent", "WakeSystem", "RemainAfterElapse",
         "FixedRandomDelay", "DeferReactivation")
KEYS = (*SCHEDULES, *DURATIONS, *FLAGS, "Unit")
FIELDS = ("Timer", "Directive", "Setting", "Line", "Byte offset", "Reset at", "Target unit",
          "Target basis", "Target locator", "Context")
UNIT = re.compile(r"[a-zA-Z0-9_.:-]+(?:@[a-zA-Z0-9_.:-]+)?\.(?:service|target|path|socket|mount|automount|swap|slice|scope|device)")
TIMER = re.compile(r"[a-zA-Z0-9_.:-]+(?:@[a-zA-Z0-9_.:-]+)?\.timer")
TIME = re.compile(r"[0-9]+(?:\.[0-9]+)?[ \t]*(?:microseconds?|milliseconds?|minutes?|seconds?|months?|hours?|"
                  r"weeks?|years?|days?|msec|usec|min|sec|ms|us|s|m|h|d|w|M|y)?")
# Preserve a limited vocabulary as written. No date interpretation, timezone loading or expansion.
WEEKDAY = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
DAYS = re.compile(WEEKDAY + r"(?:(?:,|\.\.)" + WEEKDAY + r")*", re.I)
CALENDAR = re.compile(r"(?:[0-9*,./~\-]+[ \t]+)?[0-9*,./]+:[0-9*,./]+(?::[0-9*,./]+)?(?:[ \t]+UTC)?")
LOCATOR = re.compile(r"Line ([1-9][0-9]{0,4}) · byte offset (0|[1-9][0-9]{0,6})")


def _valid(key, value):
    if not isinstance(value, str) or len(value) > 255 or value != value.strip(" \t"):
        return False
    if not value:
        return key in SCHEDULES
    if key == "Unit":
        return bool(UNIT.fullmatch(value))
    if key in FLAGS:
        return value.lower() in ("yes", "true", "on", "1", "no", "false", "off", "0")
    if key == "OnCalendar":
        if value.lower() in ("minutely", "hourly", "daily", "weekly", "monthly", "yearly", "quarterly", "semiannually"):
            return True
        fields = re.split("[ \t]+", value, maxsplit=1)
        if DAYS.fullmatch(fields[0]):
            return len(fields) == 1 or bool(CALENDAR.fullmatch(fields[1]))
        return bool(CALENDAR.fullmatch(value))
    if key not in (*SCHEDULES, *DURATIONS):
        return False
    pos = 0
    while pos < len(value):
        match = TIME.match(value, pos)
        if not match:
            return False
        pos = match.end()
        while pos < len(value) and value[pos] in " \t":
            pos += 1
    return True


def _locator(line, offset):
    return f"Line {line} · byte offset {offset}"


def _default(filename):
    return filename.removesuffix(".timer") + ".service"


def read(stream, emit, warn, *, check, filename):
    check()
    if len(filename) > 255 or not TIMER.fullmatch(filename):
        warn("Unsupported timer name or template. No settings indexed.")
        return
    raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        warn("Timer file exceeds 1 MiB. No settings indexed.")
        return
    section = False
    offset = 0
    settings, pending, units = [], [], []
    for number, raw_line in enumerate(BytesIO(raw), 1):
        check()
        start, offset = offset, offset + len(raw_line)
        loc = _locator(number, start)
        if number > MAX_LINES or len(raw_line) > MAX_LINE:
            warn(loc + " · timer line or count limit exceeded. No settings indexed.")
            return
        line = raw_line.removesuffix(b"\n").removesuffix(b"\r")
        if number == 1:
            line = line.removeprefix(b"\xef\xbb\xbf")
        if b"\0" in line or b"\r" in line:
            warn(loc + " · unsupported timer encoding. No settings indexed.")
            return
        line = line.strip(b" \t")
        if not line or line.startswith((b";", b"#")):
            continue
        # A continued assignment can consume a section header or a reset after intervening comments.
        if line.endswith(b"\\"):
            warn(loc + " · continued timer unit lines are unsupported. No settings indexed.")
            return
        if line.startswith(b"["):
            if not re.fullmatch(rb"\[[a-zA-Z0-9_.-]+\]", line):
                warn(loc + " · malformed unit section. No settings indexed.")
                return
            section = line == b"[Timer]"
            continue
        if not section:
            continue
        key, sep, value = line.partition(b"=")
        key = key.strip(b" \t").decode("ascii", "replace")
        if key not in KEYS:
            continue
        value = value.strip(b" \t").decode("ascii", "replace")
        valid = bool(sep) and _valid(key, value)
        if key == "Unit" and len(units) < 2:
            units.append((value if valid else None, loc))
        if not valid:
            warn(loc + " · unsupported timer setting omitted.")
            continue
        if len(settings) >= MAX_SETTINGS:
            warn(loc + " · timer setting limit exceeded. No settings indexed.")
            return
        fields = {"Timer": filename, "Directive": key, "Setting": value, "Line": number, "Byte offset": start,
                  "Context": CONTEXT}
        if key in SCHEDULES:
            if value:
                pending.append(fields)
            else:
                # systemd.timer resets both calendar and monotonic lists even across repeated [Timer] sections.
                for prior in pending:
                    prior["Reset at"] = loc
                pending.clear()
        settings.append(fields)
    if not settings:
        warn("No supported [Timer] settings found.")
        return
    if not units and len(_default(filename)) <= 255:
        target = {"Target unit": _default(filename), "Target basis": "Filename default"}
    elif len(units) == 1 and units[0][0]:
        target = {"Target unit": units[0][0], "Target basis": "Explicit Unit", "Target locator": units[0][1]}
    else:
        target = {"Target basis": "Unresolved"}
        warn("Repeated or unsupported timer target. Verify the unit manually.")
    for fields in settings:
        check()
        action = ACTION if fields["Setting"] else RESET
        emit(filename, action, _locator(fields["Line"], fields["Byte offset"]), {**fields, **target}, time=None)


def _coordinates(loc):
    match = isinstance(loc, str) and LOCATOR.fullmatch(loc)
    if match:
        line, start = map(int, match.groups())
        if line <= MAX_LINES and line <= start + 1 and start < MAX_FILE:
            return line, start


def verified(action, time, locator, path, data):
    if (action != (RESET if data.get("Setting") == "" else ACTION) or time is not None
            or not isinstance(path, str) or len(path) > 255
            or not TIMER.fullmatch(path) or path != data.get("Timer") or data.get("Context") != CONTEXT):
        return False
    line, start = data.get("Line"), data.get("Byte offset")
    key, value = data.get("Directive"), data.get("Setting")
    if (type(line) is not int or type(start) is not int or _coordinates(locator) != (line, start)
            or key not in KEYS or not _valid(key, value)):
        return False
    if "Reset at" in data:
        reset = _coordinates(data["Reset at"])
        if not reset or key not in SCHEDULES or not value or reset[0] <= line or reset[1] <= start:
            return False
    basis = data.get("Target basis")
    if basis == "Unresolved":
        return "Target unit" not in data and "Target locator" not in data
    target = data.get("Target unit")
    if not _valid("Unit", target):
        return False
    if basis == "Filename default":
        return key != "Unit" and target == _default(path) and "Target locator" not in data
    anchor = data.get("Target locator")
    return (basis == "Explicit Unit" and bool(_coordinates(anchor))
            and (anchor == locator and target == value if key == "Unit" else anchor != locator))


def match(data, value):
    if not value:
        return {"Observation": ACTION}
    return {key: value for key in ("Timer", "Target unit", "Directive") if data.get(key) == value}


def source_matches(source, timer):
    parts = source.split("/")
    return (len(parts) >= 3 and parts[-3] == "systemd" and parts[-2] in ("system", "user")
            and parts[-1] == timer and not any(p in (".", "..", "") for p in parts[1:]))


def service_leads(db, rows, service_kind):
    """Only cite one unambiguous, independently indexed sibling in this case."""
    wanted = {}
    for row in rows:
        dest = row["details"].get("Target unit", "")
        if dest.endswith(".service"):
            key = row["source"].rsplit("/", 1)[0] + "/" + dest
            wanted.setdefault(key, []).append(row)
    if not wanted:
        return
    query = """SELECT CASE WHEN length(CAST(s.path AS BLOB))<=4096 THEN s.path END,
                      CASE WHEN length(CAST(s.sha256 AS BLOB))=64 THEN s.sha256 END,
                      s.issues=0, e.id, CASE WHEN length(CAST(e.path AS BLOB))<=255 THEN e.path END,
                      CASE WHEN length(CAST(e.locator AS BLOB))<=96 THEN e.locator END,
                      e.path=e.name AND e.time IS NULL AND e.action='systemd service configured'
               FROM sources s LEFT JOIN events e ON e.source_id=s.id
               WHERE s.kind=? LIMIT ?"""
    candidates = {}
    for i, entry in enumerate(db.execute(query, (service_kind, MAX_SERVICES + 1))):
        if i == MAX_SERVICES:
            for group in wanted.values():
                for row in group:
                    row["details"]["Service review"] = "Over 4,096 service records. All service leads withheld."
            return
        source = entry[0]
        if source in wanted:
            candidates[source] = entry if source not in candidates else None
    for source, entry in candidates.items():
        if entry is None:
            continue
        _, digest, clean, event, path, loc, valid = entry
        if (not clean or not valid or type(event) is not int or not 0 < event < 2**53
                or path != source.rsplit("/", 1)[1]
                or not isinstance(digest, str) or not re.fullmatch("[0-9a-fA-F]{64}", digest) or not _coordinates(loc)):
            continue
        for row in wanted[source]:
            row["details"].update({"Service record": event, "Service source": source,
                                   "Service SHA-256": digest, "Service locator": loc})
