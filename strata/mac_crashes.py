"""Selected fields from macOS type 309 IPS reports. Never resolve executable paths."""
from datetime import datetime, timedelta
import json
import re

from . import instants, review

KIND = "macOS crash reports"
MODE = "macos-crashes"
LAUNCH = "Launch reported in crash log"
CRASH = "Crash reported"
ACTIONS = {"procLaunch": LAUNCH, "captureTime": CRASH}
CONTEXT = "Check the incident ID and source before linking records. PIDs can recur across hosts and time."
MAX_FILE = 4 << 20
MAX_HEADER = 65536
FIELDS = ("Process", "PID", "Incident", "Platform", "Report type", "Report byte offset", "Clock field",
          "Recorded timestamp", "Fraction digits", "Recorded offset", "Time basis", "Clock review",
          "Tracking timestamp", "Exception", "Signal", "Context")
UUID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
TOKENS = {"Exception": re.compile(r"EXC_[A-Z0-9_]{1,60}"), "Signal": re.compile(r"SIG[A-Z0-9]{1,20}")}
STAMP = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2})"
                   r"(?:\.([0-9]{1,9}))?(?: ?(Z|[+-][0-9]{2}:?[0-9]{2}))?")
ORDER_WARNING = "Crash precedes reported launch. Verify both clocks."


def _stamp(value):
    return STAMP.fullmatch(value) if isinstance(value, str) else None


def offset_clock(value):
    match = _stamp(value)
    if not match:
        return None, {"Time basis": "Missing or unsupported clock"}
    whole, digits, zone = match.groups()
    fields = {"Recorded timestamp": value, "Fraction digits": len(digits or "")}
    if zone:
        fields["Recorded offset"] = zone
    try:
        dt = datetime.fromisoformat(whole)
        if zone in (None, "-0000", "-00:00"):
            fields["Time basis"] = "No known offset"
            return None, fields
        if zone != "Z":
            hours, minutes = int(zone[1:3]), int(zone[-2:])
            if minutes >= 60 or hours > 14 or hours == 14 and minutes:
                raise ValueError
            dt -= timedelta(hours=hours, minutes=minutes) * (-1 if zone[0] == "-" else 1)
        if dt.year < 1601:
            raise ValueError
    except (ValueError, OverflowError):
        fields["Time basis"] = "Invalid clock or offset"
        return None, fields
    fields["Time basis"] = "Explicit offset in report"
    return dt.isoformat(timespec="seconds") + "." + instants.fraction(digits or "") + "Z", fields


def _name(value):
    return (isinstance(value, str) and 1 <= len(value) <= 255 and value.isprintable()
            and bool(value.strip()) and "/" not in value and "\\" not in value)


def _reject(_):
    raise ValueError("Invalid JSON constant")


def _object(raw):
    # Check nesting before handing the document to the platform JSON decoder.
    quoted, depth = False, 0
    for token in re.finditer(rb'\\.|["{}\[\]]', raw):
        char = token[0]
        if char == b'"':
            quoted = not quoted
        elif not quoted:
            depth += 1 if char in (b"{", b"[") else -1
            if not 0 <= depth <= 64:
                raise ValueError
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=review.distinct_fields, parse_constant=_reject)
    if not isinstance(value, dict):
        raise ValueError
    return value


def _locator(key, start):
    field = "procName" if key == "Missing captureTime" else key
    return f"Report at byte offset {start} · /{field}"


def read(stream, emit, warn, *, check):
    check()
    raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE or sum(raw.count(c) for c in b",[{") > 100000:
        raise ValueError("IPS file exceeds the size or structure limit.")
    first, newline, body = raw.partition(b"\n")
    if len(first) > MAX_HEADER or not newline:
        raise ValueError("Unsupported IPS framing or size limit exceeded.")
    body = body.lstrip(b" \r\n\t")
    start = len(raw) - len(body)
    try:
        header = _object(first.removeprefix(b"\xef\xbb\xbf"))
        if header.get("bug_type") != "309":
            raise ValueError
        check()
        report = _object(body)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Expected a type 309 IPS header and a single report object with unique keys.") from None
    check()
    platforms = [obj["platform"] for obj in (header, report) if "platform" in obj]
    if (not platforms or any(type(p) is not int or p not in (1, 6) or p != platforms[0] for p in platforms)
            or report.get("bug_type", "309") != "309"):
        raise ValueError("Unsupported or conflicting macOS crash report type or platform.")
    process = report.get("procName")
    if not _name(process):
        raise ValueError("Missing or unsupported crash report process name.")
    meta = {"Process": process, "Platform": platforms[0], "Report type": "309", "Report byte offset": start,
            "Context": CONTEXT}
    ids = [obj[key] for obj, key in ((report, "incident"), (header, "incident_id")) if key in obj]
    if ids:
        if any(not isinstance(v, str) or not UUID.fullmatch(v) or v.lower() != ids[0].lower() for v in ids):
            raise ValueError("Invalid or conflicting IPS incident identifiers.")
        meta["Incident"] = ids[0]
    if _stamp(header.get("timestamp")):
        meta["Tracking timestamp"] = header["timestamp"]
    if "pid" in report:
        pid = report["pid"]
        if type(pid) is int and 0 < pid < 2**31:
            meta["PID"] = pid
        else:
            warn("Invalid process ID omitted.")
    launch, capture = offset_clock(report.get("procLaunch")), offset_clock(report.get("captureTime"))
    if launch[0] and capture[0] and instants.key(launch[0]) > instants.key(capture[0]):
        meta["Clock review"] = ORDER_WARNING
        warn(ORDER_WARNING)
    if "procLaunch" in report:
        if launch[0] is None:
            warn("procLaunch · " + launch[1]["Time basis"])
        emit(process, LAUNCH, _locator("procLaunch", start),
             {**meta, "Clock field": "procLaunch", **launch[1]}, time=launch[0])
    if capture[0] is None:
        warn("captureTime · " + capture[1]["Time basis"])
    exception = report.get("exception", {})
    for label, key in (("Signal", "signal"), ("Exception", "type")):
        if isinstance(exception, dict) and key in exception:
            value = exception[key]
            if isinstance(value, str) and TOKENS[label].fullmatch(value):
                meta[label] = value
            else:
                warn("Unsupported exception field omitted.")
    key = "captureTime" if "captureTime" in report else "Missing captureTime"
    emit(process, CRASH, _locator(key, start), {**meta, "Clock field": key, **capture[1]}, time=capture[0])


def verified(action, time, locator, path, data):
    key, start = data.get("Clock field"), data.get("Report byte offset")
    if (not _name(path) or data.get("Process") != path or data.get("Context") != CONTEXT
            or data.get("Report type") != "309" or type(data.get("Platform")) is not int or data["Platform"] not in (1, 6)
            or type(start) is not int or not 1 <= start < MAX_FILE or locator != _locator(key, start)
            or key not in (*ACTIONS, "Missing captureTime") or action != ACTIONS.get(key, CRASH)
            or key == "Missing captureTime" and "Recorded timestamp" in data):
        return False
    if "PID" in data and (type(data["PID"]) is not int or not 0 < data["PID"] < 2**31):
        return False
    if "Incident" in data and (not isinstance(data["Incident"], str) or not UUID.fullmatch(data["Incident"])):
        return False
    if "Tracking timestamp" in data and not _stamp(data["Tracking timestamp"]):
        return False
    if "Clock review" in data and data["Clock review"] != ORDER_WARNING:
        return False
    for label, pattern in TOKENS.items():
        if label in data and (action != CRASH or not isinstance(data[label], str) or not pattern.fullmatch(data[label])):
            return False
    expected, fields = offset_clock(data.get("Recorded timestamp"))
    clocks = {k: data[k] for k in ("Time basis", "Recorded timestamp", "Recorded offset", "Fraction digits") if k in data}
    return time == expected and fields == clocks and type(data.get("Fraction digits", 0)) is int


def match(data, value):
    if not value:
        return {"Observation": data["Clock field"]}
    # A process name can itself look like a typed PID query.
    if re.fullmatch(r"PID [0-9]+", value):
        return {"PID": value} if "PID" in data and value == f"PID {data['PID']}" else {}
    roles = {k: value for k in ("Process", "Signal", "Exception") if data.get(k) == value}
    if "Incident" in data and data["Incident"].lower() == value.lower():
        roles["Incident"] = data["Incident"]
    return roles
