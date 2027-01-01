"""Read selected metadata from macOS log show --style ndjson exports.

No log tool, file lookup, message interpolation or resolution of image paths.
"""
from collections import defaultdict
import json
import re

from . import mac_crashes, review

KIND = "macOS Unified Log"
MODE = "macos-unified"
ACTION = "Unified log entry recorded"
POLICY = "Explicit timestamp offsets only. Mach ticks and timezone labels do not supply UTC."
CONTEXT = ("A boot UUID and Mach tick are recorded coordinates. A shared pair cannot identify an event "
           "or host. PIDs can recur. No message text, arguments or full image paths are indexed.")
MAX_FILE = 1 << 30
MAX_LINE = 1 << 20
MAX_LINES = 250_000
EVENTS = ("activityCreateEvent", "activityTransitionEvent", "logEvent", "signpostEvent", "stateEvent",
          "timesyncEvent", "traceEvent", "userActionEvent", "lossEvent")
LEVELS = ("Default", "Info", "Debug", "Error", "Fault")
TOKEN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:+-]{0,254}")
FIELDS = ("Event type", "Process", "PID", "Thread ID", "Subsystem", "Category", "Message type",
          "Boot UUID", "Mach timestamp", "Process image UUID", "Recorded timestamp", "Fraction digits",
          "Recorded offset", "Time basis", "Time status", "Line", "Byte offset", "Line bytes", "Context")


def _uuid(value):
    return (isinstance(value, str) and mac_crashes.UUID.fullmatch(value)
            and value != "00000000-0000-0000-0000-000000000000")


def _uint(value, bits=64):
    return type(value) is int and 0 <= value < 1 << bits


def _process(name):
    return (isinstance(name, str) and 1 <= len(name) <= 255 and name == name.strip()
            and name not in (".", "..") and all(c.isalnum() or c in " ._+-()" for c in name))


def _clock(raw):
    stamp, fields = mac_crashes.offset_clock(raw)
    reason = fields.pop("Time basis")
    fields["Time basis"] = POLICY
    fields["Time status"] = "Exact UTC" if stamp else "Undated" if reason == "No known offset" else "Invalid"
    return stamp, fields


def _locator(line, offset, size):
    return f"NDJSON line {line} · byte {offset} · {size} bytes"


def _reject(_):
    raise ValueError


def _parse(raw):
    if sum(raw.count(c) for c in (b"[", b"{", b",")) > 32768:
        raise ValueError
    text = raw.decode("utf-8")
    data = json.loads(text, object_pairs_hook=review.distinct_fields, parse_constant=_reject)
    if not isinstance(data, dict) or data.get("eventType") not in EVENTS:
        raise ValueError
    if not _uint(data.get("machTimestamp")) and not _uuid(data.get("bootUUID")):
        raise ValueError
    return data


def read(stream, emit, warn, *, check):
    offset = 0
    for line in range(1, MAX_LINES+1):
        check()
        raw = stream.readline(MAX_LINE+1)
        if not raw:
            return
        start = offset
        offset += len(raw)
        if len(raw) > MAX_LINE:
            warn(f"NDJSON line {line} · byte {start} · over 1 MiB, skipped")
            while raw and not raw.endswith(b"\n"):
                check()
                raw = stream.readline(MAX_LINE+1)
                offset += len(raw)
            continue
        loc = _locator(line, start, len(raw))
        try:
            data = _parse(raw.removeprefix(b"\xef\xbb\xbf") if line == 1 else raw)
        except (ValueError, RecursionError, OverflowError):
            warn(loc + " · invalid or unsupported Unified Log entry")
            continue
        stamp, fields = _clock(data.get("timestamp"))
        if stamp is None:
            warn(loc + " · missing, invalid or unzoned timestamp")
        fields.update({"Event type": data["eventType"], "Line": line, "Byte offset": start,
                       "Line bytes": len(raw), "Context": CONTEXT})
        if data["eventType"] == "lossEvent":
            warn(loc + " · export reports a loss event")
        for key, label in (("machTimestamp", "Mach timestamp"), ("threadID", "Thread ID"),
                           ("processID", "PID"), ("bootUUID", "Boot UUID"),
                           ("processImageUUID", "Process image UUID"), ("messageType", "Message type"),
                           ("processImagePath", "Process"), ("subsystem", "Subsystem"), ("category", "Category")):
            value = data.get(key)
            if value is None or value == "":
                continue
            if label == "PID":
                ok = _uint(value, 31)
            elif label in ("Mach timestamp", "Thread ID"):
                ok = _uint(value)
                value = str(value) if ok else None
            elif label.endswith("UUID"):
                ok = _uuid(value)
            elif label == "Message type":
                ok = value in LEVELS
            elif label == "Process":
                ok = isinstance(value, str) and value.startswith("/") and _process(value.rsplit("/", 1)[-1])
                if ok:
                    value = value.rsplit("/", 1)[-1]
            else:
                ok = isinstance(value, str) and TOKEN.fullmatch(value)
            if ok:
                fields[label] = value
            else:
                warn(loc + " · unsupported " + label + " omitted")
        emit(fields.get("Process") or fields.get("Subsystem") or data["eventType"], ACTION, loc, fields, time=stamp)
    if stream.read(1):
        warn("Unified Log line limit reached. Remaining records omitted.")


def verified(action, time, locator, path, data, *, source_size):
    line, offset, size = (data.get(k) for k in ("Line", "Byte offset", "Line bytes"))
    if (action != ACTION or data.get("Context") != CONTEXT or data.get("Event type") not in EVENTS
            or not _uint(line) or not 1 <= line <= MAX_LINES or not _uint(offset)
            or (line == 1 and offset != 0) or offset < line-1
            or not _uint(size) or not 1 <= size <= MAX_LINE
            or not _uint(source_size) or not offset+size <= source_size <= MAX_FILE
            or locator != _locator(line, offset, size)
            or path != (data.get("Process") or data.get("Subsystem") or data["Event type"])
            or not ("Mach timestamp" in data or "Boot UUID" in data)):
        return False
    stamp, fields = _clock(data.get("Recorded timestamp"))
    for key in ("Recorded timestamp", "Recorded offset", "Fraction digits", "Time basis", "Time status"):
        if type(data.get(key)) is not type(fields.get(key)) or data.get(key) != fields.get(key):
            return False
    for key in ("Mach timestamp", "Thread ID"):
        if key in data and not (isinstance(data[key], str) and re.fullmatch("0|[1-9][0-9]{0,19}", data[key])
                                and _uint(int(data[key]))):
            return False
    return (stamp == time and ("PID" not in data or _uint(data["PID"], 31))
            and ("Process" not in data or _process(data["Process"]))
            and ("Message type" not in data or data["Message type"] in LEVELS)
            and all(_uuid(data[k]) for k in ("Boot UUID", "Process image UUID") if k in data)
            and all(isinstance(data[k], str) and TOKEN.fullmatch(data[k]) for k in ("Subsystem", "Category") if k in data))


def match(data, key):
    if not key:
        return {"Observation": ACTION}
    if re.fullmatch("PID [0-9]+", key):
        if "PID" in data and key == "PID " + str(data["PID"]):
            return {"PID": str(data["PID"])}
        return {}
    if _uuid(key):
        return {k: data[k] for k in ("Boot UUID", "Process image UUID")
                if k in data and data[k].lower() == key.lower()}
    if "@" in key and "Boot UUID" in data and "Mach timestamp" in data:
        pair = data["Boot UUID"] + "@" + data["Mach timestamp"]
        if key.lower() == pair.lower():
            return {"Boot UUID and Mach timestamp": pair}
    return {k: data[k] for k in ("Process", "Subsystem", "Category", "Event type", "Message type")
            if data.get(k) == key}


def compare(records):
    groups = defaultdict(list)
    for row in records:
        data = row["details"]
        if "Boot UUID" in data and "Mach timestamp" in data:
            groups[data["Boot UUID"].lower(), data["Mach timestamp"]].append(row)
    for group in groups.values():
        citations = {(r["sha256"].lower(), r["locator"]) for r in group}
        times = {r["time"] for r in group if r["time"]}
        for row in group:
            row["details"].update({"Rows at boot and tick": len(group), "Distinct citations": len(citations),
                                   "Distinct UTC readings": len(times)})
