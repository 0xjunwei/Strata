"""Read MEGAsync transfer messages without collecting account or SDK payloads.

The MM/DD clock omits both year and zone. Use it on the UTC timeline only
when distinct server timestamps corroborate that interpretation within the
same log segment and date. Retain the literal time and supporting locations.
"""
import json
import re
from datetime import datetime, timedelta


KIND = "Cloud transfers"
_MAX_LINE = 128 * 1024
_MAX_EVENTS = 32_768
_MAX_NAMES = 8 * 1024 * 1024
_CLOCK = re.compile(r"([0-9]{2}/[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{1,6}) +"
                    r"[0-9]{1,20} +([A-Z]{1,5}) +(.+)")
_RESPONSE = re.compile(r"cs Received [0-9]+: (\[.+\]) \(at ds: [0-9]+\) \[\w+\.cpp:[0-9]+\]")
_CALLBACK = re.compile(r"Transfer \((UPLOAD|DOWNLOAD)\) (starting|finished|failed|cancelled)\. "
                       r"File: (.+) \[megaapi_impl\.cpp:[0-9]+\]")
_COMPLETE = re.compile(r"Upload complete: (.+) ([0-9]{1,20}) \[transfer\.cpp:[0-9]+\]")
_EPOCH = datetime(1970, 1, 1)
_STATES = {"starting": "started", "finished": "finished", "failed": "failed", "cancelled": "cancelled"}


def _unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("Duplicate field")
    return obj


def _date(year, raw):
    return datetime.fromisoformat(f"{year:04d}-{raw[:2]}-{raw[3:5]}T{raw[6:]}")


def _anchor(raw, locator, payload, dates):
    """Only consider integer node timestamps in structured SDK replies."""
    try:
        items = json.loads(payload, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return
    candidates = set()
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("f"), list):
            continue
        for node in item["f"]:
            epoch = node.get("ts") if isinstance(node, dict) else None
            if type(epoch) is not int or not 0 < epoch < 253402300800:
                continue
            moment = _EPOCH + timedelta(seconds=epoch)
            for year in (moment.year-1, moment.year, moment.year+1):
                try:
                    when = _date(year, raw)
                except ValueError:
                    continue
                if abs((moment - when).total_seconds()) <= 120:
                    candidates.add((year, epoch))
    if not candidates:
        return
    # One reply can list hundreds of historical files. Count at most one
    # vote per reply, and never discard a conflicting candidate year.
    day = dates.setdefault(raw[:5], {})
    for year, epoch in sorted(candidates):
        if day and year not in day:
            day[None] = None
            return
        seen = day.setdefault(year, {})
        if len(seen) < 2 and epoch not in seen and locator not in seen.values():
            seen[epoch] = locator


def _lines(stream, check, warn):
    line = offset = 0
    while raw := stream.readline(_MAX_LINE + 1):
        check()
        line += 1
        locator = f"Line {line} · offset {offset}"
        offset += len(raw)
        if len(raw) > _MAX_LINE:
            warn(f"{locator}: oversized client log line skipped")
            while not raw.endswith(b"\n") and (raw := stream.readline(_MAX_LINE)):
                check()
                offset += len(raw)
            continue
        try:
            text = raw.removesuffix(b"\n").removesuffix(b"\r").decode("utf-8-sig" if line == 1 else "utf-8")
        except UnicodeDecodeError:
            warn(f"{locator}: invalid UTF-8 in client log")
            continue
        yield locator, text


def _record(message, level):
    if match := _COMPLETE.fullmatch(message):
        if level == "DBG":
            return "Upload", "completed", match[1]
    elif match := _CALLBACK.fullmatch(message):
        direction, state, name = match.groups()
        if level == "INFO" or (state in ("failed", "cancelled") and level in ("ERR", "WARN")):
            return direction.title(), _STATES[state], name


def _flush(rows, dates, emit, warn, check):
    undated = set()
    for name, direction, state, raw, locator, details in rows:
        check()
        stamp = None
        day = dates.get(raw[:5], {})
        if len(day) == 1 and len(next(iter(day.values()))) == 2:
            year, anchors = next(iter(day.items()))
            try:
                stamp = _date(year, raw).isoformat(timespec="microseconds") + "0Z"
            except ValueError:
                pass
            if stamp:
                details.update({"Time basis": "UTC and year inferred from same-day SDK node epochs "
                                              "within 120 seconds of each response clock. No skew adjustment.",
                                "Inferred year": year,
                                "Year evidence": [f"{loc} · ts {ts}" for ts, loc in anchors.items()]})
        if not stamp:
            details["Time basis"] = "No unique corroborated year and zone. Unplaced client clock."
            if raw[:5] not in undated:
                warn(f"{locator}: insufficient or conflicting time references. Review undated transfers.")
                undated.add(raw[:5])
        emit(name, f"{direction} {state}", locator, details, time=stamp)


def read(f, emit, warn, *, check=lambda: None):
    """Separate file actions from chunk progress. Do not infer local paths."""
    rows, dates, pending = [], {}, {}
    names = 0
    for locator, text in _lines(f, check, warn):
        if re.fullmatch(r"-{3,} [A-Za-z]+ start -{3,}", text):
            _flush(rows, dates, emit, warn, check)
            rows, dates, pending = [], {}, {}
            names = 0
            continue
        candidate = any(word in text for word in ("Transfer (UPLOAD)", "Transfer (DOWNLOAD)", "Upload complete:"))
        if not candidate and "cs Received " not in text:
            continue
        match = _CLOCK.fullmatch(text)
        if not match:
            if candidate:
                warn(f"{locator}: invalid transfer line")
            continue
        raw, level, message = match.groups()
        try:
            when = _date(2000, raw)
        except ValueError:
            if candidate:
                warn(f"{locator}: invalid client clock")
            continue
        if level == "DBG" and (reply := _RESPONSE.fullmatch(message)):
            _anchor(raw, locator, reply[1], dates)
            continue
        record = _record(message, level)
        if not record:
            if message.startswith(("Transfer (UPLOAD)", "Transfer (DOWNLOAD)", "Upload complete:")):
                warn(f"{locator}: unrecognized transfer message")
            continue
        direction, state, name = record
        if (len(name) > 1024 or not name.isprintable() or not name.strip() or name in (".", "..")
                or any(c in name for c in '/\\:*?"<>|') or " [megaapi_impl.cpp:" in name):
            warn(f"{locator}: invalid or ambiguous transfer name")
            continue
        if direction == "Upload":
            # A matching finish callback is another message about the same
            # name, not a second completed upload. Do not join on a partial
            # match, on a reused name with competing candidates, or across days.
            if state == "completed":
                pending[name] = (when, len(rows)) if name not in pending else None
            elif state == "finished":
                prior = pending.pop(name, None)
                if (prior and prior[0].date() == when.date()
                        and 0 <= (when - prior[0]).total_seconds() <= 5):
                    rows[prior[1]][5]["Client callback"] = f"{locator} · {raw} · same name within 5 seconds"
                    continue
            else:
                pending.pop(name, None)
        elif state == "finished":
            state = "completed"
        names += len(name.encode("utf-8"))
        if len(rows) >= _MAX_EVENTS or names > _MAX_NAMES:
            warn(f"{locator}: client log buffer limit reached. Remaining lines omitted.")
            break
        details = {"Client": "MEGAsync", "Direction": direction, "Transfer state": state,
                   "Recorded time": raw, "Time precision": f"{len(raw.partition('.')[2])} fractional digits",
                   "Evidence": "Upload complete" if direction == "Upload" and state == "completed"
                   else "Transfer callback", "Name scope": "Client filename only"}
        rows.append((name, direction, state, raw, locator, details))
    _flush(rows, dates, emit, warn, check)
