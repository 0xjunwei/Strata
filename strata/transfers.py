"""Read MEGAsync transfer messages without collecting account or SDK payloads.

The MM/DD clock omits both year and zone. Use it on the UTC timeline only
when distinct server timestamps corroborate that interpretation within the
same log segment and date. Retain the literal time and supporting locations.
"""
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta


KIND = "Cloud transfers"
CLOCK_POLICY = ("Client clock without year or zone. UTC and year require two distinct same-day "
                "SDK replies with different node timestamps within 120 seconds of their response clocks. "
                "Conflicting years remain undated.")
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


@dataclass(frozen=True)
class _Reply:
    year: int
    clock: str
    locator: str
    epochs: tuple[int, ...]

    def reference(self, epoch):
        return f"{self.locator} · ts {epoch} · response clock {self.clock} · candidate year {self.year}"


def _consider(day, reply):
    # Keep at most two replies per date. One different year vetoes a
    # previously corroborated year, even if both were in the same reply.
    if not day:
        day.append(reply)
        return
    first = day[0]
    if first.year != reply.year:
        day[1:] = [reply]
    elif len(day) == 1:
        # Replayed responses with the same clock and same matching epochs
        # add no independent evidence. Ignore node order and fractional padding.
        if first.clock.rstrip("0") == reply.clock.rstrip("0") and first.epochs == reply.epochs:
            return
        if len(first.epochs) > 1 or first.epochs != reply.epochs:
            day.append(reply)


def _anchor(raw, locator, payload, dates):
    """Only consider integer node timestamps in structured SDK replies."""
    try:
        items = json.loads(payload, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return
    candidates = defaultdict(set)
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
                    candidates[year].add(epoch)
    for year, epochs in sorted(candidates.items()):
        _consider(dates.setdefault(raw[:5], []), _Reply(year, raw, locator, tuple(sorted(epochs))))


def _interpret(raw, day, details):
    if not day:
        details["Time status"] = "No same-day reference"
        return None
    first = day[0]
    a = first.epochs[0]
    if len(day) == 1:
        details["Time status"] = "Insufficient independent references"
        details["Year evidence"] = [first.reference(a)]
        return None
    second = day[1]
    b = second.epochs[0]
    # Do not commit to the first epoch in a multi-node reply. If the
    # second reply repeats it, either reply may supply the other epoch.
    if first.year == second.year and a == b:
        if len(first.epochs) > 1:
            a = first.epochs[1]
        else:
            b = second.epochs[1]
    details["Year evidence"] = [first.reference(a), second.reference(b)]
    if first.year != second.year:
        details["Time status"] = "Conflicting years"
        return None
    stamp = _date(first.year, raw).isoformat(timespec="microseconds") + "0Z"
    details.update({"Time status": "Inferred UTC", "Inferred year": first.year,
                    "Time basis": "UTC and year inferred from distinct same-day SDK replies and node epochs "
                                  "within 120 seconds of each response clock. No skew adjustment."})
    return stamp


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


def client_action(details):
    """Recognize only the combinations of state and evidence emitted by this client reader."""
    if details.get("Client") != "MEGAsync" or details.get("Name scope") != "Client filename only":
        return None
    direction, state = details.get("Direction"), details.get("Transfer state")
    if direction not in ("Upload", "Download") or state not in (*_STATES.values(), "completed"):
        return None
    if direction == "Download" and state == "finished":
        return None
    explicit = direction == "Upload" and state == "completed"
    if details.get("Evidence") == ("Upload complete" if explicit else "Transfer callback"):
        return f"{direction} {state}"
    return None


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
        stamp = _interpret(raw, dates.get(raw[:5]), details)
        if not stamp:
            details["Time basis"] = "No unique corroborated year and zone. Unplaced client clock."
            if raw[:5] not in undated:
                warn(f"{locator}: {details['Time status']}. Review undated transfers.")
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
