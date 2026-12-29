"""Selected systemd-coredump journal fields. Never open a dump or follow a recorded path."""
import re

MODE = "linux-coredumps"
ACTION = "Core dump reported"
MESSAGE = "fc2e22bc6ee647b6b90729ab34a250b1"
CONTEXT = ("UTC filters and ordering use journal reception. The crash clock is reported separately. "
           "Verify the host, boot and process independently. A report cannot establish dump availability.")
CLOCK = "COREDUMP_TIMESTAMP"
PATTERNS = {
    "MESSAGE_ID": re.compile(MESSAGE),
    CLOCK: re.compile(r"[0-9]{1,20}"),
    "COREDUMP_PID": re.compile(r"[1-9][0-9]{0,9}"),
    "COREDUMP_COMM": re.compile(r"[a-zA-Z0-9_+.@-][a-zA-Z0-9_+.@ -]{0,14}"),
    "COREDUMP_SIGNAL": re.compile(r"[1-9][0-9]{0,2}"),
    "COREDUMP_SIGNAL_NAME": re.compile(r"SIG[A-Z0-9]{1,18}"),
    "COREDUMP_CODE": re.compile(r"-?(0|[1-9][0-9]{0,9})"),
    "COREDUMP_TRUNCATED": re.compile("1"),
}
KEYS = {key.encode(): key for key in PATTERNS}
FIELDS = (*PATTERNS, *(k + " offset" for k in PATTERNS), "Offset basis", "Crash UTC", "Crash clock",
          "Crash timestamp fields", "Crash timestamp samples", "Clock review", "Core report context")
REVERSED = "Crash follows reception. Check the clocks."


def _valid(key, value):
    if not isinstance(value, str) or not PATTERNS[key].fullmatch(value):
        return False
    if key == "COREDUMP_PID":
        return int(value) < 2**31
    if key == "COREDUMP_SIGNAL":
        return int(value) <= 128
    if key == "COREDUMP_CODE":
        return -(2**31) <= int(value) < 2**31
    return key != CLOCK or int(value) < 2**64


def _clock(count, value):
    from .journal_export import unix_utc

    if count == 0:
        return None, "Missing"
    if count > 1:
        return None, "Repeated"
    if not value or not int(value):
        return None, "Invalid"
    return unix_utc(value)


def _basis(native):
    return "Native DATA object · file bytes" if native else "Export field name · file bytes"


class Fields:
    """Keep at most two short samples per key, including unavailable or binary occurrences."""
    def __init__(self):
        self.marker = False
        self.counts = {}
        self.samples = {}

    def note(self, key, raw, offset):
        name = KEYS.get(key)
        if not name:
            return
        if name == "MESSAGE_ID" and raw == MESSAGE.encode("ascii"):
            self.marker = True
        count = self.counts[name] = self.counts.get(name, 0) + 1
        if count <= 2:
            text = raw.decode("ascii") if raw and len(raw) <= 32 and raw.isascii() else None
            self.samples.setdefault(name, []).append((text, offset))

    def selected(self, loc, warn):
        if not self.marker:
            return False
        if self.counts["MESSAGE_ID"] != 1:
            warn(loc + " · repeated MESSAGE_ID. Core report fields omitted.")
            return False
        return True

    def apply(self, data, when, loc, warn, *, native):
        data.update({"Core report context": CONTEXT, "Offset basis": _basis(native)})
        for name, pairs in self.samples.items():
            value, offset = pairs[0]
            if self.counts[name] == 1 and _valid(name, value):
                data[name], data[name + " offset"] = value, offset
            elif name != CLOCK:
                warn(f"{loc} · repeated or unsupported {name} omitted.")
        count = data["Crash timestamp fields"] = self.counts.get(CLOCK, 0)
        if count > 1:
            samples = [v for v, _ in self.samples[CLOCK] if _valid(CLOCK, v)]
            if samples:
                data["Crash timestamp samples"] = ", ".join(samples)
        crash, status = _clock(count, data.get(CLOCK))
        data["Crash clock"] = status
        if crash:
            data["Crash UTC"] = crash
            if when and crash > when:
                data["Clock review"] = REVERSED
                warn(loc + " · " + REVERSED)
        else:
            warn(f"{loc} · {status} crash timestamp. Verify the core report.")


def verified(data, when, *, native):
    """Validate field roles, coordinates and clocks before typed comparisons."""
    if (data.get("MESSAGE_ID") != MESSAGE or data.get("Core report context") != CONTEXT
            or data.get("Offset basis") != _basis(native) or data.get("Compressed fields", 0) != 0):
        return False
    start, size, count = (data.get(k) for k in ("Byte offset", "Entry bytes", "Crash timestamp fields"))
    if (any(type(n) is not int for n in (start, size, count)) or start < 0 or size <= 0
            or not 0 <= count <= 1024 or (CLOCK in data and count != 1)):
        return False
    spans = []
    for name in PATTERNS:
        if name not in data and name + " offset" not in data:
            continue
        pos, value = data.get(name + " offset"), data.get(name)
        if type(pos) is not int or not _valid(name, value):
            return False
        end = pos + len(name) + 1 + len(value)
        if native:
            end += 72 if data.get("Layout") == "Compact" else 64
            if pos < 208 or pos % 8 or end > start:
                return False
        elif pos < start or end + 1 >= start + size:
            return False
        spans.append((pos, end if native else end + 1))
    spans.sort()
    if any(a[1] > b[0] for a, b in zip(spans, spans[1:])):
        return False
    if native:
        links = data.get("Data references")
        if type(links) is not int or links < len(spans) + count - int(CLOCK in data):
            return False
    if "Crash timestamp samples" in data:
        samples = data["Crash timestamp samples"]
        if count < 2 or not isinstance(samples, str) or len(samples) > 42:
            return False
        parts = samples.split(", ")
        if len(parts) > 2 or not all(_valid(CLOCK, part) for part in parts):
            return False
    crash, status = _clock(count, data.get(CLOCK))
    if data.get("Crash UTC") != crash or data.get("Crash clock") != status:
        return False
    if when is not None and not isinstance(when, str):
        return False
    reversed_clocks = crash and when and crash > when
    return data.get("Clock review") == (REVERSED if reversed_clocks else None)


def match(data, key):
    if not key:
        return {"Observation": ACTION}
    if re.fullmatch(r"PID [0-9]+", key):
        return {"COREDUMP_PID": key} if data.get("COREDUMP_PID") == key[4:] else {}
    if re.fullmatch(r"Signal [0-9]+", key):
        return {"COREDUMP_SIGNAL": key} if data.get("COREDUMP_SIGNAL") == key[7:] else {}
    if re.fullmatch("[a-fA-F0-9]{32}", key):
        boot = data.get("Boot ID")
        return {"Boot ID": boot} if isinstance(boot, str) and boot.lower() == key.lower() and int(key, 16) else {}
    role = "COREDUMP_SIGNAL_NAME" if PATTERNS["COREDUMP_SIGNAL_NAME"].fullmatch(key) else "COREDUMP_COMM"
    return {role: key} if data.get(role) == key else {}
