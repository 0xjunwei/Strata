"""Bounded Windows Error Reporting metadata. Do not follow any path in a report."""
from collections import defaultdict
import re

from . import observables, readers
from .paths import _valid as valid_reference

KIND = "Windows Error Reporting"
MODE = "wer"
ACTIONS = {"APPCRASH": "Application crash reported", "AppHangB1": "Application hang reported"}
CONTEXT = ("EventTime is the clock in the error report. Verify process lifetime, host and cause separately. "
           "Reports can be copied or updated.")
MAX_BYTES = 1 << 20
MAX_LINES = 8192
ENCODINGS = {"UTF-16 LE": ("utf-16-le", 2), "UTF-8 BOM": ("utf-8", 3), "UTF-8": ("utf-8", 0)}
UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
TICKS = re.compile(r"[0-9]{1,20}")
KEYS = ("Version", "EventType", "EventTime", "NsAppName", "ReportIdentifier")
SELECTED = {k.lower(): k for k in (*KEYS, *(f"Sig[{i}].{part}" for i in range(10) for part in ("Name", "Value")))}
SIGNATURES = ("Fault Module Name", "Exception Code")
FIELDS = ("Application", "EventType", "EventTime", "Time basis", "ReportIdentifier", *SIGNATURES,
          "Encoding", "Version", "NTFS reference", "Context")


def _filename(value):
    return (isinstance(value, str) and 1 <= len(value) <= 255 and value.isprintable()
            and value.strip() == value and not value.endswith(".") and not re.search(r'[\\/:*?"<>|]', value))


def _identifier(value):
    return (isinstance(value, str) and UUID.fullmatch(value)
            and value != "00000000-0000-0000-0000-000000000000")


def _clock(value):
    if value is None:
        return None, "Missing EventTime"
    if not isinstance(value, str) or not TICKS.fullmatch(value):
        return None, "Invalid EventTime"
    if not int(value):
        return None, "Zero EventTime"
    try:
        return readers.utc(int(value)), "EventTime · UTC FILETIME"
    except OverflowError:
        return None, "EventTime outside UTC range"


def _lines(raw, check):
    encoding = ("UTF-16 LE" if raw.startswith(b"\xff\xfe") else
                "UTF-8 BOM" if raw.startswith(b"\xef\xbb\xbf") else "UTF-8")
    codec, offset = ENCODINGS[encoding]
    try:
        text = raw[offset:].decode(codec)
    except UnicodeError:
        raise ValueError("Unsupported or damaged WER text encoding.") from None
    if "\0" in text or text.count("\n") >= MAX_LINES:
        raise ValueError("Unsupported WER framing or line count.")
    values, refs = {}, {}
    for i, line in enumerate(text.split("\n"), 1):
        check()
        content = line.removesuffix("\r")
        if "\r" in content or len(content) > 32768:
            raise ValueError("Malformed or oversized WER line.")
        key, sep, value = content.partition("=")
        canonical = SELECTED.get(key.strip().lower()) if key.isascii() else None
        if canonical:
            if not sep or key != canonical or key in values:
                raise ValueError("Ambiguous or malformed WER field.")
            values[key] = value
            refs[key] = f"{key} · line {i} · byte offset {offset}"
        offset += len(line.encode(codec)) + (2 if codec == "utf-16-le" else 1)
    return encoding, values, refs


def _signature(label, value):
    if label == "Fault Module Name":
        return _filename(value)
    return isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{8}", value)


def read(stream, emit, warn, *, check):
    check()
    raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("WER report exceeds 1 MiB.")
    encoding, values, refs = _lines(raw, check)
    event, app = values.get("EventType"), values.get("NsAppName")
    if values.get("Version") != "1" or event not in ACTIONS or not _filename(app):
        raise ValueError("Expected WER version 1, APPCRASH or AppHangB1 and a valid NsAppName.")
    time, basis = _clock(values.get("EventTime"))
    fields = {"Application": app, "EventType": event, "Version": "1", "Time basis": basis,
              "Encoding": encoding, "Context": CONTEXT}
    for key in KEYS:
        if key in refs:
            fields[key + " locator"] = refs[key]
    if "EventTime" in values and TICKS.fullmatch(values["EventTime"]):
        fields["EventTime"] = values["EventTime"]
    if time is None:
        warn(basis + ". Observation kept undated.")
    if "ReportIdentifier" in values:
        if _identifier(values["ReportIdentifier"]):
            fields["ReportIdentifier"] = values["ReportIdentifier"]
        else:
            warn("Invalid report identifier omitted.")
    # Signature order varies. Never infer a role from an index or a translated label.
    if event == "APPCRASH":
        for label in SIGNATURES:
            indices = [i for i in range(10) if values.get(f"Sig[{i}].Name") == label]
            if not indices:
                continue
            prefix = f"Sig[{indices[0]}]."
            value = values.get(prefix + "Value")
            if len(indices) != 1 or not _signature(label, value):
                warn("Ambiguous or unsupported " + label + " omitted.")
                continue
            fields[label] = value
            fields[label + " locator"] = refs[prefix + "Name"] + " / " + refs[prefix + "Value"]
    emit(app, ACTIONS[event], refs.get("EventTime", refs["EventType"]), fields, time=time)


def _position(value, key, encoding):
    if not isinstance(value, str):
        return False
    m = re.fullmatch(re.escape(key) + r" · line ([1-9][0-9]{0,3}) · byte offset (0|[1-9][0-9]{0,6})", value)
    if not m:
        return False
    line, pos = map(int, m.groups())
    start = ENCODINGS[encoding][1]
    width = 2 if encoding == "UTF-16 LE" else 1
    return line <= MAX_LINES and start + width * (line-1) <= pos < MAX_BYTES and pos % width == 0


def verified(action, time, locator, path, data):
    event, encoding = data.get("EventType"), data.get("Encoding")
    if (not isinstance(event, str) or event not in ACTIONS or ACTIONS[event] != action
            or not isinstance(encoding, str) or encoding not in ENCODINGS or data.get("Version") != "1"
            or data.get("Application") != path or not _filename(path) or data.get("Context") != CONTEXT):
        return False
    ref = data.get("NTFS reference")
    if "NTFS reference" in data and (not isinstance(ref, str) or not ref.startswith("ntfs:") or not valid_reference(ref[5:])):
        return False
    for key in KEYS:
        field = key + " locator"
        if key in ("EventTime", "ReportIdentifier") and key not in data and field not in data:
            continue
        if not _position(data.get(field), key, encoding):
            return False
    if "ReportIdentifier" in data and not _identifier(data["ReportIdentifier"]):
        return False
    if "EventTime" in data and (not isinstance(data["EventTime"], str) or not TICKS.fullmatch(data["EventTime"])):
        return False
    expected, basis = _clock(data.get("EventTime", "" if "EventTime locator" in data else None))
    if (expected != time or basis != data.get("Time basis")
            or locator != data.get("EventTime locator", data["EventType locator"])):
        return False
    for label in SIGNATURES:
        field = label + " locator"
        if label not in data and field not in data:
            continue
        if event != "APPCRASH" or not _signature(label, data.get(label)) or not isinstance(data.get(field), str):
            return False
        name, _, value = data[field].partition(" / ")
        if not any(_position(name, f"Sig[{i}].Name", encoding) and _position(value, f"Sig[{i}].Value", encoding)
                   for i in range(10)):
            return False
    return True


CITATIONS = tuple(s + " locator" for s in (*KEYS, *SIGNATURES))


def details(data):
    return {k: data[k] for k in (*FIELDS, *CITATIONS) if k in data}


def match(data, key):
    if not key:
        return {"Observation": data["EventType"]}
    if _identifier(key):
        return {"ReportIdentifier": data["ReportIdentifier"]} if data.get("ReportIdentifier", "").lower() == key else {}
    return {k: data[k] for k in ("Application", "EventType", "ReportIdentifier", *SIGNATURES)
            if k in data and observables.windows_key(data[k]) == key}


def _reference(row):
    return f"{chr(65 + row['case_index'])} R{row['id']}"


def annotate(rows):
    """Count observations within the filtered selection without assigning a host or collapsing copies."""
    copies = defaultdict(list)
    reports = defaultdict(dict)
    for row in rows:
        digest = row["sha256"].lower()
        ref = _reference(row)
        copies[digest].append(ref)
        if identifier := row["details"].get("ReportIdentifier"):
            reports[identifier.lower()].setdefault(digest, ref)
    for row in rows:
        d, digest = row["details"], row["sha256"].lower()
        same = copies[digest]
        d["Rows with same SHA-256"] = len(same)
        if len(same) > 1:
            current = _reference(row)
            d["Same SHA-256 example"] = same[1] if current == same[0] else same[0]
        if identifier := d.get("ReportIdentifier"):
            variants = reports[identifier.lower()]
            d["Distinct hashes for report ID"] = len(variants)
            if len(variants) > 1:
                d["Same ID, different hash example"] = next(ref for h, ref in variants.items() if h != digest)
