"""Static hosts-file declarations. Never consult the system resolver or infer precedence."""
from io import BytesIO
import re

from . import observables

KIND = "Hosts file mappings"
MODE = "hosts-file"
ACTION = "Static name mapping"
CONTEXT = ("Undated hosts file entries. A mapping does not establish a DNS lookup, connection, "
           "host identity or which entry took effect.")
MAX_FILE = 4 << 20
MAX_LINE = 8192
MAX_NAMES = 64
MAX_ROWS = 50000
FIELDS = ("Recorded name", "Recorded IP", "Name position", "Line", "Line offset", "Address offset",
          "Name offset", "Context")
WINDOWS = ("windows", "system32", "drivers", "etc", "hosts")
_TOKEN = re.compile(rb"[^ \t]+")
_NAME = re.compile(r"[a-zA-Z0-9.-]{1,254}")
_IP = re.compile(r"[a-fA-F0-9.:]{2,45}")


def windows_path(parts):
    return tuple(s.lower() for s in parts[-5:]) == WINDOWS


def identify(parts):
    # A partial Windows path cannot establish the location of the file.
    return tuple(parts[-2:]) == ("etc", "hosts") and (len(parts) == 2 or parts[-3].lower() != "drivers")


def _keys(name, address):
    if (not isinstance(name, str) or not _NAME.fullmatch(name)
            or not isinstance(address, str) or not _IP.fullmatch(address)):
        raise ValueError
    return observables.key("domain", name), observables.key("ip", address)


def _locator(fields):
    return f"Line {fields['Line']} · name {fields['Name position']} · byte {fields['Name offset']}"


def _label(fields):
    return fields["Recorded name"] + " · " + fields["Recorded IP"]


def read(stream, emit, warn, *, check):
    check()
    raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        warn("Hosts file exceeds 4 MiB. No mappings indexed.")
        return
    offset = count = 0
    for number, line in enumerate(BytesIO(raw), 1):
        check()
        start, offset = offset, offset + len(line)
        if number > 250000:
            warn(f"Line {number} · byte {start} · 250,000 line limit. Remaining lines omitted.")
            return
        if len(line) > MAX_LINE:
            warn(f"Line {number} · byte {start} · hosts line exceeds 8,192 bytes. Line omitted.")
            continue
        line = line.removesuffix(b"\n").removesuffix(b"\r")
        first = 3 if number == 1 and line.startswith(b"\xef\xbb\xbf") else 0
        tokens = list(_TOKEN.finditer(line.partition(b"#")[0], first))
        if not tokens:
            continue
        try:
            if not 2 <= len(tokens) <= MAX_NAMES + 1 or b"\r" in line or b"\x00" in line:
                raise ValueError
            address = tokens[0].group().decode("ascii")
            names = [token.group().decode("ascii") for token in tokens[1:]]
            for name in names:
                _keys(name, address)
        except ValueError:
            warn(f"Line {number} · byte {start} · unsupported hosts mapping. Entire line omitted.")
            continue
        if count + len(names) > MAX_ROWS:
            warn(f"Line {number} · byte {start} · 50,000 mapping limit. Remaining lines omitted.")
            return
        for position, name in enumerate(names, 1):
            fields = {"Recorded name": name, "Recorded IP": address, "Name position": position,
                      "Line": number, "Line offset": start, "Address offset": start + tokens[0].start(),
                      "Name offset": start + tokens[position].start(), "Context": CONTEXT}
            emit(_label(fields), ACTION, _locator(fields), fields, time=None)
            count += 1


def verified(action, time, locator, path, data):
    if action != ACTION or time is not None or data.get("Context") != CONTEXT:
        return False
    try:
        name, address = data["Recorded name"], data["Recorded IP"]
        _keys(name, address)
        position, line = data["Name position"], data["Line"]
        start, ip, offset = data["Line offset"], data["Address offset"], data["Name offset"]
    except (KeyError, ValueError):
        return False
    return (all(type(i) is int for i in (position, line, start, ip, offset))
            and 1 <= position <= MAX_NAMES and 1 <= line <= min(start + 1, 250000) and (line != 1 or start == 0)
            and start <= ip and ip + len(address) + 2 * position - 1 <= offset
            and offset + len(name) <= min(MAX_FILE, start + MAX_LINE)
            and _locator(data) == locator and _label(data) == path)


def query(value):
    if not value:
        return None
    try:
        return "ip", observables.key("ip", value)
    except ValueError:
        return "domain", observables.key("domain", value)


def match(data, query):
    if query is None:
        return {"Observation": ACTION}
    domain, address = _keys(data["Recorded name"], data["Recorded IP"])
    if query == ("domain", domain):
        return {"Hosts file name": data["Recorded name"]}
    if query == ("ip", address):
        return {"Hosts file address": data["Recorded IP"]}
    return {}


def annotate(rows):
    """Group the complete filtered inventory by name. Counts describe cases, never machines."""
    def key(row):
        d = row["details"]
        return _keys(d["Recorded name"], d["Recorded IP"])

    cases, addresses = {}, {}
    for row in rows:
        name, ip = key(row)
        cases.setdefault(name, set()).add(row["case_index"])
        addresses.setdefault(name, set()).add(ip)
    rows.sort(key=lambda row: (*key(row), row["case_index"], row["id"]))
    for row in rows:
        name, _ = key(row)
        row["details"]["IPs for name in selection"] = len(addresses[name])
        row["details"]["Cases listing name"] = ", ".join(chr(65 + i) for i in sorted(cases[name]))
