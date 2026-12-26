"""Defender Operational records. Never pair an alert, restore and setting by time.

Event meanings follow Microsoft's Defender Antivirus event reference:
https://learn.microsoft.com/defender-endpoint/troubleshoot-microsoft-defender-antivirus
"""
import re
from datetime import datetime


PROVIDER = "microsoft-windows-windows defender"
CHANNEL = PROVIDER + "/operational"
ACTIONS = {
    1006: "Threat detected", 1007: "Threat action recorded", 1008: "Threat action error",
    1009: "Item restored from quarantine", 1010: "Quarantine restore failed",
    1011: "Item deleted from quarantine", 1012: "Quarantine deletion failed",
    1116: "Threat detected", 1117: "Threat action recorded",
    1118: "Threat action error", 1119: "Critical threat action error",
    5000: "Real-time protection enabled", 5001: "Real-time protection disabled",
    5007: "Defender configuration changed",
    5009: "Malware and potentially unwanted software scanning enabled",
    5010: "Malware and potentially unwanted software scanning disabled",
    5011: "Virus scanning enabled", 5012: "Virus scanning disabled",
    5013: "Tamper protection blocked a change",
}
# Preserve compatible forwarded detection records. Require the original
# provider and channel for all actions and configuration interpretations.
STRICT = set(ACTIONS) - {1006, 1116}

_ROOT = re.compile(
    r"(?:(?:HKLM|HKEY_LOCAL_MACHINE)\\SOFTWARE\\(?:Policies\\)?Microsoft\\Windows Defender|Default|N/A)\\",
    re.ASCII | re.I)
_SETTING = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_. -]{0,126}[A-Za-z0-9_]|[A-Za-z0-9_]")
_EXCLUSIONS = {"paths": "Paths", "temporarypaths": "TemporaryPaths", "processes": "Processes",
               "extensions": "Extensions"}
_PRIVATE = re.compile(r"password|passwd|credential|access[ _-]?token|secret|api[ _-]?key|bearer ", re.I)
_SCALAR = re.compile(r"0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10}|[Tt]rue|[Ff]alse")
_GUID = re.compile(r"(\{)?[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}(?(1)\})")
_SID = re.compile(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}")
_ACCOUNT = re.compile(r"[\w.$@' ()-]{1,128}(?:\\[\w.$@' ()-]{1,128})?")
_LABEL = re.compile(r"[\w][\w.() -]{0,95}")
_NAME = re.compile(r"[\w.-]+(?::[\w.-]+/[\w.!+@-]+)?", re.ASCII)
_BAD_PATH = re.compile(r'[:*?"/<>|;&\x00-\x1f=]|(?:^|\s)[-+/]\S|\.(?:exe|cmd|bat|com|ps1)\s', re.I)
_RESOURCE = re.compile(r"(file|containerfile|url|process|regkey|regkeyvalue|runkey|webfile|behavior):(.+)", re.I | re.ASCII)
_PROCESS = re.compile(r"_pid:([0-9]{1,10}),ProcessStart:([0-9]{1,19})")


def _path(text):
    """Check the literal path. Keep extended drive prefixes, never expand variables."""
    if len(text) > 2048 or not text.isprintable() or _PRIVATE.search(text):
        return False
    raw = text.removeprefix("\\\\?\\")
    if re.match(r"[A-Za-z]:\\", raw):
        rest = raw[3:]
    elif raw.startswith("\\\\") and re.match(r"\\\\[\w.-]+\\[^\\]+", raw):
        rest = raw[2:]
    else:
        return False
    if _BAD_PATH.search(rest):
        return False
    return not rest or all(part and part.strip() == part and not part.endswith(".") and len(part) <= 255
                           for part in rest.removesuffix("\\").split("\\"))


def _resources(text, out):
    """Extract one file resource. Never search inside a URL for a filename."""
    if not isinstance(text, str) or len(text) > 8192 or not text.isprintable() or text.count(";") > 15:
        return
    if _path(text):
        out["Path"] = text
        return
    files, processes = [], []
    previous = ""
    for segment in text.split(";"):
        # An unspaced semicolon can belong to the previous URL itself.
        if previous in ("url", "webfile") and not segment.startswith(" "):
            return
        match = _RESOURCE.fullmatch(segment.lstrip(" "))
        if not match:
            return
        previous = match[1].lower()
        if previous in ("file", "containerfile"):
            if not match[2].startswith("_") or not _path(match[2][1:]):
                return
            files.append((previous, match[2][1:]))
        elif previous == "process":
            processes.append(match[2])
    if len(files) == 1:
        out["Resource type"], out["Path"] = files[0]
    if len(processes) == 1 and (p := _PROCESS.fullmatch(processes[0])):
        if 0 < int(p[1]) <= 0xffffffff and 0 < int(p[2]) <= 0x7fffffffffffffff:
            out["Resource process ID"] = int(p[1])
            out["Resource process start (raw)"] = p[2]


def _assignment(line, side, fields):
    if not isinstance(line, str) or len(line) > 2560 or not line.isprintable() or _PRIVATE.search(line):
        return "Withheld"
    if not line:
        return "Empty"
    root = _ROOT.match(line)
    if not root or line.count(" = ") != 1:
        return "Withheld"
    left, value = line.split(" = ")
    parts = left[root.end():].split("\\", 2)
    if parts[0].casefold() == "exclusions":
        if len(parts) != 3 or not (kind := _EXCLUSIONS.get(parts[1].casefold())):
            return "Withheld"
        target = parts[2]
        if kind == "Extensions":
            valid = re.fullmatch(r"\.?[\w-]{1,64}", target)
        elif kind == "Processes" and re.fullmatch(r"[\w.-]{1,120}\.exe", target, re.I):
            valid = True
        else:
            valid = _path(target) and (kind != "Processes" or target.lower().endswith(".exe"))
        if not valid:
            return "Withheld"
        fields[side + " exclusion type"] = kind
        fields[side + " exclusion"] = target
        left = left[:-len(target)-1]
    else:
        names = left[root.end():].split("\\")
        if len(names) > 12 or not all(_SETTING.fullmatch(name) for name in names):
            return "Withheld"
    fields[side + " setting"] = left
    if side == "Blocked":
        value = value.removesuffix("(Not Applicable)")
    if value and (not _SCALAR.fullmatch(value) or (value.isdigit() and int(value) > 0xffffffff)):
        return "Withheld"
    fields[side + " value"] = value or "Empty"
    return "Parsed"


def exclusion_path(meta, side):
    """Recheck one projected 5007 side before using it as a file reference."""
    if side not in ("Old", "New") or meta.get(side + " field") != "Parsed":
        return None
    target = meta.get(side + " exclusion")
    kind = meta.get(side + " exclusion type")
    key = meta.get(side + " setting")
    value = meta.get(side + " value")
    if (kind not in ("Paths", "TemporaryPaths", "Processes") or not isinstance(key, str)
            or not isinstance(value, str) or not isinstance(target, str) or not _path(target)
            or max(len(key), len(value), len(target)) > 2560):
        return None
    checked = {}
    line = key + "\\" + target + " = " + ("" if value == "Empty" else value)
    if (_assignment(line, side, checked) == "Parsed" and side + " exclusion" in checked
            and all(meta.get(k) == v for k, v in checked.items())):
        return target
    return None


def project(code, data, names):
    """Only store named, unambiguous fields. Missing, blank and withheld differ."""
    out = {}

    def get(key):
        return data.get(key) if names.get(key.lower()) == key else None

    def copy(key, pattern):
        raw = get(key)
        if (type(raw) in (int, str) and 0 < len(str(raw)) <= 256 and str(raw) != "-"
                and pattern.fullmatch(str(raw)) and not _PRIVATE.search(str(raw))):
            out[key] = raw

    def side(label, key):
        if key.lower() not in names:
            status = "Missing"
        elif names[key.lower()] != key:
            status = "Ambiguous"
        else:
            fields = {}
            status = _assignment(get(key), label, fields)
            if status == "Parsed":
                out.update(fields)
        out[label + " field"] = status

    for key in ("Level", "Execution_ProcessID", "Execution_ThreadID"):
        copy(key, re.compile(r"[0-9]{1,10}"))
    copy("Security_UserID", _SID)
    copy("Correlation_ActivityID", _GUID)
    copy("Product Name", _LABEL)
    if code == 5007:
        side("Old", "Old Value")
        side("New", "New Value")
    elif code == 5013:
        side("Blocked", "Value")
    if code >= 5000:
        return out

    copy("Threat Name", _NAME)
    copy("Threat ID", re.compile(r"[0-9]{1,20}"))
    for key in ("Severity Name", "Category Name"):
        copy(key, _LABEL)
    copy("Error Code", re.compile(r"0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10}"))
    _resources(get("Path"), out)

    if code in (1009, 1010, 1011, 1012):
        # Keep the labels supplied by this specific event. A service SID from
        # the event header is not a fallback for an absent payload identity.
        copy("Domain", re.compile(r"[\w.-]{1,128}"))
        copy("User", _ACCOUNT)
        copy("SID", _SID)
        return out

    for key in ("Action Name", "Source Name"):
        copy(key, _LABEL)
    for key in ("Detection User", "Remediation User"):
        copy(key, _ACCOUNT)
    for key in ("Action ID", "Status Code"):
        copy(key, re.compile(r"[0-9]{1,10}"))
    copy("Detection ID", _GUID)
    stamp = get("Detection Time")
    if isinstance(stamp, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?Z", stamp):
        try:
            datetime.fromisoformat(stamp)
        except ValueError:
            pass
        else:
            out["Detection Time"] = stamp
    process = get("Process Name")
    if isinstance(process, str) and _path(process) and process.lower().endswith(".exe"):
        out["Process Name"] = process
    return out
