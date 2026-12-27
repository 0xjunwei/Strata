"""Defender Operational records. Never pair an alert, restore and setting by time.

Event meanings follow Microsoft's Defender Antivirus event reference:
https://learn.microsoft.com/defender-endpoint/troubleshoot-microsoft-defender-antivirus
"""
import re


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
DETECTIONS = {1006, 1116}
QUARANTINE = {1009, 1010, 1011, 1012}
ACTION_ERRORS = {1008, 1118, 1119}
ALERTS = DETECTIONS | ACTION_ERRORS | {1007, 1117}
_PROCESS_FIELDS = ("Resource process ID", "Resource process start (raw)")
LINK_FIELDS = frozenset(("Detection ID", "Detection Time", "Threat ID", "Threat Name", "Path",
                         *_PROCESS_FIELDS))
_ALERT_FIELDS = LINK_FIELDS | {"Action Name", "Action ID", "Error Code", "Status Code",
                              "Detection User", "Remediation User", "Severity Name", "Process Name"}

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
_DOMAIN = re.compile(r"[\w.-]{1,128}")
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


def resource_path(data):
    """Validate a stored file resource without resolving its drive or network host."""
    value = data.get("Path")
    if not isinstance(value, str) or "Path" in omitted_fields(data):
        return None
    if _path(value):
        return value
    # Older rows can retain a tagged drive resource. Preserve the existing
    # first-drive lookup without interpreting a URL segment as a file.
    first = value.partition(";")[0].removeprefix("file:_").removeprefix("containerfile:_")
    if re.match(r"[A-Za-z]:\\", first) and _path(first):
        return first
    return None


def _resources(text, out, omitted):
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
    elif len(files) > 1:
        omitted.add("Path")
    if len(processes) > 1:
        omitted.update(_PROCESS_FIELDS)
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


def _setting(meta, side):
    """Validate the stored parts against the same schema used during import."""
    key, value = meta.get(side + " setting"), meta.get(side + " value")
    target = meta.get(side + " exclusion")
    if (not isinstance(key, str) or not isinstance(value, str) or max(len(key), len(value)) > 2560
            or (target is not None and (not isinstance(target, str) or len(target) > 2048))):
        return {}
    line = key + ("\\" + target if target is not None else "") + " = " + ("" if value == "Empty" else value)
    checked = {}
    if (_assignment(line, side, checked) == "Parsed"
            and all(meta.get(k) == v for k, v in checked.items())
            and checked.get(side + " exclusion") == target):
        return checked
    return {}


def exclusion_path(meta, side):
    """Recheck one projected 5007 side before using it as a file reference."""
    if side not in ("Old", "New") or meta.get(side + " field") != "Parsed":
        return None
    fields = _setting(meta, side)
    target = fields.get(side + " exclusion")
    if (target and fields.get(side + " exclusion type") in ("Paths", "TemporaryPaths", "Processes")
            and _path(target)):
        return target
    return None


def omitted_fields(data):
    """Read only known omission labels from a stored row."""
    value = data.get("Defender fields omitted")
    return _ALERT_FIELDS.intersection(value.split(", ")) if isinstance(value, str) else set()


_INVALID_CLOCK = "Unusable Defender Detection Time. Check the original event before associating records."


def _clock_fields(value):
    """Preserve only clock-shaped text. A missing clock makes no time claim."""
    from .evtx import clock_literal, logged_utc

    if value in (None, "", "-"):
        return {}
    if logged_utc(value):
        return {"Detection Time": value}
    result = {"Detection Time status": _INVALID_CLOCK}
    if clock_literal(value):
        result["Detection Time (raw)"] = value
    return result


def detection_clock(data):
    """Recheck indexed clocks without promoting an invalid literal to an instant."""
    from .evtx import clock_literal

    if "Detection Time" in omitted_fields(data):
        return {}
    if "Detection Time status" in data or "Detection Time (raw)" in data:
        result = {"Detection Time status": _INVALID_CLOCK}
        if clock_literal(raw := data.get("Detection Time (raw)")):
            result["Detection Time (raw)"] = raw
        return result
    return _clock_fields(data.get("Detection Time"))


def alert_citation(code, data, names):
    """Recheck alert fields for a compact report, including legacy case rows."""
    if type(code) is not int or code not in ALERTS:
        return {}
    fields = project(code, data, names)
    result = {k: v for k, v in fields.items() if k in _ALERT_FIELDS and k != "Detection Time"}
    result.update(detection_clock(data))
    _resource_context(data, result)
    omitted = omitted_fields(data) | omitted_fields(fields)
    if omitted:
        for key in omitted:
            result.pop(key, None)
        result["Defender fields omitted"] = ", ".join(sorted(omitted))
    return result


def _resource_context(data, result):
    if "Path" in result and data.get("Resource type") in ("file", "containerfile"):
        result["Resource type"] = data["Resource type"]
    pid, start = (data.get(k) for k in _PROCESS_FIELDS)
    if (type(pid) is int and 0 < pid <= 0xffffffff and isinstance(start, str)
            and re.fullmatch("[0-9]{1,19}", start) and 0 < int(start) <= 0x7fffffffffffffff):
        result.update(zip(_PROCESS_FIELDS, (pid, start)))


CITATION_FIELDS = (
    "Detection ID", "Detection Time", "Detection Time (raw)", "Detection Time status",
    "Threat Name", "Threat ID", "Severity Name", "Resource type", "Path", *_PROCESS_FIELDS,
    "Process Name", "Detection User", "Action Name", "Action ID", "Remediation User",
    "Status Code", "Error Code", "User", "Domain", "SID", "Security_UserID", "Defender fields omitted",
    *(side + " " + field for side in ("Old", "New", "Blocked")
      for field in ("field", "setting", "value", "exclusion type", "exclusion")),
    "Defender interpretation",
)


def _event_code(data):
    code = data.get("Event ID")
    provider, channel = data.get("Provider"), data.get("Channel")
    if (type(code) is not int or code not in ACTIONS or data.get("Category") != "Defender"
            or not isinstance(provider, str) or not provider.isascii() or provider.lower() != PROVIDER):
        return None
    if code in STRICT and not (isinstance(channel, str) and channel.isascii() and channel.lower() == CHANNEL):
        return None
    return code


def account_fields(data, names):
    """Recheck only the roles used by account lookups, including in older cases."""
    code = _event_code(data)
    if code is None:
        return {}
    roles = {"Security_UserID": _SID}
    if code in ALERTS:
        roles.update({"Detection User": _ACCOUNT, "Remediation User": _ACCOUNT})
    elif code in QUARANTINE:
        roles.update(User=_ACCOUNT, Domain=_DOMAIN, SID=_SID)
    omitted = omitted_fields(data)
    return {key: value for key, pattern in roles.items()
            if key not in omitted and names.get(key.lower()) == key
            and isinstance(value := data.get(key), str) and len(value) <= 256 and value != "-" and pattern.fullmatch(value)
            and not _PRIVATE.search(value)}


def citation(data, names):
    """Keep the reported operation, its own roles and the limits of that observation."""
    code = _event_code(data)
    if code is None:
        return {}
    fields = {}
    if code in ALERTS:
        fields = alert_citation(code, data, names)
        fields["Defender interpretation"] = (
            "Use the logged time for event order. A detection or action cannot establish execution, "
            "successful remediation or later containment. A resource PID can be reused.")
    elif code in QUARANTINE:
        fields = project(code, data, names)
        _resource_context(data, fields)
        fields["Defender interpretation"] = (
            "Defender reported a failed quarantine operation. Verify subsequent activity." if code in (1010, 1012)
            else "Verify the quarantine operation against its resource. Check separately for execution or other copies.")
    elif code in (5007, 5013):
        for side in (("Blocked",) if code == 5013 else ("Old", "New")):
            label = side + " field"
            state = data.get(label)
            if state in ("Missing", "Ambiguous", "Empty", "Withheld"):
                fields[label] = state
            elif state == "Parsed":
                # Recheck the projected setting rather than exposing the raw assignment.
                checked = _setting(data, side)
                fields[label] = "Parsed" if checked else "Withheld"
                fields.update(checked)
        fields["Defender interpretation"] = (
            "A blocked request cannot establish a setting change." if code == 5013 else
            "A configuration record alone cannot establish who made the change or whether the resource ran.")
    # The event header SID never supplies a missing payload identity.
    fields.update(account_fields(data, names))
    return {key: fields[key] for key in CITATION_FIELDS if key in fields}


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
    omitted = set()
    _resources(get("Path"), out, omitted)
    if code in ALERTS:
        omitted.update(k for k in _ALERT_FIELDS if names.get(k.lower(), k) != k)
        if omitted:
            out["Defender fields omitted"] = ", ".join(sorted(omitted))

    if code in QUARANTINE:
        # Keep the labels supplied by this specific event. A service SID from
        # the event header is not a fallback for an absent payload identity.
        copy("Domain", _DOMAIN)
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
    out.update(_clock_fields(get("Detection Time")))
    process = get("Process Name")
    if isinstance(process, str) and _path(process) and process.lower().endswith(".exe"):
        out["Process Name"] = process
    return out
