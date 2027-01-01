"""Read selected Volatility 3 CSV exports. Never open or interpret a memory image."""
import codecs
import csv
import ipaddress
import ntpath
import re
from datetime import datetime, timezone

from . import instants, raw_memory


_HEADERS = {
    "linux": {"offset(v)", "pid", "tid", "ppid", "comm", "uid", "gid", "euid", "egid", "creationtime"},
    "mac": {"offset", "name", "pid", "uid", "gid", "starttime", "ppid"},
    "handles": {"pid", "process", "offset", "handlevalue", "type", "grantedaccess", "name"},
    "svcscan": {"offset", "pid", "start", "state", "type", "name", "display"},
    "malfind": {"pid", "process", "startvpn", "endvpn", "protection", "tag"},
    "pslist": {"pid", "ppid", "imagefilename"},
    "sessions": {"sessionid", "sessiontype", "processid", "process", "username"},
    "dlllist": {"pid", "process", "base", "size", "name", "path"},
    # Both Volatility network plugins emit this schema. Retain the source
    # filename as provenance instead of inferring which plugin produced it.
    "network": {"proto", "localaddr", "localport", "foreignaddr", "foreignport",
                "state", "pid", "owner"},
}
_ABSENT = {"", "-", "--", "n/a", "not applicable", "unreadable", "unparsable"}
_ROW_LIMIT = 64 * 1024
_SKIP_LIMIT = 4 * 1024**2
_CONTENT = re.compile(r'[^,"\r\n]+')
CSV_FIELDS = ("CSV first line", "CSV last line", "CSV byte offset", "CSV row bytes")
_UNIX_ROWS = 250_000
_UNIX_BYTES = 128 << 20
UNIX_ACTIONS = {"linux": "Linux memory task observed", "mac": "macOS memory process observed"}
NETWORK = "Memory network endpoint"
SOCKET_FIELDS = ("Platform", "Task name", "PID", "TID", "NetNS", "FD", "Family", "Socket type",
                 "Offset", "Protocol", "State", "Local address", "Local port", "Foreign address",
                 "Foreign port", "Direction", "CSV method", "Context")
DESCRIPTOR = "Memory descriptor observed"
_DESCRIPTOR_FILE = re.compile(r"(?:^|[._ -])(linux|mac)\.lsof(?:\.lsof)?\.csv\Z")
_DESCRIPTOR_HEADERS = {
    "linux": {"pid", "tid", "process", "fd", "path", "device", "inode", "type", "mode",
              "changed", "modified", "accessed", "size"},
    "mac": {"pid", "filedescriptor", "filepath"},
}
_INODE_CLOCKS = ("changed", "modified", "accessed")
_CLOCK_COLUMNS = {"created", "createtime", "exittime", "loadtime", "creationtime", "starttime", *_INODE_CLOCKS}
_CLOCK_MARKERS = {"unreadable", "unparsable"}
CLOCK_ROLES = ("Creation", "Load", "Exit", *("Inode " + key for key in _INODE_CLOCKS))
_DESCRIPTOR_CONTEXT = ("Descriptor snapshot. A label can refer to a pipe, socket or deleted name. "
                       "Inode times cannot date the open or establish who accessed the file.")
_SOCKET_FILE = re.compile(r"(?:^|[._ -])(?:(linux)\.sockstat(?:\.sockstat)?|(mac)\.netstat(?:\.netstat)?)\.csv\Z")
_SOCKET_HEADERS = {
    "linux": {"netns", "processname", "pid", "tid", "fd", "sockoffset", "family", "type", "proto",
              "sourceaddr", "sourceport", "destinationaddr", "destinationport", "state", "filter"},
    "mac": {"offset", "proto", "localip", "localport", "remoteip", "remoteport", "state", "process"},
}
UNIX_FIELDS = ("Platform", "Task name", "TID", "UID", "GID", "EUID", "EGID", "PID", "PPID", "Context", "CSV method")
KERNEL = "Kernel module observed"
KERNEL_FIELDS = ("Platform", "Kernel module", "Offset", "Module base", "Module size",
                 "Code size", "Size (bytes)", "CSV method", "Module name basis")
_MODULE_FILE = re.compile(r"(?:^|[._ -])(?:(windows)\.(modules|modscan)(?:\.\2)?|(linux|mac)\.lsmod(?:\.lsmod)?)\.csv\Z",
                          re.ASCII | re.I)
NAME_BASIS = "Literal CSV field"


def windows_module_source(path):
    """Match only the source label. Never resolve it on the examiner's filesystem."""
    if not isinstance(path, str) or not path.isprintable() or len(path) > 4096:
        return None
    name = ntpath.basename(path)
    match = _MODULE_FILE.search(name)
    if match and match[1]:
        return path[:len(path)-len(name)+match.start(1)], match[2].lower()
    return None


_MODULE_HEADERS = {
    "windows": {"offset", "base", "size", "name", "path", "fileoutput"},
    "linux": {"offset", "modulename", "codesize", "taints", "loadarguments", "fileoutput"},
    "mac": {"offset", "name", "size"},
}


def supported(name):
    """Match e.g. ws-pslist.csv and windows.pslist.PsList.csv."""
    label = ntpath.basename(name)
    name = label.casefold()
    return bool(_DESCRIPTOR_FILE.search(name) or _MODULE_FILE.search(label) or _SOCKET_FILE.search(name) or re.search(
        r"(?:^|[._ -])(?:pslist|psscan|pstree|sessions|netscan|netstat|dlllist|handles|svcscan|malfind)\.csv\Z", name))


class _CSVLimit(csv.Error):
    """Only fixed reader messages may reach the source inventory."""


def _rows(stream, check, report, limit=None):
    """Use one strict CSV parser, even when discarding an oversized record.

    Past the indexing limit, replace runs of ordinary text with one nonempty
    marker. Quotes, commas and physical line endings reach the same parser
    unchanged. No part of that row is returned for field interpretation.
    """
    offset = start = 0
    first = 1
    header = True
    binary = True
    structural = 0

    def chunk():
        nonlocal offset, binary
        check()
        raw = stream.readline(_ROW_LIMIT + 1)
        if raw:
            binary = isinstance(raw, bytes)
            offset += len(raw)
            if limit is not None and offset > limit:
                raise _CSVLimit("Export exceeds byte limit")
            if offset - start > _SKIP_LIMIT:
                raise _CSVLimit("Record exceeds safe skip limit")
        return raw

    def lines():
        nonlocal structural
        while raw := chunk():
            if offset - start <= _ROW_LIMIT:
                line = raw.decode("utf-8") if binary else raw
                yield line.removeprefix("\ufeff") if offset == len(raw) else line
                continue
            if header:
                raise _CSVLimit("Header exceeds row limit")
            # A chunk may split a UTF-8 character, escaped quote or CRLF.
            # Feed only complete physical lines to csv.reader.
            decoder = codecs.getincrementaldecoder("utf-8")() if binary else None
            pieces = []
            while True:
                text = decoder.decode(raw, final=not raw) if binary else raw
                piece = _CONTENT.sub("x", text)
                structural += len(piece)
                if structural > _ROW_LIMIT:
                    raise _CSVLimit("Oversized record has too much CSV structure")
                pieces.append(piece)
                if not raw or text.endswith("\n"):
                    break
                raw = chunk()
            yield "".join(pieces)

    reader = csv.reader(lines(), strict=True)
    for row in reader:
        size = offset - start
        if row:
            span = {"CSV first line": first, "CSV last line": reader.line_num}
            if binary:
                span.update({"CSV byte offset": str(start), "CSV row bytes": size})
            yield span, row if size <= _ROW_LIMIT else None
            header = False
        structural = 0
        start = offset
        first = reader.line_num + 1
        report.update(next_line=first, next_byte=str(start) if binary else None)


def _clock(value, role, meta, *, nanoseconds=False):
    """An unusable clock never substitutes another role's instant."""
    if value is None:
        return None
    if len(value) > 64 or not value.isprintable():
        raise ValueError
    status = role.capitalize() + " time status"
    if value.casefold() in _CLOCK_MARKERS:
        meta["Recorded " + role] = value
        meta[status] = "Reported " + value.casefold()
        return None
    match = re.fullmatch(
        r"(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)(?:\.(\d+))?(?: *(UTC|Z|[+-]\d\d:?\d\d))?",
        value, re.I | re.ASCII)
    if not match:
        # Do not turn a clock column into a channel for arbitrary export text.
        meta[status] = "Invalid clock (value omitted)"
        return None
    meta["Recorded " + role] = value
    seconds, fraction, zone = match.groups()
    offset = "+00:00" if zone and zone.upper() in ("UTC", "Z") else zone or ""
    try:
        # fromisoformat can normalize overflowing offset minutes.
        if offset and int(offset[-2:]) >= 60:
            raise ValueError
        local = datetime.fromisoformat(seconds + offset)
    except (OverflowError, ValueError):
        meta[status] = "Invalid clock"
        return None
    if fraction and len(fraction) > 9:
        meta[status] = "Unsupported precision"
        return None
    digits = instants.fraction(fraction or "")
    if not zone:
        reason = "Zone unspecified"
    elif not nanoseconds and len(digits) > 7:
        reason = "Finer than 100 ns"
    else:
        try:
            utc = local.astimezone(timezone.utc)
        except OverflowError:
            utc = None
        if utc is not None and utc.year >= 1601:
            return utc.replace(tzinfo=None).isoformat() + "." + digits + "Z"
        reason = "Outside Windows UTC range"
    meta[status] = reason
    return None


def _number(value, maximum=0xFFFFFFFF):
    if value is None:
        return None
    if not re.fullmatch(r"[0-9]{1,10}", value) or int(value) > maximum:
        raise ValueError
    return int(value)


def _identifier(value):
    if value is None:
        return None
    # Volatility's CSV renderer escapes backslashes. Plain CSV writers do not.
    value = value.replace("\\\\", "\\")
    if len(value) > 256 or not value.isprintable():
        raise ValueError
    return value


def _process(value):
    if not value or re.search(r"\.(?:exe|com|bat|cmd)\s", value, re.I):
        raise ValueError
    name = _identifier(ntpath.basename(value))
    if not name or name in (".", "..") or re.search(r'[:*?"<>|]', name):
        raise ValueError
    return name


def _endpoint(address, port):
    if address != "*":
        if not address or "%" in address:
            raise ValueError
        if ipaddress.ip_address(address).version == 6:
            address = f"[{address}]"
    return f"{address}:{port if port is not None else '?'}"


def _network(row):
    proto = row["proto"]
    if not proto or not re.fullmatch(r"(?:TCP|UDP)(?:v[46])?", proto, re.I):
        raise ValueError
    state = row["state"]
    if state and not re.fullmatch(r"[a-zA-Z0-9_ -]{1,32}", state):
        raise ValueError
    owner = row["owner"]
    meta = {"Protocol": proto, "State": state, "PID": _number(row["pid"]),
            "Owner": _process(owner) if owner else None}
    endpoints = []
    for prefix in ("Local", "Foreign"):
        addr = row[prefix.lower() + "addr"]
        port = row[prefix.lower() + "port"]
        port = "*" if port == "*" else _number(port, 65535)
        meta[prefix + " address"] = addr
        meta[prefix + " port"] = port
        endpoints.append(_endpoint(addr, port) if addr else "?")
    if not row["localaddr"]:
        raise ValueError
    # Volatility describes the two socket endpoints. Their order does not
    # establish which peer initiated traffic, including for a closed socket.
    meta["Direction"] = "Not recorded"
    label = f"{proto} · Local {endpoints[0]} · Foreign {endpoints[1]}"
    return label, NETWORK, meta


def _socket(system, row):
    """Map the exported socket ends, never infer initiation, bytes sent or ownership."""
    linux = system == "linux"
    proto = row["proto"]
    if proto not in ("TCP", "UDP") or (linux and row["family"] not in ("AF_INET", "AF_INET6")):
        return None
    if linux:
        if row["type"] != {"TCP": "STREAM", "UDP": "DGRAM"}[proto]:
            raise ValueError
        name, pid = row["processname"], row["pid"]
        local, remote = row["sourceaddr"], row["destinationaddr"]
        lport, rport = row["sourceport"], row["destinationport"]
        extra = {"TID": _number(row["tid"]), "NetNS": _number(row["netns"]), "FD": _number(row["fd"]),
                 "Family": row["family"], "Socket type": row["type"]}
        if extra["TID"] is None:
            raise ValueError
        context = "Source and destination are socket endpoints. Verify namespace and task lifetime."
    else:
        # mac.netstat renders task labels (which can contain a slash) as name/pid.
        name, sep, pid = (row["process"] or "").rpartition("/")
        if not sep:
            raise ValueError
        local, remote = row["localip"], row["remoteip"]
        lport, rport = row["localport"], row["remoteport"]
        extra = {}
        context = "Local and remote are socket endpoints. Verify the process label and lifetime."
    if pid is None or (name and (len(name) > 256 or not name.isprintable())):
        raise ValueError
    version = ipaddress.ip_address(local).version
    if (linux and version != (4 if row["family"] == "AF_INET" else 6)
            or remote is not None and ipaddress.ip_address(remote).version != version):
        raise ValueError
    label, action, meta = _network(dict(proto=proto, state=row["state"], owner=None, pid=pid,
                                       localaddr=local, localport=lport, foreignaddr=remote, foreignport=rport))
    meta.update(extra, Platform="Linux" if linux else "macOS", Context=context,
                Offset=_module_hex(row["sockoffset" if linux else "offset"], 16))
    meta["Task name"] = name or None
    return label, action, {k: v for k, v in meta.items() if v is not None}, None


def _module_hex(value, digits):
    """Keep renderer hex text, including 64-bit addresses beyond JS integer precision."""
    if value is not None and not re.fullmatch(rf"0x[0-9a-f]{{1,{digits}}}", value, re.I):
        raise ValueError
    return value


def _kernel_module(system, row):
    # No timestamps or PIDs in these schemas. Never retain parameters, paths
    # or output-file fields. Keep code size distinct from mapped module size.
    name = row["modulename" if system == "linux" else "name"]
    if _process(name) != name or not row["offset"]:
        raise ValueError
    platform = {"windows": "Windows", "linux": "Linux", "mac": "macOS"}[system]
    meta = {"Platform": platform, "Kernel module": name, "Offset": _module_hex(row["offset"], 16)}
    if system == "windows":
        meta["Module name basis"] = NAME_BASIS
        meta["Module base"] = _module_hex(row["base"], 16)
        meta["Module size"] = _module_hex(row["size"], 16)
    elif system == "linux":
        meta["Code size"] = _module_hex(row["codesize"], 16)
    else:
        meta["Size (bytes)"] = _number(row["size"])
    return name, KERNEL, meta, None


def _module_path(value):
    """Keep recorded loader paths literal. Never resolve remote or device paths."""
    if not value:
        return None
    # The Volatility CSV renderer doubles every backslash. A plain UNC export
    # also starts with two, but has single separators elsewhere in the path.
    runs = re.findall(r"\\+", value)
    if runs and all(len(run) % 2 == 0 for run in runs):
        value = value.replace("\\\\", "\\")
    if (not value.isprintable() or len(value.encode("utf-16-le")) > 65534
            or re.search(r'["<>|*]', value)):
        raise ValueError
    _process(ntpath.basename(value))
    return value


def _module(row):
    pid = _number(row["pid"])
    path = _module_path(row["path"])
    name = row["name"]
    if pid is None or not (path or name) or (name and _process(name) != name):
        raise ValueError
    # The process column may be a shortened kernel name. A module's full
    # path is independent of the process image, even when it ends in .exe.
    details = {"PID": pid, "Process": _process(row["process"]) if row["process"] else None,
               "Module name": name, "Module path": path,
               "Module base": _module_hex(row["base"], 16),
               "Module size": _module_hex(row["size"], 8),
               "Context": "Loader entry only. Verify execution and process identity separately."}
    loaded = _clock(row.get("loadtime"), "load", details)
    if row.get("loadtime"):
        details.update({"Time basis": "Module load", "Loaded (UTC)": loaded})
    return path or name, "Memory module observed", {k: v for k, v in details.items() if v is not None}, loaded


FILE_NAME_BASIS = "Literal CSV Name field"
HANDLE_CONTEXT = "Open handle. Granted rights do not establish an operation."


def name_details(name):
    """Keep the renderer spelling. Count spaces without making them part of a display escape."""
    fields = {"Object name basis": FILE_NAME_BASIS, "Name length": len(name)}
    spaces = []
    for side, count in (("leading", len(name)-len(name.lstrip(" "))),
                        ("trailing", len(name)-len(name.rstrip(" ")))):
        if count:
            spaces.append(f"{count} {side} space" + ("s" if count > 1 else ""))
    if spaces:
        fields["Name spacing"] = " · ".join(spaces)
    return fields


def _object(kind, row):
    # Keep kernel identifiers as strings. Never ingest service commands,
    # disassembly, hex dumps, output files or arbitrary plugin columns.
    pid = _number(row["pid"])
    meta = {"PID": pid, "Offset": _module_hex(row.get("offset"), 16)}
    if kind == "svcscan":
        path = _identifier(row["name"])
        if not path:
            raise ValueError
        action = "Memory service observed"
        meta.update({"Service": path, "Display name": _identifier(row["display"]),
                     "Service type": _identifier(row["type"]), "Start mode": _identifier(row["start"]),
                     "State": _identifier(row["state"]), "Context": "Service record. Verify state and PID separately."})
    else:
        path = _process(row["process"])
        if pid is None:
            raise ValueError
        meta["Process"] = path
        if kind == "handles":
            action = "Memory handle observed"
            name = row["name"]
            if name and (not name.isprintable() or len(name) > 4096):
                raise ValueError
            if name and row["type"] == "File":
                meta.update(name_details(name))
            meta.update({"Handle": _module_hex(row["handlevalue"], 16),
                         "Granted access": _module_hex(row["grantedaccess"], 16),
                         "Object type": _identifier(row["type"]), "Object name": name,
                         "Context": HANDLE_CONTEXT})
        else:
            action = "Memory region flagged"
            start, end = (_module_hex(row[key], 16) for key in ("startvpn", "endvpn"))
            if not start or not end or int(start, 16) > int(end, 16):
                raise ValueError
            meta.update({"Start VPN": start, "End VPN": end, "Protection": _identifier(row["protection"]),
                         "Tag": _identifier(row["tag"]), "Context": "Review heuristic. Injection is unconfirmed."})
    return path, action, {k: v for k, v in meta.items() if v is not None}, None


def _descriptor(system, row, name):
    """Keep the exported label verbatim, including pseudo paths and trailing spaces."""
    linux = system == "linux"
    pid = _number(row["pid"])
    fd = _number(row["fd" if linux else "filedescriptor"], 0x7fffffff)
    if (pid is None or fd is None or not name.strip() or name.strip().casefold() in _ABSENT
            or not name.isprintable() or len(name) > 4096):
        raise ValueError
    meta = {"Platform": "Linux" if linux else "macOS", "PID": pid, "FD": fd,
            "Context": _DESCRIPTOR_CONTEXT}
    if linux:
        meta["TID"] = _number(row["tid"])
        for label, key in (("Task name", "process"), ("Inode type", "type"), ("File mode", "mode")):
            if value := row[key]:
                if not value.isprintable() or len(value) > 256:
                    raise ValueError
                meta[label] = value
        if device := row["device"]:
            parts = device.split(":")
            if len(parts) != 2 or any(_number(v) is None for v in parts):
                raise ValueError
            meta["Device"] = device
        for label, key in (("Inode", "inode"), ("Size (bytes)", "size")):
            if value := row[key]:
                if not re.fullmatch(r"[0-9]{1,20}", value) or int(value) >= 2**64:
                    raise ValueError
                meta[label] = value  # Exact beyond JavaScript's integer range.
        for key in _INODE_CLOCKS:
            if value := row[key]:
                role = "inode " + key
                stamp = _clock(value, role, meta, nanoseconds=True)
                if stamp:
                    meta[role.capitalize() + " (UTC)"] = stamp
    return name, DESCRIPTOR, {k: v for k, v in meta.items() if v is not None}, None


def _unix_task(kind, row):
    """The kernel task name is a label. Do not interpret it as an executable path."""
    linux = kind == "linux"
    name = row["comm" if linux else "name"]
    if name is not None and (len(name) > 256 or not name.isprintable()):
        raise ValueError
    fields = ("pid", "ppid", "uid", "gid") + (("tid", "euid", "egid") if linux else ())
    meta = {k.upper(): _number(row[k]) for k in fields}
    if meta["PID"] is None or linux and meta["TID"] is None:
        raise ValueError
    meta["Platform"] = "Linux" if linux else "macOS"
    meta["Task name"] = name
    meta["Context"] = "Kernel label and numeric IDs only. Verify host, capture, namespaces and lifetime separately."
    meta["Offset (V)" if linux else "Offset"] = _module_hex(row["offset(v)" if linux else "offset"], 16)
    created = _clock(row["creationtime" if linux else "starttime"], "creation", meta, nanoseconds=True)
    if "Recorded creation" in meta or "Creation time status" in meta:
        meta["Time basis"] = "Linux task creation" if linux else "macOS process start"
        meta["Created (UTC)"] = created
    label = f"{meta['Platform']} PID {meta['PID']}"
    if linux:
        label += f" · TID {meta['TID']}"
    return label, UNIX_ACTIONS[kind], {k: v for k, v in meta.items() if v is not None}, created


def _observation(kind, row):
    if kind in UNIX_ACTIONS:
        return _unix_task(kind, row)
    if kind in ("handles", "svcscan", "malfind"):
        return _object(kind, row)
    if kind == "dlllist":
        return _module(row)
    if kind == "network":
        path, action, meta = _network(row)
        created = _clock(row.get("created"), "creation", meta)
        basis = "Endpoint creation"
    else:
        session = kind == "sessions"
        path = _process(row["process" if session else "imagefilename"])
        pid = _number(row["processid" if session else "pid"])
        if pid is None:
            raise ValueError
        meta = {"Process": path, "PID": pid, "Session ID": _number(row.get("sessionid"))}
        if session:
            action = "Memory session context"
            meta["Session type"] = _identifier(row["sessiontype"])
            meta["User name"] = _identifier(row["username"])
            meta["Context"] = "Process environment only. Verify account attribution and logon independently."
        else:
            action = "Memory process observed"
            meta["PPID"] = _number(row["ppid"])
            meta["Threads"] = _number(row.get("threads"))
            meta["Handles"] = _number(row.get("handles"))
            meta["Exited (UTC)"] = _clock(row.get("exittime"), "exit", meta)
        created = _clock(row.get("createtime"), "creation", meta)
        basis = "Process creation"
        # Only compare resolved instants. _clock returns canonical UTC with
        # seven fractional digits, retaining even a one-tick contradiction.
        exited = meta.get("Exited (UTC)")
        if created and exited and exited < created:
            meta["Lifetime warning"] = "Exit precedes creation in UTC"
    if "Recorded creation" in meta or "Creation time status" in meta:
        meta["Time basis"] = basis
        meta["Created (UTC)"] = created
    for key, label in (("offset(v)", "Offset (V)"), ("offset(p)", "Offset (P)"), ("offset", "Offset")):
        offset = row.get(key)
        if offset and re.fullmatch(r"0x[0-9a-f]{1,16}", offset, re.I):
            meta[label] = offset
    return path, action, {k: v for k, v in meta.items() if v is not None}, created


def task_clock(data, when, basis):
    """Verify a stored Unix pslist creation clock against its original spelling."""
    raw = data.get("Recorded creation")
    fields = {}
    if "Recorded creation" in data:
        if not isinstance(raw, str):
            return
        try:
            utc = _clock(raw, "creation", fields, nanoseconds=True)
        except ValueError:
            return
        if fields.get("Recorded creation") != raw:
            return
        if utc:
            fields["Created (UTC)"] = utc
    elif data.get("Creation time status") == "Invalid clock (value omitted)":
        fields["Creation time status"] = data["Creation time status"]
    if fields:
        fields["Time basis"] = basis
    if fields.get("Created (UTC)") == when and all(
            fields.get(k) == data.get(k) for k in ("Created (UTC)", "Time basis", "Creation time status")):
        return fields


def complete_csv(report, size, issues, count):
    return (not issues and report and report.get("status") == "End of file"
            and report.get("next_byte") == str(size) and count > 0
            and type(report.get("indexed")) is int and report["indexed"] == count
            and all(type(report.get(k)) is int and report[k] == 0 for k in ("excluded", "invalid", "oversized")))


def csv_citation(details):
    """Only cite a complete, bounded span. A CSV offset never addresses capture memory."""
    first, last, start, size = (details.get(key) for key in CSV_FIELDS)
    if (type(first) is int and type(last) is int and 2 <= first <= last < 2**63
            and isinstance(start, str) and re.fullmatch(r"[1-9][0-9]{0,18}", start)
            and type(size) is int and last-first < size <= _ROW_LIMIT
            and first-1 <= int(start) <= 2**63-1-size):
        return {k: details[k] for k in CSV_FIELDS}
    return {}


def clock_citation(details):
    """Copy bounded stored clocks and row offsets without reinterpreting the case."""
    fields = csv_citation(details)
    for key in ("Time basis", "Recorded creation", "Created (UTC)", "Creation time status",
                "Recorded exit", "Exited (UTC)", "Exit time status", "Lifetime warning",
                "Recorded load", "Loaded (UTC)", "Load time status"):
        value = details.get(key)
        if isinstance(value, str) and 0 < len(value) <= 80 and value.isprintable():
            fields[key] = value
    for key in ("Offset (V)", "Offset (P)", "Offset", "Module base", "Module size", "Code size"):
        value = details.get(key)
        if isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]{1,16}", value, re.I):
            fields[key] = value
    return fields


def run_citation(details):
    fields = {}
    for key, pattern in (("Capture SHA-256", r"[0-9a-f]{64}"), ("Plugin", r"[a-zA-Z0-9_.]{1,80}"),
                         ("Plugin version", r"[0-9.]{1,32}"), ("Volatility version", r"[0-9.]{1,32}"),
                         ("Mode", "Offline")):
        value = details.get(key)
        if isinstance(value, str) and re.fullmatch(pattern, value):
            fields[key] = value
    return fields


def citation(details):
    """Preserve the CSV field roles for a review without inferring an owner or peer."""
    if "Banner SHA-256" in details:
        return raw_memory.citation(details)
    fields = clock_citation(details)
    provenance = run_citation(details)
    fields.update(provenance)
    if "Kernel module" in details:
        if details.get("Module name basis") == NAME_BASIS:
            fields["Module name basis"] = NAME_BASIS
        for key in ("Platform", "Kernel module", "CSV method"):
            value = details.get(key)
            if isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable():
                fields[key] = value
        size = details.get("Size (bytes)")
        if type(size) is int and 0 <= size < 2**32:
            fields["Size (bytes)"] = size
        return {k: v for k, v in fields.items() if k in KERNEL_FIELDS or k in CSV_FIELDS or k in provenance}
    if details.get("Platform") in ("Linux", "macOS"):
        for key in ("Platform", "Task name", "Context", "CSV method"):
            value = details.get(key)
            if isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable():
                fields[key] = value
        if details.get("CSV method") == "lsof" and details["Platform"] == "Linux":
            for key in ("Device", "Inode type", "File mode", "Inode", "Size (bytes)"):
                value = details.get(key)
                if isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable():
                    fields[key] = value
            for clock in _INODE_CLOCKS:
                role = "Inode " + clock
                for key in ("Recorded inode " + clock, role + " (UTC)", role + " time status"):
                    value = details.get(key)
                    if isinstance(value, str) and 0 < len(value) <= 64 and value.isprintable():
                        fields[key] = value
        for key in ("UID", "GID", "EUID", "EGID", "TID", "NetNS", "FD"):
            value = details.get(key)
            if type(value) is int and 0 <= value < 2**32:
                fields[key] = value
        for key, choices in (("Family", ("AF_INET", "AF_INET6")), ("Socket type", ("STREAM", "DGRAM"))):
            if details.get(key) in choices:
                fields[key] = details[key]
    for key in ("PID", "PPID", "Session ID"):
        value = details.get(key)
        if type(value) is int and 0 <= value < 2**32:
            fields[key] = value
    for key in ("Process", "Owner", "Module name"):
        value = details.get(key)
        if isinstance(value, str) and len(value) <= 256:
            try:
                if _process(value) == value:
                    fields[key] = value
            except ValueError:
                continue
    if "Process" in fields and details.get("CSV method") in ("pslist", "psscan", "pstree"):
        fields["CSV method"] = details["CSV method"]
        if details.get("Exit evidence") in ("Recorded exit", "No exit recorded", "Unresolved exit"):
            fields["Exit evidence"] = details["Exit evidence"]
    for key in ("Session type", "User name"):
        value = details.get(key)
        if isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable():
            fields[key] = value
    for key, pattern in (("Protocol", r"(?:TCP|UDP)(?:v[46])?"), ("State", r"[a-z0-9_ -]{1,32}")):
        value = details.get(key)
        if isinstance(value, str) and re.fullmatch(pattern, value, re.I | re.ASCII):
            fields[key] = value
    if details.get("Direction") == "Not recorded":
        fields["Direction"] = "Not recorded"
        if details.get("CSV method") in ("netstat", "netscan", "sockstat"):
            fields["CSV method"] = details["CSV method"]
    for side in ("Local", "Foreign"):
        addr, port = side + " address", side + " port"
        value = details.get(addr)
        if isinstance(value, str) and len(value) <= 45:
            try:
                _endpoint(value, None)
                fields[addr] = value
            except ValueError:
                pass
        value = details.get(port)
        if value == "*" or (type(value) is int and 0 <= value <= 65535):
            fields[port] = value
    return fields


def pslist_platform(filename):
    system = re.search(r"(?:^|[._ -])(linux|mac)\.pslist(?:\.pslist)?\.csv\Z",
                       ntpath.basename(filename or "").casefold())
    return system[1] if system else None


def read(stream, emit, warn, *, check=lambda: None, filename=None, provenance=None, csv_report=None):
    """Index only allowlisted fields. Warnings never include input row values."""
    system = pslist_platform(filename)
    module = _MODULE_FILE.search(ntpath.basename(filename or ""))
    kernel = (module[1] or module[3]).lower() if module else None
    socket_file = _SOCKET_FILE.search(ntpath.basename(filename or "").casefold())
    sockets = (socket_file[1] or socket_file[2]) if socket_file else None
    descriptor = _DESCRIPTOR_FILE.search(ntpath.basename(filename or "").casefold())
    bounded = system or kernel or sockets or descriptor
    report = csv_report if csv_report is not None else {}
    report.pop("unresolved", None)
    report.update(status="Header rejected", next_line=1, next_byte="0", indexed=0, oversized=0, invalid=0, excluded=0)
    rows = _rows(stream, check, report, _UNIX_BYTES if bounded else None)
    try:
        _, header = next(rows, (0, []))
        fields = [re.sub(r"[ _]", "", h.strip().casefold()) for h in header]
        kinds = [kind for kind, required in _HEADERS.items() if required.issubset(fields)]
        if (len(fields) != len(set(fields)) or "" in fields or len(fields) > 64
                or not kernel and not sockets and not descriptor and len(kinds) != 1):
            warn("Missing, ambiguous or unsupported Volatility CSV headers")
            return
        method = re.split(r"[._ -]", ntpath.basename(filename).lower())[-2] if filename and supported(filename) else None
        expected = {"psscan": "pslist", "pstree": "pslist", "netscan": "network", "netstat": "network"}
        if descriptor:
            if set(fields) - {"treedepth"} != _DESCRIPTOR_HEADERS[descriptor[1]]:
                warn("Descriptor filename and Volatility CSV schema disagree. Check the export.")
                return
            name_column = fields.index("path" if descriptor[1] == "linux" else "filepath")
        elif sockets:
            if set(fields) - {"treedepth"} != _SOCKET_HEADERS[sockets]:
                warn("Socket filename and Volatility CSV schema disagree. Check the export.")
                return
        elif kernel:
            schema = set(fields) - {"treedepth"}
            reduced = (kernel == "linux" and provenance and provenance.get("Plugin") == "linux.lsmod.Lsmod"
                       and schema == {"offset", "modulename", "codesize"})
            if schema != _MODULE_HEADERS[kernel] and not reduced:
                warn("Kernel module filename and Volatility CSV schema disagree. Check the export.")
                return
            method = module[2].lower() if kernel == "windows" else "lsmod"
        elif system or kinds[0] in UNIX_ACTIONS:
            if system != kinds[0]:
                warn("Use matching linux.pslist.csv or mac.pslist.csv names and Volatility 3 headers.")
                return
        elif method and expected.get(method, method) != kinds[0]:
            warn("Filename and Volatility CSV schema disagree. Check the export.")
            return
        for number, (span, values) in enumerate(rows, 1):
            if bounded and number > _UNIX_ROWS:
                raise _CSVLimit("Export exceeds row limit")
            locator = f"CSV row {span['CSV first line']}"
            if values is None:
                report["oversized"] += 1
                where = (f" · byte {span['CSV byte offset']} · {span['CSV row bytes']} bytes"
                         if "CSV byte offset" in span else "")
                warn(f"{locator} · oversized record through line {span['CSV last line']} skipped{where}")
                continue
            if len(values) != len(fields):
                report["invalid"] += 1
                warn(f"{locator} · skipped unexpected column count")
                continue
            row = {}
            for key, value in zip(fields, values):
                value = value.strip()
                token = value.casefold()
                # A renderer failure differs from an absent exit time.
                missing = token in _ABSENT and not (key in _CLOCK_COLUMNS and token in _CLOCK_MARKERS)
                row[key] = None if missing else value
            try:
                if descriptor:
                    path, action, meta, created = _descriptor(descriptor[1], row, values[name_column])
                elif sockets:
                    observation = _socket(sockets, row)
                    if observation is None:
                        report["excluded"] += 1
                        continue
                    path, action, meta, created = observation
                elif kernel:
                    if kernel == "windows" and row["name"] is not None:
                        row["name"] = values[fields.index("name")]
                    path, action, meta, created = _kernel_module(kernel, row)
                else:
                    # Decide missing markers using the normalized token above, but
                    # never trim a Windows File name or unescape its backslashes.
                    if kinds[0] == "handles" and row["type"] == "File" and row["name"] is not None:
                        row["name"] = values[fields.index("name")]
                    path, action, meta, created = _observation(kinds[0], row)
                if method:
                    meta["CSV method"] = method
                if method == "pstree":
                    meta["Tree depth"] = _number(row.get("treedepth"), 4096)
                if not system and method in ("pslist", "pstree", "psscan"):
                    meta["Exit evidence"] = ("Recorded exit" if meta.get("Exited (UTC)") else
                                             "Unresolved exit" if meta.get("Exit time status") else "No exit recorded")
                if provenance:
                    meta.update(provenance)
            except (ValueError, OverflowError):
                report["invalid"] += 1
                warn(f"{locator} · skipped invalid memory observation")
                continue
            unresolved = False
            for role in CLOCK_ROLES:
                reason = meta.get(role + " time status")
                if reason:
                    unresolved = True
                    warn(f"{locator} · {role} time has no UTC conversion ({reason})")
            if unresolved:
                report["unresolved"] = report.get("unresolved", 0) + 1
            if warning := meta.get("Lifetime warning"):
                warn(f"{locator} · {warning}")
            meta.update(span)
            emit(path, action, locator, meta, time=created)
            report["indexed"] += 1
        report["status"] = "End of file"
    except (csv.Error, UnicodeDecodeError) as exc:
        report["status"] = str(exc) if isinstance(exc, _CSVLimit) else "Malformed or non-UTF-8 record"
        warn(f"Stopped at CSV row {report['next_line']} · {report['status']}")
    finally:
        if report["excluded"]:
            warn(f"Skipped {report['excluded']} socket rows outside IPv4/IPv6 TCP and UDP coverage.")


def sample():
    """One fictitious process from a synthetic pslist export."""
    return (b"TreeDepth,PID,PPID,ImageFileName,Offset(V),Threads,Handles,SessionId,Wow64,"
            b"CreateTime,ExitTime,File output\r\n"
            b"0,1044,840,example.exe,0x10104000,4,72,1,False,2026-03-12 09:10:00.000000 UTC,-,-\r\n")
