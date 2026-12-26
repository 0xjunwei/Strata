"""Read selected Volatility 3 CSV exports. Never open or interpret a memory image."""
import csv
import ipaddress
import ntpath
import re
from datetime import datetime, timezone


_HEADERS = {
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


def supported(name):
    """Match e.g. ws-pslist.csv and windows.pslist.PsList.csv."""
    return bool(re.search(r"(?:^|[._ -])(?:pslist|sessions|netscan|netstat|dlllist)\.csv\Z",
                          ntpath.basename(name).casefold()))


def _rows(stream, check):
    """Cap a logical CSV row including quoted multiline fields."""
    remaining = _ROW_LIMIT

    def lines():
        nonlocal remaining
        while True:
            check()
            line = stream.readline(remaining + 1)
            if not line:
                return
            remaining -= len(line)
            if remaining < 0:
                raise csv.Error("Row exceeds limit")
            line = line.decode("utf-8") if isinstance(line, bytes) else line
            # Strip a BOM before csv.reader decides if the first field is quoted.
            yield line.removeprefix("\ufeff") if first == 1 else line

    first = 1
    reader = csv.reader(lines(), strict=True)
    for row in reader:
        if row:
            yield first, row
        first = reader.line_num + 1
        remaining = _ROW_LIMIT


def _clock(value, role, meta):
    """Keep valid CSV clocks even when the UTC sequence cannot represent them."""
    if value is None:
        return None
    match = re.fullmatch(
        r"(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(?: *(UTC|Z|[+-]\d\d:?[0-5]\d))?",
        value, re.I | re.ASCII)
    if not match:
        raise ValueError
    seconds, fraction, zone = match.groups()
    offset = "+00:00" if zone and zone.upper() in ("UTC", "Z") else zone or ""
    local = datetime.fromisoformat(seconds + offset)
    meta["Recorded " + role] = value
    digits = (fraction or "").ljust(7, "0")
    if not zone:
        reason = "Zone unspecified"
    elif digits[7:].strip("0"):
        reason = "Finer than 100 ns"
    else:
        try:
            utc = local.astimezone(timezone.utc)
        except OverflowError:
            utc = None
        if utc is not None and utc.year >= 1601:
            return utc.replace(tzinfo=None).isoformat() + "." + digits[:7] + "Z"
        reason = "Outside Windows UTC range"
    meta[role.capitalize() + " time status"] = reason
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
    return f"{proto} {endpoints[0]} → {endpoints[1]}", "Memory network endpoint", meta


def _module_hex(value, digits):
    """Keep renderer hex text, including 64-bit addresses beyond JS integer precision."""
    if value is not None and not re.fullmatch(rf"0x[0-9a-f]{{1,{digits}}}", value, re.I):
        raise ValueError
    return value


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


def _observation(kind, row):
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
    if "Recorded creation" in meta:
        meta["Time basis"] = basis
        meta["Created (UTC)"] = created
    for key, label in (("offset(v)", "Offset (V)"), ("offset(p)", "Offset (P)"), ("offset", "Offset")):
        offset = row.get(key)
        if offset and re.fullmatch(r"0x[0-9a-f]{1,16}", offset, re.I):
            meta[label] = offset
    return path, action, {k: v for k, v in meta.items() if v is not None}, created


def read(stream, emit, warn, *, check=lambda: None):
    """Index only allowlisted fields. Warnings never include input row values."""
    rows = _rows(stream, check)
    try:
        _, header = next(rows, (0, []))
        fields = [re.sub(r"[ _]", "", h.strip().casefold()) for h in header]
        kinds = [kind for kind, required in _HEADERS.items() if required.issubset(fields)]
        if len(kinds) != 1 or len(fields) != len(set(fields)) or "" in fields or len(fields) > 64:
            warn("Missing, ambiguous or unsupported Volatility CSV headers")
            return
        for line, values in rows:
            locator = f"CSV row {line}"
            if len(values) != len(fields):
                warn(f"{locator} · skipped unexpected column count")
                continue
            row = {k: None if v.strip().casefold() in _ABSENT else v.strip()
                   for k, v in zip(fields, values)}
            try:
                path, action, meta, created = _observation(kinds[0], row)
            except (ValueError, OverflowError):
                warn(f"{locator} · skipped invalid memory observation")
                continue
            for role in ("Creation", "Load", "Exit"):
                reason = meta.get(role + " time status")
                if reason:
                    warn(f"{locator} · {role} time has no UTC conversion ({reason})")
            emit(path, action, locator, meta, time=created)
    except (csv.Error, UnicodeDecodeError):
        warn("Stopped at malformed, oversized or non-UTF-8 Volatility CSV data")


def sample():
    """One fictitious process from a synthetic pslist export."""
    return (b"TreeDepth,PID,PPID,ImageFileName,Offset(V),Threads,Handles,SessionId,Wow64,"
            b"CreateTime,ExitTime,File output\r\n"
            b"0,1044,840,example.exe,0x10104000,4,72,1,False,2026-03-12 09:10:00.000000 UTC,-,-\r\n")
