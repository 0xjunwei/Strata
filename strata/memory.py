"""Read selected Volatility 3 CSV exports. Never open or interpret a memory image."""
import csv
import ipaddress
import ntpath
import re
from datetime import datetime, timezone


_HEADERS = {
    "pslist": {"pid", "ppid", "imagefilename"},
    "sessions": {"sessionid", "sessiontype", "processid", "process", "username"},
    # Both Volatility network plugins emit this schema. Retain the source
    # filename as provenance instead of inferring which plugin produced it.
    "network": {"proto", "localaddr", "localport", "foreignaddr", "foreignport",
                "state", "pid", "owner"},
}
_ABSENT = {"", "-", "--", "n/a", "not applicable", "unreadable", "unparsable"}
_ROW_LIMIT = 64 * 1024


def supported(name):
    """Match e.g. ws-pslist.csv and windows.pslist.PsList.csv."""
    return bool(re.search(r"(?:^|[._ -])(?:pslist|sessions|netscan|netstat)\.csv\Z",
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


def _utc(value):
    """Accept the renderer's '%Y-%m-%d %H:%M:%S.%f %Z' or zoned ISO time."""
    if value is None:
        return None
    match = re.fullmatch(
        r"(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)(?:\.(\d{1,7}))? *(?:UTC|Z|([+-]\d\d:?[0-5]\d))",
        value, re.I)
    if not match:
        raise ValueError
    seconds, fraction, offset = match.groups()
    dt = datetime.fromisoformat(seconds + (offset or "+00:00")).astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + (fraction or "").ljust(7, "0") + "Z"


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


def _observation(kind, row):
    if kind == "network":
        path, action, meta = _network(row)
        created = _utc(row.get("created"))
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
            meta["Exited (UTC)"] = _utc(row.get("exittime"))
        created = _utc(row.get("createtime"))
        basis = "Process creation"
    if created:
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
            emit(path, action, locator, meta, time=created)
    except (csv.Error, UnicodeDecodeError):
        warn("Stopped at malformed, oversized or non-UTF-8 Volatility CSV data")


def sample():
    """One fictitious process from a synthetic pslist export."""
    return (b"TreeDepth,PID,PPID,ImageFileName,Offset(V),Threads,Handles,SessionId,Wow64,"
            b"CreateTime,ExitTime,File output\r\n"
            b"0,1044,840,example.exe,0x10104000,4,72,1,False,2026-03-12 09:10:00.000000 UTC,-,-\r\n")
