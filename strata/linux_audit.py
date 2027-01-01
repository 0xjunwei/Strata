"""Selected Linux Audit userspace authentication and session results. No command or path extraction."""
import ipaddress
import re
from datetime import datetime, timedelta

MODE = "audit-sessions"
KIND = "Linux Audit authentication"
CAUTION = "An Audit address is a reported value. Verify the peer, host and session independently."
FIELDS = ("Audit node", "Audit serial", "Audit result", "Audit UID", "Login UID", "Account ID",
          "Audit session", "Account encoding", "Recorded precision", "Audit operation", "Operation warning")
_TYPES = {"USER_AUTH": "authentication", "USER_LOGIN": "login",
          "USER_START": "session start", "USER_END": "session end"}
_OPERATIONS = {"PAM:session_open": "USER_START", "PAM:session_close": "USER_END",
               "PAM:authentication": "USER_AUTH", "login": "USER_LOGIN"}
CONTEXT = ("Session IDs can recur across boots and hosts. Verify each node, account and clock. "
           "Separate reports cannot establish a continuous session, duration or command execution.")
LIMITS = (CONTEXT + " Counts cover filtered reports, including copies. UTC bounds exclude undated rows. "
          "Reimport older logs into a new case to include session starts and ends.")
_RESULTS = ("success", "failed")
_HEADER = re.compile(
    r"(?:node=([a-zA-Z0-9_.:-]{1,255}) +)?type=(USER_AUTH|USER_LOGIN|USER_START|USER_END) +"
    r"msg=audit\(([0-9]{1,20}(?:\.[0-9]{1,12})?):([0-9]{1,20})\): +")
# Match at the current cursor. Never search through quoted data for field names.
_FIELD = re.compile(r"""([a-zA-Z0-9_]{1,64})=("[^"\\]*"|'[^'\\]*'|[^ "'\\]+)(?: +|$)""")
_OUTER = {"pid", "uid", "auid", "ses"}
_INNER = {"op", "acct", "id", "addr", "res"}


def _fields(text):
    fields = {}
    pos = 0
    while pos < len(text):
        m = _FIELD.match(text, pos)
        if not m or m[1] in fields or len(fields) >= 96:
            raise ValueError
        fields[m[1]] = m[2]
        pos = m.end()
    return fields


def _message(text):
    if not text.isprintable():
        raise ValueError
    outer = _fields(text)
    payload = outer.get("msg", "")
    if (not payload.startswith("'") or _INNER.intersection(outer)
            or "node" in outer or "type" in outer):
        raise ValueError
    inner = _fields(payload[1:-1])
    if (_OUTER.intersection(inner) or {"node", "type", "msg"}.intersection(inner)
            or inner.get("res") not in _RESULTS):
        raise ValueError
    return outer, inner


def _clock(stamp, meta):
    meta.update({"Recorded timestamp": stamp, "Time basis": "Linux Audit · Unix seconds and milliseconds UTC"})
    seconds, _, digits = stamp.partition(".")
    if len(digits) == 3 and int(seconds) <= 253402300799:
        meta["Recorded precision"] = "Milliseconds"
        moment = datetime(1970, 1, 1) + timedelta(seconds=int(seconds))
        return moment.isoformat() + "." + digits + "0000Z"
    meta["Time status"] = "Unsupported precision or outside UTC range"


def _account(value):
    from .unix_artifacts import _ACCOUNT

    if value.startswith('"'):
        user, encoding = value[1:-1], "Quoted"
    elif re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,255}", value):
        user, encoding = bytes.fromhex(value).decode("ascii"), "Hex"
    else:
        raise ValueError
    if not re.fullmatch(_ACCOUNT, user):
        raise ValueError
    return user, encoding


def _identifiers(outer, inner, meta, warn, loc):
    for source, key, field in ((outer, "pid", "Log PID"), (outer, "uid", "Audit UID"),
                               (outer, "auid", "Login UID"), (outer, "ses", "Audit session"),
                               (inner, "id", "Account ID")):
        value = source.get(key)
        if value is None:
            continue
        if key != "pid" and value in ("-1", "4294967295", "unset"):
            meta[field] = "Unset (" + value + ")"
        elif _number(value) is not None:
            meta[field] = value
        else:
            warn(loc + " · invalid " + field + " omitted")
    account = inner.get("acct")
    if account and account not in ('"?"', "?", "(unknown)"):
        try:
            meta["User"], meta["Account encoding"] = _account(account)
        except ValueError:
            warn(loc + " · unsupported Audit account omitted")
    address = inner.get("addr")
    if address and address not in ("?", "(unknown)"):
        try:
            if "%" in address or len(address) > 45:
                raise ValueError
            ipaddress.ip_address(address)
            meta["SourceIp"] = address
        except ValueError:
            warn(loc + " · nonliteral Audit address omitted")


def _operation(op, kind, meta):
    if isinstance(op, str) and op in _OPERATIONS:
        meta["Audit operation"] = op
        if _OPERATIONS[op] != kind:
            meta["Operation warning"] = "Operation conflicts with record type"


def action(record_type, result):
    if isinstance(record_type, str) and record_type in _TYPES and result in _RESULTS:
        return "Audit " + _TYPES[record_type] + " " + result


def read(stream, emit, warn, *, check):
    from .unix_artifacts import _lines

    count = 0
    for loc, line in _lines(stream, warn, check):
        # auditd ENRICHED records append resolved names after an ASCII group separator.
        raw = line.partition("\x1d")[0].rstrip(" ")
        if not (header := _HEADER.match(raw)):
            if re.match(r"(?:node=\S+ +)?type=USER_(?:AUTH|LOGIN|START|END)\b", raw):
                warn(loc + " · unsupported Audit header")
            continue
        node, kind, stamp, serial = header.groups()
        try:
            outer, inner = _message(raw[header.end():])
        except ValueError:
            warn(loc + " · malformed or ambiguous Audit result skipped")
            continue
        meta = {"Record type": kind, "Audit serial": serial, "Audit result": inner["res"],
                "Context": CONTEXT}
        _operation(inner.get("op"), kind, meta)
        if "Operation warning" in meta:
            warn(loc + " · " + meta["Operation warning"])
        if node:
            meta["Audit node"] = node
        when = _clock(stamp, meta)
        if not when:
            warn(loc + " · unresolved Audit clock")
        _identifiers(outer, inner, meta, warn, loc)
        emit(meta.get("User", kind), action(kind, inner["res"]), loc, meta, time=when)
        count += 1
    if not count:
        warn("No supported Linux Audit authentication or session results found.")


def _number(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value) and int(value) < 4294967295:
        return int(value)


def query(value):
    key = _number(value)
    if value and key is None:
        raise ValueError("Use a decimal Audit session ID from 0 to 4294967294 or leave the field empty.")
    return key


def rows(db):
    from . import inode_owners

    return db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
        {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,NULL
        FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind=? ORDER BY s.id,e.id""", (inode_owners.MAX_DETAILS, KIND))


def _verified(row, data):
    from . import gzip_logs, unix_artifacts

    kind, result = data.get("Record type"), data.get("Audit result")
    label = action(kind, result)
    stamp = data.get("Recorded timestamp")
    serial = data.get("Audit serial")
    if (not label or row[4] != label or row[2] != row[3] or row[3] != data.get("User", kind)
            or not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{1,20}(?:\.[0-9]{1,12})?", stamp)
            or not isinstance(serial, str) or not re.fullmatch(r"[0-9]{1,20}", serial)
            or not isinstance(row[10], str) or not row[10] or not isinstance(row[11], str)
            or not re.fullmatch("[a-f0-9]{64}", row[11]) or not isinstance(row[6], str)):
        return
    fields = {"Record type": kind, "Audit result": result, "Audit serial": serial}
    if (_clock(stamp, fields) != row[5] or any(data.get(k) != fields.get(k) for k in (
            "Time basis", "Recorded precision", "Time status"))):
        return
    for key, pattern in (("User", unix_artifacts._ACCOUNT), ("Account encoding", "Quoted|Hex"),
                         ("Audit node", r"[a-zA-Z0-9_.:-]{1,255}")):
        if key in data:
            if not isinstance(data[key], str) or not re.fullmatch(pattern, data[key]):
                return
            fields[key] = data[key]
    if "SourceIp" in data:
        addr = data["SourceIp"]
        if not isinstance(addr, str) or len(addr) > 45 or "%" in addr:
            return
        try:
            ipaddress.ip_address(addr)
        except ValueError:
            return
        fields["SourceIp"] = addr
    for key in ("Audit session", "Audit UID", "Login UID", "Account ID", "Log PID"):
        if key in data:
            if _number(data[key]) is None and (key == "Log PID" or data[key] not in (
                    "Unset (unset)", "Unset (4294967295)", "Unset (-1)")):
                return
            fields[key] = data[key]
    _operation(data.get("Audit operation"), kind, fields)
    if any(fields.get(k) != data.get(k) for k in ("Audit operation", "Operation warning")):
        return
    prefix = ""
    size = None
    if row[10].endswith(".gz"):
        prefix = gzip_logs.PREFIX
        size, digest = data.get("Decoded bytes"), data.get("Decoded SHA-256")
        if (data.get("Compression") != "gzip" or data.get("Hash scope") != "Original gzip file"
                or type(size) is not int or not 0 < size <= gzip_logs.MAX_LOG
                or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)):
            return
        fields.update({k: data[k] for k in ("Compression", "Hash scope", "Decoded bytes", "Decoded SHA-256")})
    loc = re.fullmatch(re.escape(prefix) + r"Line [1-9][0-9]* · byte offset (0|[1-9][0-9]{0,18})", row[6])
    if not loc or (size is not None and int(loc[1]) >= size):
        return
    for key in ("Inode", "Inode byte offset", "Inode generation", "Filesystem UUID"):
        if type(data.get(key)) in (int, str):
            fields[key] = data[key]
    return fields


def project(row, data, key, stats):
    fields = _verified(row, data)
    if not fields:
        stats["ambiguous"] += 1
        return
    session = _number(fields.get("Audit session"))
    if key is not None and session != key:
        return
    if session is None:
        stats["audit_unassigned"] += 1
    if fields["Audit result"] == "failed":
        stats["audit_failed"] += 1
    if "Operation warning" in fields:
        stats["audit_conflicts"] += 1
    elif fields["Audit result"] == "success":
        if fields["Record type"] == "USER_START":
            stats["audit_starts"] += 1
        elif fields["Record type"] == "USER_END":
            stats["audit_ends"] += 1
    return fields
