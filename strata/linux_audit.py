"""Selected Linux Audit userspace authentication results. No command or path extraction."""
import ipaddress
import re
from datetime import datetime, timedelta

KIND = "Linux Audit authentication"
CAUTION = "An Audit address is a reported value. Verify the peer, host and session independently."
FIELDS = ("Audit node", "Audit serial", "Audit result", "Audit UID", "Login UID", "Account ID",
          "Audit session", "Account encoding", "Recorded precision")
_TYPES = {"USER_AUTH": "authentication", "USER_LOGIN": "login"}
_RESULTS = ("success", "failed")
_HEADER = re.compile(
    r"(?:node=([a-zA-Z0-9_.:-]{1,255}) +)?type=(USER_AUTH|USER_LOGIN) +"
    r"msg=audit\(([0-9]{1,20}(?:\.[0-9]{1,12})?):([0-9]{1,20})\): +")
# Match at the current cursor. Never search through quoted data for field names.
_FIELD = re.compile(r"""([a-zA-Z0-9_]{1,64})=("[^"\\]*"|'[^'\\]*'|[^ "'\\]+)(?: +|$)""")
_OUTER = {"pid", "uid", "auid", "ses"}
_INNER = {"acct", "id", "addr", "res"}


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
        elif re.fullmatch(r"[0-9]{1,10}", value) and int(value) < 2**32 - 1:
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
            if re.match(r"(?:node=\S+ +)?type=USER_(?:AUTH|LOGIN)\b", raw):
                warn(loc + " · unsupported Audit header")
            continue
        node, kind, stamp, serial = header.groups()
        try:
            outer, inner = _message(raw[header.end():])
        except ValueError:
            warn(loc + " · malformed or ambiguous Audit result skipped")
            continue
        meta = {"Record type": kind, "Audit serial": serial, "Audit result": inner["res"],
                "Context": "Authentication and login results are separate. Verify the host and session. "
                           "A PID, serial or matching address alone cannot identify a person."}
        if node:
            meta["Audit node"] = node
        when = _clock(stamp, meta)
        if not when:
            warn(loc + " · unresolved Audit clock")
        _identifiers(outer, inner, meta, warn, loc)
        emit(meta.get("User", kind), action(kind, inner["res"]), loc, meta, time=when)
        count += 1
    if not count:
        warn("No supported Linux Audit USER_AUTH or USER_LOGIN results found.")
