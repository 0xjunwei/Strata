"""Linux pam_unix session reports. Keep the two account roles separate."""
import re

KIND = "Linux authentication"
MODE = "linux-pam"
ACTIONS = ("PAM session opened", "PAM session closed")
CAUTION = ("The session user is the target. The logged “by” name and UID can have different origins. "
           "Check each host and time independently. These fields do not identify an operator, prove "
           "authentication or execution, or pair an open with a close. Older cases may lack this index.")
ACCOUNT = r"[A-Za-z0-9_.][A-Za-z0-9_.$@+-]{0,254}"
SERVICE = r"sshd|sudo|su|su-l|login"
SESSION = re.compile(rf"pam_unix\(({SERVICE}):session\): session (opened|closed)"
                     rf" for user ({ACCOUNT})(?:\(uid=([0-9]{{1,10}})\))?( .*)?")
_BY = re.compile(rf" +by +({ACCOUNT})?\(uid=([0-9]{{1,10}})\) *")
_STATUS = "PAM by status"
_NAME = "PAM by name"
_UID = "PAM by UID"


def _valid_uid(value):
    return isinstance(value, str) and re.fullmatch("[0-9]{1,10}", value) and int(value) < 0xffffffff


def read_fields(match, meta, warn, loc):
    service, verb, user, uid, tail = match.groups()
    if service.removesuffix("-l") != meta["Program"].removesuffix("-session"):
        warn(loc + " · inconsistent PAM service")
        return
    meta["PAM service"] = service
    if uid:
        if _valid_uid(uid):
            meta["UID"] = uid
        else:
            warn(loc + " · invalid PAM session UID omitted")
    meta[_STATUS] = "Not applicable" if verb == "closed" else "Not recorded"
    if tail and tail.strip(" "):
        by = _BY.fullmatch(tail)
        if verb == "opened" and by and _valid_uid(by[2]):
            meta[_STATUS] = "Name and UID" if by[1] else "UID only"
            if by[1]:
                meta[_NAME] = by[1]
            meta[_UID] = by[2]
        else:
            meta[_STATUS] = "Unresolved"
            warn(loc + " · unexpected PAM session suffix omitted")
    return user, "PAM session " + verb


def query(value):
    if not value:
        return None
    m = re.fullmatch(rf"(by|user) +(?:(UID) +([0-9]{{1,10}})|({ACCOUNT}))", value, re.I | re.ASCII)
    if not m or (m[2] and not _valid_uid(m[3])):
        raise ValueError("Use by or user followed by an exact name or UID and a decimal ID from 0 to 4294967294.")
    name, uid = (_NAME, _UID) if m[1].lower() == "by" else ("User", "UID")
    return (uid, int(m[3])) if m[2] else (name, m[4])


def matches(fields, key):
    if key is None:
        return {"User": fields["User"]}
    field, value = key
    raw = fields.get(field)
    if raw is not None and (int(raw) if isinstance(value, int) else raw) == value:
        return {field: raw}
    return {}


def verified(data, name, path, action, when, locator, source, digest, size):
    """Project a bounded set of fields from stored cases for both review and filtering."""
    from . import gzip_logs, unix_artifacts as unix

    if (not data or action not in ACTIONS or name != path or name != data.get("User")
            or not isinstance(source, str) or not source or type(size) is not int or size <= 0
            or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)
            or not isinstance(locator, str)):
        return
    fields = {}
    for k, pattern in (("User", ACCOUNT), ("Computer", r"[A-Za-z0-9_.:-]{1,255}"),
                       ("Program", r"sshd(?:-session)?|login|su|sudo"), ("Recorded timestamp", unix.STAMP)):
        if not isinstance(data.get(k), str) or not re.fullmatch(pattern, data[k]):
            return
        fields[k] = data[k]
    if (unix._log_time(fields["Recorded timestamp"], fields, lambda _: None, locator) != when
            or any(data.get(k) != fields.get(k) for k in ("Time basis", "UTC offset", "Time status"))):
        return
    if "Log PID" in data:
        if not isinstance(data["Log PID"], str) or not re.fullmatch("[0-9]{1,10}", data["Log PID"]):
            return
        fields["Log PID"] = data["Log PID"]
    if "UID" in data:
        if not _valid_uid(data["UID"]):
            return
        fields["UID"] = data["UID"]
    if not any(k in data for k in ("PAM service", _STATUS, _NAME, _UID)):
        fields[_STATUS] = "Not indexed"
    else:
        service = data.get("PAM service")
        if (not isinstance(service, str) or not re.fullmatch(SERVICE, service)
                or service.removesuffix("-l") != fields["Program"].removesuffix("-session")):
            return
        fields["PAM service"] = service
        if _UID in data or _NAME in data:
            if action != ACTIONS[0] or not _valid_uid(data.get(_UID)):
                return
            fields[_UID] = data[_UID]
            if _NAME in data:
                if not isinstance(data[_NAME], str) or not re.fullmatch(ACCOUNT, data[_NAME]):
                    return
                fields[_NAME] = data[_NAME]
            expected = "Name and UID" if _NAME in data else "UID only"
        elif data.get(_STATUS) == "Unresolved":
            expected = "Unresolved"
        else:
            expected = "Not applicable" if action == ACTIONS[1] else "Not recorded"
        if data.get(_STATUS) != expected:
            return
        fields[_STATUS] = expected
    prefix = ""
    if source.endswith(".gz"):
        prefix = gzip_logs.PREFIX
        size, decoded = data.get("Decoded bytes"), data.get("Decoded SHA-256")
        if (data.get("Compression") != "gzip" or data.get("Hash scope") != "Original gzip file"
                or type(size) is not int or not 0 < size <= gzip_logs.MAX_LOG
                or not isinstance(decoded, str) or not re.fullmatch("[a-f0-9]{64}", decoded)):
            return
        fields.update({k: data[k] for k in ("Compression", "Hash scope", "Decoded bytes", "Decoded SHA-256")})
    loc = re.fullmatch(re.escape(prefix) + r"Line ([1-9][0-9]{0,5}) · byte offset (0|[1-9][0-9]{0,18})", locator)
    if not loc or int(loc[1]) > unix._MAX or not int(loc[1])-1 <= int(loc[2]) < size:
        return
    for k in ("Inode", "Inode byte offset", "Inode generation", "Filesystem UUID"):
        if type(data.get(k)) in (int, str):
            fields[k] = data[k]
    return fields


def rows(db):
    from . import inode_owners

    return db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
        {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,NULL,s.bytes
        FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind=? AND e.action IN (?,?) ORDER BY s.id,e.id""", (inode_owners.MAX_DETAILS, KIND, *ACTIONS))


def filter_rows(db, value, clauses, params):
    from . import inode_owners

    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("Use an exact PAM by name or UID followed by a decimal number.")
    field, needle = query("by " + value)

    def match(raw, name, path, action, when, locator, source, digest, size, field, needle):
        fields = verified(inode_owners.owner_metadata(raw), name, path, action, when, locator, source, digest, size)
        return bool(fields and matches(fields, (field, needle)))

    db.create_function("matches_pam_by", 11, match, deterministic=True)
    clauses.append(f"""s.kind=? AND e.action=? AND matches_pam_by({inode_owners.DETAILS_SQL},
                    e.name,e.path,e.action,e.time,e.locator,s.path,s.sha256,s.bytes,?,?)""")
    params.extend((KIND, ACTIONS[0], inode_owners.MAX_DETAILS, field, needle))
