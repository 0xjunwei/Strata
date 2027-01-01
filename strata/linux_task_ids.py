"""Compare Linux pslist ID fields within one CSV row. Never join tasks by PID."""
import re

from . import inode_owners, memory

MODE = "linux-task-ids"
ACTION = memory.UNIX_ACTIONS["linux"]
CAUTION = ("Compare UID with EUID and GID with EGID within each Linux task row. Missing and reserved "
           "IDs leave that pair incomplete. Task creation does not date the ID readings or a change. "
           "Verify the capture, symbols, host and user namespace. Differences alone cannot establish "
           "escalation or identify an operator. PIDs and TIDs can recur.")
_ROLES = ("UID", "EUID", "GID", "EGID")
_RUN = ("Capture SHA-256", "Plugin", "Plugin version", "Volatility version", "Mode")
_RESERVED = 0xffffffff
_USER, _GROUP = "User ID comparison", "Group ID comparison"


def query(value):
    """Blank is the unfiltered investigation view. Timeline filters require a value."""
    if isinstance(value, str):
        if value.lower() in ("", "different", "same", "incomplete"):
            return value.lower()
        m = re.fullmatch(r"(E?[UG]ID) +([0-9]{1,10})", value, re.I | re.ASCII)
        if m and int(m[2]) < _RESERVED:
            return m[1].upper(), int(m[2])
    raise ValueError("Use different, same, incomplete or a role and decimal ID such as EUID 0.")


def _compare(data, role):
    actual, effective = data.get(role), data.get("E" + role)
    if actual in (None, _RESERVED) or effective in (None, _RESERVED):
        return "Incomplete"
    return "Same" if actual == effective else "Different"


def matches(fields, key):
    if isinstance(key, tuple):
        role, number = key
        return {role: str(number)} if fields.get(role) == number else {}
    pairs = {k: fields[k] for k in (_USER, _GROUP)}
    if key == "same" and any(v != "Same" for v in pairs.values()):
        return {}
    return {k: v for k, v in pairs.items() if not key or v.lower() == key}


def _clock(data, when):
    raw = data.get("Recorded creation")
    fields = {}
    if "Recorded creation" in data:
        if not isinstance(raw, str):
            return
        try:
            utc = memory._clock(raw, "creation", fields, nanoseconds=True)
        except ValueError:
            return
        if fields.get("Recorded creation") != raw:
            return
        if utc:
            fields["Created (UTC)"] = utc
    elif data.get("Creation time status") == "Invalid clock (value omitted)":
        fields["Creation time status"] = data["Creation time status"]
    if fields:
        fields["Time basis"] = "Linux task creation"
    if fields.get("Created (UTC)") == when and all(
            fields.get(k) == data.get(k) for k in ("Created (UTC)", "Time basis", "Creation time status")):
        return fields


def verified(data, name, path, action, when, locator, source, digest, size):
    """Rebuild comparison labels from typed fields and check the source and clock."""
    if (not data or action != ACTION or data.get("Platform") != "Linux" or data.get("CSV method") != "pslist"
            or not isinstance(source, str) or memory.pslist_platform(source) != "linux"
            or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)
            or type(size) is not int or size <= 0):
        return
    span = memory.csv_citation(data)
    if (not span or locator != f"CSV row {span['CSV first line']}"
            or int(span["CSV byte offset"]) + span["CSV row bytes"] > size):
        return
    fields = _clock(data, when)
    if fields is None:
        return
    for role in ("PID", "TID", "PPID", *_ROLES):
        if role not in data and role not in ("PID", "TID"):
            continue
        value = data.get(role)
        if type(value) is not int or not 0 <= value <= _RESERVED:
            return
        fields[role] = value
    if name != path or path != f"Linux PID {fields['PID']} · TID {fields['TID']}":
        return
    if "Task name" in data:
        task = data["Task name"]
        if not isinstance(task, str) or not 0 < len(task) <= 256 or not task.isprintable():
            return
        fields["Task name"] = task
    if "Offset (V)" in data:
        offset = data["Offset (V)"]
        if not isinstance(offset, str) or not re.fullmatch("0x[0-9a-f]{1,16}", offset, re.I):
            return
        fields["Offset (V)"] = offset
    if any(k in data for k in _RUN):
        run = memory.run_citation(data)
        if run.get("Plugin") != "linux.pslist.PsList" or not all(k in run for k in _RUN):
            return
        fields.update(run)
    fields.update({"Platform": "Linux", "CSV method": "pslist", **span,
                   _USER: _compare(fields, "UID"), _GROUP: _compare(fields, "GID")})
    return fields


def count(stats, data):
    stats["user_differences"] += data[_USER] == "Different"
    stats["group_differences"] += data[_GROUP] == "Different"
    stats["incomplete_tasks"] += "Incomplete" in (data[_USER], data[_GROUP])


def rows(db):
    from . import case

    return db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
        {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,NULL,s.bytes
        FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind=? AND e.action=? ORDER BY s.id,e.id""", (inode_owners.MAX_DETAILS, case.MEMORY, ACTION))


def filter_rows(db, value, clauses, params):
    from . import case

    key = query(value)
    if not key:
        raise ValueError("Enter a Linux task ID comparison or role.")

    def match(raw, name, path, action, when, locator, source, digest, size, role, number):
        fields = verified(inode_owners.owner_metadata(raw), name, path, action, when, locator, source, digest, size)
        return bool(fields and matches(fields, role if number is None else (role, number)))

    db.create_function("matches_task_ids", 11, match, deterministic=True)
    clauses.append(f"""s.kind=? AND e.action=? AND matches_task_ids({inode_owners.DETAILS_SQL},
                    e.name,e.path,e.action,e.time,e.locator,s.path,s.sha256,s.bytes,?,?)""")
    role, number = key if isinstance(key, tuple) else (key, None)
    params.extend((case.MEMORY, ACTION, inode_owners.MAX_DETAILS, role, number))
