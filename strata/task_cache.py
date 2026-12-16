r"""Read TaskCache\Tree and TaskCache\Tasks as independent SOFTWARE observations.

Registry layout: https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Task-scheduler.html
"""
import re

from dissect.regf.c_regf import REG_BINARY, REG_DWORD, REG_SZ

from .registry_common import open_hive, timestamp
from .registry_startup import _BAD_CELL, _entries, _open, _string


ROOT = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache"
TREE = ROOT + r"\Tree"
TASKS = ROOT + r"\Tasks"
MAX_KEYS = 65536
MAX_DEPTH = 64
MAX_VALUES = 128
_GUID = re.compile(r"(\{)?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}(?(1)\})")


def _guid(text):
    if not isinstance(text, str) or not _GUID.fullmatch(text):
        raise ValueError
    value = text.strip("{}").upper()
    if not value.strip("0-"):
        raise ValueError
    return "{" + value + "}"


def _component(name):
    return (isinstance(name, str) and 0 < len(name) <= 255 and name.strip() not in ("", ".", "..")
            and name.isprintable() and not re.search(r'[\\/:*?"<>|]', name))


def _decode(name, value):
    if name == "index" and value.type == REG_DWORD and value.size == 4:
        data = value.data
        if len(data) == 4:
            return int.from_bytes(data, "little")
    if name == "hash" and value.type == REG_BINARY and value.size in (4, 32):
        data = value.data
        if len(data) == value.size:
            # Preserve the stored bytes. This is separate from the source
            # digest, and a direct comparison to a whole file can mislead.
            return data.hex()
    if value.type == REG_SZ:
        if name == "id":
            return _guid(_string(value))
        if name == "path":
            path = _string(value)
            if path.startswith("\\") and all(_component(part) for part in path[1:].split("\\")):
                return path
    raise ValueError


def _listing(key, location, warn, check, *, children=False):
    """Some malformed REGF lists yield fewer entries without a parser error."""
    limit = MAX_KEYS if children else MAX_VALUES
    seen = 0
    for entry in _entries(key, location, warn, check, limit, children=children):
        seen += 1
        yield entry
    try:
        count = key.cell.SubKeyCounts[0] if children else key.cell.ValueList.Count
    except _BAD_CELL:
        return  # The underlying iterator already reports an unreadable list.
    if seen != count and count <= limit:
        warn(f"TaskCache list length disagrees with the declared count at {location}")


def _values(key, location, fields, warn, check):
    values = {}
    for value in _listing(key, location, warn, check):
        name = getattr(value, "name", None)
        if not isinstance(name, str) or name.casefold() not in fields:
            continue
        name = name.casefold()
        try:
            if name in values:
                raise ValueError
            values[name] = _decode(name, value)
        except _BAD_CELL:
            # Remember that this value exists, but never pick a duplicate
            # or copy the undecoded value or parser exception into the case.
            values[name] = None
            warn(f"Malformed or duplicate TaskCache {name} at {location}")
    return values


def _details(key, location, warn):
    details = {"Registry key": location}
    try:
        if written := timestamp(key):
            details["Key last write (UTC)"] = written
    except _BAD_CELL:
        warn(f"Unreadable Registry timestamp at {location}")
    return details


def _tree(root, emit, warn, check):
    # Walk folders from the parent down. A corrupt Registry parent pointer
    # must never determine the task name or create an unbounded traversal.
    remaining = MAX_KEYS

    def walk(parent, path, ancestors):
        nonlocal remaining
        for key in _listing(parent, TREE + path, warn, check, children=True):
            if remaining <= 0:
                if remaining == 0:
                    warn("TaskCache tree exceeds the key limit")
                    remaining = -1
                return
            remaining -= 1
            name = getattr(key, "name", None)
            if not _component(name) or len(path) + 1 + len(name) > 4096:
                warn("Invalid TaskCache tree component or excessive task path")
                continue
            if id(key) in ancestors or len(ancestors) > MAX_DEPTH:
                warn("Cycle or depth limit in TaskCache tree")
                continue
            task = path + "\\" + name
            location = TREE + task
            values = _values(key, location, {"id", "index"}, warn, check)
            # Folder keys can hold metadata too. Only Id marks a task entry.
            if "id" in values:
                details = _details(key, location, warn)
                details["Task name"] = task
                if values["id"]:
                    details["Task GUID"] = values["id"]
                if values.get("index") is not None:
                    details["TaskCache index"] = values["index"]
                emit(task, "TaskCache tree entry", location, details)
            walk(key, task, ancestors | {id(key)})

    walk(root, "", {id(root)})


def read(stream, emit, warn, *, check=lambda: None):
    """Keep the two indexes separate even when their paths or IDs disagree."""
    check()
    hive = open_hive(stream, warn)
    if hive is None:
        return
    tree = _open(hive, TREE, warn)
    if tree is not None:
        _tree(tree, emit, warn, check)
    check()
    tasks = _open(hive, TASKS, warn)
    if tasks is None:
        return
    for key in _listing(tasks, TASKS, warn, check, children=True):
        try:
            guid = _guid(key.name)
        except _BAD_CELL:
            warn("Invalid TaskCache task key GUID")
            continue
        location = TASKS + "\\" + key.name
        values = _values(key, location, {"path", "hash"}, warn, check)
        details = _details(key, location, warn)
        details["Task GUID"] = guid
        if values.get("path"):
            details["Task name"] = values["path"]
        elif "path" not in values:
            warn(f"Missing TaskCache path at {location}")
        if values.get("hash"):
            details["TaskCache hash"] = values["hash"]
        emit(values.get("path") or guid, "TaskCache task entry", location, details)
