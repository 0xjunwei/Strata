"""Read BAM/DAM observations from the selected offline SYSTEM control set.

Record layout: https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html
Timing caveat: https://dfir.ru/2020/04/08/bam-internals/
"""
import re
import struct

from dissect.regf.c_regf import REG_BINARY

from .readers import utc
from .registry_common import key_time_fields, open_hive
from .registry_services import MALFORMED, _values
from .registry_startup import _entries, _open


_SID = re.compile(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", re.I)
# Recognize the shape only. An identifier does not establish the publisher or an executable path.
_PACKAGE = re.compile(r"[a-zA-Z0-9.-]{3,50}_[a-zA-Z0-9]{13}")
_ROOT = re.compile(r"(?:(?:\\\?\?\\|\\\\\?\\)?[a-z]:|\\Device\\HarddiskVolume[0-9]+|\\SystemRoot)\\", re.I)


def _path(name):
    """Keep the observed device path, without inferring a drive letter or resolving it."""
    if not isinstance(name, str) or len(name) > 4096 or not name.isprintable():
        return False
    root = _ROOT.match(name)
    if not root:
        return False
    tail = name[root.end():]
    # BAM stores a value name, not a command to execute. Punctuation such
    # as '&' and '=' is valid in Windows path components.
    if re.search(r'[/:"*?<>|]|\.(?:exe|com|scr|bat|cmd|vbs|ps1|dll)(?:\s|[;&])', tail, re.I):
        return False
    return all(part and part not in (".", "..") for part in tail.split("\\"))


def _settings(root, location, manager, emit, warn, check):
    for key in _entries(root, location, warn, check, 4096, children=True):
        sid = key.name
        if not _SID.fullmatch(sid):
            continue
        authority, *subauthorities = map(int, sid.split("-")[2:])
        if authority >= 1 << 48 or any(n >= 1 << 32 for n in subauthorities):
            continue
        path = location + "\\" + sid
        clock = key_time_fields(key, path, warn, include_missing=True)
        for index, value in enumerate(_entries(key, path, warn, check, 65536), 1):
            # Skip bookkeeping and unrecognized labels before reading any value data.
            name = value.name
            if _path(name):
                kind = "Path"
            elif isinstance(name, str) and _PACKAGE.fullmatch(name):
                kind = "Identifier"
            else:
                continue
            try:
                if value.type != REG_BINARY or value.size != 24:
                    raise ValueError
                ticks, = struct.unpack("<Q16x", value.data)
                when = utc(ticks)
                if not when:
                    raise ValueError
            except MALFORMED:
                warn(f"Invalid {manager} activity value {index} at {path}")
                continue
            emit(name, manager + " activity", path + " / " + name, {
                "Manager": manager, "User SID": sid, "Registry key": path, "Target type": kind,
                **clock, "Activity FILETIME": str(ticks),
                "Interpretation": "Activity associated with this SID. The timestamp alone cannot "
                                  "establish a process start or identify the person who initiated it.",
            }, time=when)


def read(stream, emit, warn, *, check=lambda: None):
    """Support both Services\\{bam,dam}\\[State\\]UserSettings layouts."""
    check()
    hive = open_hive(stream, warn)
    if hive is None:
        return
    select = _open(hive, "Select", warn)
    if select is None:
        return
    try:
        values, bad = _values(select, {"current"}, check)
        current = values.get("current", 0)
    except MALFORMED:
        current, bad = 0, True
    if bad or not 1 <= current <= 999:
        warn(r"SYSTEM Select\Current missing, ambiguous or invalid. BAM/DAM control set not selected")
        return
    base = f"ControlSet{current:03d}\\Services"
    services = _open(hive, base, warn)
    if services is None:
        return
    for service in _entries(services, base, warn, check, 65536, children=True):
        manager = service.name.upper()
        if manager not in ("BAM", "DAM"):
            continue
        location = base + "\\" + service.name
        for key in _entries(service, location, warn, check, 1024, children=True):
            part = location + "\\" + key.name
            if key.name.casefold() == "usersettings":
                _settings(key, part, manager, emit, warn, check)
            elif key.name.casefold() == "state":
                for child in _entries(key, part, warn, check, 1024, children=True):
                    if child.name.casefold() == "usersettings":
                        _settings(child, part + "\\" + child.name, manager, emit, warn, check)
