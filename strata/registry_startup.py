"""Undated Run, RunOnce and ProfileList observations from offline REGF hives."""
import re
from struct import error as StructError

from dissect.regf.c_regf import REG_EXPAND_SZ, REG_SZ
from dissect.regf.exceptions import Error, RegistryKeyNotFoundError

from .registry_common import key_time_fields, open_hive, program


CURRENT = r"Microsoft\Windows\CurrentVersion"
PROFILES = r"Microsoft\Windows NT\CurrentVersion\ProfileList"
MAX_DATA = 8192
MAX_VALUES = 1024
MAX_PROFILES = 4096
_BAD_CELL = (Error, AttributeError, EOFError, IndexError, OverflowError, StructError,
             NotImplementedError, RecursionError, TypeError, ValueError)
_SID = re.compile(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}")
_PROFILE_ROOT = re.compile(r"(?:[a-z]:|%(?:systemdrive|systemroot|windir)%|\\\\[a-z0-9][a-z0-9.-]*)\\", re.I)


def _open(hive, path, warn):
    try:
        return hive.open(path)
    except RegistryKeyNotFoundError:
        return None
    except _BAD_CELL:
        warn(f"Unreadable registry key at {path}")
        return None


def _entries(key, location, warn, check, limit, *, children=False):
    """Bound both the declared list and iteration of a damaged hive."""
    try:
        cell = getattr(key, "cell", None)
        if cell is not None:
            declared = cell.SubKeyCounts[0] if children else cell.ValueList.Count
            if declared > limit:
                warn(f"Registry entry limit exceeded at {location}")
                return
        entries = iter(key.subkeys() if children else key.values())
    except _BAD_CELL:
        warn(f"Unreadable registry entry list at {location}")
        return
    for index in range(limit + 1):
        check()
        try:
            item = next(entries)
        except StopIteration:
            return
        except _BAD_CELL:
            warn(f"Invalid registry cell at {location}")
            return
        if index == limit:
            warn(f"Registry entry limit exceeded at {location}")
            return
        yield item


def _string(value):
    # Use the raw bytes. The convenience decoder can silently drop invalid
    # UTF-16, turning damaged input into a different, plausible target.
    size = value.size
    if value.type not in (REG_SZ, REG_EXPAND_SZ) or not 2 <= size <= MAX_DATA or size % 2:
        raise ValueError
    data = value.data
    if len(data) != size:
        raise ValueError
    text = data.decode("utf-16-le").rstrip("\0")
    if not text.strip() or not text.isprintable():
        raise ValueError
    return text


def _startup(stream, emit, warn, check, scope, prefix):
    check()
    hive = open_hive(stream, warn)
    if hive is None:
        return
    for branch in ("", "Wow6432Node\\"):
        for entry in ("Run", "RunOnce"):
            check()
            location = prefix + branch + CURRENT + "\\" + entry
            key = _open(hive, location, warn)
            if key is None:
                continue
            try:
                clock = key_time_fields(key, location, warn, include_missing=True)
            except _BAD_CELL:
                warn(f"Invalid registry key at {location}")
                continue
            for value in _entries(key, location, warn, check, MAX_VALUES):
                name = getattr(value, "name", None)
                if (not isinstance(name, str) or not name.strip() or len(name) > 256
                        or not name.isprintable() or re.search(r'[\\/:="<>|;]|\s-[\w-]', name)):
                    warn(f"Invalid startup value name at {location}")
                    continue
                try:
                    image = program(_string(value))
                except _BAD_CELL:
                    # Neither a parser exception nor the raw data is safe to display.
                    warn(f"Invalid startup value at {location}")
                    continue
                details = {"Registry key": location, **clock,
                           "Value name": name, "Scope": scope}
                if image:
                    details["Image path"] = image
                # Key last-write is shared by all values. It cannot date a launch.
                emit(image or name, entry + " entry", location + " / " + name, details)


def read_machine(stream, emit, warn, *, check=lambda: None):
    _startup(stream, emit, warn, check, "Machine", "")


def read_user(stream, emit, warn, *, check=lambda: None):
    _startup(stream, emit, warn, check, "User", "Software\\")


def _profile_path(value):
    path = _string(value)
    root = _PROFILE_ROOT.match(path)
    if not root:
        raise ValueError
    rest = path[root.end():]
    if (re.search(r'[:/*?"<>|%;=&]|\s-[\w-]', rest)
            or any(not part or part.endswith((" ", ".")) for part in rest.split("\\"))):
        raise ValueError
    return path


def read_profiles(stream, emit, warn, *, check=lambda: None):
    """Associate a SID with the recorded profile directory, without expanding it."""
    check()
    hive = open_hive(stream, warn)
    if hive is None:
        return
    root = _open(hive, PROFILES, warn)
    if root is None:
        return
    for key in _entries(root, PROFILES, warn, check, MAX_PROFILES, children=True):
        sid = getattr(key, "name", None)
        if not isinstance(sid, str) or not _SID.fullmatch(sid):
            continue
        authority, *parts = map(int, sid.split("-")[2:])
        if authority >= 2**48 or max(parts) >= 2**32:
            warn("Invalid SID in ProfileList")
            continue
        location = PROFILES + "\\" + sid
        fields = [v for v in _entries(key, location, warn, check, 128)
                  if isinstance(getattr(v, "name", None), str) and v.name.casefold() == "profileimagepath"]
        if not fields:
            continue
        try:
            value, = fields
            path = _profile_path(value)
            clock = key_time_fields(key, location, warn, include_missing=True)
        except _BAD_CELL:
            warn(f"Invalid ProfileImagePath at {location}")
            continue
        emit(path, "Profile mapping", location + " / ProfileImagePath", {
            "Profile SID": sid, "Profile path": path, "Registry key": location,
            **clock,
        })
