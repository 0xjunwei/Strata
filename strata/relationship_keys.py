"""Derive reviewable relationship keys from structured case records."""
from dataclasses import dataclass
import re

from . import case, indicator_fields, observables, paths
from .lineage import _guid


@dataclass(frozen=True, slots=True)
class Key:
    kind: str
    key: str
    scope: str
    label: str
    value: str
    fields: tuple[str, ...]
    caution: str
    portable: bool


# Presentation order also determines the order of choices on a source row.
_TYPES = {
    "ntfs": ("NTFS reference", "The entry and sequence belong to one volume and may have several names or hard links."),
    "process": ("Process GUID", "Check the Sysmon field role because an event may refer to a parent or target process."),
    "session": ("Logon ID", "Logon IDs can be reused after a reboot, so check boot times and account roles."),
    "activity": ("Activity ID", "One correlation ID may span several operations on the recorded computer."),
    "sha256": ("SHA-256", "Check the hash scope because a browser may report the digest of a partial download."),
    "sid": ("Security identifier", "Check the issuing authority because local and well-known SIDs may recur across hosts."),
    "account": ("Account name", "The same spelling can refer to different local or domain accounts."),
    "tcp": ("TCP endpoint", "An address and port may be reused across sessions or appear in a listening socket."),
    "ip": ("IP address", "Addresses may be shared or reassigned and can appear in queries without a connection."),
    "domain": ("Hostname", "Matching hostnames may resolve to different systems at different times."),
    "task": ("Scheduled task", "A task name can be reused, especially when the recorded computer is missing."),
    "service": ("Service name", "A service name can be reused, especially when the recorded computer is missing."),
    "path": ("File path", "A path may be reused, and a volume-relative path has no verified drive letter."),
    "filename": ("Filename", "Different files can share a name, so compare paths, file references or content hashes."),
}
_ORDER = {name: index for index, name in enumerate(_TYPES)}
_ALL = frozenset(_TYPES)
_SINGLE = {kind: frozenset((kind,)) for kind in _TYPES}
_OBSERVABLES = frozenset(observables.KINDS)
_PORTABLE = frozenset(("sha256", "sid", "account", "ip", "tcp", "domain", "filename", "path"))
_SCOPED = frozenset(("process", "session", "activity", "task", "service"))
_PROCESS = ("ProcessGuid", "ParentProcessGuid", "SourceProcessGuid", "TargetProcessGuid")
_LOGON = ("LogonId", "SubjectLogonId", "TargetLogonId", "TargetLinkedLogonId")
_SID = re.compile(r"S-1-([0-9]{1,15})((?:-[0-9]{1,10}){1,15})", re.I)


def _computer(value):
    if not isinstance(value, str) or len(value) > 255 or not value.isprintable():
        return ""
    host = value.strip().removesuffix(".").casefold()
    if host in ("-", "unknown") or not re.fullmatch(r"[\w-]+(?:\.[\w-]+)*", host):
        return ""
    return host


def _logon(value):
    if type(value) is int:
        number = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}|0[xX][0-9a-fA-F]{1,16}", value):
        number = int(value, 16 if value.lower().startswith("0x") else 10)
    else:
        return ""
    return str(number) if 0 < number < 1 << 64 else ""


def _identifiers(kinds, details):
    provider = details.get("Provider")
    if "process" in kinds and isinstance(provider, str) and provider.casefold() == "microsoft-windows-sysmon":
        for field in _PROCESS:
            value = details.get(field)
            if (guid := _guid(value)) and value.isprintable():
                yield "process", guid, value, field
    if "activity" in kinds:
        value = details.get("Correlation_ActivityID")
        if (guid := _guid(value)) and value.isprintable():
            yield "activity", guid, value, "Correlation_ActivityID"
    if "session" in kinds:
        for field in _LOGON:
            value = details.get(field)
            if logon := _logon(value):
                yield "session", logon, str(value), field


def _sid(value):
    match = _SID.fullmatch(value)
    if not match or int(match[1]) >= 1 << 48:
        return ""
    parts = [int(part) for part in match[2][1:].split("-")]
    if max(parts) >= 1 << 32:
        return ""
    canonical = "s-1-" + str(int(match[1])) + "-" + "-".join(map(str, parts))
    return "" if canonical == "s-1-0-0" else canonical  # The null SID identifies no principal.


def _history(path, name):
    # STRATA reconstructs volume-relative names only. Never turn an
    # unrelated basename, UNC location or guessed drive into an NTFS pivot.
    if not isinstance(path, str) or not path.startswith("\\") or len(path) > 32767:
        return None
    parts = path[1:].split("\\")
    if parts[-1].casefold() != name.casefold() or any(p in ("", ".", "..") for p in parts):
        return None
    if "/" not in path and ":" not in path and path == path.rstrip():
        return path


def _observations(row, source, details, kinds):
    scope = ""
    if source == case.EVENTS and not kinds.isdisjoint(_SCOPED):
        scope = _computer(details.get("Computer"))
        if scope:
            for kind, canonical, value, field in _identifiers(kinds, details):
                yield kind, canonical, scope, value, field

    name = row.get("name") if isinstance(row.get("name"), str) else ""
    history = None
    if source in ("MFT", "USN Journal") and ("ntfs" in kinds or "path" in kinds):
        entity = row.get("entity")
        if isinstance(entity, str) and entity.startswith("ntfs:") and paths._valid(entity[5:]):
            ref = entity[5:]
            if "ntfs" in kinds:
                yield "ntfs", ref, "", ref, "entity"
            if "path" in kinds and row.get("path_status") in ("snapshot", "reconstructed"):
                history = _history(row.get("historical_path"), name)

    requested = kinds & _OBSERVABLES
    if "sid" in kinds:
        requested = requested.union(("account",))
    if not requested:
        return
    path = row.get("path") if isinstance(row.get("path"), str) else ""
    for kind, value, field in indicator_fields.fields(
            requested, source, name, path, history, row.get("path_status"), details):
        if kind == "account" and re.fullmatch(r"[Ss]-[0-9]+(?:-[0-9]+){2,18}", value):
            # The IOC reader includes named SIDs under account. Keep them
            # distinct here even during a filtered search for names alone.
            if "sid" in kinds and (sid := _sid(value)):
                yield "sid", sid, "", value, field
            continue
        if kind not in kinds:
            continue
        try:
            canonical = observables.key(kind, value)
        except ValueError:
            continue
        yield kind, canonical, scope if kind in _SCOPED else "", value, field


def extract(row, kinds=None) -> list[Key]:
    """Return stable choices derived solely from a notebook.records row."""
    if kinds is None:
        kinds = _ALL
    elif isinstance(kinds, str):
        kinds = _SINGLE.get(kinds)
    else:
        kinds = _ALL.intersection(kinds)
    source = row.get("kind")
    details = row.get("details", {})
    if not kinds or not isinstance(source, str) or not isinstance(details, dict):
        return []
    groups = {}
    for kind, canonical, scope, value, field in _observations(row, source, details, kinds):
        roles = groups.setdefault((kind, canonical, scope), {})
        roles.setdefault(field, value)

    result = []
    for kind, canonical, scope in sorted(groups, key=lambda k: (_ORDER[k[0]], k[1], k[2])):
        label, caution = _TYPES[kind]
        roles = groups[kind, canonical, scope]
        fields = tuple(sorted(roles))
        result.append(Key(kind, canonical, scope, label, roles[fields[0]], fields, caution, kind in _PORTABLE))
    return result
