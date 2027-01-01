"""Derive reviewable relationship keys from structured case records."""
from dataclasses import dataclass
import re

from . import case, evtx, indicator_fields, observables, paths, quarantine
from .lineage import _guid
from .log_coverage import correlation_computer_key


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
    "process": ("Process GUID", "Check the Sysmon field role because an event may refer to a parent or target process. "
                "A recorded startup at or between the logged times blocks this link. "
                "Check creation, exit and PID reuse in Processes before inferring a shared lifetime."),
    "session": ("Logon ID", "A logon ID can recur after a reboot. STRATA excludes matches across indexed "
                "startup markers or beyond a recorded Security 4634 session end on this computer. "
                "Tied timestamps cannot establish order. Missing times or logs can hide reuse. "
                "Check Boot activity and account roles before inferring a shared session."),
    "activity": ("Activity ID", "One correlation ID may span several operations on the recorded computer."),
    "sha256": ("SHA-256", "Check the hash scope because a browser may report the digest of a partial download."),
    "sid": ("Security identifier", "Check the issuing authority because local and well-known SIDs may recur across hosts."),
    "account": ("Account name", "The same spelling can refer to different local or domain accounts."),
    "tcp": ("TCP endpoint", "An address and port may be reused across sessions or appear in a listening socket."),
    "ip": ("IP address", "Addresses may be shared or reassigned and can appear in queries without a connection."),
    "domain": ("Hostname", "Matching hostnames may resolve to different systems at different times."),
    "task": ("Scheduled task", "A task name can be reused, especially when the recorded computer is missing."),
    "task_guid": ("TaskCache GUID", "Compare the Tree and Tasks entries in this SOFTWARE hive. "
                  "A shared identifier does not establish that the task ran."),
    "service": ("Service name", "A service name can be reused, especially when the recorded computer is missing."),
    "registry": ("Registry key", "One key can hold many values, and its last write cannot prove execution or account use."),
    "path": ("File path", "A path may be reused, and a volume-relative path has no verified drive letter."),
    "filename": ("Filename", "Different files can share a name, so compare paths, file references or content hashes."),
}
_CONFIGURATION = {
    "account": "A configured account does not establish that anyone logged on or that a service ran under it.",
    "sid": "A SID may recur on different hosts, and registry storage does not establish account use.",
    "service": "Only the service name matches in this case, so verify the registry host and service activity separately.",
    "task": "This link compares task names only. Check the original host, task identifier and "
            "event sequence before attributing activity to this configuration.",
    "filename": "A configured name may refer to a different file and does not establish execution.",
    "path": "A configured path does not prove the file existed, the program ran or the profile was used.",
    "domain": "A server name in a configured path does not establish a connection.",
    "ip": "An address in a configured path does not establish a connection.",
}
_ORDER = {name: index for index, name in enumerate(_TYPES)}
_CONFIG_SOURCES = frozenset((*case.REGISTRY, case.TASK_XML, case.TASK_CACHE))
_ALL = frozenset(_TYPES)
_SINGLE = {kind: frozenset((kind,)) for kind in _TYPES}
_OBSERVABLES = frozenset(observables.KINDS)
_PORTABLE = frozenset(("sha256", "sid", "account", "ip", "tcp", "domain", "filename", "path"))
_SCOPED = frozenset(("process", "session", "activity", "task", "service"))
_PROCESS = ("ProcessGuid", "ParentProcessGuid", "SourceProcessGuid", "TargetProcessGuid")
_LOGON = ("LogonId", "SubjectLogonId", "TargetLogonId", "TargetLinkedLogonId")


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
        roles = evtx.sysmon_roles(details)
        for field in _PROCESS:
            value = (roles if roles is not None else details).get(field)
            if (guid := _guid(value)) and value.isprintable():
                yield "process", guid, value, field
    if "activity" in kinds:
        value = details.get("Correlation_ActivityID")
        if (guid := _guid(value)) and value.isprintable():
            yield "activity", guid, value, "Correlation_ActivityID"
    if "session" in kinds:
        fields = _LOGON
        if (isinstance(provider, str) and provider.lower() == evtx.FAILED_LOGON[0]
                and str(details.get("Event ID")) == "4625"):
            # Older indexes may retain unsupported target IDs on failures.
            if (not evtx.security_channel(details) or "SubjectLogonId" in evtx.omitted_logon_fields(details)
                    or evtx._field_names(details).get("subjectlogonid") != "SubjectLogonId"):
                return
            fields = ("SubjectLogonId",)
        for field in fields:
            value = details.get(field)
            if logon := _logon(value):
                yield "session", logon, str(value), field


def _hive_scope(row):
    # The registry entity records source ID and row ordinal. Two user hives
    # may expose exactly the same HKCU path in a single collection.
    entity = row.get("entity")
    if isinstance(entity, str) and (match := re.fullmatch(r"registry:([1-9][0-9]*):[0-9]+", entity)):
        return "hive " + match[1]
    return ""


def _observations(row, source, details, kinds):
    scope = ""
    if source == case.EVENTS and not kinds.isdisjoint(_SCOPED):
        scope = correlation_computer_key(details.get("Computer"))
        if scope:
            for kind, canonical, value, field in _identifiers(kinds, details):
                yield kind, canonical, scope, value, field

    if source == case.TASK_CACHE and "task_guid" in kinds:
        # The Tree and Tasks keys describe a registration in one SOFTWARE
        # hive. Other hives in a collection may repeat the same identifier.
        value = details.get("Task GUID")
        hive = _hive_scope(row)
        if hive and (guid := _guid(value)) and value.isprintable():
            yield "task_guid", guid, hive, value, "Task GUID"

    name = row.get("name") if isinstance(row.get("name"), str) else ""
    history = None
    if source in ("MFT", "USN Journal") and ("ntfs" in kinds or "path" in kinds):
        entity = row.get("entity")
        if isinstance(entity, str) and entity.startswith("ntfs:") and paths._valid(entity[5:]):
            ref = entity[5:]
            if "ntfs" in kinds:
                yield "ntfs", ref, "", ref, "entity"
            if "path" in kinds and row.get("path_status") in ("snapshot", "reconstructed"):
                history = indicator_fields.volume_path(row.get("historical_path"), name)
    elif source == case.ZONE and "ntfs" in kinds:
        if ref := indicator_fields.zone_reference(row.get("entity"), details):
            yield "ntfs", ref, "", ref, "NTFS reference"

    requested = kinds & _OBSERVABLES
    if "sid" in kinds:
        requested = requested.union(("account",))
    if not requested:
        return
    path = row.get("path") if isinstance(row.get("path"), str) else ""
    for kind, value, field in indicator_fields.fields(
            requested, source, name, path, history, row.get("path_status"), details,
            entity=row.get("entity"), action=row.get("action"), time=row.get("time"), locator=row.get("locator")):
        if kind == "account" and re.fullmatch(r"[Ss]-[0-9]+(?:-[0-9]+){2,18}", value):
            # The IOC reader includes named SIDs under account. Keep them
            # distinct here even during a filtered search for names alone.
            if "sid" in kinds and (sid := observables.sid(value)):
                yield "sid", sid, "", value, field
            continue
        if kind not in kinds:
            continue
        try:
            canonical = observables.key(kind, value)
        except ValueError:
            continue
        if kind == "registry":
            hive = _hive_scope(row)
            if hive:
                yield kind, canonical, hive, value, field
        else:
            yield kind, canonical, scope if kind in _SCOPED else "", value, field


def caution(kind, *sources, fields=()):
    """Explain the field and each relevant source once, in either pivot direction."""
    note = _TYPES[kind][1]
    if not _CONFIG_SOURCES.isdisjoint(sources):
        note = _CONFIGURATION.get(kind, note)
    if case.BAM in sources:
        note += " BAM/DAM associates activity with a SID but cannot identify the person or prove a start time."
    if case.unix_artifacts.SESSIONS in sources:
        note += " " + case.unix_artifacts.linux_login.CAUTION
    if case.unix_artifacts.AUDIT in sources:
        note += " " + case.unix_artifacts.linux_audit.CAUTION
    if case.unix_artifacts.DOWNLOADS in sources:
        note += " " + case.unix_artifacts.safari_downloads.CAUTION
    if case.AMCACHE in sources:
        note += " Amcache file inventory does not establish execution or identify a user."
    if case.ZONE in sources:
        note += " Zone.Identifier is editable, undated metadata. Verify the transfer and any network activity separately."
    if quarantine.KIND in sources:
        note += " " + quarantine.CAUTION
    if any(source in indicator_fields.LINK_SOURCES for source in sources):
        note += " " + indicator_fields.LINK_CAUTION
    if case.MEMORY in sources:
        note += " Check the capture, host and process lifetime."
        if "Module name" in fields or "Module path" in fields:
            note += " " + indicator_fields.MODULE_CAUTION
        if kind in ("ip", "tcp"):
            note += " Local and foreign endpoints alone cannot establish traffic direction or completion."
    if case.hosts_file.KIND in sources:
        note += " " + case.hosts_file.CONTEXT
    if case.registry_dhcp.KIND in sources:
        note += " " + case.registry_dhcp.CONTEXT
    if case.firewall.KIND in sources:
        note += (" Verify the firewall line's clock and direction. A matching endpoint or PID "
                 "does not prove a shared process or completed connection.")
    if case.transfers.KIND in sources:
        note += " " + indicator_fields.TRANSFER_CAUTION
    if case.TRANSCRIPTS in sources:
        note += " " + indicator_fields.TRANSCRIPT_CAUTION
    if any(field.startswith(("Old exclusion (", "New exclusion (")) for field in fields):
        note += " " + indicator_fields.EXCLUSION_CAUTION
    return note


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
        label = _TYPES[kind][0]
        roles = groups[kind, canonical, scope]
        fields = tuple(sorted(roles))
        portable = kind in _PORTABLE and not (kind == "account" and canonical.startswith(".\\"))
        note = caution(kind, source, fields=fields)
        result.append(Key(kind, canonical, scope, label, roles[fields[0]], fields, note, portable))
    return result
