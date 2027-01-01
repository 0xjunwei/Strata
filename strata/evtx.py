"""Read Windows EVTX records from a seekable file or NTFS data stream."""
import math
import ntpath
import re
import struct
from datetime import datetime, timedelta, timezone
from io import BytesIO
from ipaddress import ip_address
from uuid import UUID
from zlib import crc32

from dissect.eventlog.bxml import (
    Bxml, BxmlSub, BxmlTemplateDescriptor, BxmlType, EvtxNameReader, parse_bxml, read_value,
)
from dissect.eventlog.exceptions import BxmlException

from . import defender, directory, network_profiles, task_xml


HEADER = 4096
CHUNK = 65536
SYSTEM = {"TimeCreated_SystemTime", "Provider_Name", "Channel", "EventID", "EventRecordID", "Computer"}
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
RDP_CLIENT_PROVIDERS = {
    "microsoft-windows-terminalservices-clientactivexcore",
    "microsoft-windows-terminalservices-rdpclient",
}
CLIENT_CONTEXT = {"Execution_ProcessID", "Execution_ThreadID", "Correlation_ActivityID", "Level"}


class _FiletimeTicks(dict):
    """Out-of-range scalar from a typed BinXML field, never from event text."""


def _filetime(stream):
    ticks, = struct.unpack("<Q", stream.read(8))
    moment = EPOCH + timedelta(microseconds=ticks // 10)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f") + str(ticks % 10) + "Z"


def _guid(stream):
    # Windows stores the first three GUID components in little-endian order.
    return "{" + str(UUID(bytes_le=stream.read(16))).upper() + "}"


class _EventXML(Bxml):
    """Preserve FILETIME ticks and bound array decoding to each descriptor."""

    DECODERS = {BxmlType.FILETIME: _filetime, BxmlType.GUID: _guid}
    invalid_filetime = False

    def _field(self, descriptor):
        decoder = self.DECODERS.get(descriptor.type_id)
        if descriptor.is_array:
            if not descriptor.has_type_reader:
                raise BxmlException("Unknown array type")
            data = BytesIO(self.bxml_stream.read(descriptor.size))
            values = []
            reader = decoder or descriptor.value_type
            while data.tell() < descriptor.size:
                previous = data.tell()
                values.append(reader(data))
                if data.tell() <= previous:
                    raise BxmlException("Invalid array element size")
            return values
        if decoder:
            return decoder(BytesIO(self.bxml_stream.read(descriptor.size)))
        return read_value(self, descriptor, None)

    def read_template_instance(self):
        template = self._read_template_reference_and_data()
        fields = list(BxmlTemplateDescriptor.read_descriptors_from_stream(self.bxml_stream))
        if self.bxml_stream.tell() + sum(d.size for d in fields) > len(self.bxml_stream.getvalue()):
            raise BxmlException("Truncated EVTX substitution values")
        for sub in template.subs.values():
            sub.set(None)
        for index, field in enumerate(fields):
            end = self.bxml_stream.tell() + field.size
            try:
                value = self._field(field)
            except OverflowError:
                if field.type_id != BxmlType.FILETIME:
                    raise
                # The substitution is bounded. Losing this field need not
                # discard the event or change its independent creation time.
                self.invalid_filetime = True
                value = None
                if not field.is_array and field.size == 8:
                    ticks, = struct.unpack_from("<Q", self.bxml_stream.getbuffer(), end - 8)
                    value = _FiletimeTicks(FILETIME=str(ticks))
            except BxmlException:
                self.incomplete = True
                value = None
            self.bxml_stream.seek(end)
            if index in template.subs:
                template.subs[index].set(value)
        return template


def _plain(value):
    """Detach template substitutions before Dissect reuses them on the next record."""
    if isinstance(value, BxmlSub):
        value = value.get()
    if value is None or isinstance(value, _FiletimeTicks):
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\0")
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, (int, float)):
        return str(value) if isinstance(value, float) and not math.isfinite(value) else value
    return str(value).rstrip("\0")


def clock_time(value):
    """Validate a UTC FILETIME rendering and retain every 100 ns tick.

    The 4616 XML example also shows nine fractional digits. Only zero
    padding beyond the seventh digit is lossless.
    """
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9])"
                         r"(?:\.([0-9]{1,7})0{0,2})?Z", value)
    if not match:
        return None
    try:
        moment = datetime.fromisoformat(match[1])
    except ValueError:
        return None
    if moment.year < EPOCH.year:
        return None
    return match[1] + "." + (match[2] or "").ljust(7, "0") + "Z"


def logged_utc(value):
    """Use canonical UTC for comparisons, including older explicit UTC offsets."""
    if isinstance(value, str) and value.endswith("+00:00"):
        value = value[:-6] + "Z"
    return clock_time(value)


def clock_literal(value):
    """Recognize bounded clock text for citation, without claiming a valid instant."""
    return re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2})(T[0-9]{2}:[0-9]{2}:[0-9]{2})?"
                        r"(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})?",
                        value if isinstance(value, str) else "")


def sysmon_time(value):
    """Sysmon's UtcTime field and the event header are separate clocks."""
    if not isinstance(value, str) or not 19 <= len(value) <= 30:
        return ""
    if value[10] == " ":
        value = value[:10] + "T" + value[11:]
    return clock_time(value if value.endswith("Z") else value + "Z") or ""


def _sysmon_literal(value):
    if isinstance(value, str) and len(value) <= 35 and clock_literal(value.replace(" ", "T", 1)):
        return value


def clock_citation(fields):
    # Cite only stored literals. A legacy index may have just the normalized
    # logged time. Sysmon UtcTime never substitutes for that logged time.
    system = fields.get("Event creation SystemTime")
    ticks = fields.get("Event creation FILETIME")
    status = fields.get("Event creation status")
    provider = fields.get("Provider")
    sysmon = isinstance(provider, str) and provider.lower() == "microsoft-windows-sysmon"
    payload = fields.get("UtcTime") if sysmon else None
    raw = _sysmon_literal(payload)
    invalid = payload is not None and not sysmon_time(payload)
    return dict(system_time_raw=system if clock_literal(system) else None,
                creation_filetime=ticks if isinstance(ticks, str) and re.fullmatch("[0-9]{1,20}", ticks) else None,
                creation_status=status if isinstance(status, str) and status.isprintable() and len(status) <= 80 else None,
                event_time_raw=raw,
                event_time_status="Unusable Sysmon UtcTime" if invalid else None)


def _creation_time(value):
    """Accept only explicit, lossless event clocks. Never use the record header as a fallback."""
    if isinstance(value, _FiletimeTicks):
        return None, {"Event creation FILETIME": value["FILETIME"],
                      "Event creation status": "Outside supported UTC range"}
    if isinstance(value, datetime):
        value = value.isoformat()
    if stamp := clock_time(value):
        if stamp == value:
            return stamp, {}
        return stamp, {"Event creation SystemTime": value}

    # Keep bounded clock-shaped literals only. Arbitrary malformed event
    # fields can contain sensitive text and must not appear in warnings.
    match = clock_literal(value)
    if not match:
        return None, {"Event creation status": "Invalid or missing SystemTime"}
    fields = {"Event creation SystemTime": value}
    date, wall, fraction, zone = match.groups()
    fraction = fraction or ""
    if not wall or not zone:
        fields["Event creation status"] = "Incomplete clock or missing UTC offset"
    elif fraction[7:].strip("0"):
        fields["Event creation status"] = "Finer than 100 ns"
    elif zone != "Z" and re.fullmatch(r"[+-](?:(?:0[0-9]|1[0-3]):[0-5][0-9]|14:00)", zone):
        try:
            utc = datetime.fromisoformat(date + wall + zone).astimezone(timezone.utc)
            if utc.year >= EPOCH.year:
                return utc.strftime("%Y-%m-%dT%H:%M:%S.") + fraction[:7].ljust(7, "0") + "Z", fields
        except (ValueError, OverflowError):
            pass
    fields.setdefault("Event creation status", "Invalid or out-of-range SystemTime")
    return None, fields


class _AmbiguousHeader(ValueError):
    """A flattened event contains competing System field names."""


def _normalize(row):
    provider = str(_plain(row.get("Provider_Name")) or "")
    channel = str(_plain(row.get("Channel")) or "")
    key = provider.casefold()
    raw_id = _plain(row["EventID"])
    event_id = int(raw_id)
    # A payload field can collide with the flattened System header. Reject
    # the record before projection loses the conflict and joins it to a host.
    if event_id in PROVIDERS.get(key, ()):
        names = _field_names(row)
        if any(names.get(k.lower(), k) != k for k in SYSTEM):
            raise _AmbiguousHeader
    # int() accepts signed strings, non-ASCII digits and truncated floats.
    # Never turn those into observations with strict provider/channel rules.
    service = (key, event_id) in SERVICE_EVENTS
    logon = (key, event_id) in _LOGON_EVENTS or (key, event_id) in _TICKET_FIELDS
    task = ((key == "microsoft-windows-taskscheduler" and event_id in SCHEDULER_EVENTS)
            or (key, event_id) in _TASK_AUDITS)
    if service or logon or task or (key == "microsoft-windows-sysmon" and event_id in (3, 8, 10, 22, 25)):
        if not provider.isascii() or not _uint32(raw_id):
            kind = "service" if service else "logon" if logon else "task" if task else "Sysmon"
            raise ValueError(f"Invalid or ambiguous {kind} record header")
    if key == directory.PROVIDER and event_id in GUID_ROLES and not _unsigned_id(
            _plain(row["EventRecordID"]), 64, minimum=1):
        raise ValueError("Invalid Security record ID")
    if key == network_profiles.PROVIDER and not _unsigned_id(_plain(row["EventRecordID"]), 64, minimum=1):
        raise ValueError("Invalid network profile record ID")
    if (key, event_id) in REQUIRED_CHANNELS and not _uint32(raw_id):
        raise ValueError("Invalid event identifier")
    # Client event 1029 contains an account-derived fingerprint. Even the
    # low-level iterator returns only the record context for this event.
    private = event_id == 1029 and key in RDP_CLIENT_PROVIDERS
    omitted = set()
    if key == network_profiles.PROVIDER and (
            not provider.isascii() or not channel.isascii() or channel.lower() != network_profiles.CHANNEL):
        fields = {}
    elif (key, event_id) in SESSION_CHANNELS and not (
            provider.isascii() and channel.isascii() and channel.lower() == "security"):
        fields = {}
    else:
        fields = _activity_fields(key, event_id, row, omitted)
    if fields is None:
        fields = {str(key): _plain(value) for key, value in row.items()
                  if key not in SYSTEM and (not private or key in CLIENT_CONTEXT)}
    # Retain conflicts even when a null substitution disappears below.
    if key == directory.PROVIDER and event_id in GUID_ROLES:
        role = GUID_ROLES[event_id]
        if names.get(role.lower(), role) != role:
            omitted.add(role)
            fields.pop(role, None)
    if (key, event_id) in COMMAND_ROLES and not _uint32(raw_id):
        # int() above can coerce malformed IDs. Such a value must not authorize
        # recording private text even during an opted-in import.
        for role in COMMAND_ROLES[key, event_id][1]:
            fields.pop(role, None)
    created = row.get("TimeCreated_SystemTime")
    if isinstance(created, BxmlSub):
        created = created.get()
    when, creation = _creation_time(created)
    event = {
        "time": when,
        "provider": provider,
        "channel": channel,
        "event_id": event_id,
        "record_id": int(_plain(row["EventRecordID"])),
        "computer": str(_plain(row.get("Computer")) or ""),
        "data": {key: value for key, value in fields.items() if value is not None},
    }
    if omitted:
        event["omitted_fields"] = sorted(omitted)
    if creation:
        event["creation"] = creation
    return event


def _records(block, offset, warn, check):
    """Constrain BinXML to the current record. Templates use chunk-relative offsets."""
    chunk = BytesIO(block)
    templates = {}
    pos = 512
    while pos < len(block):
        check()
        location = offset + pos
        if pos + 28 > len(block):
            warn(f"Truncated EVTX record at offset {location}")
            return
        signature, size = struct.unpack_from("<II", block, pos)
        if signature != 0x2a2a or size < 28 or pos + size > len(block):
            warn(f"Invalid EVTX record boundary at offset {location}. Remaining chunk skipped")
            return
        end = pos + size
        if struct.unpack_from("<I", block, end - 4)[0] != size:
            warn(f"EVTX record length mismatch at offset {location}")
            pos = end
            continue
        xml = _EventXML(BytesIO(block[pos + 24:end - 4]), chunk)
        xml.data_offset = pos + 24
        xml.templates = templates
        xml.incomplete = False
        xml.set_name_reader(EvtxNameReader(xml))
        try:
            event = _normalize(parse_bxml(xml))
        except _AmbiguousHeader:
            warn(f"Unreadable EVTX record at offset {location} (ambiguous system fields)")
        except Exception as exc:
            # Some parser errors contain raw event text. Keep it out of warnings.
            warn(f"Unreadable EVTX record at offset {location} ({type(exc).__name__})")
        else:
            if xml.invalid_filetime:
                warn(f"EVTX FILETIME outside supported UTC range in record at offset {location}")
            if event["time"] is None and "Event creation FILETIME" not in event.get("creation", {}):
                warn(f"Unresolved EVTX creation time at offset {location}. Record kept undated.")
            if xml.incomplete:
                warn(f"Unsupported EVTX field at offset {location}")
            yield event
        pos = end


def events(stream, warn=lambda message: None, check=lambda: None):
    """Yield JSON-ready event data in physical chunk order. No message DLLs or scripts are run."""
    stream.seek(0)
    header = stream.read(HEADER)
    if len(header) != HEADER or header[:8] != b"ElfFile\0" or struct.unpack_from("<H", header, 40)[0] != HEADER:
        raise ValueError("Expected an EVTX log with a 4096-byte file header")
    checksum, = struct.unpack_from("<I", header, 124)
    if checksum and checksum != crc32(header[:120]):
        warn("EVTX header checksum mismatch")
    while True:
        check()
        offset = stream.tell()
        block = stream.read(CHUNK)
        if not block:
            return
        if len(block) != CHUNK:
            warn(f"Truncated EVTX chunk at offset {offset}")
            return
        if block[:8] == bytes(8) and not any(block):
            continue
        if block[:8] != b"ElfChnk\0":
            warn(f"Invalid EVTX chunk at offset {offset}")
            continue
        used = struct.unpack_from("<I", block, 48)[0]
        if not 512 <= used <= CHUNK:
            warn(f"Invalid EVTX free-space boundary at offset {offset}")
            continue
        if used == 512:
            continue
        records_crc, = struct.unpack_from("<I", block, 52)
        header_crc, = struct.unpack_from("<I", block, 124)
        if header_crc and header_crc != crc32(block[:120] + block[128:512]):
            warn(f"EVTX chunk header checksum mismatch at offset {offset}")
        if records_crc and records_crc != crc32(block[512:used]):
            warn(f"EVTX record area checksum mismatch at offset {offset}")
        yield from _records(block[:used], offset, warn, check)


# Provider and ID both matter. A matching number from an unrelated source is
# not equivalent evidence. A recorded attempt does not establish success.
CLOCK_CHANNELS = {
    ("microsoft-windows-security-auditing", 4616): "security",
    ("microsoft-windows-kernel-general", 1): "system",
}
# Key by provider as well as ID. Requests, service state and retrospective
# reports are distinct from Windows startup and shutdown observations.
BOOT_EVENTS = {
    ("microsoft-windows-kernel-general", 12): ("system", "start", "Operating system started"),
    ("microsoft-windows-kernel-general", 13): ("system", "stop", "Operating system shutting down"),
    ("microsoft-windows-security-auditing", 4608): ("security", "start", "Windows starting up"),
    # Microsoft defines 4609 but documents that Windows does not generate it.
    # https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-security-state-change
    ("microsoft-windows-security-auditing", 4609): ("security", "stop", "Shutdown audit marker recorded"),
    ("eventlog", 6005): ("system", "service_start", "Event log service started"),
    ("eventlog", 6006): ("system", "service_stop", "Event log service stopped"),
    ("eventlog", 6008): ("system", "unexpected", "Unexpected previous shutdown reported"),
    ("microsoft-windows-kernel-power", 41): ("system", "unexpected", "Restart after unclean shutdown reported"),
    ("user32", 1074): ("system", "request", "Shutdown or restart requested"),
}
SESSION_CHANNELS = {("microsoft-windows-security-auditing", code): "security"
                    for code in (4647, 4672, 4778, 4779)}
_STATION_ACCOUNTS = ("AccountName", "AccountDomain")
_SUBJECT_ACCOUNT = ("SubjectUserName", "SubjectDomainName", "SubjectUserSid")
_TARGET_ACCOUNT = ("TargetUserName", "TargetDomainName", "TargetUserSid")
_SESSION_ACCOUNTS = {4647: _SUBJECT_ACCOUNT + _TARGET_ACCOUNT, 4672: _SUBJECT_ACCOUNT,
                     4778: _STATION_ACCOUNTS, 4779: _STATION_ACCOUNTS}
_LOGON_EVENTS = {("microsoft-windows-security-auditing", code) for code in (4624, 4625, 4634)}
# Security 4625 records the requesting subject. A failed attempt does
# not allocate a logon ID to the target account.
FAILED_LOGON = ("microsoft-windows-security-auditing", 4625)
_FAILED_SESSION_FIELDS = ("LogonId", "TargetLogonId", "TargetLinkedLogonId")
_LOGON_FIELDS = (*_TARGET_ACCOUNT, "TargetLogonId", "TargetLinkedLogonId", "LogonType",
                 "IpAddress", "AuthenticationPackageName")
SESSION_CONTEXT = {("microsoft-windows-security-auditing", 4624), ("microsoft-windows-security-auditing", 4634),
                   ("microsoft-windows-security-auditing", 4688), ("microsoft-windows-sysmon", 1)}
COMMAND_LIMIT = 8192
COMMAND_ROLES = {
    ("microsoft-windows-sysmon", 1): ("microsoft-windows-sysmon/operational", ("CommandLine", "ParentCommandLine")),
    ("microsoft-windows-security-auditing", 4688): ("security", ("CommandLine",)),
}
# Keep the provider's field spelling and role. In Security 4688 the creator
# is ProcessId, the child is NewProcessId and the event writer is separate.
PID_ROLES = {
    ("microsoft-windows-sysmon", 1): ("ProcessId", "ProcessGuid", "ParentProcessId", "ParentProcessGuid"),
    ("microsoft-windows-sysmon", 3): ("ProcessId", "ProcessGuid"),
    ("microsoft-windows-sysmon", 5): ("ProcessId", "ProcessGuid"),
    # File creation and Registry changes identify the acting process. These
    # observations cannot establish another process start or end.
    **{("microsoft-windows-sysmon", code): ("ProcessId", "ProcessGuid") for code in (11, 12, 13, 14)},
    ("microsoft-windows-security-auditing", 4688): ("ProcessId", "NewProcessId"),
    ("microsoft-windows-security-auditing", 4689): ("ProcessId",),
}
_PID_FIELDS = frozenset(("ProcessId", "ProcessID", "NewProcessId", "ProcessGuid", "ParentProcessId",
                         "ParentProcessID", "ParentProcessGuid", "ClientProcessId"))
SERVICE_EVENTS = {("service control manager", code) for code in (7000, 7009, 7011, 7036, 7040, 7045)}
SERVICE_EVENTS.add(("microsoft-windows-security-auditing", 4697))
REQUIRED_CHANNELS = {**{(directory.PROVIDER, code): "security"
                       for code in directory.EVENTS.keys() - directory.LEGACY},
                     **CLOCK_CHANNELS, **SESSION_CHANNELS, ("eventlog", 6011): "system",
                     **{("service control manager", code): "system" for code in (7036, 7040)},
                     **{(network_profiles.PROVIDER, code): network_profiles.CHANNEL for code in network_profiles.EVENTS},
                     **{(defender.PROVIDER, code): defender.CHANNEL for code in defender.STRICT},
                     **{key: spec[0] for key, spec in BOOT_EVENTS.items()}}
CLOCK_CHANGE = ("Clock", "System time change recorded")
SECURITY = {
    4616: CLOCK_CHANGE,
    4624: ("Logon", "Logon succeeded"), 4625: ("Logon", "Logon failed"),
    4634: ("Logon", "Logon session ended"), 4647: ("Logon", "Logoff initiated"),
    4648: ("Logon", "Explicit-credential logon attempted"),
    4672: ("Logon", "Special privileges assigned"), 4688: ("Process", "Process created"),
    4689: ("Process", "Process exited"), 4697: ("Service", "Service installed"),
    4698: ("Task", "Scheduled task created"), 4699: ("Task", "Scheduled task deleted"),
    4700: ("Task", "Scheduled task enabled"), 4701: ("Task", "Scheduled task disabled"),
    4702: ("Task", "Scheduled task updated"), 4719: ("Audit", "Audit policy changed"),
    **directory.EVENTS,
    4778: ("RDP", "Window station session reconnected"), 4779: ("RDP", "Window station session disconnected"),
    5140: ("Share", "Network share accessed"), 5145: ("Share", "Share access checked"),
}
SYSMON = {
    1: ("Process", "Process created"), 2: ("Sysmon", "File creation time changed"),
    3: ("Sysmon", "Network connection recorded"), 5: ("Process", "Process terminated"),
    6: ("Sysmon", "Driver loaded"), 7: ("Sysmon", "Image loaded"),
    8: ("Sysmon", "Remote thread creation recorded"),
    10: ("Sysmon", "Process access recorded"),
    11: ("Sysmon", "File creation or overwrite recorded"),
    12: ("Sysmon", "Registry object created or deleted"), 13: ("Sysmon", "Registry value set"),
    14: ("Sysmon", "Registry object renamed"), 15: ("Sysmon", "File stream created"),
    17: ("Sysmon", "Named pipe created"), 18: ("Sysmon", "Named pipe connected"),
    19: ("WMI", "WMI filter registered"), 20: ("WMI", "WMI consumer registered"),
    21: ("WMI", "WMI subscription binding recorded"), 22: ("Sysmon", "DNS query recorded"),
    23: ("Sysmon", "File deleted and archived"),
    25: ("Sysmon", "Process tampering reported"), 26: ("Sysmon", "File deleted"),
}
REQUIRED_CHANNELS.update({(provider, code): provider + "/operational"
                          for provider in ("microsoft-windows-powershell", "powershellcore") for code in (4105, 4106)})
BITS_CLIENT = "microsoft-windows-bits-client"
BITS_EVENTS = {3: ("BITS", "BITS job created"), 4: ("BITS", "BITS job completion recorded"),
               5: ("BITS", "BITS job cancelled"), 59: ("BITS", "BITS transfer started"),
               60: ("BITS", "BITS transfer stopped")}
REQUIRED_CHANNELS.update({(BITS_CLIENT, code): BITS_CLIENT + "/operational" for code in BITS_EVENTS})
POWERSHELL = {4105: ("PowerShell", "Script block invocation started"),
              4106: ("PowerShell", "Script block invocation stopped"),
              4103: ("PowerShell", "PowerShell module event"),
              4104: ("PowerShell", "PowerShell script block logged")}
RDP_CLIENT = {
    1024: ("RDP", "RDP client connection attempted"),
    1025: ("RDP", "RDP client connected"),
    1026: ("RDP", "RDP client disconnected"),
    1029: ("RDP", "RDP client identity marker recorded"),
    1102: ("RDP", "RDP multi-transport connection initiated"),
    1105: ("RDP", "RDP multi-transport disconnected"),
}
# Field names vary by event, including the identity and instance roles.
# https://raw.githubusercontent.com/repnz/etw-providers-docs/master/Manifests-Win10-18990/Microsoft-Windows-TaskScheduler.xml
SCHEDULER_EVENTS = {
    100: ("Task started", ("UserContext", "InstanceId")),
    101: ("Task failed to start", ("UserContext", "ResultCode")),
    102: ("Task completed", ("UserContext", "InstanceId")),
    103: ("Task action start failed", ("InstanceId", "UserContext", "ResultCode")),
    106: ("Task registered", ("UserContext",)),
    107: ("Task triggered by schedule", ("InstanceId",)),
    108: ("Task triggered by event", ("InstanceId",)),
    109: ("Task triggered by registration", ("InstanceId",)),
    110: ("Task triggered by user", ("InstanceId", "UserContext")),
    111: ("Task terminated", ("InstanceId",)),
    114: ("Missed task started", ("InstanceId",)),
    118: ("Task triggered by startup", ("InstanceId",)),
    119: ("Task triggered by logon", ("UserName", "InstanceId")),
    129: ("Task process created", ("Path", "ProcessID", "Priority")),
    140: ("Task updated", ("UserName",)),
    141: ("Task deleted", ("UserName",)),
    142: ("Task disabled", ("UserName",)),
    153: ("Missed task start rejected", ()),
    # Retain a supplied numeric ResultCode on 200 for older inputs. It is not a completion.
    200: ("Task action started", ("ActionName", "TaskInstanceId", "EnginePID", "ResultCode")),
    201: ("Task action completed", ("ActionName", "TaskInstanceId", "EnginePID", "ResultCode")),
    202: ("Task action failed", ("ActionName", "TaskInstanceId", "EnginePID", "ResultCode")),
    203: ("Task action failed to launch", ("ActionName", "TaskInstanceId", "ResultCode")),
    322: ("Task request ignored while running", ("TaskInstanceId",)),
    324: ("Task request queued while running", ("QueuedTaskInstanceId", "RunningTaskInstanceId")),
    325: ("Task request queued", ("QueuedTaskInstanceId",)),
    328: ("Task stopping because idle ended", ("TaskInstanceId",)),
    329: ("Task stopping on timeout", ("TaskInstanceId",)),
    332: ("Task user not logged on", ("UserName",)),
}
PROVIDERS = {
    **dict.fromkeys(RDP_CLIENT_PROVIDERS, RDP_CLIENT),
    "eventlog": {6011: ("Host", "Computer name change recorded")},
    "microsoft-windows-security-auditing": SECURITY,
    "microsoft-windows-kernel-general": {1: CLOCK_CHANGE},
    "microsoft-windows-eventlog": {1102: ("Audit", "Security log cleared"), 104: ("Audit", "Log cleared")},
    "service control manager": {
        7000: ("Service", "Service failed to start"),
        7009: ("Service", "Service connection timed out"),
        7011: ("Service", "Service transaction timed out"),
        7036: ("Service", "Service state reported"),
        7040: ("Service", "Service start type changed"),
        7045: ("Service", "Service installed")},
    "microsoft-windows-sysmon": SYSMON,
    "microsoft-windows-winrm": {
        6: ("WinRM", "WinRM client session initialization"),
        91: ("WinRM", "WinRM shell creation recorded")},
    network_profiles.PROVIDER: {code: (network_profiles.FAMILY, label)
                                for code, label in network_profiles.EVENTS.items()},
    BITS_CLIENT: BITS_EVENTS,
    "microsoft-windows-powershell": POWERSHELL, "powershellcore": POWERSHELL,
    "powershell": {400: ("PowerShell", "PowerShell engine state recorded"),
                   403: ("PowerShell", "PowerShell engine state recorded"),
                   800: ("PowerShell", "PowerShell pipeline event")},
    defender.PROVIDER: {code: ("Defender", label) for code, label in defender.ACTIONS.items()},
    "microsoft-windows-terminalservices-remoteconnectionmanager": {
        1149: ("RDP", "Remote Desktop authentication recorded")},
    "microsoft-windows-terminalservices-localsessionmanager": {
        21: ("RDP", "Terminal session logon"), 22: ("RDP", "Terminal shell start"),
        23: ("RDP", "Terminal session logoff"), 24: ("RDP", "Terminal session disconnected"),
        25: ("RDP", "Terminal session reconnected")},
    "microsoft-windows-wmi-activity": {i: ("WMI", "WMI activity recorded") for i in range(5857, 5862)},
    "microsoft-windows-taskscheduler": {code: ("Task", label)
                                       for code, (label, _) in SCHEDULER_EVENTS.items()},
}
LOGS = {"security", "system", "windows powershell"} | {
    name + "%4operational" for name in PROVIDERS
    if (name.startswith("microsoft-windows-") and name != "microsoft-windows-kernel-general")
    or name == "powershellcore"
}
# These providers write to System or Security. Registering them after LOGS
# avoids selecting hypothetical per-provider Operational logs on disk.
for (_provider, _code), (_, _, _action) in BOOT_EVENTS.items():
    PROVIDERS.setdefault(_provider, {})[_code] = ("Boot", _action)


def supported_log(name):
    """Select original and date-stamped archive names from the NTFS event log directory."""
    filename = ntpath.basename(str(name)).casefold()
    if not filename.endswith(".evtx"):
        return False
    stem = filename[:-5]
    return stem in LOGS or (stem.startswith("archive-") and any(
        stem.startswith("archive-" + log + "-") for log in LOGS))


# Scripts, TaskContent XML, WMI queries and arbitrary messages stay in the log.
# Command lines require a separate explicit opt-in and verified event schema.
FIELDS = frozenset("""
    Level Execution_ProcessID Execution_ThreadID Security_UserID Correlation_ActivityID
    SubjectUserSid SubjectUserName SubjectDomainName SubjectLogonId SubjectLogonGuid
    TargetUserSid TargetUserName TargetDomainName TargetLogonId TargetLogonGuid TargetServerName
    LogonGuid LogonType LogonProcessName AuthenticationPackageName LmPackageName LogonId
    TargetLinkedLogonId WorkstationName Workstation IpAddress IpPort Status SubStatus
    MemberName MemberSid TargetSid User UserID UserName DomainName AccountName AccountDomain
    ClientName ClientAddress ClientMachine SessionName SessionID Address
    ProcessId ProcessID ProcessName ProcessGuid ParentProcessId ParentProcessName ParentProcessGuid
    ClientProcessId ParentProcessID NewProcessId NewProcessName
    Image ParentImage ParentUser ImageLoaded Hashes Hash Signed Signature SignatureStatus
    OriginalFileName Company UtcTime CreationUtcTime PreviousCreationUtcTime TargetFilename
    TargetObject PipeName EventType QueryName QueryStatus DestinationIp DestinationPort
    DestinationHostname SourceIp SourcePort SourceHostname Protocol Initiated
    TaskName TaskInstanceId InstanceId UserContext ResultCode ServiceName ServiceType
    StartType ServiceStartType ServiceAccount ShareName ShareLocalPath RelativeTargetName AccessMask
    ScriptBlockId MessageNumber MessageTotal Path RunspaceId HostId
    GroupOperationId ProviderName NamespaceName OperationId
""".split()) | {
    "Threat Name", "Threat ID", "Detection ID", "Detection Time", "Detection User", "Process Name",
    "Severity Name", "Category Name", "Action Name", "Error Code", "Source Name", "Product Name",
}
# UserData fields are prefixed by a nested XML element, e.g. EventXML_User.
USER_FIELDS = {"Address", "User", "SessionID", "ClientMachine", "ClientProcessId", "ProcessID",
               "GroupOperationId", "ProviderName", "ResultCode", "OperationId", "SubjectUserName",
               "SubjectUserSid", "SubjectDomainName", "SubjectLogonId"}
PROGRAM = re.compile(r'^\s*"?([^"\r\n]+?\.(?:exe|sys|com|dll|bat|cmd|ps1))(?="|\s|$)', re.I)
NUMBER = re.compile(r"0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10}")
GUID = re.compile(r"(\{)?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}(?(1)\})")
IDENTITY = re.compile(r"[\w.$@' ()-]{1,128}(?:\\[\w.$@' ()-]{1,128})?")
SERVICE_NAME = re.compile(r"[\w.$@' ()+,#:\[\]-]{1,256}")
TOKEN_FIELDS = {
    ("microsoft-windows-sysmon", 1): {
        "IntegrityLevel": r"(?:Untrusted|Low|Medium(?: ?\+| Plus)?|High|System|Protected(?: Process)?|AppContainer|Unknown)"},
    ("microsoft-windows-security-auditing", 4624): {
        "ElevatedToken": r"%%\d{1,6}|Yes|No", "VirtualAccount": r"%%\d{1,6}|Yes|No",
        "RestrictedAdminMode": r"%%\d{1,6}|Yes|No",
        "ImpersonationLevel": r"%%\d{1,6}|Anonymous|Identification|Impersonation|Delegation"},
    ("microsoft-windows-security-auditing", 4688): {
        "MandatoryLabel": r"S-1-16-\d{1,10}",
        "TokenElevationType": r"%%\d{1,6}|[123]|TokenElevationType(?:Default|Full|Limited)"},
}


def _image_name(value):
    """Return only the program portion of an image/action field."""
    if not isinstance(value, str) or len(value) > 1024 or re.search(r"[\x00-\x1f<>|;&]", value):
        return None
    name = value.strip()
    if name.startswith('"'):
        name, close, tail = name[1:].partition('"')
        if not close or (tail and not tail[0].isspace()):
            return None
    # Only a quoted field separates a path from an argument tail reliably.
    # A directory like "Tool.exe old" can look like a complete image. Reject
    # ambiguous names even inside quotes, since compact() rechecks the
    # unquoted result and the two passes must agree.
    match = PROGRAM.match(name)
    if not match or match[1] != name or re.search(r"\s[-/]\S", name):
        return None
    if re.fullmatch(r"(?:[A-Za-z]:\\|\\\\|\\Device\\|%[\w()]+%\\)[^:=\"]+|[\w.-]+", name, re.I):
        return name
    return None


def _uint32(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return 0 <= value <= 0xffffffff
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9]{1,10}", value)) and int(value) <= 0xffffffff


def host_label(value):
    """Retain a single literal ASCII host label, without truncating or normalizing it."""
    if (isinstance(value, str) and 1 <= len(value) <= 63 and not value.isdigit()
            and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", value)):
        return value
    return None


def _host_fields(data):
    """EventLog 6011 stores the old and new labels in insertion slots 1 and 2.

    https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/netevent.h#L1773-L1779
    """
    # Dissect suffixes duplicate field names. Never synthesize a pair from
    # separate scalars, a formatted message, or the record's Computer field.
    if not isinstance(data, dict):
        return {}
    if any(isinstance(k, str) and re.fullmatch(r"Data_[0-9]+", k) for k in data):
        return {}
    pair = data.get("Data")
    if isinstance(pair, BxmlSub):
        pair = pair.get()
    if isinstance(pair, list) and len(pair) == 2 and all(host_label(name) for name in pair):
        return {"Data": pair.copy()}
    return {}


def _unsigned_id(value, bits, *, minimum=0):
    """Check the ID width without changing a recorded hex or decimal spelling."""
    if isinstance(value, str):
        if re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", value):
            value = int(value, 16)
        elif re.fullmatch(r"[0-9]{1,20}", value):
            value = int(value)
        else:
            return False
    return isinstance(value, int) and not isinstance(value, bool) and minimum <= value < 2**bits


def session_id(value):
    """Retain the original nonzero LUID, including any hexadecimal spelling."""
    return value if _unsigned_id(value, 64, minimum=1) else None


# WinNT.h privilege names and the ten logon rights in the Windows SDK.
# https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants
# https://learn.microsoft.com/en-us/windows/win32/secauthz/account-rights-constants
_PRIVILEGES = frozenset("""
    SeCreateTokenPrivilege SeAssignPrimaryTokenPrivilege SeLockMemoryPrivilege SeIncreaseQuotaPrivilege
    SeUnsolicitedInputPrivilege SeMachineAccountPrivilege SeTcbPrivilege SeSecurityPrivilege
    SeTakeOwnershipPrivilege SeLoadDriverPrivilege SeSystemProfilePrivilege SeSystemtimePrivilege
    SeProfileSingleProcessPrivilege SeIncreaseBasePriorityPrivilege SeCreatePagefilePrivilege
    SeCreatePermanentPrivilege SeBackupPrivilege SeRestorePrivilege SeShutdownPrivilege SeDebugPrivilege
    SeAuditPrivilege SeSystemEnvironmentPrivilege SeChangeNotifyPrivilege SeRemoteShutdownPrivilege
    SeUndockPrivilege SeSyncAgentPrivilege SeEnableDelegationPrivilege SeManageVolumePrivilege
    SeImpersonatePrivilege SeCreateGlobalPrivilege SeTrustedCredManAccessPrivilege SeRelabelPrivilege
    SeIncreaseWorkingSetPrivilege SeTimeZonePrivilege SeCreateSymbolicLinkPrivilege
    SeDelegateSessionUserImpersonatePrivilege
    SeBatchLogonRight SeInteractiveLogonRight SeNetworkLogonRight SeRemoteInteractiveLogonRight
    SeServiceLogonRight SeDenyBatchLogonRight SeDenyInteractiveLogonRight SeDenyNetworkLogonRight
    SeDenyRemoteInteractiveLogonRight SeDenyServiceLogonRight
""".split())


def privilege_list(value):
    """Validate a complete Security 4672 list before collapsing its line breaks."""
    if not isinstance(value, str) or len(value) > 4096 or not re.fullmatch(r"[A-Za-z \t\r\n]+", value):
        return None
    tokens = value.split()
    if 1 <= len(tokens) <= 64 and all(token in _PRIVILEGES for token in tokens):
        return " ".join(tokens)
    return None


def _field_names(data):
    """Identify ambiguous names before compacting can discard duplicate fields."""
    # Dissect adds a numeric suffix to duplicate fields. Never select a
    # preferred alias if two values could describe this observation.
    names = {}
    for key in data:
        if not isinstance(key, str):
            continue
        folded = key.lower()
        base, sep, number = folded.rpartition("_")
        duplicate = sep and number.isdigit()
        if duplicate:
            folded = base
        # _selected also recognizes these roles in nested UserData fields.
        tail = folded.rpartition("_")[2]
        if tail in {"user", "subjectusername", "subjectusersid", "subjectdomainname", "subjectlogonid"}:
            folded = tail
        names[folded] = None if duplicate or folded in names else key
    return names


GUID_ROLES = {4624: "LogonGuid", 4648: "TargetLogonGuid", 4769: "LogonGuid"}


def _logon_fields(code):
    if code == 4624:
        return (*_LOGON_FIELDS, "ElevatedToken", "LogonGuid")
    if code in (4625, "4625"):
        return (*_TARGET_ACCOUNT, *_SUBJECT_ACCOUNT, "SubjectLogonId", "LogonType", "IpAddress",
                "AuthenticationPackageName", "Status", "SubStatus")
    return _SESSION_ACCOUNTS.get(code, _LOGON_FIELDS) if type(code) is int else _LOGON_FIELDS


def omitted_logon_fields(data):
    """Only report field names from the logon projection, including for legacy cases."""
    omitted = data.get("Logon fields omitted")
    if isinstance(omitted, str):
        labels = set(omitted.split(", "))
        allowed = _logon_fields(data.get("Event ID"))
        return [field for field in allowed if field in labels]
    return []


def sysmon_channel(data):
    """Older cases may lack the channel. Reject an explicitly conflicting log."""
    channel = data.get("Channel")
    return channel is None or (isinstance(channel, str) and channel.isascii()
                               and channel.lower() == "microsoft-windows-sysmon/operational")


SCHEDULER_CHANNEL = "microsoft-windows-taskscheduler/operational"


def scheduler_channel(data):
    """Accept a missing legacy channel, never a conflicting log."""
    channel = data.get("Channel")
    return channel is None or (isinstance(channel, str) and channel.isascii()
                               and channel.lower() == SCHEDULER_CHANNEL)


def security_channel(data):
    """Legacy rows can lack a channel. An explicit conflict cannot support a link."""
    channel = data.get("Channel")
    return channel is None or (isinstance(channel, str) and channel.isascii() and channel.lower() == "security")


def _session_fields(code, data, omitted):
    """Select Security logon fields by their role in the event template."""
    if not isinstance(data, dict):
        return {}
    names = _field_names(data)

    def unique(key, *aliases):
        actual = names.get(key.lower())
        if actual != key and actual not in aliases:
            return None
        value = data[actual]
        return value.get() if isinstance(value, BxmlSub) else value

    context = ("Level", "Execution_ProcessID", "Execution_ThreadID", "Security_UserID", "Correlation_ActivityID")
    fields = _SESSION_ACCOUNTS[code]
    omitted.update(k for k in fields if names.get(k.lower(), k) != k)
    if code in (4778, 4779):
        fields += ("SessionName", "ClientName", "ClientAddress")
        role = "LogonId"
        # Windows spells this LogonID in 4778/4779. A second pass through
        # compact() receives our canonical LogonId instead.
        value = unique(role, "LogonID")
    else:
        # A malformed target is not an invitation to use the subject.
        role = "TargetLogonId" if code == 4647 and "targetlogonid" in names else "SubjectLogonId"
        value = unique(role)
    out = _selected({k: _plain(unique(k)) for k in context + fields if k in data})
    if (luid := session_id(value)) is not None:
        out[role] = luid
    if code == 4672 and (privileges := privilege_list(unique("PrivilegeList"))):
        out["PrivilegeList"] = privileges
    return out


def _provider_clock(value):
    # Preserve only the provider's allowlisted timestamps across both
    # projection passes. Numeric strings cannot substitute for a FILETIME.
    return value if isinstance(value, _FiletimeTicks) else clock_time(value)


def _boot_fields(code, data):
    """Keep provider timestamps separate from the creation time of the event.

    The Kernel-General SystemStartArgs and SystemStopArgs templates use
    FILETIME. Leave localized EventLog 6008 strings, request comments and
    other free text out of both the raw iterator and the timeline.
    """
    if not isinstance(data, dict):
        return {}

    def unique(key):
        prefix = key + "_"
        if any(isinstance(k, str) and k.startswith(prefix) and k[len(prefix):].isdigit() for k in data):
            return None
        value = data.get(key)
        return value.get() if isinstance(value, BxmlSub) else value

    out = {}
    if code in (12, 13):
        key = "StartTime" if code == 12 else "StopTime"
        if stamp := _provider_clock(unique(key)):
            out[key] = stamp
    if code in (12, 41):
        key = "BootMode" if code == 12 else "BugcheckCode"
        value = unique(key)
        if _uint32(value):
            out[key] = value
    return out


def _clock_fields(code, data, *, compact=False):
    """Keep the clock pair separate from the event creation time and writer.

    https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4616
    https://raw.githubusercontent.com/repnz/etw-providers-docs/master/Manifests-Win10-18990/Microsoft-Windows-Kernel-General.xml
    """
    def raw(key):
        # Dissect suffixes duplicate data names. No first-value preference.
        if key + "_1" in data:
            return None
        value = data.get(key)
        return value.get() if isinstance(value, BxmlSub) else value

    out = {}
    for key in ("PreviousTime" if code == 4616 else "OldTime", "NewTime"):
        value = raw(key)
        if stamp := _provider_clock(value):
            out[key] = stamp
            # Preserve fractional padding across both projections. Never take
            # an extra field from the provider as a substitute clock reading.
            if isinstance(stamp, str):
                label = "Recorded " + key
                literal = data.get(label) if compact and value == stamp else value
                if literal != stamp and clock_time(literal) == stamp:
                    out[label] = literal
    image = raw("ProcessName")
    if isinstance(image, str) and image.isprintable():
        name = "System" if image == "System" else _image_name(image)
        if name:
            out["ProcessName"] = name
    if code == 1:
        # Older Kernel-General templates omit the reason or process fields.
        for key in ("Reason", "ProcessID"):
            value = raw(key)
            if _uint32(value):
                out[key] = value
        return out

    for key in ("SubjectUserName", "SubjectDomainName"):
        value = raw(key)
        if isinstance(value, str) and value.strip() not in ("", "-") and IDENTITY.fullmatch(value):
            out[key] = value
    sid = raw("SubjectUserSid")
    if isinstance(sid, str) and re.fullmatch(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", sid, re.I):
        _, _, authority, *sub = sid.split("-")
        if int(authority) < 2**48 and all(_uint32(number) for number in sub):
            out["SubjectUserSid"] = sid
    for key, bits in (("ProcessId", 32), ("SubjectLogonId", 64)):
        value = raw(key)
        if _unsigned_id(value, bits):
            out[key] = value
    return out


def _task_result(value):
    """Allow a 32-bit result in its recorded unsigned, signed or hex form."""
    if isinstance(value, str):
        if re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", value):
            return True
        if not re.fullmatch(r"-?[0-9]{1,10}", value):
            return False
        value = int(value)
    return isinstance(value, int) and not isinstance(value, bool) and -0x80000000 <= value <= 0xffffffff


def scheduler_pid(value):
    """Keep the original decimal representation. A missing PID has no substitute."""
    return value if _uint32(value) and int(value) > 0 else None


_TASK_CONTEXT = ("TaskName", "Level", "Execution_ProcessID", "Execution_ThreadID", "Security_UserID",
                 "Correlation_ActivityID")


def _task_fields(code, data, omitted=None):
    """Keep only unique roles for this event. Execution_ProcessID identifies the writer."""
    out = {}
    names = _field_names(data)
    for key in _TASK_CONTEXT + SCHEDULER_EVENTS[code][1]:
        if names.get(key.lower(), key) != key:
            if omitted is not None:
                omitted.add(key)
            continue
        if key not in data:
            continue
        value = _plain(data[key])
        if key == "TaskName":
            if task_xml.valid_path(value):
                out[key] = value
        elif key in ("ProcessID", "EnginePID"):
            if scheduler_pid(value) is not None:
                out[key] = value
        elif key in ("Level", "Execution_ProcessID", "Execution_ThreadID", "Priority"):
            if _uint32(value):
                out[key] = value
        elif key == "ResultCode":
            if _task_result(value):
                out[key] = value
        elif not isinstance(value, str) or not value.isprintable() or value.strip() in ("", "-"):
            continue
        elif key in ("Path", "ActionName"):
            if key == "ActionName" and GUID.fullmatch(value):
                out[key] = value
            elif image := _image_name(value):
                # A malformed extensionless command can put the first .exe
                # suffix on an argument. Do not retain switch-bearing text.
                if not re.search(r"\s(?:--?|/)\S", image):
                    out[key] = image
        elif key in ("UserContext", "UserName"):
            if IDENTITY.fullmatch(value):
                out[key] = value
        elif key == "Security_UserID":
            if re.fullmatch(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", value, re.I):
                out[key] = value
        elif GUID.fullmatch(value):
            # Preserve the original GUID role, including queued vs. running.
            # Correlation_ActivityID never supplies a missing instance ID.
            out[key] = value
    return out


_PAIR_FIELDS = tuple(prefix + suffix for prefix in ("Source", "Target")
                     for suffix in ("Image", "ProcessId", "ProcessGuid", "User"))
_PROCESS_FIELDS = {8: _PAIR_FIELDS, 10: (*_PAIR_FIELDS, "GrantedAccess"),
                   25: ("Image", "ProcessId", "ProcessGuid", "User", "Type")}
PROCESS_ROLE_FIELDS = (*_PROCESS_FIELDS[10], *_PROCESS_FIELDS[25], "Sysmon fields omitted", "Process interpretation")


def process_roles(code, data, omitted=None):
    """Project Sysmon roles without selecting among duplicate BinXML fields."""
    if type(code) is not int or code not in (8, 10, 25) or not isinstance(data, dict):
        return {}
    names = _field_names(data)
    fields = {}

    def keep(key, pattern, alias=None):
        if key.lower() not in names:
            return
        name = names[key.lower()]
        if name is not None and name in (key, alias):
            value = _plain(data[name])
            if value in (None, "", "-"):
                return
            if pattern is NUMBER:
                valid = _unsigned_id(value, 32) and NUMBER.fullmatch(str(value))
            elif pattern is GUID:
                valid = recorded_guid(value)
            elif pattern is None:
                # These are image fields. Trimming a malformed value could
                # manufacture a filename match in a process-access lead.
                if not isinstance(value, str) or value != value.strip():
                    value = None
                elif value != "System":
                    value = _image_name(value)
                valid = value is not None
            else:
                valid = isinstance(value, str) and pattern.fullmatch(value)
            if valid:
                fields[key] = value
                return
        if omitted is not None:
            omitted.add(key)

    for prefix in (("",) if code == 25 else ("Source", "Target")):
        keep(prefix + "ProcessId", NUMBER, prefix + "ProcessID")
        keep(prefix + "ProcessGuid", GUID, prefix + "ProcessGUID")
        keep(prefix + "User", IDENTITY)
        keep(prefix + "Image", None)
    if code == 10:
        keep("GrantedAccess", NUMBER)
    if code == 25:
        keep("Type", re.compile(r"[a-zA-Z][a-zA-Z -]{0,63}"))
    return fields


def sysmon_role_event(data):
    code, provider = data.get("Event ID"), data.get("Provider")
    return (type(code) is int and code in (8, 10, 25) and isinstance(provider, str)
            and provider.isascii() and provider.lower() == "microsoft-windows-sysmon"
            and data.get("Category", "Sysmon") == "Sysmon")


def sysmon_roles(data):
    """Recheck a stored process record, preserving independent roles and safe omission labels."""
    if not sysmon_role_event(data):
        return None
    code = data["Event ID"]
    omitted = set()
    roles = process_roles(code, {k: v if type(v) in (str, int) else None for k, v in data.items()}, omitted)
    prior = data.get("Sysmon fields omitted")
    if isinstance(prior, str):
        omitted.update(set(prior.split(", ")).intersection(_PROCESS_FIELDS[code]))
    if omitted:
        for name in omitted:
            roles.pop(name, None)
        roles["Sysmon fields omitted"] = ", ".join(sorted(omitted))
    return roles


_SERVICE_DISPLAY = re.compile(r"[\w .,'()+@%$#:\[\]–—-]{1,256}")
_SERVICE_LABEL = re.compile(r"[\w .,'()+@%$-]{1,128}")
SERVICE_CITATION_FIELDS = ("ServiceName", "Service display name", "ServiceType", "ServiceStartType", "StartType",
                           "ServiceAccount", "AccountName", "SubjectUserName", "SubjectDomainName", "SubjectUserSid",
                           "SubjectLogonId", "ServiceErrorCode", "ServiceTimeoutMs", "Reported state",
                           "Previous start type", "New start type")
_SERVICE_ROLES = {*SERVICE_CITATION_FIELDS, "Service executable"}


def _service_program(value, canonical):
    """Keep the unexpanded executable only. Never scan arguments for a file suffix."""
    from .registry_common import program

    if not isinstance(value, str) or len(value) > 4096 or not value.strip():
        return None
    text = value.strip()
    if canonical:
        # Only a previously projected path can contain unquoted spaces.
        if value != text or '"' in text:
            return None
        text = '"' + text + '"'
    if re.match(r'^(?:"%comspec%"|%comspec%)(?:[ \t]|$)', text, re.I):
        return "%COMSPEC%"
    if not text.startswith('"'):
        # Permit the conventional directory prefix without treating an
        # arbitrary space-separated argument as part of the program.
        prefix = re.match(r"[A-Za-z]:\\Program Files(?: \(x86\))?\\", text, re.I)
        first = prefix.end() if prefix else 0
        token = text[first:].split(maxsplit=1)
        if not token or text[first].isspace():
            return None
        text = '"' + text[:first] + token[0] + '"'
    return program(text)


def _service_fields(code, data, omitted, compact):
    """SCM insertion positions and Security audit fields have distinct meanings."""
    if not isinstance(data, dict):
        return {}
    names = _field_names(data)
    out = {}

    def keep(key, pattern, alias=None):
        keys = [k for k in (key, alias) if k and k.lower() in names]
        if not keys:
            return
        if (len(keys) == 1 and names[keys[0].lower()] == keys[0]
                and (not alias or keys[0] == alias or compact)):
            value = _plain(data[keys[0]])
            if value in ("", "-", None):
                return
            if isinstance(value, (str, int)) and not isinstance(value, bool) and pattern.fullmatch(str(value)):
                out[key] = value
                return
        omitted.add(key)

    if code in (7036, 7040):
        # param1 is a display label. Only 7040 param4 supplies a service key.
        keep("Service display name", _SERVICE_DISPLAY, "param1")
        if code == 7036:
            keep("Reported state", _SERVICE_LABEL, "param2")
        else:
            keep("Previous start type", _SERVICE_LABEL, "param2")
            keep("New start type", _SERVICE_LABEL, "param3")
            keep("ServiceName", SERVICE_NAME, "param4")
    elif code in (7000, 7009, 7011):
        if code == 7000:
            keep("ServiceName", SERVICE_NAME, "param1")
            keep("ServiceErrorCode", re.compile(r"(?:%%)?[0-9]{1,10}|0[xX][a-fA-F0-9]{1,8}"), "param2")
        else:
            keep("ServiceTimeoutMs", re.compile(r"[0-9]{1,10}"), "param1")
            keep("ServiceName", SERVICE_NAME, "param2")
    else:
        keep("ServiceName", SERVICE_NAME)
        keep("ServiceType", _SERVICE_LABEL)
        if code == 4697:
            keep("ServiceStartType", _SERVICE_LABEL)
            keep("ServiceAccount", IDENTITY)
            keep("SubjectUserName", IDENTITY)
            keep("SubjectDomainName", IDENTITY)
            keep("SubjectUserSid", re.compile(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", re.I))
            keep("SubjectLogonId", re.compile(r"0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20}"))
        else:
            keep("StartType", _SERVICE_LABEL)
            keep("AccountName", IDENTITY)
        expected = "ImagePath" if code == 7045 else "ServiceFileName"
        label = "Service executable"
        keys = [k for k in ("ImagePath", "ServiceFileName", label) if k.lower() in names]
        if keys:
            key = keys[0]
            if (len(keys) == 1 and names[key.lower()] == key and (key == expected or (compact and key == label))
                    and (image := _service_program(_plain(data[key]), key == label))):
                out[label] = image
            else:
                omitted.add(label)
    return out


def service_citation(code, fields):
    """Recheck recorded service roles for compact citations, including older case metadata."""
    omitted = set()
    roles = _service_fields(code, fields, omitted, True)
    # Older cases may have kept arguments in the executable field.
    # The detector reports its screened path separately.
    roles.pop("Service executable", None)
    prior = fields.get("Service fields omitted")
    if isinstance(prior, str):
        omitted.update(_SERVICE_ROLES.intersection(prior.split(", ")))
    if omitted:
        for field in omitted:
            roles.pop(field, None)
        roles["Service fields omitted"] = ", ".join(sorted(omitted))
    return roles


def _activity_fields(provider, code, data, omitted=None, *, compact=False):
    """Strict allowlists for process, service, task, host, boot, session and clock records.

    Applied to new BinXML records and direct compact() callers. Keep the same
    output keys on a second pass, including normalized SCM insertion strings.
    """
    if provider == network_profiles.PROVIDER:
        if code not in network_profiles.EVENTS or not isinstance(data, dict):
            return {}
        names, out = _field_names(data), {}
        for role in network_profiles.EVENT_FIELDS:
            if role.lower() not in names:
                continue
            value = _plain(data[role]) if names[role.lower()] == role else None
            if role == "Name":
                valid = isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable() and value.strip()
            elif role == "Guid":
                valid = network_profiles.guid_key(value)
            else:
                valid = _unsigned_id(value, 32)
            if valid:
                out[role] = value
            elif omitted is not None:
                omitted.add(role)
        return out
    if provider == BITS_CLIENT and code in BITS_EVENTS:
        names = _field_names(data)
        out = {}
        for role in ("JobId", "BytesTransferred", "BytesTotal", "FilesTransferred", "FilesTotal",
                     "TransferType", "ErrorCode", "ResultCode"):
            key = names.get(role.lower())
            if not key:
                continue
            value = _plain(data[key])
            if role == "JobId" and recorded_guid(value):
                out[role] = value
            elif role != "JobId" and re.fullmatch(r"(?:[0-9]{1,20}|0x[a-fA-F0-9]{1,16})", str(value)):
                out[role] = str(value)
        return out
    if provider in ("microsoft-windows-powershell", "powershellcore") and code in POWERSHELL:
        names = _field_names(data)
        fields = ("ScriptBlockId", "MessageNumber", "MessageTotal", "Path", "RunspaceId",
                  "HostId", "Execution_ProcessID", "Security_UserID", "Correlation_ActivityID")
        out = _selected({k: _plain(data[k]) for k in fields if names.get(k.lower()) == k})
        if "Execution_ProcessID" in out and not _uint32(out["Execution_ProcessID"]):
            del out["Execution_ProcessID"]
        return out
    if provider == "microsoft-windows-sysmon" and code in (19, 20, 21):
        names = _field_names(data)
        fields = ("User", "UtcTime", "EventNamespace", "Operation", "Name", "Type", "Consumer", "Filter")
        out = {}
        for field in fields:
            if names.get(field.lower()) != field:
                continue
            value = _plain(data[field])
            if not isinstance(value, str) or not value.isprintable() or len(value) > 1024:
                continue
            if field in ("Consumer", "Filter"):
                # Preserve object references only, never consumer destinations or WQL.
                if not re.fullmatch(r'(?:[a-zA-Z0-9_.:\\-]+:)?[a-zA-Z_][\w]*\.Name="[^"]{1,512}"', value):
                    continue
            out[field] = value
        return out
    if provider == directory.PROVIDER and code in directory.EVENTS:
        return directory.project(code, data, _field_names(data), _plain, omitted if omitted is not None else set())
    if (provider, code) == ("eventlog", 6011):
        return _host_fields(data)
    if (provider, code) in BOOT_EVENTS:
        return _boot_fields(code, data)
    if (provider, code) in CLOCK_CHANNELS:
        return _clock_fields(code, data, compact=compact)
    if (provider, code) in SESSION_CHANNELS:
        return _session_fields(code, data, omitted if omitted is not None else set())
    if (provider, code) == ("microsoft-windows-winrm", 91):
        # The 91 payload contains a resource URI. Only retain the event
        # writer from the System section and the existing record context.
        names = _field_names(data)
        fields = {key: _plain(value) for key, value in data.items()
                  if (key in CLIENT_CONTEXT or key == "Security_UserID") and names.get(key.lower()) == key}
        if not _uint32(fields.get("Execution_ProcessID")):
            fields.pop("Execution_ProcessID", None)
        return _selected(fields)
    if (provider, code) in SERVICE_EVENTS:
        return _service_fields(code, data, omitted if omitted is not None else set(), compact)
    out = {}
    if provider == "microsoft-windows-sysmon" and code in (8, 10, 25):
        if _field_names(data).get("utctime") == "UtcTime":
            if stamp := _sysmon_literal(_plain(data["UtcTime"])):
                out["UtcTime"] = stamp
        out.update(process_roles(code, data, omitted))
        return out
    if provider == "microsoft-windows-taskscheduler" and code in SCHEDULER_EVENTS:
        return _task_fields(code, data, omitted)
    return None


def _rdp_session_fields(data, code):
    """Resolve named UserData roles and the positional fields in event 1149."""
    fields = {}
    omitted = set()
    names = {key.lower(): key for key in ("User", "DomainName", "Address")}
    if code == 1149:
        # RemoteConnectionManager records authentication, without a session number.
        names.update(param1="User", param2="DomainName", param3="Address")
    else:
        names["sessionid"] = "SessionID"
    context = CLIENT_CONTEXT | {"Security_UserID"}
    for key, value in data.items():
        if not isinstance(key, str):
            continue
        base, _, suffix = key.rpartition("_")
        duplicate = suffix.isdigit()
        raw = base if duplicate else key
        role = raw if raw in context else names.get(raw.rsplit("_", 1)[-1].lower())
        if not role:
            continue
        if duplicate or role in fields:
            omitted.add(role)
        fields[role] = value
    for key in omitted:
        fields.pop(key)
    result = _selected(fields)
    # A rejected explicit qualifier must not turn an inline user into an
    # apparently unopposed identity. Retain the role, never rejected text.
    for key in ("User", "DomainName"):
        if key in fields and key not in result and fields[key] not in ("", "-", None):
            omitted.add(key)
    if omitted:
        result["RDP fields omitted"] = ", ".join(sorted(omitted))
    return result


def _selected(data):
    meta = {}
    for key, value in data.items():
        if not isinstance(value, (str, int)) or value in ("", "-"):
            continue
        if key not in FIELDS:
            if key.rsplit("_", 1)[-1] not in USER_FIELDS:
                continue
            key = key.rsplit("_", 1)[-1]
        if isinstance(value, str):
            if "\0" in value or "\n" in value or "\r" in value or "://" in value or len(value) > 4096:
                continue
        meta.setdefault(key, value)
    return meta


def recorded_guid(value):
    """Accept paired braces and either compact or dashed spelling, without trimming."""
    return isinstance(value, str) and bool(GUID.fullmatch(value) or
                                            re.fullmatch(r"(\{)?[a-fA-F0-9]{32}(?(1)\})", value))


def _process_fields(meta, names, identity):
    """Reject ambiguous IDs before their duplicate suffixes are lost."""
    roles = PID_ROLES[identity]
    security = identity[0] == "microsoft-windows-security-auditing"
    for key in _PID_FIELDS.intersection(meta):
        value = meta[key]
        if key not in roles or names.get(key.lower()) != key:
            del meta[key]
        elif key.endswith("Guid"):
            if not recorded_guid(value):
                del meta[key]
        elif not _uint32(value):
            # A Security PID can be zero-extended in a HexInt64 slot.
            if not (isinstance(value, str) and value.lower().startswith("0x") and _unsigned_id(value, 32)
                    and (security or len(value) <= 10)):
                del meta[key]
    for key in ("Execution_ProcessID", "UtcTime", "Image", "ParentImage", "NewProcessName",
                "ParentUser", "Hashes", "TargetFilename", "TargetObject",
                "ParentProcessName", "ProcessName", "User", "LogonId", "SubjectUserName",
                "SubjectUserSid", "SubjectDomainName", "SubjectLogonId", "TargetUserName",
                "TargetUserSid", "TargetDomainName", "TargetLogonId"):
        if key in meta and names.get(key.lower()) != key:
            del meta[key]
    if "Execution_ProcessID" in meta and not _uint32(meta["Execution_ProcessID"]):
        del meta["Execution_ProcessID"]


def _network_omissions(data, names):
    prior = data.get("Network fields omitted")
    omitted = set(prior.split(", ")) if isinstance(prior, str) else set()
    return [key for key in _NETWORK_FIELDS if key in omitted or names.get(key.lower(), key) != key]


def network_observation(data):
    """Recheck retained Sysmon 3 roles before interpreting older cases."""
    removed = _network_omissions(data, _field_names(data))
    if not removed and "Network fields omitted" not in data:
        return data
    fields = data.copy()
    for key in removed:
        fields.pop(key, None)
    if removed:
        fields["Network fields omitted"] = ", ".join(removed)
    else:
        fields.pop("Network fields omitted", None)
    return fields


def network_flag(data):
    """Keep the exact scalar flag. Whitespace and container values cannot supply direction."""
    value = data.get("Initiated")
    return str(value) if type(value) in (bool, int, str) else ""


def network_outbound(data):
    return network_flag(data).lower() in ("true", "1")


def process_citation(data):
    """Keep process roles for a start, file or registry write, or Sysmon network record."""
    identity = str(data.get("Provider")).lower(), data.get("Event ID")
    if identity == ("microsoft-windows-sysmon", 1):
        paths = ("Image", "ParentImage")
    elif identity in (("microsoft-windows-sysmon", 3), ("microsoft-windows-sysmon", 13)):
        paths = ("Image",)
    elif identity == ("microsoft-windows-sysmon", 11):
        paths = ("Image", "TargetFilename")
    elif identity == ("microsoft-windows-security-auditing", 4688):
        paths = ("NewProcessName", "ParentProcessName")
    else:
        return {}
    fields = {key: data[key] for key in paths + PID_ROLES[identity] if key in data}
    names = _field_names(data)
    _process_fields(fields, names, identity)
    if identity[1] == 3:
        # Recheck legacy roles. Never republish arbitrary omission text or
        # treat one of two conflicting endpoint fields as authoritative.
        for key in NETWORK_ENDPOINT_FIELDS:
            value = data.get(key)
            if ((key == "Initiated" and type(value) is bool)
                    or (type(value) is int and 0 <= value <= 65535)
                    or (isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable())):
                fields[key] = value
        removed = _network_omissions(data, names)
        if removed:
            for key in removed:
                fields.pop(key, None)
            fields["Network fields omitted"] = ", ".join(removed)
    for key in paths:
        if key == "TargetFilename":
            # This is a recorded file path, not an image or command line.
            value = fields.get(key)
            if not isinstance(value, str) or len(value) > 1024 or not value.isprintable():
                fields.pop(key, None)
        elif key in fields and not (fields[key] and _image_name(fields[key]) == fields[key]):
            del fields[key]
    return fields


def _command_fields(event, identity, names, meta, warn):
    """Preserve literal, bounded process arguments independently of the path."""
    channel, roles = COMMAND_ROLES[identity]
    if (not event["provider"].isascii() or not isinstance(event["channel"], str)
            or not event["channel"].isascii() or event["channel"].lower() != channel
            or any(key in names for key in ("provider_name", "eventid", "channel"))):
        return
    number = event["record_id"]
    where = f"EVTX record {number}" if type(number) is int else "Process creation"
    for role in roles:
        key = role.lower()
        if key not in names:
            continue
        if names[key] != role:
            warn(f"{where}: ambiguous {role} omitted")
            continue
        value = event["data"][role]
        if value in (None, "", "-"):
            continue
        if (not isinstance(value, str) or not value.strip()
                or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffd]", value)):
            warn(f"{where}: invalid {role} omitted")
            continue
        if len(value) > COMMAND_LIMIT:
            meta[f"{role} truncated"] = True
            meta[f"{role} original characters"] = len(value)
            warn(f"{where}: {role} truncated to {COMMAND_LIMIT} characters. Review the original process creation.")
        meta[role] = value[:COMMAND_LIMIT]


NETWORK_ENDPOINT_FIELDS = ("SourceIp", "SourcePort", "DestinationIp", "DestinationPort", "Protocol", "Initiated")
_NETWORK_FIELDS = ("SourceIp", "SourcePort", "SourceHostname", "DestinationIp",
                   "DestinationPort", "DestinationHostname", "Protocol", "Initiated",
                   "ProcessId", "ProcessGuid", "Image", "UtcTime")


_TICKET_FIELDS = {
    ("microsoft-windows-security-auditing", 4648): (
        "TargetUserName", "TargetDomainName", "ProcessId", "TargetLogonGuid", "TargetServerName"),
    ("microsoft-windows-security-auditing", 4769): (
        "TargetUserName", "TargetDomainName", "LogonGuid", "IpAddress", "ServiceName", "Status"),
}
_TASK_AUDITS = {("microsoft-windows-security-auditing", code) for code in (4698, 4699, 4700, 4701, 4702)}
_UNIQUE_FIELDS = {
    **dict.fromkeys(_TASK_AUDITS, ("Task", ("TaskName", "SubjectUserName", "SubjectDomainName",
                                          "SubjectUserSid", "SubjectLogonId"))),
    **{key: ("Logon", _logon_fields(key[1])) for key in _LOGON_EVENTS},
    **{key: ("Logon", fields) for key, fields in _TICKET_FIELDS.items()},
    ("microsoft-windows-sysmon", 3): ("Network", _NETWORK_FIELDS),
    **{("microsoft-windows-sysmon", code): ("Sysmon", ("TargetFilename", "UtcTime"))
       for code in (23, 26)},
    ("microsoft-windows-sysmon", 22): ("Network", ("QueryName", "QueryStatus", "ProcessId", "ProcessGuid", "Image")),
}


def _client_details(data, event_id):
    """RDP ClientActiveX uses a generic Value field with event-specific meaning."""
    names = _field_names(data)
    omitted = {k for k in CLIENT_CONTEXT if names.get(k.lower(), k) != k}
    details = _selected({k: v for k, v in data.items() if k in CLIENT_CONTEXT and k not in omitted})
    if event_id in (1024, 1102):
        keys = [k for k in ("ServerName", "ServerAddress", "TargetServerName", "Address", "Value")
                if k.lower() in names]
        if len(keys) > 1 or (keys and names[keys[0].lower()] != keys[0]):
            omitted.add("TargetServerName")
        elif keys:
            target = data[keys[0]]
            # Only a host/address, optionally with a port, belongs in the timeline.
            if isinstance(target, str) and re.fullmatch(r"[\w.:\[\]%-]{1,260}", target) and target != "-":
                details["TargetServerName"] = target
    elif event_id == 1026:
        for key in ("DisconnectReason", "ReasonCode", "Reason", "Value"):
            reason = data.get(key)
            if re.fullmatch(r"(?:0[xX][0-9a-fA-F]{1,8}|\d{1,10})", str(reason)):
                details["DisconnectReason"] = reason
                break
    if omitted:
        details["RDP fields omitted"] = ", ".join(sorted(omitted))
    return details


def access_address(value):
    """Allow local endpoints in direct citations even when remote joins exclude them."""
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        return False
    try:
        ip_address(value)
        return True
    except ValueError:
        return False


def rdp_citation(data):
    """Cite retained RDP roles without interpreting a generic legacy Value."""
    provider = str(data.get("Provider")).lower()
    code = data.get("Event ID")
    if isinstance(code, str) and re.fullmatch("[0-9]{2,4}", code):
        code = int(code)
    if type(code) is not int or PROVIDERS.get(provider, {}).get(code, (None,))[0] != "RDP":
        return {}
    if provider in RDP_CLIENT_PROVIDERS:
        if code not in (1024, 1025, 1102):
            return {}
        roles = _client_details({k: v for k, v in data.items() if k != "Value"}, code)
        keys = ("Correlation_ActivityID", "Execution_ProcessID", "TargetServerName")
    elif code in (21, 25, 1149):
        roles = {}
        names = _field_names(data)
        for key in ("User", "DomainName", "Address", "SessionID", "Correlation_ActivityID"):
            value = data.get(key)
            if names.get(key.lower()) != key:
                continue
            if key == "Address":
                valid = access_address(value) or (code != 1149 and value == "LOCAL")
            elif key == "SessionID":
                valid = _uint32(value)
            elif key == "Correlation_ActivityID":
                valid = recorded_guid(value)
            else:
                valid = isinstance(value, str) and value != "-" and IDENTITY.fullmatch(value)
            if valid:
                roles[key] = value
        keys = ("Correlation_ActivityID", "Address", "User", "DomainName")
        if code != 1149:
            keys += ("SessionID",)
    else:
        return {}
    result = {key: roles[key] for key in keys if key in roles}
    # Never copy arbitrary omission text from a legacy case into a report.
    omitted = data.get("RDP fields omitted")
    if isinstance(omitted, str):
        names = [key for key in keys if key in omitted.split(", ")]
        if names:
            result["RDP fields omitted"] = ", ".join(names)
            for key in names:
                result.pop(key, None)
    return result


def compact(event, *, command_lines=False, warn=lambda message: None):
    """Return a targeted STRATA observation with an allowlisted metadata subset."""
    if not isinstance(event.get("provider"), str) or type(event.get("event_id")) is not int:
        return None
    provider = event["provider"].casefold()
    activity = PROVIDERS.get(provider, {}).get(event["event_id"])
    if not activity:
        return None
    category, action = activity
    required = REQUIRED_CHANNELS.get((provider, event["event_id"]))
    if required:
        channel = event.get("channel")
        if (not event["provider"].isascii() or not isinstance(channel, str) or not channel.isascii()
                or channel.casefold() != required):
            return None
    meta = {
        "Provider": event["provider"], "Channel": event["channel"], "Event ID": event["event_id"],
        "Record ID": event["record_id"], "Computer": event["computer"], "Category": category,
    }
    if creation := event.get("creation"):
        for key in ("Event creation FILETIME", "Event creation SystemTime", "Event creation status"):
            if key in creation:
                meta[key] = creation[key]
    omitted = set()
    focused = _activity_fields(provider, event["event_id"], event.get("data", {}), omitted, compact=True)
    service = (provider, event["event_id"]) in SERVICE_EVENTS
    if (provider, event["event_id"]) in SESSION_CHANNELS:
        # BinXML projection already removed competing account values.
        # Carry only the names of the affected roles into the indexed record.
        prior = event.get("omitted_fields")
        if isinstance(prior, list):
            omitted.update(k for k in _SESSION_ACCOUNTS[event["event_id"]] if k in prior)
        if omitted:
            for key in omitted:
                focused.pop(key, None)
            meta["Logon fields omitted"] = ", ".join(sorted(omitted))
    if provider == directory.PROVIDER and event["event_id"] in directory.EVENTS:
        prior = event.get("omitted_fields")
        if isinstance(prior, list):
            omitted.update(k for k in directory.roles(event["event_id"]) if k in prior)
        if omitted:
            for key in omitted:
                focused.pop(key, None)
            label = "Logon" if event["event_id"] in directory.TICKET else "Directory"
            meta[label + " fields omitted"] = ", ".join(sorted(omitted))
    if service or (provider == "microsoft-windows-sysmon" and event["event_id"] in (8, 10, 25)):
        # Retain only known field labels from the first pass, never rejected values.
        label = "Service" if service else "Sysmon"
        prior = event.get("omitted_fields")
        if isinstance(prior, list):
            allowed = _SERVICE_ROLES if service else _PROCESS_FIELDS[event["event_id"]]
            omitted.update(k for k in prior if isinstance(k, str) and k in allowed)
        if omitted:
            fields = ", ".join(sorted(omitted))
            meta[label + " fields omitted"] = fields
            record = meta["Record ID"]
            where = f"EVTX record {record}" if type(record) is int else "EVTX record"
            warn(f"{where}: invalid or ambiguous {label} fields omitted · {fields}")
    if provider == "microsoft-windows-taskscheduler":
        # The binary reader already projected the event once. Carry only
        # omission labels belonging to this exact schema into the case.
        roles = _TASK_CONTEXT + SCHEDULER_EVENTS[event["event_id"]][1]
        prior = event.get("omitted_fields")
        if isinstance(prior, list):
            omitted.update(k for k in prior if isinstance(k, str) and k in roles)
        if omitted:
            meta["Task fields omitted"] = ", ".join(sorted(omitted))
    if category == network_profiles.FAMILY:
        data = event.get("data", {})
        if (not isinstance(data, dict) or type(event.get("record_id")) is not int
                or not 0 < event["record_id"] < 2**64):
            return None
        names = _field_names(data)
        if any(k.lower() in names for k in SYSTEM):
            return None
        prior = event.get("omitted_fields")
        if isinstance(prior, list):
            omitted.update(k for k in network_profiles.EVENT_FIELDS if k in prior)
        for field, label in network_profiles.EVENT_FIELDS.items():
            if field in focused and field not in omitted:
                meta[label] = focused[field]
        if omitted:
            meta["Profile fields omitted"] = ", ".join(sorted(omitted))
            warn(f"EVTX record {event['record_id']} · invalid or ambiguous profile fields omitted · "
                 + meta["Profile fields omitted"])
    elif category == "Host":
        if focused:
            meta["PreviousName"], meta["NewName"] = focused["Data"]
    elif category == "Defender":
        data = event.get("data", {})
        if not isinstance(data, dict):
            return None
        names = _field_names(data)
        if (not event["provider"].isascii() or any(name in names for name in
                ("provider_name", "channel", "eventid", "eventrecordid", "computer", "timecreated_systemtime"))):
            return None
        meta.update(defender.project(event["event_id"], data, names))
    elif focused is not None:
        for field, value in focused.items():
            if isinstance(value, _FiletimeTicks):
                meta[field + " FILETIME"] = value["FILETIME"]
                meta[field + " status"] = "Outside supported UTC range"
            else:
                meta[field] = value
    elif provider in RDP_CLIENT_PROVIDERS:
        meta.update(_client_details(event["data"], event["event_id"]))
    elif category == "RDP":
        meta.update(_rdp_session_fields(event["data"], event["event_id"]))
    else:
        meta.update(_selected(event["data"]))
        identity = provider, event["event_id"]
        if identity in SESSION_CONTEXT or identity in PID_ROLES or identity in _UNIQUE_FIELDS or identity in TOKEN_FIELDS:
            names = _field_names(event["data"])
        if identity in _UNIQUE_FIELDS:
            # Keep the observation, never select the first of competing roles.
            label, fields = _UNIQUE_FIELDS[identity]
            ambiguous = [key for key in fields if names.get(key.lower(), key) != key]
            if ambiguous:
                for key in ambiguous:
                    meta.pop(key, None)
                meta[label + " fields omitted"] = ", ".join(ambiguous)
        if identity == FAILED_LOGON:
            for field in _FAILED_SESSION_FIELDS:
                meta.pop(field, None)
            for field in ("Status", "SubStatus"):
                if field in meta and not _unsigned_id(meta[field], 32):
                    del meta[field]
        if identity in SESSION_CONTEXT:
            for role in ("LogonId", "SubjectLogonId", "TargetLogonId", "TargetLinkedLogonId"):
                if names.get(role.lower()) is None:
                    meta.pop(role, None)
        if identity in PID_ROLES:
            _process_fields(meta, names, identity)
        if command_lines is True and identity in COMMAND_ROLES:
            _command_fields(event, identity, names, meta, warn)
        for key, pattern in TOKEN_FIELDS.get((provider, event["event_id"]), {}).items():
            value = event["data"].get(key)
            if names.get(key.lower()) != key:
                continue
            if isinstance(value, (int, str)) and re.fullmatch(pattern, str(value), re.I):
                meta[key] = value
    if provider == directory.PROVIDER and event["event_id"] in GUID_ROLES:
        role = GUID_ROLES[event["event_id"]]
        prior = event.get("omitted_fields")
        rejected = isinstance(prior, list) and role in prior
        if rejected or (role in meta and not recorded_guid(meta[role])):
            meta.pop(role, None)
            missing = meta.get("Logon fields omitted", "").split(", ")
            meta["Logon fields omitted"] = ", ".join(sorted({role, *filter(None, missing)}))
        elif role in meta:
            # Older imports may have silently selected the first of two GUIDs.
            meta["Logon GUID field"] = role
    preferred = {
        "Logon": ("TargetUserName", "SubjectUserName", "AccountName"),
        "RDP": ("TargetServerName", "User", "AccountName", "Address"),
        "Share": ("RelativeTargetName", "ShareName"),
        "Service": ("Service executable", "ServiceName", "Service display name"),
        "Task": ("TaskName", "ActionName"), "WMI": ("ClientMachine", "User", "ProviderName"),
        "BITS": ("JobId",),
        "Audit": ("ObjectDN", "NewObjectDN", "ObjectName", "TargetUserName", "SubjectUserName"),
    }.get(category, ("TargetFilename", "ImageLoaded", "Path", "NewProcessName", "Image",
                     "TargetImage", "SourceImage", "ProcessName", "Process Name", "QueryName", "Threat Name"))
    # Match the role used for session attribution. An initiating subject
    # cannot stand in for a missing or ambiguous target on a logon record.
    if (provider, event["event_id"]) in _LOGON_EVENTS:
        preferred = ("TargetUserName",)
    elif provider == "microsoft-windows-security-auditing" and event["event_id"] == 4647:
        preferred = ("SubjectUserName",) if "SubjectLogonId" in meta else ("TargetUserName",)
    path = next((meta[key] for key in preferred if isinstance(meta.get(key), str)
                 and ntpath.basename(meta[key].rstrip("\\/"))), f"{category} event {event['event_id']}")
    if category == network_profiles.FAMILY:
        path = network_profiles.event_target(event["event_id"], meta)
    return {"path": path, "action": action, "locator": f"EVTX record {event['record_id']} · event {event['event_id']}",
            "meta": meta, "time": event["time"]}


def read(stream, emit, warn, *, check=lambda: None, coverage=None, tally=None, command_lines=False):
    for event in events(stream, warn, check):
        # Count decoded records before selecting providers and IDs. A quiet
        # timeline can still have a log spanning the investigation window.
        if coverage is not None:
            coverage["decoded"] = coverage.get("decoded", 0) + 1
            when = event["time"]
            if when:
                coverage["first"] = min(coverage.get("first", when), when)
                coverage["last"] = max(coverage.get("last", when), when)
        observation = compact(event, command_lines=command_lines, warn=warn)
        if observation:
            emit(**observation)
        if tally is not None:
            tally(event, observation["action"] if observation else None)
