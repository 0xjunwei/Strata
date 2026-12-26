"""Read Windows EVTX records from a seekable file or NTFS data stream."""
import math
import ntpath
import re
import struct
from datetime import datetime, timedelta, timezone
from io import BytesIO
from uuid import UUID
from zlib import crc32

from dissect.eventlog.bxml import (
    Bxml, BxmlSub, BxmlTemplateDescriptor, BxmlType, EvtxNameReader, parse_bxml, read_value,
)
from dissect.eventlog.exceptions import BxmlException

from . import defender, task_xml


HEADER = 4096
CHUNK = 65536
SYSTEM = {"TimeCreated_SystemTime", "Provider_Name", "Channel", "EventID", "EventRecordID", "Computer"}
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
RDP_CLIENT_PROVIDERS = {
    "microsoft-windows-terminalservices-clientactivexcore",
    "microsoft-windows-terminalservices-rdpclient",
}
CLIENT_CONTEXT = {"Execution_ProcessID", "Execution_ThreadID", "Correlation_ActivityID", "Level"}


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
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\0")
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, (int, float)):
        return str(value) if isinstance(value, float) and not math.isfinite(value) else value
    return str(value).rstrip("\0")


def _time(value):
    if isinstance(value, BxmlSub):
        value = value.get()
    seventh = "0"
    if not isinstance(value, datetime):
        raw = str(value)
        fraction = re.search(r"\.(\d{7})", raw)
        if fraction:
            seventh = fraction.group(1)[6]
        value = datetime.fromisoformat(raw)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + seventh + "Z"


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


def _normalize(row):
    provider = str(_plain(row.get("Provider_Name")) or "")
    channel = str(_plain(row.get("Channel")) or "")
    key = provider.casefold()
    raw_id = _plain(row["EventID"])
    event_id = int(raw_id)
    # int() accepts signed strings, non-ASCII digits and truncated floats.
    # Never turn those into observations with strict provider/channel rules.
    if (key, event_id) in REQUIRED_CHANNELS and not _uint32(raw_id):
        raise ValueError("Invalid event identifier")
    # Client event 1029 contains an account-derived fingerprint. Even the
    # low-level iterator returns only the record context for this event.
    private = event_id == 1029 and key in RDP_CLIENT_PROVIDERS
    if (key, event_id) in SESSION_CHANNELS and not (
            provider.isascii() and channel.isascii() and channel.lower() == "security"):
        fields = {}
    else:
        fields = _activity_fields(key, event_id, row)
    if fields is None:
        fields = {str(key): _plain(value) for key, value in row.items()
                  if key not in SYSTEM and (not private or key in CLIENT_CONTEXT)}
    if (key, event_id) in COMMAND_ROLES and not _uint32(raw_id):
        # int() above can coerce malformed IDs. Such a value must not authorize
        # recording private text even during an opted-in import.
        for role in COMMAND_ROLES[key, event_id][1]:
            fields.pop(role, None)
    return {
        "time": _time(row["TimeCreated_SystemTime"]),
        "provider": provider,
        "channel": channel,
        "event_id": event_id,
        "record_id": int(_plain(row["EventRecordID"])),
        "computer": str(_plain(row.get("Computer")) or ""),
        "data": {key: value for key, value in fields.items() if value is not None},
    }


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
        except Exception as exc:
            # Some parser errors contain raw event text. Keep it out of warnings.
            warn(f"Unreadable EVTX record at offset {location} ({type(exc).__name__})")
        else:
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
REQUIRED_CHANNELS = {**CLOCK_CHANNELS, **SESSION_CHANNELS, ("eventlog", 6011): "system",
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
    4720: ("Audit", "Account created"), 4726: ("Audit", "Account deleted"),
    4728: ("Audit", "Global group member added"), 4732: ("Audit", "Local group member added"),
    4756: ("Audit", "Universal group member added"), 4768: ("Logon", "Kerberos TGT requested"),
    4769: ("Logon", "Kerberos service ticket requested"),
    4771: ("Logon", "Kerberos pre-authentication failed"),
    4776: ("Logon", "Account validation attempted"),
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
POWERSHELL = {4103: ("PowerShell", "PowerShell module event"),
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
        7045: ("Service", "Service installed")},
    "microsoft-windows-sysmon": SYSMON,
    "microsoft-windows-winrm": {
        6: ("WinRM", "WinRM client session initialization"),
        91: ("WinRM", "WinRM shell creation recorded")},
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
SERVICE_NAME = re.compile(r"[\w.$@' ()+,-]{1,256}")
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


def _session_fields(code, data):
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
    if code in (4778, 4779):
        fields = ("AccountName", "AccountDomain", "SessionName", "ClientName", "ClientAddress")
        role = "LogonId"
        # Windows spells this LogonID in 4778/4779. A second pass through
        # compact() receives our canonical LogonId instead.
        value = unique(role, "LogonID")
    else:
        fields = ("SubjectUserName", "SubjectDomainName", "SubjectUserSid")
        role = "SubjectLogonId"
        if code == 4647:
            fields += ("TargetUserName", "TargetDomainName", "TargetUserSid")
            # A malformed target is not an invitation to use the subject.
            if "targetlogonid" in names:
                role = "TargetLogonId"
        value = unique(role)
    out = _selected({k: _plain(unique(k)) for k in context + fields if k in data}, SECURITY[code][0])
    if (luid := session_id(value)) is not None:
        out[role] = luid
    if code == 4672 and (privileges := privilege_list(unique("PrivilegeList"))):
        out["PrivilegeList"] = privileges
    return out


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
        if stamp := clock_time(unique(key)):
            out[key] = stamp
    if code in (12, 41):
        key = "BootMode" if code == 12 else "BugcheckCode"
        value = unique(key)
        if _uint32(value):
            out[key] = value
    return out


def _clock_fields(code, data):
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
        if stamp := clock_time(raw(key)):
            out[key] = stamp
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


def _task_fields(code, data):
    """Keep only fields defined for this event. Execution_ProcessID identifies the writer."""
    out = {}
    names = _field_names(data) if code == 129 else None
    context = ("TaskName", "Level", "Execution_ProcessID", "Execution_ThreadID", "Security_UserID",
               "Correlation_ActivityID")
    for key in context + SCHEDULER_EVENTS[code][1]:
        if key not in data or (names is not None and names.get(key.lower()) != key):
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


def _activity_fields(provider, code, data):
    """Strict allowlists for process, service, task, host, boot, session and clock records.

    Applied to new BinXML records and direct compact() callers. Keep the same
    output keys on a second pass, including normalized SCM insertion strings.
    """
    if (provider, code) == ("eventlog", 6011):
        return _host_fields(data)
    if (provider, code) in BOOT_EVENTS:
        return _boot_fields(code, data)
    if (provider, code) in CLOCK_CHANNELS:
        return _clock_fields(code, data)
    if (provider, code) in SESSION_CHANNELS:
        return _session_fields(code, data)
    if (provider, code) == ("microsoft-windows-winrm", 91):
        # The 91 payload contains a resource URI. Only retain the event
        # writer from the System section and the existing record context.
        names = _field_names(data)
        fields = {key: _plain(value) for key, value in data.items()
                  if (key in CLIENT_CONTEXT or key == "Security_UserID") and names.get(key.lower()) == key}
        if not _uint32(fields.get("Execution_ProcessID")):
            fields.pop("Execution_ProcessID", None)
        return _selected(fields, "WinRM")
    out = {}

    def keep(key, pattern, *aliases):
        for source in (key, *aliases):
            value = _plain(data.get(source))
            if isinstance(value, (str, int)) and value != "-" and pattern.fullmatch(str(value)):
                out[key] = value
                return

    if provider == "microsoft-windows-sysmon" and code in (8, 10, 25):
        for prefix in (("",) if code == 25 else ("Source", "Target")):
            keep(prefix + "ProcessId", NUMBER, prefix + "ProcessID")
            keep(prefix + "ProcessGuid", GUID, prefix + "ProcessGUID")
            keep(prefix + "User", IDENTITY)
            image = prefix + "Image"
            value = _plain(data.get(image))
            if value == "System" or (value := _image_name(value)):
                out[image] = value
        if code == 10:
            keep("GrantedAccess", NUMBER)
        if code == 25:
            keep("Type", re.compile(r"[a-zA-Z][a-zA-Z -]{0,63}"))
        return out
    if provider == "service control manager" and code in (7000, 7009, 7011):
        if code == 7000:
            keep("ServiceName", SERVICE_NAME, "param1")
            keep("ServiceErrorCode", re.compile(r"(?:%%)?[0-9]{1,10}|0[xX][a-fA-F0-9]{1,8}"), "param2")
        else:
            keep("ServiceTimeoutMs", re.compile(r"[0-9]{1,10}"), "param1")
            keep("ServiceName", SERVICE_NAME, "param2")
        return out
    if provider == "microsoft-windows-taskscheduler" and code in SCHEDULER_EVENTS:
        return _task_fields(code, data)
    return None


def _selected(data, category):
    meta = {}
    for key, value in data.items():
        if not isinstance(value, (str, int)) or value in ("", "-"):
            continue
        if key in {"ServiceFileName", "ImagePath"}:
            # Service executable strings can include private command arguments.
            match = PROGRAM.match(str(value))
            if not match:
                continue
            value = match.group(1)
            key = "Service executable"
        elif category == "RDP" and key.rsplit("_", 1)[-1] in {"Param1", "Param2", "Param3"}:
            key = {"Param1": "User", "Param2": "DomainName", "Param3": "Address"}[key.rsplit("_", 1)[-1]]
        elif key not in FIELDS:
            if key.rsplit("_", 1)[-1] not in USER_FIELDS:
                continue
            key = key.rsplit("_", 1)[-1]
        if isinstance(value, str):
            if "\0" in value or "\n" in value or "\r" in value or "://" in value or len(value) > 4096:
                continue
        meta.setdefault(key, value)
    return meta


def _process_fields(meta, names, identity):
    """Reject ambiguous IDs before their duplicate suffixes are lost."""
    roles = PID_ROLES[identity]
    security = identity[0] == "microsoft-windows-security-auditing"
    for key in _PID_FIELDS.intersection(meta):
        value = meta[key]
        if key not in roles or names.get(key.lower()) != key:
            del meta[key]
        elif key.endswith("Guid"):
            if not isinstance(value, str) or not (GUID.fullmatch(value) or
                                                  re.fullmatch(r"(\{)?[a-fA-F0-9]{32}(?(1)\})", value)):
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


def _client_details(data, event_id):
    """RDP ClientActiveX uses a generic Value field with event-specific meaning."""
    details = _selected({k: v for k, v in data.items() if k in CLIENT_CONTEXT}, "RDP")
    if event_id in (1024, 1102):
        for key in ("ServerName", "ServerAddress", "TargetServerName", "Address", "Value"):
            target = data.get(key)
            # Only a host/address, optionally with a port, belongs in the timeline.
            if isinstance(target, str) and re.fullmatch(r"[\w.:\[\]%-]{1,260}", target) and target != "-":
                details["TargetServerName"] = target
                break
    elif event_id == 1026:
        for key in ("DisconnectReason", "ReasonCode", "Reason", "Value"):
            reason = data.get(key)
            if re.fullmatch(r"(?:0[xX][0-9a-fA-F]{1,8}|\d{1,10})", str(reason)):
                details["DisconnectReason"] = reason
                break
    return details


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
    focused = _activity_fields(provider, event["event_id"], event.get("data", {}))
    if category == "Host":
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
        meta.update(focused)
    elif provider in RDP_CLIENT_PROVIDERS:
        meta.update(_client_details(event["data"], event["event_id"]))
    else:
        meta.update(_selected(event["data"], category))
        identity = provider, event["event_id"]
        if identity in SESSION_CONTEXT or identity in PID_ROLES:
            names = _field_names(event["data"])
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
            if identity in PID_ROLES and names.get(key.lower()) != key:
                continue
            if isinstance(value, (int, str)) and re.fullmatch(pattern, str(value), re.I):
                meta[key] = value
    preferred = {
        "Logon": ("TargetUserName", "SubjectUserName", "AccountName"),
        "RDP": ("TargetServerName", "User", "AccountName", "Address"),
        "Share": ("RelativeTargetName", "ShareName"),
        "Service": ("Service executable", "ServiceName"),
        "Task": ("TaskName", "ActionName"), "WMI": ("ClientMachine", "User", "ProviderName"),
        "Audit": ("TargetUserName", "SubjectUserName"),
    }.get(category, ("TargetFilename", "ImageLoaded", "Path", "NewProcessName", "Image",
                     "TargetImage", "SourceImage", "ProcessName", "Process Name", "QueryName", "Threat Name"))
    path = next((meta[key] for key in preferred if isinstance(meta.get(key), str)
                 and ntpath.basename(meta[key].rstrip("\\/"))), f"{category} event {event['event_id']}")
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
