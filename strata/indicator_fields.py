"""Yield typed observations from STRATA columns, never full-text metadata.

Keep the original value and field for review. The scanner handles canonical
comparison and coalesces multiple matches for one indicator on a single row.
"""
import ntpath
import re
from ipaddress import ip_address
from urllib.parse import urlsplit

from . import case, core_report, defender, directory, evtx, observables, paths, quarantine, srum, task_xml, transcripts, unix_accounts
from .observables import DRIVE, HASH, VARIABLE
from .registry_common import program


LINK_SOURCES = ("Shortcuts", "Jump Lists")
LINK_CAUTION = ("Shortcuts and Jump Lists can retain older names or move between hosts. "
                "An icon location identifies a display resource. "
                "Check host identity, network access and execution independently.")
MODULE_CAUTION = ("A loader entry identifies a module observation. Verify the process lifetime separately. "
                  "A path alone cannot establish execution or access to a remote share.")
TRANSFER_CAUTION = ("A client filename is a lead only. Check the recorded direction, state and clock. "
                    "A matching name cannot establish a local path, identical contents or transfer completion.")
TRANSCRIPT_HOST = "Host executable (transcript header)"
TRANSCRIPT_CAUTION = ("The transcript header records session metadata. Confirm the host, account and "
                      "execution independently. A header alone cannot establish which commands ran.")
EXCLUSION_CAUTION = ("A recorded Defender exclusion describes configuration. Verify whether it took effect. "
                     "The setting alone cannot establish file presence, execution or a detection.")
_FILES = {"MFT", "USN Journal", "Recycle Bin", *LINK_SOURCES, "RecentDocs",
          case.BROWSER, case.PREFETCH, case.PCA, case.SRUM, case.USERASSIST}
_EVENT_FILES = ("TargetFilename", "Image", "ParentImage", "ImageLoaded", "OriginalFileName",
                "SourceImage", "TargetImage",
                "NewProcessName", "ProcessName", "ParentProcessName", "Process Name", "Path",
                "Service executable", "RelativeTargetName")
_HOSTS = ("Computer", "ClientName", "ClientMachine", "Workstation", "WorkstationName",
          "SourceHostname", "DestinationHostname", "TargetServerName", "QueryName")
_ADDRESSES = (("SourceIp", "SourcePort"), ("DestinationIp", "DestinationPort"),
              ("IpAddress", "IpPort"), ("Address", None), ("ClientAddress", None))
_MEMORY_ADDRESSES = (("Local address", "Local port"), ("Foreign address", "Foreign port"))
_USERS = (("TargetUserName", "TargetDomainName"), ("SubjectUserName", "SubjectDomainName"),
          ("UserName", "DomainName"), ("User", "DomainName"), ("AccountName", "AccountDomain"),
          ("SourceUser", None), ("TargetUser", None), ("ParentUser", None),
          ("ServiceAccount", None), ("UserContext", None), ("Detection User", None))
_URL = re.compile(r"URL(?: \[[0-9]+\])?|Referrer|Site URL|Tab URL|Tab referrer URL|External referrer URL")
_SID = re.compile(r"S-[0-9]+(?:-[0-9]+){2,18}", re.I)
_PORT = re.compile(r"[0-9]{1,5}")
_SHA = re.compile(r"SHA-?256\s*=\s*([0-9a-f]{64})", re.I)


def _text(d, field):
    value = d.get(field)
    if isinstance(value, str) and value and value not in ("-", "*"):
        return value
    return ""


def defender_accounts(data):
    """Keep payload identities distinct from the event header SID."""
    fields = defender.account_fields(data, evtx._field_names(data))
    for role in ("Detection User", "Remediation User", "User", "SID", "Security_UserID"):
        if not (value := _text(fields, role)) or value != value.strip():
            continue
        yield "account", value, role
        domain = _text(fields, "Domain")
        if role == "User" and domain and "\\" not in value and "@" not in value and not _SID.fullmatch(value):
            yield "account", domain + "\\" + value, "Domain + User"


_GROUP_IDS = frozenset(map(str, directory.GROUP))


def _accounts(d):
    if d.get("Category") == "Defender":
        yield from defender_accounts(d)
        return
    # In a group membership change, TargetUserName and TargetSid describe the group.
    group = str(d.get("Event ID")) in _GROUP_IDS
    for field, partner in _USERS:
        value = _text(d, field)
        if not value or (group and field == "TargetUserName"):
            continue
        yield "account", value, field
        domain = partner and _text(d, partner)
        if domain and "\\" not in value and "@" not in value and not _SID.fullmatch(value):
            yield "account", domain + "\\" + value, partner + " + " + field
    for field in ("UserID", "Security_UserID", "SubjectUserSid", "TargetUserSid", "TargetSid", "MemberSid"):
        value = _text(d, field)
        if _SID.fullmatch(value) and not (group and field in ("TargetSid", "TargetUserSid")):
            yield "account", value, field


def _ip(value):
    if len(value) <= 45 and "%" not in value:
        try:
            return ip_address(value)
        except ValueError:
            pass


def _addresses(kinds, d, pairs):
    proto = _text(d, "Protocol").lower()
    tcp = "tcp" in kinds and proto in ("tcp", "tcpv4", "tcpv6")
    if not tcp and "ip" not in kinds:
        return
    for field, partner in pairs:
        value = _text(d, field)
        if not value:
            continue
        addr = _ip(value)
        if addr is None:
            continue
        if "ip" in kinds:
            yield "ip", value, field
        if not tcp or not partner or (proto != "tcp" and not proto.endswith(str(addr.version))):
            continue
        port = d.get(partner)
        if type(port) not in (str, int):
            continue
        port = str(port)
        if _PORT.fullmatch(port) and 1 <= int(port) <= 65535:
            endpoint = f"[{value}]:{port}" if addr.version == 6 else f"{value}:{port}"
            yield "tcp", endpoint, field + " + " + partner


def _host(kinds, value, field):
    if not value or value in ("*", "-", "."):
        return
    if field == "TargetServerName":  # RDP can record a port without naming a transport.
        if value.startswith("["):
            match = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::([0-9]{1,5}))?", value)
            if not match or ":" not in match[1] or (match[2] and not 1 <= int(match[2]) <= 65535):
                return
            value = match[1]
        elif value.count(":") == 1:
            value, _, port = value.partition(":")
            if not _PORT.fullmatch(port) or not 1 <= int(port) <= 65535:
                return
    if ":" in value or value.replace(".", "").isdigit():
        if "ip" in kinds and _ip(value):
            yield "ip", value, field
    elif "domain" in kinds and value:
        yield "domain", value, field


def url_host(value):
    """Return a literal host without userinfo, port or brackets. No name lookups."""
    if (not isinstance(value, str) or not re.match(r"(?:https?|ftp)://", value, re.I | re.ASCII)
            or any(c in value for c in "\r\n\t\0")):
        return None
    try:
        url = urlsplit(value)
        if "\\" in url.netloc or not url.hostname or url.port == 0:
            return None
        authority = url.netloc.rpartition("@")[2]
        if (url.netloc.count("@") > 1 or any(c.isspace() or not c.isprintable() for c in url.netloc)
                or authority.endswith(":")):
            return None
        if authority.startswith("["):
            # urlsplit can accept extra text immediately after a closing bracket.
            host, _, suffix = authority[1:].partition("]")
            if (suffix and not re.fullmatch(r":[0-9]+", suffix)) or ":" not in host:
                return None
            observables.key("ip", host)
        else:
            host = authority.partition(":")[0]
            observables.key("ip" if host.replace(".", "").isdigit() else "domain", host)
    except ValueError:
        return None
    return host


def url_hosts(kinds, d, *, zone=False):
    """Yield only the host in a recognized URL role. Never infer a connection."""
    for field, value in d.items():
        if not isinstance(field, str) or not isinstance(value, str):
            continue
        if zone:
            if field not in ("HostUrl", "ReferrerUrl") or not re.match(r"https?://", value, re.I | re.ASCII):
                continue
        elif not _URL.fullmatch(field):
            continue
        if host := url_host(value):
            yield from _host(kinds, host, field)


def volume_path(path, name):
    # Reconstructed paths are volume-relative. Never turn an unrelated basename,
    # UNC location or guessed drive into an NTFS pivot.
    if not isinstance(path, str) or not path.startswith("\\") or len(path) > 32767:
        return None
    parts = path[1:].split("\\")
    if observables.windows_key(parts[-1]) != observables.windows_key(name) or any(p in ("", ".", "..") for p in parts):
        return None
    if "/" not in path and ":" not in path and path == path.rstrip():
        return path


def zone_reference(entity, details):
    """An exported stream has no verified file reference, even if its name resembles one."""
    ref = details.get("NTFS reference")
    if (details.get("Stream storage") in ("Resident", "Nonresident")
            and paths._valid(ref) and entity == "ntfs:" + ref):
        return ref


def _path(kinds, value, field):
    if "path" in kinds and (DRIVE.match(value) or VARIABLE.match(value) or value.startswith(("\\", "/"))):
        yield "path", value, field
    if ("domain" in kinds or "ip" in kinds) and value.startswith("\\\\"):
        host, _, share = value[2:].partition("\\")
        if share and host not in ("?", "."):
            yield from _host(kinds, host, field)


def _file(kinds, value, field):
    if not value or "://" in value:
        return
    if "filename" in kinds:
        leaf = ntpath.basename(value)
        if leaf:
            yield "filename", leaf, field
    yield from _path(kinds, value, field)


def _module_fields(kinds, details):
    """Keep the loader's name and path separate from its host process."""
    name = _text(details, "Module name")
    if "filename" in kinds and observables.windows_component(name, 255):
        yield "filename", name, "Module name"
    path = _text(details, "Module path")
    if not path or not path.isprintable() or path != path.strip() or not ntpath.basename(path):
        return
    try:
        observables.key("path", path)
    except ValueError:
        return
    # A UNC share alone has no module basename. No drive mappings or
    # environment variables are resolved on the review computer.
    if path.startswith("\\\\") and not observables.NT_DRIVE.match(path):
        if len(path.split("\\")) < 5 or not _link_path(path):
            return
    yield from _file(kinds, path, "Module path")


def _link_path(value):
    """Check literal drive/UNC components before exposing a host or filename."""
    unc = value.startswith("\\\\")
    if not unc and not DRIVE.match(value):
        return False
    if len(value) > 32767 or "/" in value:
        return False
    parts = value[2 if unc else 3:].removesuffix("\\").split("\\")
    if unc and not observables.link_share("\\\\" + "\\".join(parts[:2])):
        return False
    return all(observables.windows_component(part, 255) for part in parts)


def _link_target(kinds, name, path):
    # A path obtained from Shell Link StringData can also be a URL, a
    # namespace object or a relative target. Don't interpret these as UNC.
    if not isinstance(path, str) or not path or len(path) > 32767 or not path.isprintable():
        return
    literal = path.replace("/", "\\")
    if DRIVE.match(literal) or literal.startswith("\\\\"):
        if not _link_path(literal):
            return
    elif ":" in literal or literal.startswith("::{"):
        return
    if ("filename" in kinds and observables.windows_component(name, 255)
            and ntpath.basename(literal.rstrip("\\")) == name):
        yield "filename", name, "Name"
    yield from _path(kinds, path, "Path")


def _link_fields(kinds, source, details, orphan, icon_only):
    # IconLocation is independent of the link target. Read the recorded UNC
    # literally, with no resolution, expansion or use of the shortcut arguments.
    icon = _text(details, "Icon location")
    if not orphan and icon.startswith("\\\\") and _link_path(icon):
        yield from _file(kinds, icon, "Icon location")
    if icon_only:
        return
    # Only compare the recorded share. Do not append a suffix or substitute a
    # mapped drive. A share identifies a location, never a target basename.
    share = details.get("Network share")
    if not orphan and observables.link_share(share):
        yield from _path(kinds, share, "Network share")
    # When the paths differ, the reader emits a separate DestList reference.
    # Do not count its path and host again on the embedded Shell Link.
    indexed = source == "Jump Lists" and (orphan or details.get("DestList path match") != "Different")
    if indexed:
        dest = _text(details, "DestList path")
        if _link_path(dest):
            yield from _file(kinds, dest, "DestList path")
    if "ip" not in kinds and "domain" not in kinds:
        return
    # These are machine-name mentions only. Never inspect arguments, descriptions,
    # working directories or tracker GUIDs for hosts or implicit endpoints.
    for field, limit in (("Tracker machine", 15), ("DestList host", 16)):
        if (field == "Tracker machine" and orphan) or (field == "DestList host" and not indexed):
            continue
        value = _text(details, field)
        if not observables.link_machine(value, limit) or not value.isascii():
            continue
        for kind, host, role in _host(kinds, value, field):
            try:
                observables.key(kind, host)
            except ValueError:
                continue
            yield kind, host, role


def _registry(kinds, source, path, d):
    # Registry keys are stored relative to the hive actually parsed. Keep
    # numbered control sets and per-user roots distinct.
    if "registry" in kinds and (key := _text(d, "Registry key")):
        root = ""
        if source in (case.SERVICES, case.BAM):
            root = "HKLM\\SYSTEM\\"
        elif source == case.AMCACHE:
            root = "Amcache\\"
        elif source in (case.PROFILES, case.TASK_CACHE) or d.get("Scope") == "Machine":
            root = "HKLM\\SOFTWARE\\"
        elif d.get("Scope") == "User":
            root = "HKCU\\"
        if root:
            yield "registry", root + key, "Registry key"
    if source == case.TASK_CACHE:
        # A missing task path can leave a GUID as the display target.
        # Neither a task path nor an identifier is a program filename.
        return
    if source in (case.BAM, case.AMCACHE):
        if source == case.BAM and "account" in kinds and observables.sid(d.get("User SID")):
            yield "account", d["User SID"], "User SID"
        # A package identifier can look like a filename. Only derive a name
        # from a complete, recorded path. Never treat a share as a connection.
        if (not ("filename" in kinds or "path" in kinds) or d.get("Target type", "Path") != "Path"
                or not isinstance(path, str) or not ntpath.basename(path)):
            return
        try:
            observables.key("path", path)
        except ValueError:
            return
        if "filename" in kinds:
            yield "filename", ntpath.basename(path), "Path"
        if "path" in kinds:
            yield "path", path, "Path"
        return
    if source == case.PROFILES:
        sid = _text(d, "Profile SID")
        if "account" in kinds and _SID.fullmatch(sid):
            yield "account", sid, "Profile SID"
        if profile := _text(d, "Profile path"):
            yield from _path(kinds, profile, "Profile path")
        return
    if source == case.SERVICES:
        if "service" in kinds and (name := _text(d, "Service name")):
            yield "service", name, "Service name"
        if "account" in kinds and (account := _text(d, "Account")):
            yield "account", account, "Account"
    if not any(k in kinds for k in ("filename", "path", "ip", "domain")):
        return
    for field in (("Image path", "Service DLL") if source == case.SERVICES else ("Image path",)):
        # Revalidate the already separated token, preserving spaces in paths.
        value = _text(d, field)
        if field == "Service DLL" and not value.casefold().endswith(".dll"):
            continue
        if value and program(f'"{value}"') == value:
            yield from _file(kinds, value, field)


def _transcript(kinds, details):
    """Only the start marker contributes header fields, once per session."""
    if "account" in kinds:
        for field in ("User", "RunAs user"):
            account = _text(details, field)
            if (account and transcripts._account(account) and not _SID.fullmatch(account)
                    and account.casefold() != "unknown"):
                yield "account", account, field
    if "domain" in kinds or "ip" in kinds:
        machine = _text(details, "Machine")
        if machine.casefold() != "unknown" and transcripts._machine(machine):
            yield from _host(kinds, machine, "Machine")
    if any(k in kinds for k in ("filename", "path", "ip", "domain")):
        # Never extract from Host Application, command text or the display path.
        path = _text(details, "Host executable")
        if path and transcripts._executable(path) == path and program(f'"{path}"') == path:
            yield from _file(kinds, path, TRANSCRIPT_HOST)


def _exclusions(kinds, d, action):
    """Do not turn a configuration value into a detected resource or program."""
    code = d.get("Event ID")
    if (type(code) is not int or code != 5007 or action not in (None, defender.ACTIONS[5007])
            or _text(d, "Provider").lower() != defender.PROVIDER
            or _text(d, "Channel").lower() != defender.CHANNEL):
        return
    for side in ("Old", "New"):
        if path := defender.exclusion_path(d, side):
            kind = d[side + " exclusion type"]
            role = f"{side} exclusion ({kind})"
            # Paths and TemporaryPaths can identify a folder. Only a process
            # path with an explicit executable suffix also supplies a filename.
            if kind == "Processes" and path.lower().endswith(".exe"):
                yield from _file(kinds, path, role)
            else:
                yield from _path(kinds, path, role)


def _event(kinds, d, action):
    if (roles := evtx.sysmon_roles(d)) is not None:
        # A paired process event has no single Image or User. Older
        # indexes can contain unrelated fields with those names.
        if not evtx.sysmon_channel(d):
            return
        d = {**roles, "Computer": d.get("Computer")}
    category = d.get("Category")
    if "account" in kinds:
        yield from _accounts(d)
    if "task" in kinds and category == "Task" and _text(d, "TaskName"):
        yield "task", d["TaskName"], "TaskName"
    # Kerberos ticket events also carry ServiceName.
    if "service" in kinds and category == "Service" and _text(d, "ServiceName"):
        yield "service", d["ServiceName"], "ServiceName"
    if "sha256" in kinds:
        for field in ("Hashes", "Hash"):
            raw = _text(d, field)
            if not raw:
                continue
            for part in raw.split(","):
                match = _SHA.fullmatch(part.strip())
                if match:
                    yield "sha256", match[1], field
    if "ip" in kinds or "tcp" in kinds:
        yield from _addresses(kinds, d, _ADDRESSES)
    if "domain" in kinds or "ip" in kinds:
        for field in _HOSTS:
            value = _text(d, field)
            if value:
                yield from _host(kinds, value, field)
        share = _text(d, "ShareName")
        if share.startswith("\\\\"):
            yield from _host(kinds, share[2:].partition("\\")[0], "ShareName")
    if "filename" in kinds or "path" in kinds or "domain" in kinds or "ip" in kinds:
        if category == "Defender" and str(d.get("Event ID")) == "5007":
            yield from _exclusions(kinds, d, action)
            return
        if category == "Clock":
            # The clock writer may be the System process. Only an actual
            # program name can supply a filename or path for this event.
            image = _text(d, "ProcessName")
            if image and evtx._image_name(image) == image:
                yield from _file(kinds, image, "ProcessName")
            return
        scheduler = _text(d, "Provider").casefold() == "microsoft-windows-taskscheduler"
        if category == "Task" or scheduler:
            # Only these Scheduler fields can supply an executable. Action
            # events can also name a failed target or a COM class identifier.
            if not scheduler or category != "Task":
                return
            code = str(d.get("Event ID"))
            if code == "129":
                field = "Path"
            elif code in ("200", "201", "202", "203"):
                field = "ActionName"
            else:
                return
            value = _text(d, field)
            if value and evtx._image_name(value) == value:
                yield from _file(kinds, value, field)
            return
        for field in _EVENT_FILES:
            value = _text(d, field)
            if not value or (field == "Process Name" and value == "Unknown"):
                continue
            if field == "Service executable":
                # Require an already separated executable, including in older indexes.
                if evtx._service_program(value, True) != value or re.search(r"\.exe\s", value, re.I):
                    continue
            if category == "Defender" and field == "Path":
                if not (value := defender.resource_path(d)):
                    continue
            yield from _file(kinds, value, field)
        if _text(d, "ShareLocalPath"):
            yield from _path(kinds, d["ShareLocalPath"], "ShareLocalPath")


def fields(kinds, source_kind, name, path, historical_path, path_status, details, *, entity=None, action=None, time=None, locator=None):
    """Read only fields with known semantics in each source's parser."""
    if source_kind == case.hosts_file.KIND:
        if case.hosts_file.verified(action, time, locator, path, details):
            if "ip" in kinds:
                yield "ip", details["Recorded IP"], "Hosts file address"
            if "domain" in kinds:
                yield "domain", details["Recorded name"], "Hosts file name"
        return
    if source_kind == case.registry_dhcp.KIND:
        if case.registry_dhcp.verified(action, time, locator, path, details):
            if "ip" in kinds:
                for role, value in case.registry_dhcp.addresses(details):
                    yield "ip", value, role
            if "registry" in kinds:
                yield "registry", "HKLM\\SYSTEM\\" + locator, "Registry key"
        return
    if (source_kind in (case.unix_artifacts.JOURNAL, case.unix_artifacts.NATIVE_JOURNAL)
            and action == core_report.ACTION):
        return
    if source_kind == case.unix_artifacts.LAUNCH and action == case.unix_artifacts.launchd.ACTION:
        return
    if source_kind in (*unix_accounts.KINDS, *case.configured_names.KINDS, *case.unix_artifacts.RELEASES,
                       case.wer.KIND, case.unix_artifacts.unified_log.KIND, case.unix_artifacts.mac_crashes.KIND, case.unix_artifacts.systemd_timers.KIND, case.unix_artifacts.mac_interfaces.KIND,
                       case.unix_artifacts.CRON, case.unix_artifacts.TRASH, case.unix_artifacts.PRIVACY,
                       case.unix_artifacts.mac_receipts.KIND):
        # Bundle identifiers, names and version labels cannot establish a file or network observation.
        return
    if source_kind == case.unix_artifacts.SESSIONS:
        login = case.unix_artifacts.linux_login
        if login.verified(action, locator, details):
            yield from _host(kinds, _text(details, "Remote host"), "Remote host")
            if "ip" in kinds:
                for label in login.CANDIDATES:
                    if label in details:
                        yield "ip", details[label], label
        return
    if source_kind == case.unix_artifacts.LASTLOG2:
        # Only RemoteHost is a host mention. The user, terminal and PAM
        # service may resemble indicators but have different meanings.
        if action == case.unix_artifacts.LASTLOG2_ACTION and path == details.get("User"):
            yield from _host(kinds, _text(details, "Remote host"), "Remote host")
        return
    if source_kind == case.apfs.KIND and action == case.apfs.where_froms.ACTION:
        origins = case.apfs.where_froms
        if origins.verified(details, time, locator):
            for kind, host, label in origins.hosts(details):
                if kind in kinds:
                    yield kind, host, label
        return
    if source_kind == quarantine.KIND:
        if action == quarantine.ACTION and ("ip" in kinds or "domain" in kinds):
            for kind, host, label, _ in quarantine.hosts(details):
                if kind in kinds:
                    yield kind, host, label
        return
    if source_kind == case.unix_artifacts.AUDIT:
        # A literal address in an authentication record is a lead. The target is not a filename.
        expected = case.unix_artifacts.linux_audit.action(details.get("Record type"), details.get("Audit result"))
        if expected and action == expected:
            yield from _addresses(kinds, details, (("SourceIp", None),))
        return
    if source_kind == case.unix_artifacts.DOWNLOADS:
        downloads = case.unix_artifacts.safari_downloads
        host = _text(details, "Web host")
        key = details.get("Clock key")
        if ((key is None or isinstance(key, str)) and action and downloads.ACTIONS.get(key) == action
                and details.get("Scheme") in ("http", "https") and host and downloads.target(details) == path):
            yield from _host(kinds, host, "Web host")
        return
    if source_kind == case.unix_artifacts.SAFARI:
        host = _text(details, "Web host")
        if (action == case.unix_artifacts.SAFARI_VISIT and details.get("Scheme") in ("http", "https")
                and host and host == path):
            yield from _host(kinds, host, "Web host")
        return
    if source_kind == case.transfers.KIND:
        if ("filename" in kinds and name == path and observables.windows_component(name, 255)
                and action and case.transfers.client_action(details) == action):
            yield "filename", name, "Client filename"
        return
    if source_kind == case.TRANSCRIPTS:
        if action == "Transcript started":
            yield from _transcript(kinds, details)
        return
    if source_kind in (case.TASK_XML, case.TASK_CACHE):
        # Use the recorded task name. An XML registration URI can differ.
        task = _text(details, "Task name")
        if "task" in kinds and task.startswith("\\"):
            yield "task", task, "Task name"
        if source_kind == case.TASK_XML:
            commands = details.get("Executables")
            if (isinstance(commands, list) and len(commands) <= 32
                    and any(k in kinds for k in ("filename", "path", "ip", "domain"))):
                for command in commands:
                    if command and task_xml.command(command) == command:
                        yield from _file(kinds, command, "Executables")
            return
    if source_kind in case.REGISTRY_SOURCES:
        # The row's display target may be a value name, service name or folder.
        yield from _registry(kinds, source_kind, path, details)
        return
    if source_kind == case.EVENTS:
        # The event display name may be a user, task, share or generated label.
        yield from _event(kinds, details, action)
        return
    if source_kind == case.packets.KIND:
        yield from _addresses(kinds, details, _ADDRESSES)
        if "domain" in kinds and _text(details, "QueryName"):
            yield "domain", details["QueryName"], "DNS question"
        if "ip" in kinds and isinstance(details.get("DNS addresses"), list):
            for addr in details["DNS addresses"][:32]:
                if isinstance(addr, str) and _ip(addr):
                    yield "ip", addr, "DNS answer"
        return
    if source_kind == case.firewall.KIND:
        yield from _addresses(kinds, details, _ADDRESSES)
        return
    if source_kind == case.MEMORY:
        if action == "Memory service observed" and "service" in kinds and _text(details, "Service"):
            yield "service", details["Service"], "Service"
        if action == "Memory module observed" and not kinds.isdisjoint(("filename", "path", "ip", "domain")):
            yield from _module_fields(kinds, details)
        yield from _addresses(kinds, details, _MEMORY_ADDRESSES)
        user = _text(details, "User name")
        if "account" in kinds and user:
            yield "account", user, "User name"
            # Volatility sessions can use DOMAIN/user instead of DOMAIN\user.
            if user.count("/") == 1 and "\\" not in user and "@" not in user:
                yield "account", user.replace("/", "\\"), "User name (DOMAIN/user)"
        if "filename" in kinds:
            for field in ("Owner", "Process"):
                if _text(details, field):
                    yield "filename", details[field], field
        return
    if source_kind == "Recycle Bin" and "sha256" in kinds and _text(details, "Paired $R SHA-256"):
        yield "sha256", details["Paired $R SHA-256"], "Paired $R SHA-256"
    if source_kind == case.device_history.SYSTEM and action == "Shimcache path recorded":
        yield from _file(kinds, path, "Shimcache path")
        return
    if source_kind == case.device_history.BAGS and "filename" in kinds and _text(details, "Item name"):
        yield "filename", details["Item name"], "Shell item"
        return
    if source_kind == case.artifact_databases.SEARCH:
        yield from _file(kinds, path, "Indexed path")
        return
    if source_kind == case.artifact_databases.FIREFOX and action == "Firefox download destination":
        yield from _file(kinds, path, "Firefox destination")
        return
    if source_kind in (case.VISITS, case.artifact_databases.FIREFOX):
        if "ip" in kinds or "domain" in kinds:
            yield from url_hosts(kinds, details)
        return
    if source_kind == case.ZONE:
        if "filename" in kinds and name:
            yield "filename", name, "Name"
        if "path" in kinds and name and zone_reference(entity, details):
            if target := volume_path(details.get("Target path"), name):
                yield "path", target, "Target path"
        if "ip" in kinds or "domain" in kinds:
            yield from url_hosts(kinds, details, zone=True)
        return
    if source_kind not in _FILES:
        return
    if source_kind in LINK_SOURCES:
        orphan = source_kind == "Jump Lists" and action == "DestList reference"
        icon_only = action == "Shortcut icon reference" or details.get("Target source") == "Icon reference only"
        expected = "Jump List reference" if source_kind == "Jump Lists" else "Shortcut reference"
        if orphan or icon_only or action in (None, expected):
            yield from _link_fields(kinds, source_kind, details, orphan, icon_only)
        # Neither a separate index entry nor an icon-only row has a target.
        if not orphan and not icon_only:
            yield from _link_target(kinds, name, path)
        return
    # A URL used as a display target isn't a file path. Its separate browser
    # hash and URL fields remain independently searchable.
    file_target = not path or "://" not in path
    if "filename" in kinds and name and file_target:
        yield "filename", name, "Name"
    if source_kind in ("MFT", "USN Journal"):
        if "path" in kinds and historical_path and path_status in ("snapshot", "reconstructed"):
            yield "path", historical_path, "Historical path"
    elif path and file_target and ("path" in kinds or "domain" in kinds or "ip" in kinds):
        yield from _path(kinds, path, "Path")
    if "sha256" in kinds and source_kind in ("MFT", case.BROWSER):
        field = "File SHA-256" if source_kind == "MFT" else "Browser SHA-256"
        digest = _text(details, field)
        if HASH.fullmatch(digest):
            yield "sha256", digest, field
    if source_kind == case.BROWSER:
        yield from _file(kinds, _text(details, "Current path"), "Current path")
        if "ip" in kinds or "domain" in kinds:
            yield from url_hosts(kinds, details)
    elif source_kind == case.PREFETCH and case.prefetch.matches_candidate(name, details):
        yield from _path(kinds, details["Candidate executable path"], "Candidate executable path")
    elif source_kind == case.SRUM and "account" in kinds and action in (None, srum.ACTION):
        if sid := srum.user_sid(details.get("UserID")):
            yield "account", sid, "UserID"
