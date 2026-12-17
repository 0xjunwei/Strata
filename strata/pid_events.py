"""Project one documented Windows PID role per observation, without inferring a process lifetime."""
import re

from . import evtx, observables
from .lineage import _guid
from .session_events import SECURITY, SYSMON, _account


WINRM = "microsoft-windows-winrm"
SCHEDULER = "microsoft-windows-taskscheduler"
_ROLES = {
    (SYSMON, 1): ("ProcessId", "start", "Created process", "Image"),
    (SYSMON, 3): ("ProcessId", "network", "Network process", "Image"),
    (SYSMON, 5): ("ProcessId", "exit", "Terminated process", "Image"),
    (SECURITY, 4688): ("NewProcessId", "start", "New process", "NewProcessName"),
    (SECURITY, 4689): ("ProcessId", "exit", "Exited process", "ProcessName"),
    (WINRM, 91): ("Execution_ProcessID", "shell", "WinRM event writer", None),
    (SCHEDULER, 129): ("ProcessID", "task", "Task process", "Path"),
}
ACTIONS = tuple(dict.fromkeys(evtx.PROVIDERS[p][n][1] for p, n in _ROLES))


def pid_number(value):
    """A query PID must be a positive uint32 in decimal or up to eight hex digits."""
    if isinstance(value, str) and re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", value):
        value = int(value, 16)
    if evtx.scheduler_pid(value) is not None:
        return int(value)


def _pid(provider, value):
    if provider in (SCHEDULER, WINRM):
        return int(value) if evtx.scheduler_pid(value) is not None else None
    # Security templates can store a zero-extended PID as HexInt64.
    if (provider == SECURITY and isinstance(value, str)
            and re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", value)):
        return pid_number(int(value, 16))
    return pid_number(value)


def _ambiguous(data):
    seen = set()
    for key in data:
        if not isinstance(key, str):
            return True
        name = key.casefold()
        # Dissect suffixes duplicate BinXML names with _1, _2 and so on.
        if name in seen or ("_" in name and name.rpartition("_")[2].isdigit()):
            return True
        seen.add(name)
    return False


def _utc_time(value):
    """Sysmon's UtcTime field and the event header are separate clocks."""
    if not isinstance(value, str) or not 19 <= len(value) <= 30:
        return ""
    if value[10] == " ":
        value = value[:10] + "T" + value[11:]
    return evtx.clock_time(value if value.endswith("Z") else value + "Z") or ""


def _security_account(data, code):
    # A 4688 creator may have launched a process under a different account.
    # A 4689 subject requested termination and need not be the process owner.
    roles = (("Target", "Target"), ("Subject", "Creator")) if code == 4688 else (
        ("Subject", "Termination requester"),)
    for prefix, role in roles:
        name = _account(data.get(prefix + "UserName"), data.get(prefix + "DomainName"))
        sid = data.get(prefix + "UserSid")
        if name or observables.sid(sid):
            return name or sid, role, data.get(prefix + "LogonId")
    return "", "", None


def project(action, details):
    """Project a single event, preserving the PID field and its original spelling."""
    if not isinstance(details, dict):
        return None
    code = details.get("Event ID")
    provider, channel = details.get("Provider"), details.get("Channel")
    if (type(code) is not int or not isinstance(provider, str) or not provider.isascii()
            or not isinstance(channel, str) or not channel.isascii()):
        return None
    provider = provider.lower()
    spec = _ROLES.get((provider, code))
    if (not spec or channel.lower() != ("security" if provider == SECURITY else provider + "/operational")
            or (details.get("Category"), action) != evtx.PROVIDERS[provider][code]
            or _ambiguous(details)):
        return None
    field, kind, role, image_field = spec
    raw = details.get(field)
    pid = _pid(provider, raw)
    if pid is None:
        return None

    image = guid = event_time = account = account_role = logon_id = ""
    luid = None
    if image_field:
        path = details.get(image_field)
        if provider == SYSMON and path == "System":
            image = path
        elif isinstance(path, str) and path.isprintable():
            image = evtx._image_name(path) or ""
    if provider == SYSMON:
        value = details.get("ProcessGuid")
        if isinstance(value, str) and value == value.strip():
            guid = _guid(value)
        event_time = _utc_time(details.get("UtcTime"))
        account = _account(details.get("User"))
        if account:
            account_role = "Process account"
            if code == 1:
                luid = details.get("LogonId")
    elif provider == SECURITY:
        account, account_role, luid = _security_account(details, code)
    elif provider == WINRM:
        sid = details.get("Security_UserID")
        if observables.sid(sid):
            account, account_role = sid, "Event security SID"
    if evtx.session_id(luid) is not None:
        logon_id = hex(int(luid, 16) if isinstance(luid, str) and luid.lower().startswith("0x") else int(luid))

    return dict(pid=pid, pid_raw=str(raw), field=field, kind=kind, role=role,
                image=image, guid=guid, account=account, account_role=account_role,
                event_time=event_time, logon_id=logon_id)
