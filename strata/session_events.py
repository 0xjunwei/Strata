"""Project the recorded logon roles of a Windows event without joining identities."""
from ipaddress import ip_address
import re

from . import evtx, observables
from .session_groups import merge_account


SECURITY = "microsoft-windows-security-auditing"
SYSMON = "microsoft-windows-sysmon"
_CODES = {SECURITY: (4624, 4634, 4647, 4672, 4688, 4778, 4779), SYSMON: (1,)}
ACTIONS = tuple(dict.fromkeys(evtx.PROVIDERS[p][n][1] for p, codes in _CODES.items() for n in codes))
_FIELDS = {key.lower() for key in (
    "Provider", "Channel", "Event ID", "Category", "SubjectLogonId", "TargetLogonId", "LogonId",
    "SubjectUserName", "SubjectDomainName", "SubjectUserSid", "TargetUserName", "TargetDomainName",
    "TargetUserSid", "AccountName", "AccountDomain", "User", "LogonType", "AuthenticationPackageName",
    "IpAddress", "PrivilegeList", "SessionName", "ClientAddress", "NewProcessName", "NewProcessId",
    "Image", "ProcessId",
)}


def _ambiguous(data):
    # Dissect appends a numeric suffix to duplicate fields. Never pick the first
    # of two actor names, or choose between LogonID and LogonId on a collision.
    seen = set()
    for key in data:
        if not isinstance(key, str):
            return True
        name = key.lower()
        if name in _FIELDS:
            if name in seen:
                return True
            if name in ("targetlogonid", "subjectlogonid") and key not in ("TargetLogonId", "SubjectLogonId"):
                return True
            seen.add(name)
        elif "_" in name:
            base, _, suffix = name.rpartition("_")
            if base in _FIELDS and suffix.isdigit():
                return True
    return False


def _name(value, *, recorded=False):
    if isinstance(value, str) and evtx.IDENTITY.fullmatch(value):
        token = value.strip()
        if token not in ("", "-") and (recorded or value == token) and not observables.sid(token):
            return value
    return ""


def station_account_warning(data):
    for field in ("AccountName", "AccountDomain"):
        value = data.get(field)
        if isinstance(value, str) and value != value.strip():
            return f"{field} contains leading or trailing whitespace. Verify the recorded account and domain."
        if value not in (None, "", "-") and not _name(value):
            return f"Unusable {field} on a session change. Verify the recorded account and domain."
    return ""


def _account(user, domain=None):
    name, domain = _name(user), _name(domain)
    if name and domain and "\\" not in domain and "@" not in domain and "\\" not in name and "@" not in name:
        return domain + "\\" + name
    return name


def _address(value):
    if isinstance(value, str) and len(value) <= 45 and "%" not in value:
        try:
            ip_address(value)
            return value
        except ValueError:
            pass
    return ""


def _role(data, kind, role, prefix="", field=""):
    field = field or prefix + "LogonId"
    value = evtx.session_id(data.get(field))
    if value is None:
        return None
    number = int(value, 16) if isinstance(value, str) and value.lower().startswith("0x") else int(value)
    row = dict(kind=kind, role=role, field=field, luid=hex(number), account="", account_name="",
               account_domain="", sid="", logon_type="",
               address="", image="", station="", privileges="", auth="", process_id="", conflict=0)
    if prefix:
        row["account"] = _account(data.get(prefix + "UserName"), data.get(prefix + "DomainName"))
        sid = data.get(prefix + "UserSid")
        row["sid"] = sid if observables.sid(sid) else ""
    return row


def _processes(data, sysmon):
    if sysmon:
        row = _role(data, "process", "Process account")
        if not row:
            return []
        row["account"] = _account(data.get("User"))
        rows = [row]
    else:
        # Security 4688 can describe two different principals in one creation.
        creator = _role(data, "process", "Creator", "Subject")
        target = _role(data, "process", "Target", "Target")
        rows = [r for r in (creator, target) if r]
        if creator and target and creator["luid"] == target["luid"]:
            creator.update(role="Creator and target", field="SubjectLogonId + TargetLogonId")
            account = merge_account(creator["account"], target["account"])
            first, second = creator["sid"], target["sid"]
            if account is None or (first and second and observables.sid(first) != observables.sid(second)):
                creator.update(conflict=1, account="", sid="")
            else:
                creator.update(account=account, sid=first or second)
            rows = [creator]
    # The 4688 ProcessId belongs to the creator. Only NewProcessId names the child.
    pid = data.get("ProcessId" if sysmon else "NewProcessId")
    image = evtx._image_name(data.get("Image" if sysmon else "NewProcessName"))
    for row in rows:
        if evtx._unsigned_id(pid, 32):
            row["process_id"] = str(pid)
        if image and image.isprintable():
            row["image"] = image
    return rows


def project(action, details):
    """Return zero, one or two role records. All optional fields stay within that role."""
    if not isinstance(details, dict):
        return []
    code = details.get("Event ID")
    name, channel = details.get("Provider"), details.get("Channel")
    if (type(code) is not int or not isinstance(name, str) or not name.isascii()
            or not isinstance(channel, str) or not channel.isascii()):
        return []
    provider = name.lower()
    if (code not in _CODES.get(provider, ())
            or channel.lower() != ("security" if provider == SECURITY else SYSMON + "/operational")
            or (details.get("Category"), action) != evtx.PROVIDERS[provider][code]
            or _ambiguous(details)):
        return []
    if code in (1, 4688):
        return _processes(details, provider == SYSMON)
    if code in (4624, 4634):
        row = (_role(details, "logon", "New logon", "Target") if code == 4624 else
               _role(details, "end", "Ended logon", "Target"))
        logon_type = details.get("LogonType")
        if row and evtx._uint32(logon_type):
            row["logon_type"] = str(logon_type)
        if row and code == 4624:
            row["address"] = _address(details.get("IpAddress"))
            auth = details.get("AuthenticationPackageName")
            if isinstance(auth, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,127}", auth):
                row["auth"] = auth
    elif code == 4647:
        # Do not fall through to a subject if a supplied target is malformed.
        prefix = "Target" if "TargetLogonId" in details else "Subject"
        row = _role(details, "logoff", "Logoff initiator", prefix)
    elif code == 4672:
        row = _role(details, "privilege", "Privilege recipient", "Subject")
        if row:
            row["privileges"] = evtx.privilege_list(details.get("PrivilegeList")) or ""
    else:
        field = "LogonID" if "LogonID" in details else "LogonId"
        row = _role(details, "reconnect" if code == 4778 else "disconnect", "Session account", field=field)
        if row:
            # Keep the bounded station fields verbatim for verification.
            # An unusable domain cannot turn into an unqualified name.
            row["account_name"] = _name(details.get("AccountName"), recorded=True)
            row["account_domain"] = _name(details.get("AccountDomain"), recorded=True)
            if not station_account_warning(details):
                row["account"] = _account(row["account_name"], row["account_domain"])
            # Security 4778/4779 can record the literal LOCAL for the console.
            address = details.get("ClientAddress")
            row["address"] = "LOCAL" if address == "LOCAL" else _address(address)
            station = details.get("SessionName")
            if (isinstance(station, str) and station.strip() not in ("", "-")
                    and re.fullmatch(r"[\w.$()# -]{1,128}", station)):
                row["station"] = station
    return [row] if row else []
