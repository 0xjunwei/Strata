"""Field roles for Windows Security account and directory auditing.

A Security record on a member computer does not establish a domain controller
role. Never collect attribute values, password material or ticket bodies.
"""
import re

PROVIDER = "microsoft-windows-security-auditing"
ACCOUNT = {
    4720: "Account created", 4722: "Account enabled", 4723: "Password change attempted",
    4724: "Password reset attempted", 4725: "Account disabled", 4726: "Account deleted",
    4738: "Account changed", 4740: "Account locked out", 4741: "Computer account created",
    4742: "Computer account changed", 4743: "Computer account deleted", 4767: "Account unlocked",
    4781: "Account name changed",
}
GROUP = {
    4727: "Global group created", 4728: "Global group member added", 4729: "Global group member removed",
    4730: "Global group deleted", 4731: "Local group created", 4732: "Local group member added",
    4733: "Local group member removed", 4734: "Local group deleted", 4735: "Local group changed",
    4737: "Global group changed", 4754: "Universal group created", 4755: "Universal group changed",
    4756: "Universal group member added", 4757: "Universal group member removed", 4758: "Universal group deleted",
}
OBJECT = {
    4662: "Directory access audited", 5136: "Directory object modified", 5137: "Directory object created",
    5138: "Directory object restored", 5139: "Directory object moved", 5141: "Directory object deleted",
}
RIGHTS = {4704: "User right assigned", 4705: "User right removed"}
TICKET = {4768: "Kerberos TGT requested", 4769: "Kerberos service ticket requested",
          4770: "Kerberos service ticket renewed", 4771: "Kerberos pre-authentication failed",
          4772: "Kerberos TGT request failed", 4773: "Kerberos service ticket request failed",
          4776: "Account validation attempted"}
AUDIT = {**ACCOUNT, **GROUP, **OBJECT, **RIGHTS}
EVENTS = {**{k: ("Audit", v) for k, v in AUDIT.items()}, **{k: ("Logon", v) for k, v in TICKET.items()}}
AUTH = {4624, 4625, 4634, 4647, 4648, 4672, *TICKET}
LEGACY = {4720, 4726, 4728, 4732, 4756, 4768, 4769, 4771, 4776}
SUBJECT = ("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId")
TARGET = ("TargetUserName", "TargetDomainName", "TargetSid", "TargetUserSid")
OBJECT_FIELDS = ("ObjectDN", "ObjectGUID", "ObjectClass", "DSName", "DSType", "OpCorrelationID",
                 "AppCorrelationID")
TICKET_FIELDS = ("TargetUserName", "TargetDomainName", "TargetSid", "ServiceName", "ServiceSid",
                 "TicketOptions", "Status", "TicketEncryptionType", "PreAuthType", "IpAddress",
                 "IpPort", "LogonGuid", "Workstation", "PackageName", "SessionKeyEncryptionType")


def roles(code):
    if code in TICKET:
        return TICKET_FIELDS
    if code in GROUP:
        return SUBJECT + TARGET + (("MemberName", "MemberSid") if code in (4728, 4729, 4732, 4733, 4756, 4757) else ())
    if code in RIGHTS:
        return SUBJECT + TARGET + ("PrivilegeList",)
    if code == 4662:
        return SUBJECT + ("ObjectName", "ObjectType", "ObjectServer", "AccessMask", "HandleId")
    if code in OBJECT:
        extra = {5136: ("AttributeLDAPDisplayName", "OperationType"), 5139: ("OldObjectDN", "NewObjectDN")}
        return SUBJECT + OBJECT_FIELDS + extra.get(code, ())
    return SUBJECT + TARGET + {4740: ("CallerComputerName",), 4781: ("OldTargetUserName", "NewTargetUserName")}.get(code, ())


def project(code, data, names, plain, omitted):
    result = {}
    for field in roles(code):
        if field.lower() not in names:
            continue
        if names[field.lower()] != field:
            omitted.add(field)
            continue
        value = plain(data[field])
        if value in (None, "", "-"):
            continue
        if field == "PrivilegeList" and isinstance(value, str) and len(value) <= 4096:
            value = " ".join(value.split())
            if not re.fullmatch(r"Se[A-Za-z]+(?: Se[A-Za-z]+){0,63}", value):
                omitted.add(field)
                continue
        if type(value) is int and 0 <= value < 2**64:
            value = str(value)
        if not isinstance(value, str) or len(value) > 4096 or not value.isprintable() or "\ufffd" in value:
            omitted.add(field)
            continue
        result[field] = value
    return result


def family(code):
    if code in ACCOUNT:
        return "Accounts"
    if code in GROUP:
        return "Groups"
    if code in OBJECT:
        return "Directory objects"
    if code in RIGHTS or code == 4672:
        return "Privileges"
    if code in AUTH:
        return "Authentication"
