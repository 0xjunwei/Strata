"""Compare recorded target logon GUIDs without inferring a session or ticket use."""
import re
from collections import defaultdict
from uuid import UUID

from . import directory, evtx, inode_owners

MODE = "logon-guids"
ACTIONS = {code: evtx.PROVIDERS[directory.PROVIDER][code][1] for code in evtx.GUID_ROLES}
CONTEXT = ("Compare 4648 target attempts, 4769 ticket requests and 4624 logons. A shared GUID is a lead. "
           "Check status, account, computer and clock separately. Requests alone cannot prove access. "
           "Counts cover filtered rows and may include copies. UTC bounds exclude undated records.")
HEADER = ("Provider", "Channel", "Category", "Computer", "Event ID", "Record ID")
BASIS = "Logon GUID field"


def key(value):
    if evtx.recorded_guid(value):
        guid = UUID(value)
        if guid.int:
            return str(guid)


def query(value):
    guid = key(value)
    if value and not guid:
        raise ValueError("Enter one complete nonzero logon GUID or leave the field empty.")
    return guid


def rows(db, kind):
    # Do not carry an unrelated subject or unvalidated stored target into the result.
    return db.execute(f"""SELECT e.id,s.kind,NULL,NULL,e.action,e.time,e.locator,
        {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,NULL
        FROM events e JOIN sources s ON s.id=e.source_id
        WHERE s.kind=? AND e.action IN (?,?,?) ORDER BY e.id""",
                      (inode_owners.MAX_DETAILS, kind, *ACTIONS.values()))


def _header(data, code, names):
    if type(code) is not int or code not in ACTIONS:
        return False
    provider, computer, number = (data.get(k) for k in ("Provider", "Computer", "Record ID"))
    return (isinstance(provider, str) and provider.isascii() and provider.lower() == directory.PROVIDER
            and data.get("Channel") is not None and evtx.security_channel(data)
            and data.get("Category") == "Logon" and type(number) is int and 0 < number < 2**64
            and isinstance(computer, str) and 0 < len(computer) <= 255 and computer.isprintable()
            and computer.strip() not in ("", "-") and "\ufffd" not in computer
            and all(names.get(k.lower(), k) == k for k in
                    (*HEADER, BASIS, evtx.GUID_ROLES[code], "Logon fields omitted")))


def _reason(data, role):
    omitted = data.get("Logon fields omitted", "")
    if not isinstance(omitted, str) or role in omitted.split(", "):
        return "ambiguous"
    if role not in data:
        return "guid_absent"
    if not key(data[role]):
        return "guid_absent" if evtx.recorded_guid(data[role]) else "ambiguous"
    if BASIS not in data:
        return "guid_legacy"
    if data[BASIS] != role:
        return "ambiguous"


def citation(data):
    """Use the same role and import checks in notebook citations and investigation."""
    code = data.get("Event ID")
    if _header(data, code, evtx._field_names(data)):
        role = evtx.GUID_ROLES[code]
        if not _reason(data, role):
            return {BASIS: role, role: data[role]}
    return {}


def project(row, data, wanted, stats):
    code, names = data.get("Event ID"), evtx._field_names(data)
    if (not _header(data, code, names) or row[4] != ACTIONS[code]
            or row[6] != f"EVTX record {data['Record ID']} · event {code}"
            or not isinstance(row[10], str) or not row[10] or not row[10].isprintable()
            or not isinstance(row[11], str) or not re.fullmatch("[a-fA-F0-9]{64}", row[11])):
        stats["ambiguous"] += 1
        return
    role = evtx.GUID_ROLES[code]
    if reason := _reason(data, role):
        stats[reason] += 1
        return
    guid = key(data[role])
    if wanted and wanted != guid:
        return
    fields = {k: str(data[k]) for k in (*HEADER, BASIS, role)}
    fields["Comparison GUID"] = guid
    fields.update({k: v for k, v in evtx.clock_citation(data).items() if v})
    extra = {4624: (), 4648: ("TargetServerName",), 4769: ("ServiceName",)}
    omitted = data.get("Logon fields omitted", "").split(", ")
    for label in ("TargetUserName", "TargetDomainName", *extra[code]):
        value = data.get(label)
        if (names.get(label.lower()) == label and isinstance(value, str) and value != "-"
                and evtx.IDENTITY.fullmatch(value) and label not in omitted):
            fields[label] = value
    if code == 4769:
        status = data.get("Status")
        if names.get("status") == "Status" and "Status" not in omitted and evtx._unsigned_id(status, 32):
            fields["Status"] = str(status)
            fields["Ticket status"] = "Nonzero status" if evtx._unsigned_id(status, 32, minimum=1) else "Zero status"
        else:
            fields["Ticket status"] = "Status unavailable"
    return fields


def annotate(records):
    groups = defaultdict(list)
    for row in records:
        groups[row["details"]["Comparison GUID"]].append(row)
    for group in groups.values():
        codes = {r["details"]["Event ID"] for r in group}
        labels = {r["host"] for r in group}
        sources = {r["sha256"].lower() for r in group}
        for row in group:
            row["details"].update({"Event IDs with this GUID": ", ".join(sorted(codes)),
                                   "Rows with this GUID": len(group), "Distinct computer labels": len(labels),
                                   "Distinct source hashes": len(sources)})
