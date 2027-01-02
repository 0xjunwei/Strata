"""Bounded cross-case review. Match typed values, never assume a shared host or lifetime."""
import csv
import io
import json
import re
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

from . import __version__, apfs_links, case, combined, core_report, defender, directory, disk_links, download_review, evtx, ext4_links, indicator_fields, indicators, jobs, ntfs_links, observables, report, review, timeline
from .manager import readonly
from . import host_labels, hosts_file, inode_owners, instants, journal_clock, journal_sequences, launchd, linux_audit, linux_cron, linux_inodes, linux_pam, linux_task_ids, linux_trash, logon_guids, mac_crashes, mac_descriptors, mac_interfaces, mac_nodes, mac_receipts, mac_starts, module_review, owner_inventory, process_clocks, process_review, quarantine, quarantine_attr, socket_packets, sysmon_packets, systemd_timers, trash_entries, unified_log, unix_accounts, wer, where_froms, windows_handles

LIMIT = 2000
MAX_BYTES = 12 * 1024**2
FILE_TYPES = ("filename", "path", "sha256")
STAGES = ("Download", "Write", "Rename", "Process start", "Network", "Client transfer", "Defender", "Deletion", "Recycle Bin", "Content available")
LIMITS = ("Matches are observations. Compare each host, source and clock. A shared path, account, "
          "address or PID cannot establish identity, execution or transfer. Counts can include copies. "
          "An absent stage means no matching record in this selection. Verify coverage independently.")
DETAILS = set("""Provider|Channel|Event ID|Record ID|Computer|User|User SID|User name|Image|ParentImage|Process|
ProcessId|ProcessGuid|ParentProcessGuid|ParentProcessId|NewProcessId|NewProcessName|TargetFilename|
File SHA-256|Hashes|File reference|Parent reference|Reason mask|USN|State|Status|DestinationIp|DestinationPort|
SourceIp|SourcePort|Initiated|Protocol|Direction|Action Name|Threat Name|Detection ID|Path|PID|PPID|
CSV method|Exit evidence|Tree depth|Offset|Offset (V)|Offset (P)|Lifetime warning|Time basis|Capture SHA-256|
Volatility version|Plugin|Plugin version|Module path|Module name|Object name|Object type|Handle|Granted access|
Object name basis|Name length|Name spacing|
Service|Service type|Display name|Tag|Protection|Start VPN|End VPN|Context|Local address|Local port|Foreign address|
Foreign port|Recorded creation|Recorded exit|Recorded load|Created (UTC)|Exited (UTC)|Loaded (UTC)|UtcTime|
Event creation SystemTime|Event creation FILETIME|Event creation status|Local time status|IANA zone|UTC offset|
LogonType|TargetUserName|TargetUserSid|TargetDomainName|SubjectUserName|SubjectUserSid|SubjectDomainName|
SubjectLogonId|TargetLogonId|MemberName|MemberSid|ObjectDN|ObjectGUID|AttributeLDAPDisplayName|OperationType|
ServiceName|IpAddress|IpPort|ShareName|RelativeTargetName|TicketEncryptionType|TicketOptions|QueryName|
QueryResults|QueryStatus|SubStatus|AuthenticationPackageName|WorkstationName|PrivilegeList""".replace("\n", "").split("|"))


for code in directory.EVENTS:
    DETAILS.update(directory.roles(code))
DETAILS.update(("Capture block", "Interface block offset", "Recorded seconds", "Recorded fraction",
                "Resolution basis", "Offset basis", "Packet SHA-256", "Interface", "Wire bytes", "Captured bytes", "IP bytes", "VLAN", "TCP flags",
                "Transport payload bytes", "Flow", "Direction", "Recorded ticks", "Ticks per second", "Interface offset (s)",
                "Time status", "DNS ID", "Question type", "DNS role", "Response code", "Answer count", "Decode warning",
                "DNS flags", "DNS answer review", "Answers inspected", "Unsupported DNS answers", "DNS type differences",
                "SMB2 command", "SMB2 role", "Message ID", "SMB2 status", "Transfer state", "Evidence", "Client",
                "Bytes sent", "Bytes received", "Size field", "Local time", "Local time status"))
DETAILS.update(("JobId", "BytesTransferred", "BytesTotal", "FilesTransferred", "FilesTotal", "TransferType",
                "ErrorCode", "ResultCode"))
DETAILS.update(("ScriptBlockId", "RunspaceId", "HostId", "MessageNumber", "MessageTotal",
                "EventNamespace", "Operation", "Name", "Type", "Consumer", "Filter", "Execution_ProcessID"))
DETAILS.update(("Recorded timestamp", "Visit ID", "From visit", "Visit type", "Place ID",
                "Activity ID bytes", "Activity type", "Recorded end", "End (UTC)", "End status",
                "Property", "BITS identifier", "Blob SHA-256", "Blob bytes", "Table"))
DETAILS.update(("Paired $R in folder", "Paired $R NTFS reference", "Paired $R SHA-256", "Paired $R bytes", "Paired size matches", "Original size"))
DETAILS.update(("Item index", "Item type", "Registry key", "Key last write (UTC)", "Device", "Instance",
                "File modified FILETIME", "File modified (UTC)", "Item name", "Drive", "Bus", "Context",
                "LSN", "Previous LSN", "Transaction", "Client", "Redo", "Undo", "Target attribute",
                "Store ID", "Volume ID", "Volume bytes", "Hash scope", "FILETIME"))
DETAILS.update(("Directory fields omitted", "Logon fields omitted", "LogonGuid", "TargetLogonGuid"))
DIRECTORY_MODES = ("directory", "directory-changes", "directory-auth")


def _directory(mode, key, data):
    if (str(data.get("Provider")).lower() != directory.PROVIDER or not evtx.security_channel(data)
            or type(data.get("Event ID")) is not int):
        return {}
    code = data["Event ID"]
    family = directory.family(code)
    if not family or (mode == "directory-changes" and code not in directory.AUDIT):
        return {}
    if mode == "directory-auth" and code not in directory.AUTH:
        return {}
    if not key:
        return {"Security audit": family}
    matches = {}
    for role in ("Computer", "MemberName", "MemberSid", "TargetUserName", "TargetSid", "SubjectUserName",
                 "SubjectUserSid", "TargetUserSid", "ObjectDN", "ObjectGUID", "OldObjectDN", "NewObjectDN",
                 "OldTargetUserName", "NewTargetUserName", "ObjectName", "ServiceName", "IpAddress"):
        value = data.get(role)
        if isinstance(value, str) and value not in ("", "-") and observables.windows_key(value) == key:
            label = "Group" if code in directory.GROUP and role == "TargetUserName" else role
            matches[label] = value
    for _, value, role in indicator_fields._accounts(data):
        if observables.windows_key(value) == key:
            matches[role] = value
    return matches


def _stages(kind, action, data, roles):
    if kind == "USN Journal":
        return [stage for text, stage in (("File created", "Write"), ("Data overwritten", "Write"),
                ("Rename ·", "Rename"), ("File deleted", "Deletion")) if text in action]
    if kind == case.BROWSER or (kind == case.artifact_databases.FIREFOX and "Firefox destination" in roles):
        return ["Download"]
    if kind == "Recycle Bin":
        return ["Recycle Bin", "Content available"] if data.get("Paired $R SHA-256") else ["Recycle Bin"]
    if kind == case.transfers.KIND and case.transfers.client_action(data) == action:
        return ["Client transfer"]
    if kind == case.MEMORY and action == "Memory network endpoint" and "Owner" in roles:
        return ["Network"]
    if kind != case.EVENTS:
        return []
    provider, code = str(data.get("Provider")).lower(), str(data.get("Event ID"))
    if provider == "microsoft-windows-sysmon" and evtx.sysmon_channel(data):
        if "TargetFilename" in roles:
            return {"11": ["Write"], "23": ["Deletion"], "26": ["Deletion"]}.get(code, [])
        if "Image" in roles or "Hashes" in roles:
            return {"1": ["Process start"], "3": ["Network"]}.get(code, [])
    if (provider == "microsoft-windows-security-auditing" and code == "4688"
            and evtx.security_channel(data) and "NewProcessName" in roles):
        return ["Process start"]
    if provider == defender.PROVIDER and "Path" in roles and code != "5007":
        return ["Defender"]
    return []


MEMORY_FILES = ("memory-file", "memory-file-name")
LINK_REVIEWS = (ext4_links.MODE, disk_links.MODE)
ROLE_REVIEWS = {m.MODE: m for m in (linux_pam, linux_task_ids)}
CASE_REVIEWS = {m.MODE: m for m in (mac_descriptors, windows_handles, module_review, process_review, mac_starts, process_clocks)}


def _match(mode, key, row, data):
    _, kind, name, path, action, _, _, _, historical, status, _, _, entity = row
    if mode == ntfs_links.MODE:
        if not key:
            return {"Reparse status": data["Reparse status"]}
        return {k: v for k, v in (("FILE reference", entity), ("Target SHA-256", data.get("Target SHA-256"))) if key == v}
    if mode in LINK_REVIEWS:
        if not key:
            return {"Link status": data["Link status"]}
        return {k: v for k, v in (("Link path", path), ("Target SHA-256", data.get("Target SHA-256"))) if key == v}
    if mode == journal_sequences.MODE:
        if data["Sequence status"] != "Recorded":
            return {"Sequence status": data["Sequence status"]}
        return {k: data[k] for k in ("Sequence ID", "Sequence number")}
    if mode in ROLE_REVIEWS:
        return ROLE_REVIEWS[mode].matches(data, key)
    if mode == linux_audit.MODE:
        field = "Audit session" if key is not None else "Record type"
        return {field: data[field]}
    if mode == logon_guids.MODE:
        role = data[logon_guids.BASIS]
        return {role: data[role]}
    if mode == mac_nodes.MODE:
        if key.startswith("/"):
            return {"Volume path": key}
        field = "Node ID" if kind == case.unix_artifacts.FSEVENTS else "Inode" if "Inode" in data else "Referenced file ID"
        return {field: key}
    if mode == linux_inodes.MODE:
        return {"Recorded path": path} if isinstance(key, str) else {"Inode": str(key)}
    if mode == quarantine_attr.MODE:
        if action == where_froms.ACTION:
            return {"Related quarantine UUID": data["Related quarantine UUID"]}
        event = data.get("Event identifier")
        if not quarantine_attr.identifier(event) or key and key != event.lower():
            return {}
        return {"Event identifier": event}
    if mode == "unix-uid":
        role = timeline.uid_role(kind, action, data, key, row[5], row[6], path)
        if not role:
            return {}
        return {role: data["Recorded UID"] if kind in unix_accounts.KINDS else str(data["UID"])}
    if kind in unix_accounts.KINDS:
        if (kind not in case.unix_artifacts.PLATFORMS.get(mode, ()) or
                not unix_accounts.verified(kind, action, row[5], row[6], path, data)):
            return {}
        if not key or key == path:
            return {"Listed account": path}
        return {"Listed account UID": str(data["UID"])} if key == f"UID {data['UID']}" else {}
    if mode in inode_owners.MODES:
        role, number = key
        if kind in inode_owners.MODES[mode] and inode_owners.READERS[kind].owner_match(
                action, row[6], data, role, number):
            return {"Stored inode " + role: str(number)}
        return {}
    if mode == "host-label":
        return host_labels.match(kind, action, row[5], row[6], path, data, key)
    if action == core_report.ACTION and mode in (core_report.MODE, "linux"):
        hits = core_report.match(data, key)
        if mode == core_report.MODE or hits:
            return hits
    if kind == wer.KIND:
        return wer.match(data, key) if mode == wer.MODE else {}
    if kind == unified_log.KIND:
        return unified_log.match(data, key) if mode in ("macos", unified_log.MODE) else {}
    if kind == mac_crashes.KIND:
        return mac_crashes.match(data, key) if mode in ("macos", mac_crashes.MODE) else {}
    if kind == launchd.KIND and action == launchd.ACTION:
        if mode not in ("macos", launchd.MODE):
            return {}
        if not key:
            return {"Observation": action}
        values = {"Label": data["Label"], "Trigger": data["Trigger"], "Name": name, "Source": row[10],
                  "Directory": launchd.directory(row[10], path)}
        return {role: value for role, value in values.items() if value == key}
    if kind == linux_trash.KIND:
        return linux_trash.match(key, row, data) if mode in ("linux", linux_trash.MODE) else {}
    if kind == linux_cron.KIND:
        return linux_cron.match(data, key, row[10], path) if mode in ("linux", linux_cron.MODE) else {}
    if kind == systemd_timers.KIND:
        return systemd_timers.match(data, key) if mode in ("linux", systemd_timers.MODE) else {}
    if mode == hosts_file.MODE or kind == hosts_file.KIND:
        if kind != hosts_file.KIND or mode not in (hosts_file.MODE, "domain", "ip"):
            return {}
        return hosts_file.match(data, key if mode == hosts_file.MODE else (mode, key))
    if mode == mac_interfaces.MODE or kind == mac_interfaces.KIND:
        if mode not in ("macos", mac_interfaces.MODE) or kind != mac_interfaces.KIND:
            return {}
        return mac_interfaces.match(data, key)
    if mode == "dhcp" or kind == case.registry_dhcp.KIND:
        dhcp = case.registry_dhcp
        if kind != dhcp.KIND or mode not in ("dhcp", "ip", "registry"):
            return {}
        if mode == "registry":
            full = "HKLM\\SYSTEM\\" + row[6]
            return {"Registry key": full} if observables.key(mode, full) == key else {}
        if mode == "dhcp" and (not key or key == data["Interface GUID"].lower()):
            return {"Interface GUID": data["Interface GUID"]}
        return {role: value for role, value in dhcp.addresses(data) if value == key}
    if mode == "network-profiles" or kind == case.network_profiles.KIND:
        if mode == "network-profiles" and kind == case.EVENTS:
            return case.network_profiles.event_match(action, row[6], path, data, key)
        if mode == "network-profiles" and kind == case.network_profiles.KIND:
            return case.network_profiles.match(action, row[5], row[6], path, data, key)
        return {}
    if kind in case.clock_settings.KINDS:
        if kind not in case.unix_artifacts.PLATFORMS.get(mode, ()):
            return {}
        if not case.clock_settings.verified(kind, action, row[5], row[6], path, data):
            return {}
        return {data["Setting"]: path} if not key or key == path else {}
    if kind == mac_receipts.KIND:
        if mode not in ("packages", "macos"):
            return {}
        if not key:
            return {"Observation": action}
        return {label: key for label in ("Package identifier", "Receipt version") if data.get(label) == key}
    if mode == "packages" and kind not in case.unix_artifacts.PACKAGES:
        return {}
    host_search = kind in (case.unix_artifacts.SESSIONS, case.unix_artifacts.SAFARI, case.unix_artifacts.DOWNLOADS, case.unix_artifacts.LASTLOG2, quarantine.KIND) and mode in ("ip", "domain")
    if kind == case.apfs.KIND and action == where_froms.ACTION:
        if not where_froms.verified(data, row[5], row[6]):
            return {}
        if mode in ("ip", "domain"):
            return {label: host for k, host, label in where_froms.hosts(data)
                    if k == mode and observables.key(k, host) == key}
    audit_address = kind == case.unix_artifacts.AUDIT and mode == "ip"
    if not (host_search or audit_address) and (kind in case.unix_artifacts.READERS or kind in case.unix_artifacts.DISKS
                            or kind in (case.configured_names.WINDOWS, case.registry_version.KIND)):
        if mode != "packages" and kind not in case.unix_artifacts.PLATFORMS.get(mode, ()):
            return {}
        if kind == case.registry_version.KIND:
            fields = case.registry_version.verified_fields(action, row[5], row[6], path, data)
            if not key:
                return {"Observation": action} if fields else {}
            return {label: str(value) for label, value in fields.items() if str(value) == key}
        if kind == case.unix_artifacts.PRIVACY:
            fields = case.unix_artifacts.tcc.verified_fields(action, row[5], row[6], path, data)
            if not key:
                return {"Observation": action} if fields else {}
            return {label: key for label in ("TCC service", "Client bundle ID", "Stored decision")
                    if fields.get(label) == key}
        if kind in case.configured_names.KINDS:
            names = case.configured_names
            role = names.verified_role(kind, action, row[5], row[6], path, data)
            if not role or (key and key != path):
                return {}
            return {role: path}
        if not key:
            return {"Observation": action}
        if kind == case.unix_artifacts.LASTLOG2:
            values = {"User": data.get("User"), "Remote host": data.get("Remote host"), "Source": row[10]}
            return {role: value for role, value in values.items() if value == key}
        if kind in (case.unix_artifacts.NATIVE_JOURNAL, case.unix_artifacts.JOURNAL):
            labels = ("System unit", "File ID") if kind == case.unix_artifacts.NATIVE_JOURNAL else ("System unit",)
            matches = {label: key for label in labels if data.get(label) == key}
            if journal_clock.same_boot(data.get("Sequence ID"), key):
                matches["Sequence ID"] = data["Sequence ID"]
            if journal_clock.same_boot(data.get("Boot ID"), key):
                matches["Boot ID"] = data["Boot ID"]
            return matches
        if kind in case.unix_artifacts.RELEASES:
            return {label: value for label, value in data.items()
                    if label in case.unix_artifacts.os_release.FIELDS and value == key}
        if kind in case.unix_artifacts.PACKAGES:
            identifiers = data.get("Package identifiers")
            if isinstance(identifiers, str) and key in identifiers.split(", "):
                return {"Package identifier": key}
            for label in ("Package", "Display name", "Display version", "Installed version", "Available version"):
                if data.get(label) == key:
                    return {label: key}
            if mode == "packages":
                return {"Package and architecture": key} if key == path else {}
        if kind == case.unix_artifacts.AUDIT:
            return {role: data[role] for role in ("User", "SourceIp", "Audit node") if data.get(role) == key}
        if kind == case.unix_artifacts.FSEVENTS:
            fields = {"Name": name, "Source": row[10], "Target": path,
                      "FSEvent ID": data.get("FSEvent ID"), "Node ID": data.get("Node ID")}
            return {role: value for role, value in fields.items() if value == key}
        if kind == case.unix_artifacts.DOWNLOADS:
            return {role: data[role] for role in ("Web host", "Destination name") if data.get(role) == key}
        values = {"Name": name, "Source": row[10], "Target": path, **{k: data.get(k) for k in (
            "Computer", "User", "Remote host", "SourceIp", "Label", "Agent", "Agent bundle ID")}}
        if kind == case.unix_artifacts.SESSIONS:
            login = case.unix_artifacts.linux_login
            if login.verified(action, row[6], data):
                values.update({field: data[field] for field in login.CANDIDATES if field in data})
        if kind == case.ext4.KIND and data.get("Path display"):
            # An escaped basename can be a different entry's literal name.
            values.pop("Name")
            values["Escaped path"] = values.pop("Target")
        if kind == case.apfs.KIND and action == where_froms.ACTION:
            values.update({label: host for _, host, label in where_froms.hosts(data)})
        if kind == quarantine.KIND and action == quarantine.ACTION:
            values.update({label: host for _, host, label, _ in quarantine.hosts(data)})
        return {role: v for role, v in values.items() if v == key}
    if mode in case.unix_artifacts.PLATFORMS:
        return {}
    if mode == "artifacts":
        if kind == case.EVENTS:
            if data.get("Category") not in ("WMI", "PowerShell", "BITS"):
                return {}
        elif kind not in case.EXTRA and kind != "Recycle Bin":
            return {}
        elif kind == case.packets.KIND:
            return {}
        if not key:
            return {"Observation": action}
        return {role: field for role, field in (("Path", path), ("Name", name), ("Source", row[10]),
                ("Computer", data.get("Computer")), ("Registry key", data.get("Registry key")))
                if isinstance(field, str) and observables.windows_key(field) == key}
    if mode in ("network", "transfers"):
        if kind == case.artifact_databases.BITS:
            return {} if key else {"Observation": action}
        if kind == case.EVENTS:
            provider = str(data.get("Provider")).lower()
            number = data.get("Event ID")
            if (provider == evtx.BITS_CLIENT and number in evtx.BITS_EVENTS
                    and str(data.get("Channel")).lower() == evtx.BITS_CLIENT + "/operational"):
                return {} if key else {"Observation": action}
            if (provider == "microsoft-windows-sysmon" and evtx.sysmon_channel(data)
                    and number in (3, 22)):
                pass
            elif provider == directory.PROVIDER and evtx.security_channel(data) and number in (5140, 5145):
                pass
            else:
                return {}
        elif kind == case.MEMORY:
            if action != "Memory network endpoint":
                return {}
        elif kind not in (case.packets.KIND, case.firewall.KIND, case.transfers.KIND, case.SRUM):
            return {}
        if mode == "transfers" and kind not in (case.transfers.KIND, case.SRUM):
            return {}
        if not key:
            return {"Observation": action}
        mode, key = key
    if mode in DIRECTORY_MODES:
        return _directory(mode, key, data) if kind == case.EVENTS else {}
    if mode == "memory-banner":
        if kind == case.MEMORY and action == case.raw_memory.ACTION and (not key or data.get("Kernel release") == key):
            return {"Observation": action}
        return {}
    if mode == "memory-kernel":
        if kind == case.MEMORY and action == case.memory.KERNEL and (not key or data.get("Kernel module") == key):
            return {"Observation": action}
        return {}
    if mode in MEMORY_FILES:
        if kind != case.MEMORY:
            return {}
        if action == case.memory.DESCRIPTOR:
            target = path
        elif action == "Memory handle observed" and data.get("Object type") == "File":
            target = data.get("Object name")
        else:
            return {}
        if type(key) is int and (type(data.get("PID")) is not int or data["PID"] != key):
            return {}
        if isinstance(key, str) and target != key:
            return {}
        if isinstance(key, str):
            field = "Object name" if action == "Memory handle observed" else "Descriptor label"
            return {"Observation": action, "Matched field": field}
        return {"Observation": action}
    if mode.startswith("memory"):
        if kind != case.MEMORY or (key is not None and data.get("PID") != key):
            return {}
        if mode == "memory-process" and action not in ("Memory process observed", *case.memory.UNIX_ACTIONS.values()):
            return {}
        if mode == "memory-region" and action != "Memory region flagged":
            return {}
        return {"Observation": action}
    matches = {}
    for field_type, value, role in indicator_fields.fields(
            frozenset([mode]), kind, name, path, historical, status, data, entity=entity, action=action, locator=row[6], time=row[5]):
        try:
            if field_type == mode and observables.key(mode, value) == key:
                matches[role] = value
        except ValueError:
            continue
    return matches


def _record(index, row, data, roles, mode):
    eid, kind, _, path, action, time, locator, _, historical, status, source, sha256, entity = row
    if time is not None and not instants.canonical(time):
        raise ValueError("Noncanonical case time. Check the original record before combining cases.")
    details = {k: str(v) for k, v in data.items() if k in DETAILS and type(v) in (str, int, bool)}
    if mode == ntfs_links.MODE:
        details = {k: data[k] for k in ("Parent reference", "Directory", "In use", *ntfs_links.FIELDS) if k in data}
        details["Hash scope"] = "MFT stream"
    if mode == "network-profiles" and kind == case.EVENTS:
        details = {k: str(v) for k, v in report.event_citation(kind, data).items()}
    if kind == "Recycle Bin":
        details.update({k: str(data[k]) for k in case.readers.BIN_FIELDS if type(data.get(k)) in (str, int)})
    if kind == case.registry_dhcp.KIND:
        details = case.registry_dhcp.citation(data)
        details.update(report.hive_fields(data, "SYSTEM"))
    if kind == case.network_profiles.KIND:
        details = case.network_profiles.fields(data)
        details.update(report.hive_fields(data, "SOFTWARE"))
    if kind in case.clock_settings.KINDS:
        details = case.clock_settings.citation(kind, data)
    if kind == "USN Journal" and entity.startswith("usn3:"):
        details.update({k: str(data[k]) for k in ("USN version", "File ID bytes", "Parent ID bytes", "ID basis",
                        "ID status", "Filename offset", "Filename bytes", "Record length", "FILETIME", "FILETIME status",
                        "Attributes", "Source info", "Security ID") if type(data.get(k)) in (str, int)})
    if kind in case.configured_names.KINDS:
        details["Source layout"] = case.configured_names.source_layout(kind, source)
    if kind == case.configured_names.WINDOWS:
        details.update({k: str(data[k]) for k in (*case.configured_names.FIELDS, "Select Current")})
        details.update(report.hive_fields(data, "SYSTEM"))
    if kind == case.registry_version.KIND:
        details = {k: data[k] for k in (*case.registry_version.VALUES, "Registry key", "Value names", "Time status")
                   if k in data}
        details["Context"] = case.registry_version.CONTEXT
        details.update(report.hive_fields(data, "SOFTWARE"))
    if kind == case.ext4.KIND:
        details.update(case.ext4.name_citation(path, data))
        if mode in LINK_REVIEWS:
            details.update({k: data[k] for k in ("Link status", *ext4_links.TARGET_FIELDS) if k in data})
        if data.get("Directory status") in ("Duplicate name", "Incomplete directory"):
            details["Directory status"] = data["Directory status"]
            count = data.get("Observed name entries")
            if type(count) is int and 2 <= count <= case.ext4.MAX_NODES:
                details["Observed name entries"] = str(count)
    if kind in inode_owners.READERS:
        details.update({k: str(v) for k, v in data.items()
                        if k in inode_owners.READERS[kind].OWNER_FIELDS and type(v) in (str, int)})
    if kind in unix_accounts.KINDS:
        details = {k: str(data[k]) for k in unix_accounts.FIELDS if k in data}
    elif kind == case.unix_artifacts.PRIVACY:
        details = case.unix_artifacts.tcc.verified_fields(action, time, locator, path, data)
    elif kind == wer.KIND:
        details = wer.details(data)
    elif kind == unified_log.KIND:
        details = {k: data[k] for k in unified_log.FIELDS if k in data}
    elif kind == mac_crashes.KIND:
        details = {k: data[k] for k in mac_crashes.FIELDS if k in data}
    elif kind == mac_receipts.KIND:
        details = {k: data[k] for k in mac_receipts.FIELDS if isinstance(data.get(k), str)}
    elif kind == mac_interfaces.KIND:
        details = {k: data[k] for k in mac_interfaces.FIELDS if k in data}
    elif kind == linux_trash.KIND:
        details = {k: data[k] for k in linux_trash.FIELDS if k in data}
    elif kind == linux_cron.KIND:
        details = linux_cron.citation(data)
    elif kind == systemd_timers.KIND:
        details = {k: data[k] for k in systemd_timers.FIELDS if k in data}
    elif kind == hosts_file.KIND:
        details = {k: data[k] for k in hosts_file.FIELDS}
        if isinstance(data.get("NTFS reference"), str) and re.fullmatch(r"ntfs:[0-9]{1,15}:[0-9]{1,5}", data["NTFS reference"]):
            details["NTFS reference"] = data["NTFS reference"]
    schedule = kind == launchd.KIND and action == launchd.ACTION
    if schedule:
        details = {k: data[k] for k in launchd.FIELDS if k in data}
        details["Directory"] = launchd.directory(source, path)
    if schedule or kind in (*unix_accounts.KINDS, case.unix_artifacts.PRIVACY, mac_interfaces.KIND, mac_receipts.KIND,
                             hosts_file.KIND, mac_crashes.KIND, unified_log.KIND, systemd_timers.KIND, linux_cron.KIND, linux_trash.KIND):
        for key in ("Inode", "Inode byte offset", "Inode generation", "Filesystem UUID", "Container UUID", "Checkpoint XID", "Volume XID"):
            if type(data.get(key)) in (int, str):
                details[key] = str(data[key])
    elif kind in case.unix_artifacts.READERS or kind in case.unix_artifacts.DISKS:
        details.update({k: str(v) for k, v in data.items()
                        if k in case.unix_artifacts.FIELDS and type(v) in (str, int, bool)})
    if action == core_report.ACTION and mode in (core_report.MODE, "linux"):
        details.update({k: data[k] for k in core_report.FIELDS if k in data})
    if kind == case.unix_artifacts.SESSIONS:
        login = case.unix_artifacts.linux_login
        if login.verified(action, locator, data):
            details.update({k: str(data[k]) for k in login.FIELDS if k in data})
    if kind in (linux_audit.KIND, case.unix_artifacts.SESSIONS):
        details.update({k: str(data[k]) for k in ("Compression", "Hash scope", "Decoded bytes", "Decoded SHA-256")
                        if type(data.get(k)) in (int, str)})
    if kind == case.unix_artifacts.JOURNAL:
        details.update({k: str(v) for k, v in data.items()
                        if k in case.unix_artifacts.journal_export.SEQUENCE_FIELDS and type(v) in (str, int)})
    if kind == case.unix_artifacts.NATIVE_JOURNAL:
        details.update({k: str(v) for k, v in data.items()
                        if k in case.unix_artifacts.native_journal.FIELDS and type(v) in (str, int)})
    if kind == case.unix_artifacts.FSEVENTS:
        details.update({k: str(v) for k, v in data.items()
                        if k in case.unix_artifacts.fsevents.FIELDS and type(v) in (str, int)})
    if mode == "sha256" and kind in (case.BROWSER, "MFT"):
        details.update(download_review.fields(kind, data))
    if kind == quarantine.KIND:
        details.update({k: data[k] for k in quarantine.FIELDS if isinstance(data.get(k), str)})
    if kind == case.apfs.KIND and mode == disk_links.MODE:
        details.update({k: data[k] for k in apfs_links.FIELDS if k in data})
        details["Hash scope"] = "APFS container partition"
    if kind == case.apfs.KIND and action == quarantine_attr.ACTION:
        details.update({k: str(data[k]) for k in quarantine_attr.FIELDS if type(data.get(k)) in (int, str)})
    if kind == case.apfs.KIND and action == where_froms.ACTION:
        keys = (*where_froms.FIELDS, "Inode", "Inode byte offset", "Filesystem UUID", "Container UUID",
                "Checkpoint XID", "Volume XID", "Directory entry offset")
        if mode == quarantine_attr.MODE:
            keys += (*where_froms.PEER, "Related quarantine UUID", "Quarantine record ID")
        details = {k: str(data[k]) for k in keys if type(data.get(k)) in (int, str)}
    if kind == case.apfs.KIND and action == case.apfs.ENTRY:
        details.update({k: data[k] for k in case.apfs.ENTRY_FIELDS if isinstance(data.get(k), str)})
    if kind in ("Shortcuts", "Jump Lists", case.PREFETCH, case.TRANSCRIPTS, case.firewall.KIND,
                case.transfers.KIND, case.BROWSER, case.ZONE,
                case.unix_artifacts.SAFARI, case.unix_artifacts.LASTLOG2, quarantine.KIND):
        for citation in report.source_citations(kind, data).values():
            for label, field in citation.items():
                details[label] = json.dumps(field, ensure_ascii=False) if isinstance(field, (list, dict)) else str(field)
    if kind == case.EVENTS:
        details.update({k: v for k, v in evtx.clock_citation(data).items() if v})
    if kind == case.artifact_databases.ACTIVITY and isinstance(data.get("Windows application IDs"), list):
        details["Windows application IDs"] = json.dumps(data["Windows application IDs"], ensure_ascii=False)
    if kind == case.packets.KIND and isinstance(data.get("DNS addresses"), list):
        details["DNS addresses"] = ", ".join(map(str, data["DNS addresses"][:32]))
        if records := case.packets.address_records(data):
            details["DNS address records"] = records
    if kind == case.MEMORY:
        details.update(case.memory.clock_citation(data))
        if action == case.raw_memory.ACTION:
            details = {k: str(v) for k, v in case.raw_memory.citation(data).items()}
        elif action == case.memory.DESCRIPTOR:
            details = {k: str(v) for k, v in case.memory.citation(data).items()}
        elif action == "Memory handle observed" and mode in MEMORY_FILES:
            details = {k: str(v) for k, v in data.items()}
        elif action == case.memory.KERNEL:
            details = {k: str(v) for k, v in case.memory.citation(data).items() if k in (*case.memory.KERNEL_FIELDS, *case.memory.CSV_FIELDS)}
        elif action == case.memory.NETWORK:
            details.update({k: str(v) for k, v in case.memory.citation(data).items()
                            if k in case.memory.SOCKET_FIELDS or k == "Owner"})
        elif action in case.memory.UNIX_ACTIONS.values():
            details.update({k: str(v) for k, v in case.memory.citation(data).items()
                            if k in case.memory.UNIX_FIELDS})
        details.update(case.memory.run_citation(data))
    stages = list(dict.fromkeys(_stages(kind, action, data, roles))) if mode in FILE_TYPES else []
    if mode in DIRECTORY_MODES:
        stages = [directory.family(data["Event ID"])]
        if data["Event ID"] in directory.GROUP:
            details["Target role"] = "Group. The member and actor are separate roles."
    return dict(case_index=index, id=eid, time=time, action=action, kind=kind, path=path,
                historical_path=historical, path_status=status, host=details.get("Machine" if kind == case.TRANSCRIPTS else "Computer"),
                reference=entity if kind in ("MFT", "USN Journal") else None,
                stages=stages, matches=roles, details=details, source=source, sha256=sha256, locator=locator)


def _related(db, refs):
    # Follow a full NTFS reference within this case or an opaque v3 ID within its source.
    if not refs:
        return
    history = case._has_paths(db)
    columns = "h.path,h.status" if history else "NULL,NULL"
    join = "LEFT JOIN historical h ON h.event_id=e.id" if history else ""
    slots = ",".join("?" for _ in refs)
    yield from db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,e.details,
        {columns},s.path,s.sha256,e.entity FROM events e JOIN sources s ON s.id=e.source_id {join}
        WHERE e.entity IN ({slots}) AND s.kind IN ('MFT','USN Journal')
        AND (e.entity LIKE 'ntfs:%' OR (s.kind='USN Journal' AND e.entity LIKE 'usn3:'||s.id||':%'))""", tuple(refs))


def _annotate_tree(record, stack):
    """Cite the parent's CSV row only when the exported tree supports the edge."""
    data = record["details"]
    if data.get("CSV method") != "pstree":
        return
    depth = data.get("Tree depth")
    if not depth or not depth.isdecimal() or len(depth) > 4:
        stack.clear()
        return
    depth = int(depth)
    if depth == 0 or stack.get("source") != record["source"]:
        stack.clear()
        stack["source"] = record["source"]
    parent = stack.get(depth-1)
    if depth:
        if (parent and parent["details"].get("PID") == data.get("PPID") and
                data.get("PPID") != data.get("PID") and parent["time"] and record["time"] and
                parent["time"] < record["time"] and
                not parent["details"].get("Lifetime warning") and not parent["details"].get("Exit time status") and
                record["time"] < parent["details"].get("Exited (UTC)", "Z")):
            data["Tree parent case row"] = str(parent["id"])
            data["Tree parent image"] = parent["path"]
        else:
            data["Tree caution"] = "Missing or conflicting parent in the exported tree"
    for level in range(depth, stack.get("last", -1) + 1):
        stack.pop(level, None)
    stack["last"] = depth
    stack[depth] = record


def _process_views(records):
    # Only compare methods generated together from the same hashed capture.
    # Keep standalone exports distinct. A scan-only record can be stale.
    groups = {}
    for r in records:
        d = r["details"]
        if (r["action"] == "Memory process observed" and d.get("Capture SHA-256") and
                r["time"] and d.get("PID") and d.get("Process") and not d.get("Lifetime warning")):
            key = (r["case_index"], d["Capture SHA-256"], d["PID"], r["time"], d["Process"])
            groups.setdefault(key, []).append(r)
    for group in groups.values():
        methods = Counter(r["details"].get("CSV method") for r in group)
        for r in group:
            r["details"]["Matching observations"] = ", ".join(
                f"{k} × {n}" for k, n in methods.items() if k)


def scan(paths, mode, value="", start="", end="", *, progress=lambda *args: None, stopped=lambda: False):
    if not 1 <= len(paths) <= combined.MAX_CASES:
        raise ValueError("Select one to eight distinct cases.")
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("Invalid investigation value.")
    if mode == "windows-dump-process":
        from . import minidump_starts
        return minidump_starts.scan(paths, value, start, end, progress, stopped, LIMIT, MAX_BYTES)
    if mode == "windows-stop-codes":
        from . import stop_codes
        return stop_codes.scan(paths, value, start, end, progress, stopped, LIMIT, MAX_BYTES)
    if mode == "memory-ranges":
        from . import capture_ranges
        return capture_ranges.scan(paths, value, start, end, progress, stopped)
    if mode == "memory-captures":
        from . import capture_comparison
        return capture_comparison.scan(paths, value, start, end, progress, stopped)
    if mode == "host-label":
        key = host_labels.key(value)
    elif mode in ("network", "transfers"):
        key = None
        if value:
            try:
                key = ("ip", observables.key("ip", value))
            except ValueError:
                key = ("filename", observables.key("filename", value))
    elif mode == owner_inventory.MODE:
        if start or end:
            raise ValueError("Disk UID inventory is undated. Clear the UTC range.")
        key = timeline.uid_number(value) if value else None
    elif mode == "dhcp":
        key = case.registry_dhcp.query(value)
    elif mode == core_report.MODE:
        if value and (len(value) > 32 or not value.isascii() or not value.isprintable()):
            raise ValueError("Use a process name, PID label, signal name or number label, or boot ID.")
        key = value
    elif mode == wer.MODE:
        if value and (len(value) > 255 or not value.isprintable()):
            raise ValueError("Use a WER application, event type, fault module, exception code or report ID.")
        key = observables.windows_key(value)
    elif mode == journal_sequences.MODE:
        key = journal_sequences.query(value)
    elif mode in ROLE_REVIEWS:
        key = ROLE_REVIEWS[mode].query(value)
    elif mode == linux_audit.MODE:
        key = linux_audit.query(value)
    elif mode == logon_guids.MODE:
        key = logon_guids.query(value)
    elif mode in CASE_REVIEWS:
        key = CASE_REVIEWS[mode].query(value, start, end)
    elif mode == mac_nodes.MODE:
        key = mac_nodes.query(value, start, end)
    elif mode == linux_inodes.MODE:
        key = linux_inodes.query(value, start, end)
    elif mode == download_review.MODE:
        key = download_review.query(value)
    elif mode == quarantine_attr.MODE:
        key = quarantine_attr.identifier(value)
        if value and not key:
            raise ValueError("Use a complete, nonzero quarantine event UUID or leave the field empty.")
    elif mode == unified_log.MODE:
        if value and (len(value) > 255 or not value.isprintable()):
            raise ValueError("Enter a process, subsystem, category, PID label, UUID or boot UUID@tick.")
        key = value
    elif mode == mac_crashes.MODE:
        if value and (len(value) > 255 or not value.isprintable()):
            raise ValueError("Use an exact process name, incident ID, exception, signal or PID label.")
        key = value
    elif mode == launchd.MODE:
        if start or end:
            raise ValueError("Launchd schedule settings are undated. Clear the UTC range.")
        if value and not value.isprintable():
            raise ValueError("Use an exact label, plist name, directory or trigger.")
        key = value
    elif mode == linux_trash.MODE:
        if start or end:
            raise ValueError("Trash clocks are local. Clear the UTC range.")
        if value and not value.isprintable():
            raise ValueError("Enter an exact original path, name, source, layout or DeletionDate.")
        key = value
    elif mode == linux_cron.MODE:
        if start or end:
            raise ValueError("Crontabs are undated. Clear the UTC range.")
        if value and not value.isprintable():
            raise ValueError("Enter a recorded schedule, user, filename, source or scope.")
        key = value
    elif mode == systemd_timers.MODE:
        if start or end:
            raise ValueError("Timer definitions are undated. Clear the UTC range.")
        if value and value not in systemd_timers.KEYS and not (
                len(value) <= 255 and (systemd_timers.TIMER.fullmatch(value) or systemd_timers.UNIT.fullmatch(value))):
            raise ValueError("Enter an exact timer filename, target unit or supported directive.")
        key = value
    elif mode == hosts_file.MODE:
        if start or end:
            raise ValueError("Hosts file mappings are undated. Clear the UTC range.")
        key = hosts_file.query(value)
    elif mode == mac_interfaces.MODE:
        if start or end:
            raise ValueError("Interface settings are undated. Clear the UTC range.")
        key = mac_interfaces.query(value)
    elif mode == ntfs_links.MODE:
        if start or end:
            raise ValueError("MFT snapshots are undated. Clear the UTC range.")
        key = ntfs_links.query(value)
    elif mode in LINK_REVIEWS:
        if start or end:
            raise ValueError("Symbolic links are undated. Clear the UTC range.")
        key = value.lower() if re.fullmatch("[a-fA-F0-9]{64}", value) else value
        if key and not (key.startswith(("/", "bytes /")) or re.fullmatch("[a-f0-9]{64}", key)):
            raise ValueError("Enter an exact link path or target SHA-256.")
    elif mode == "unix-uid":
        key = timeline.uid_number(value)
    elif mode in inode_owners.MODES:
        key = inode_owners.owner_query(value)
    elif mode in ("packages", "network-profiles") or mode in case.unix_artifacts.PLATFORMS:
        key = value
    elif mode == "artifacts" or mode in DIRECTORY_MODES:
        key = observables.windows_key(value)
    elif mode in ("memory-kernel", "memory-banner"):
        if len(value) > 256 or not value.isprintable():
            raise ValueError("Use an exact name or kernel release up to 256 printable characters or leave it empty.")
        key = value
    elif mode == "memory-file-name" or (mode == "memory-file" and value and not re.fullmatch("[0-9]+", value)):
        if not value.isprintable() or not value.strip():
            raise ValueError("Enter an exact recorded name of up to 4,096 printable characters.")
        key = value
    elif mode in ("memory", "memory-process", "memory-region", "memory-file"):
        if value and (not re.fullmatch("[0-9]{1,10}", value) or int(value) >= 2**32):
            raise ValueError("Use a decimal PID or leave it empty.")
        key = int(value) if value else None
    elif mode in observables.KINDS:
        key = observables.key(mode, value)
    else:
        raise ValueError("Choose a supported investigation type.")
    for bound in (start, end):
        if not isinstance(bound, str) or (bound and not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(?::[0-9]{2})?", bound)):
            raise ValueError("Use a UTC date and time to whole seconds.")
    first = timeline._second(start) + ".0000000" if start else None
    last = timeline._second(end) + ".9999999Z" if end else None
    if first and last and last < first:
        raise ValueError("The end precedes the start.")
    paths = [Path(path).absolute() for path in paths]
    stamps = combined._stamps(paths)
    cases, results = [], []
    size = 0
    endpoints = socket_packets.Comparison() if mode in socket_packets.MODES else None
    network_events = []
    for index, path in enumerate(paths):
        seen, matched, refs = 0, set(), set()
        tree = {}
        with closing(readonly(path)) as db:
            db.set_progress_handler(lambda: int(stopped()), 5000)
            db.execute("BEGIN")
            title, = db.execute("SELECT title FROM info").fetchone()
            inputs = dict(db.execute("SELECT kind,count(*) FROM sources GROUP BY kind"))
            issues, = db.execute("SELECT coalesce(sum(issues),0) FROM sources").fetchone()
            trusted_trees = {label for label, in db.execute(
                "SELECT path FROM sources WHERE kind=? GROUP BY path HAVING count(*)=1 AND max(issues)=0",
                (case.MEMORY,))}
            stats = dict(title=title, inputs=inputs, warnings=issues, hosts=Counter(), stages=Counter(),
                         direct=0, related=0, undated=0, ambiguous=0)
            if case._has_paths(db):
                provenance = db.execute("SELECT image FROM provenance").fetchone()
                if provenance and (image := review.unique_metadata(provenance[0])):
                    stats["shadow"] = image.get("shadow")
            cases.append(stats)
            if mode == download_review.MODE or mode in CASE_REVIEWS:
                continue

            unified_sizes = {}
            if mode in ("macos", unified_log.MODE) and unified_log.KIND in inputs:
                unified_sizes = {(name, digest): length for name, digest, length in db.execute(
                    "SELECT path,sha256,bytes FROM sources WHERE kind=? GROUP BY path,sha256 HAVING count(*)=1",
                    (unified_log.KIND,))}
            owner_inodes, owner_paths = set(), set()
            trash_sources = {}
            quarantine_links = {}
            has_views = mode == quarantine_attr.MODE and db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='history_recovery'").fetchone()

            # Rows arrive in source order. Retain at most one bounded report.
            def quarantine_view(sid):
                if not has_views:
                    return None
                entry = db.execute("""SELECT CASE WHEN length(CAST(report AS BLOB))<=65536 THEN report END
                                      FROM history_recovery WHERE source_id=?""", (sid,)).fetchone()
                return (review.unique_metadata(entry[0]) or False) if entry else None

            def consume(rows, related=False):
                nonlocal seen, size
                prior_source, selected_view = None, None
                for row in rows:
                    if seen % 512 == 0:
                        if stopped():
                            raise jobs.Cancelled
                        progress(index+1, "Reviewing source fields", seen)
                    seen += 1
                    if ((mode == "ext4" and row[4] == ext4_links.ACTION)
                            or (mode == "apfs" and row[4] == apfs_links.ACTION)):
                        continue
                    if mode == launchd.MODE and row[4] != launchd.ACTION:
                        continue
                    if row[0] in matched:
                        continue
                    if endpoints and not related:
                        source_id, source_size = row[13:]
                        row = row[:13]
                    if first or last:
                        when = row[5]
                        if not when or (first and when < first) or (last and when > last):
                            continue
                    data = (inode_owners.owner_metadata(row[7]) if mode in inode_owners.MODES or mode in MEMORY_FILES or mode in (
                        "unix-uid", linux_inodes.MODE, mac_nodes.MODE, logon_guids.MODE, linux_audit.MODE, *ROLE_REVIEWS)
                            else host_labels.metadata(row[7]) if mode == "host-label" else review.unique_metadata(row[7]))
                    if data is None:
                        stats["ambiguous"] += 1
                        continue
                    if mode in MEMORY_FILES:
                        if row[4] == "Memory handle observed":
                            data = windows_handles.file_handle(row, data, key, stats)
                            if not data:
                                continue
                        row = row[:13]
                    if mode == ntfs_links.MODE and not ntfs_links.verified(row, data):
                        stats["ambiguous"] += 1
                        continue
                    if mode in LINK_REVIEWS:
                        links = apfs_links if row[1] == case.apfs.KIND else ext4_links
                        if not links.verified(row, data):
                            stats["ambiguous"] += 1
                            continue
                    validator = None
                    if mode == journal_sequences.MODE:
                        data = journal_sequences.project(row, data, key, stats)
                        if not data:
                            continue
                        row = row[:13]
                    elif mode in ROLE_REVIEWS:
                        data = ROLE_REVIEWS[mode].verified(data, *row[2:7], row[10], row[11], row[13])
                        if not data:
                            stats["ambiguous"] += 1
                            continue
                        row = row[:13]
                    elif mode in (logon_guids.MODE, linux_audit.MODE):
                        reader = linux_audit if mode == linux_audit.MODE else logon_guids
                        data = reader.project(row, data, key, stats)
                        if not data:
                            continue
                    elif mode == mac_nodes.MODE:
                        data = mac_nodes.project(row, data, key, stats, logs)
                        if not data:
                            continue
                    elif mode == linux_inodes.MODE:
                        data = linux_inodes.project(row, data, key, stats)
                        if not data:
                            continue
                    elif mode == quarantine_attr.MODE and row[4] == where_froms.ACTION:
                        if not where_froms.verified(data, row[5], row[6]):
                            stats["ambiguous"] += 1
                            continue
                        peer = quarantine_links.get(where_froms.peer_key(row, data, row[13]))
                        if not peer:
                            continue
                        data["Related quarantine UUID"], data["Quarantine record ID"] = peer
                        row = row[:13]
                    elif mode == quarantine_attr.MODE:
                        source_id, row = row[13], row[:13]
                        if not quarantine_attr.identifier(data.get("Event identifier")):
                            continue
                        if row[1] == quarantine.KIND and source_id != prior_source:
                            prior_source, selected_view = source_id, quarantine_view(source_id)
                        if (not isinstance(row[11], str) or not re.fullmatch("[0-9a-fA-F]{64}", row[11])
                                or not isinstance(row[10], str) or not row[10]
                                or not (quarantine_attr.verified(data, row[5], row[6]) if row[1] == case.apfs.KIND
                                        else quarantine.verified_row(data, row[5], row[6], case.unix_artifacts._apple_time,
                                                                     selected_view, row[11]))):
                            stats["ambiguous"] += 1
                            continue
                    elif row[4] == core_report.ACTION and mode in (core_report.MODE, "linux"):
                        native = row[1] == case.unix_artifacts.NATIVE_JOURNAL
                        if (not (native or row[1] == case.unix_artifacts.JOURNAL)
                                or not core_report.verified(data, row[5], native=native)):
                            stats["ambiguous"] += 1
                            continue
                    elif row[1] == wer.KIND and mode == wer.MODE:
                        validator = wer.verified
                    elif row[1] == unified_log.KIND and mode in ("macos", unified_log.MODE):
                        validator = partial(unified_log.verified, source_size=unified_sizes.get((row[10], row[11])))
                    elif row[1] == mac_crashes.KIND and mode in ("macos", mac_crashes.MODE):
                        validator = mac_crashes.verified
                    elif row[1] == launchd.KIND and row[4] == launchd.ACTION and mode in ("macos", launchd.MODE):
                        if not launchd.directory(row[10], row[3]):
                            stats["ambiguous"] += 1
                            continue
                        validator = launchd.verified
                    elif row[1] == mac_receipts.KIND and mode in ("macos", "packages"):
                        validator = partial(mac_receipts.verified, source=row[10])
                    elif row[1] == mac_interfaces.KIND and mode in ("macos", mac_interfaces.MODE):
                        validator = mac_interfaces.verified
                    elif row[1] == linux_trash.KIND and mode in ("linux", linux_trash.MODE):
                        if not linux_trash.verified(row, data):
                            stats["ambiguous"] += 1
                            continue
                    elif row[1] == linux_cron.KIND and mode in ("linux", linux_cron.MODE):
                        if (not linux_cron.verified(row[10], row[3], row[4], row[5], row[6], data)
                                or row[2] != row[3] or not isinstance(row[11], str)
                                or not re.fullmatch("[0-9a-fA-F]{64}", row[11])):
                            stats["ambiguous"] += 1
                            continue
                    elif row[1] == systemd_timers.KIND and mode in ("linux", systemd_timers.MODE):
                        if not isinstance(row[10], str) or not systemd_timers.source_matches(row[10], row[3]):
                            stats["ambiguous"] += 1
                            continue
                        validator = systemd_timers.verified
                    elif row[1] == hosts_file.KIND and mode in (hosts_file.MODE, "ip", "domain"):
                        validator = hosts_file.verified
                    elif row[1] == case.registry_dhcp.KIND and mode in ("dhcp", "ip", "registry"):
                        validator = case.registry_dhcp.verified
                    if validator:
                        if (not validator(row[4], row[5], row[6], row[3], data)
                                or row[2] != row[3] or not isinstance(row[10], str) or not row[10]
                                or not isinstance(row[11], str) or not re.fullmatch("[0-9a-fA-F]{64}", row[11])):
                            stats["ambiguous"] += 1
                            continue
                    sysmon = endpoints and not related and row[1] == case.EVENTS and sysmon_packets.candidate(data)
                    if sysmon:
                        data = evtx.network_observation(data)
                    if related:
                        role = "Same journal USN v3 file ID" if row[-1].startswith("usn3:") else "Same case NTFS reference"
                        roles = {role: row[-1]}
                    else:
                        roles = _match(mode, key, row, data)
                    if not roles:
                        continue
                    if mode == quarantine_attr.MODE and row[4] == quarantine_attr.ACTION:
                        # Cache only validated, filter-matched rows in this case. Withhold duplicate links.
                        if citation := where_froms.peer_key(row, data, source_id):
                            quarantine_links[citation] = (None if citation in quarantine_links else
                                                          (data["Event identifier"], row[0]))
                    record = _record(index, row, data, roles, mode)
                    if mode == linux_trash.MODE:
                        trash_sources[row[0]] = row[12], owner_inventory._identity(data)
                    if sysmon:
                        details = record["details"]
                        if "event_time_raw" not in details:
                            details.pop("UtcTime", None)
                        if "Network fields omitted" in data:
                            details["Network fields omitted"] = data["Network fields omitted"]
                    if mode == logon_guids.MODE:
                        record.update(details=data, path=data.get("TargetUserName", row[4]))
                    if mode in (linux_inodes.MODE, mac_nodes.MODE, linux_audit.MODE, *ROLE_REVIEWS, journal_sequences.MODE):
                        record["details"] = {k: str(v) for k, v in data.items()}
                    elif stats.get("shadow"):
                        record["details"]["Shadow store"] = stats["shadow"]["id"]
                        record["details"]["Shadow creation FILETIME"] = stats["shadow"]["filetime"]
                    if mode in ("memory", "memory-process") and key is None and not (
                            first or last) and record["source"] in trusted_trees:
                        _annotate_tree(record, tree)
                    size += len(json.dumps(record))
                    if len(results) >= LIMIT or size > MAX_BYTES:
                        raise ValueError("Over 2,000 rows or 12 MiB. Narrow the selection or use the timeline.")
                    if mode != ntfs_links.MODE and record["reference"] and re.fullmatch(
                            r"ntfs:[0-9]+:[1-9][0-9]*|usn3:[1-9][0-9]*:[a-f0-9]{32}", row[-1]):
                        refs.add(row[-1])
                        if len(refs) > 256:
                            raise ValueError("Over 256 file references. Choose a more specific path.")
                    if mode in inode_owners.MODES:
                        # Group inside one case and source only. Preserve all clock observations.
                        owner_inodes.add((row[1], row[10], row[11], data["Inode"], data["Inode byte offset"]))
                        owner_paths.add(row[3])
                    if mode == linux_task_ids.MODE:
                        linux_task_ids.count(stats, data)
                    if endpoints and not related and row[1] in (case.packets.KIND, case.MEMORY):
                        endpoints.collect(record, data, source_id, source_size)
                    if sysmon:
                        network_events.append((record, sysmon_packets.event_pair(record, data)))
                    matched.add(row[0])
                    results.append(record)
                    stats["related" if related else "direct"] += 1
                    stats["undated"] += int(record["time"] is None)
                    stats["stages"].update(record["stages"])
                    if isinstance(record["host"], str) and record["host"]:
                        stats["hosts"][record["host"]] += 1

            try:
                if mode == owner_inventory.MODE:
                    for row, data, roles, extra in owner_inventory.inventory(
                            db, key, index, stats, progress, stopped, LIMIT - len(results), MAX_BYTES - size):
                        record = _record(index, row, data, roles, mode)
                        if row[1] in inode_owners.READERS:
                            record.update(time=None, action=owner_inventory.ACTION)
                        record["details"].update(extra)
                        size += len(json.dumps(record))
                        if size > MAX_BYTES:
                            raise ValueError("Disk UID inventory exceeds 12 MiB. Select one UID or use the timeline.")
                        results.append(record)
                        stats["direct"] += 1
                        stats["undated"] += 1
                elif mode in MEMORY_FILES:
                    stats.update(legacy_names=0, unnamed_handles=0)
                    consume(db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                                         {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,e.entity,s.id,s.bytes
                                         FROM sources s CROSS JOIN events e ON e.source_id=s.id
                                         WHERE s.kind=? AND e.action IN (?,?) ORDER BY s.id,e.id""",
                                       (inode_owners.MAX_DETAILS, case.MEMORY, case.memory.DESCRIPTOR,
                                        "Memory handle observed")))
                elif mode == journal_sequences.MODE:
                    stats.update(unassigned_sequences=0, sequence_conflicts=0)
                    consume(journal_sequences.rows(db))
                elif mode in ROLE_REVIEWS:
                    if mode == linux_task_ids.MODE:
                        stats.update(user_differences=0, group_differences=0, incomplete_tasks=0)
                    consume(ROLE_REVIEWS[mode].rows(db))
                elif mode == linux_audit.MODE:
                    stats.update(audit_starts=0, audit_ends=0, audit_failed=0, audit_unassigned=0, audit_conflicts=0)
                    consume(linux_audit.rows(db))
                elif mode == logon_guids.MODE:
                    stats.update(guid_absent=0, guid_legacy=0)
                    consume(logon_guids.rows(db, case.EVENTS))
                elif mode == mac_nodes.MODE:
                    stats.update(entries=0, events=0, unresolved=0)
                    logs = {}
                    with closing(mac_nodes.rows(db, key)) as observations:
                        consume(observations)
                elif mode == linux_inodes.MODE:
                    stats.update(disk_names=0, descriptors=0)
                    consume(linux_inodes.rows(db, key, case.MEMORY))
                elif mode == quarantine_attr.MODE:
                    fields = """SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                                CASE WHEN length(CAST(e.details AS BLOB))<=8192 THEN e.details END,
                                NULL,NULL,s.path,s.sha256,e.entity,s.id
                                FROM sources s CROSS JOIN events e ON e.source_id=s.id """
                    consume(db.execute(fields + """WHERE (s.kind=? AND e.action=?) OR (s.kind=? AND e.action=?)
                                         ORDER BY s.id,e.id""", (case.apfs.KIND, quarantine_attr.ACTION,
                                                                quarantine.KIND, quarantine.ACTION)))
                    if quarantine_links and not (first or last):
                        consume(db.execute(fields + "WHERE s.kind=? AND e.action=? ORDER BY s.id,e.id",
                                           (case.apfs.KIND, where_froms.ACTION)))
                elif mode == ntfs_links.MODE:
                    history = case._has_paths(db)
                    columns = "h.path,h.status" if history else "NULL,NULL"
                    join = "LEFT JOIN historical h ON h.event_id=e.id" if history else ""
                    consume(db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                                          CASE WHEN length(CAST(e.details AS BLOB))<=65536 THEN e.details END,
                                          {columns},s.path,s.sha256,e.entity
                                          FROM sources s CROSS JOIN events e ON e.source_id=s.id {join}
                                          WHERE s.kind='MFT' AND {ntfs_links.SELECT} ORDER BY s.id,e.id"""))
                elif mode in LINK_REVIEWS:
                    sql = """SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                             CASE WHEN length(CAST(e.details AS BLOB))<=65536 THEN e.details END,
                             NULL,NULL,s.path,s.sha256,e.entity
                             FROM sources s CROSS JOIN events e ON e.source_id=s.id
                             WHERE s.kind=? AND e.action=? ORDER BY s.id,e.id"""
                    consume(db.execute(sql, (case.ext4.KIND, ext4_links.ACTION)))
                    if mode == disk_links.MODE:
                        consume(db.execute(sql, (case.apfs.KIND, apfs_links.ACTION)))
                elif mode in (core_report.MODE, "linux"):
                    consume(journal_clock.linux_rows(db, case.unix_artifacts.LINUX if mode == "linux" else None))
                elif mode == "host-label":
                    consume(host_labels.rows(db))
                elif mode in (wer.MODE, mac_crashes.MODE, unified_log.MODE, mac_interfaces.MODE, hosts_file.MODE, systemd_timers.MODE, linux_cron.MODE, linux_trash.MODE, launchd.MODE, "dhcp"):
                    first_record = len(results)
                    source = {wer.MODE: wer.KIND, mac_crashes.MODE: mac_crashes.KIND, unified_log.MODE: unified_log.KIND,
                              mac_interfaces.MODE: mac_interfaces.KIND, hosts_file.MODE: hosts_file.KIND,
                              systemd_timers.MODE: systemd_timers.KIND, launchd.MODE: launchd.KIND,
                              linux_cron.MODE: linux_cron.KIND, linux_trash.MODE: linux_trash.KIND,
                              "dhcp": case.registry_dhcp.KIND}[mode]
                    consume(db.execute("""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                                         CASE WHEN length(CAST(e.details AS BLOB))<=? THEN e.details END,
                                         NULL,NULL,s.path,s.sha256,e.entity
                                         FROM sources s CROSS JOIN events e ON e.source_id=s.id
                                         WHERE s.kind=? ORDER BY s.id,e.id""",
                                       (65536 if source in (case.registry_dhcp.KIND, linux_trash.KIND) else 8192, source)))
                    if mode == systemd_timers.MODE:
                        systemd_timers.service_leads(db, results[first_record:], case.unix_artifacts.SERVICE)
                    elif mode == linux_trash.MODE:
                        trash_entries.annotate(db, results[first_record:], trash_sources, stopped)
                    if mode in (systemd_timers.MODE, linux_trash.MODE):
                        size = sum(len(json.dumps(r)) for r in results)
                        if size > MAX_BYTES:
                            raise ValueError("Over 12 MiB. Narrow the selection or use the timeline.")
                elif mode == "unix-uid":
                    marks = ",".join("?" for _ in timeline.UID_KINDS)
                    consume(db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
                                         {inode_owners.DETAILS_SQL},NULL,NULL,s.path,s.sha256,e.entity
                                         FROM sources s CROSS JOIN events e ON e.source_id=s.id
                                         WHERE s.kind IN ({marks}) ORDER BY s.id,e.id""",
                                       (inode_owners.MAX_DETAILS, *timeline.UID_KINDS)))
                elif mode in inode_owners.MODES:
                    consume(inode_owners.rows(db, mode))
                    stats.update(inode_count=len(owner_inodes), path_count=len(owner_paths))
                else:
                    for _, sql, params in indicators._queries(db, {(mode, key)}, source_span=endpoints is not None):
                        consume(db.execute(sql, params))
                    consume(_related(db, refs), True)
            except sqlite3.OperationalError:
                if stopped():
                    raise jobs.Cancelled from None
                raise
    if mode in CASE_REVIEWS:
        results = CASE_REVIEWS[mode].compare(paths, cases, key, progress, stopped, _record, LIMIT, MAX_BYTES)
        if sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Narrow the filter or select fewer cases.")
    if mode == download_review.MODE:
        results = download_review.compare(paths, cases, key, first, last, progress, stopped, _record, LIMIT, MAX_BYTES)
        if sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Filter by hash or start time.")
    if stopped():
        raise jobs.Cancelled
    if stamps != combined._stamps(paths):
        raise ValueError("A selected case changed during review. Run the investigation again.")
    if mode != owner_inventory.MODE and mode not in CASE_REVIEWS:
        results.sort(key=lambda r: (r["time"] is None, instants.key(r["time"]), r["case_index"], r["id"]))
    if mode != process_review.MODE:
        _process_views(results)
    stages, limits = [], LIMITS
    if mode in ("memory", "network", "tcp", "ip"):
        limits += (" Socket endpoints alone cannot establish traffic, direction or ownership. "
                   "Clear UTC bounds to include undated observations.")
    if any(r["kind"] == case.packets.KIND and r["details"].get("DNS role") == "Response" for r in results):
        limits += (" DNS addresses are direct answer observations only. Check answer coverage and type before use. "
                   "Offsets start at the DNS ID. A response does not prove receipt, caching or a connection.")
    if endpoints:
        sockets = endpoints.annotate(cases)
        clocks = sysmon_packets.annotate(network_events, endpoints, cases)
        if (sockets or clocks) and sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Narrow the selection or use the timeline.")
        if sockets:
            limits += socket_packets.CONTEXT
        if clocks:
            limits += sysmon_packets.CONTEXT
    if mode in ("memory", "memory-banner"):
        limits += (" Kernel banners are undated strings. File offsets are byte positions in the input. "
                   "Cached copies can differ from the active kernel. Clear UTC bounds to see them.")
    if mode in MEMORY_FILES:
        limits = ("Exact names include spaces, case and renderer escapes. Clear UTC bounds to see snapshots. "
                  "PIDs can recur. Inode times and granted rights cannot establish a read, write or open time.")
    if mode == "memory":
        limits += (" Clear UTC bounds for descriptor and File handle snapshots. Names can identify pipes, devices "
                   "or sockets. Inode times and granted rights cannot establish an open, read or write time. "
                   "Check capture, process lifetime and filesystem separately. PIDs and descriptors can be reused.")
    if mode in ("memory", "memory-kernel"):
        limits += (" Kernel module lists and scans are undated. Scan hits can be stale. Clear UTC bounds to include them. "
                   "Verify symbols and the capture before comparing names. A list entry cannot establish execution or integrity.")
    if mode in FILE_TYPES:
        stages = list(STAGES)
    if mode in ("memory", "memory-process"):
        limits += (" Task names can be abbreviated or changed. Linux TIDs identify tasks within a capture. "
                   "Numeric IDs alone cannot establish a user, a process lifetime or a cross-host link.")
    if mode in case.unix_artifacts.PLATFORMS:
        limits = ("Compare each source and host. UTC bounds exclude undated observations. " +
                  ("Verify journal reception times and boot IDs separately. Authentication alone does not prove a session. "
                   "Journal entries, cron, timer and service settings do not prove execution."
                   if mode == "linux" else
                   "Privacy settings do not prove use. Quarantine and launchd records do not prove execution. "
                   "Check the original database for WAL changes."))
    if mode == "unix-uid":
        limits = ("UIDs can be reused across hosts, namespaces and time. Listings cannot prove a login or access. "
                  "Clear UTC bounds to include undated rows. Caller, effective and group IDs are excluded. "
                  "Review stored inode owners separately under Disk ownership.")
        for index, stats in enumerate(cases):
            selected = [r for r in results if r["case_index"] == index]
            stats["uid_roles"] = Counter(label for r in selected for label in r["matches"])
            stats["listed_names"] = len({r["path"] for r in selected if r["kind"] in unix_accounts.KINDS})
    elif any(r["kind"] in unix_accounts.KINDS for r in results):
        limits += " " + unix_accounts.CONTEXT
    if mode == "macos" and any(row["kind"] == case.unix_artifacts.FSEVENTS for row in results):
        limits += (" FSEvents flags may combine changes and carry no event time. "
                   "Verify the volume history before comparing event or node IDs.")
    if mode in ("ext4", "apfs"):
        limits = (case.apfs if mode == "apfs" else case.ext4).SCOPE + " UTC bounds exclude unresolved clocks."
    if mode == owner_inventory.MODE:
        limits = owner_inventory.LIMITS
    if mode in inode_owners.MODES:
        limits = inode_owners.LIMITS + " Date bounds select inode clocks."
        if case.apfs.KIND in inode_owners.MODES[mode]:
            limits += inode_owners.APFS_LIMIT
    if mode == mac_interfaces.MODE or (mode == "macos" and any(r["kind"] == mac_interfaces.KIND for r in results)):
        mac_interfaces.annotate(results)
        if sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Narrow the selection or use the timeline.")
        limits = (limits + " " if mode == "macos" else "") + mac_interfaces.CONTEXT
    if mode == core_report.MODE:
        limits = core_report.CONTEXT + " PIDs can recur. Check the reporting namespace and signal architecture."
    if mode in (wer.MODE, logon_guids.MODE):
        comparison = wer if mode == wer.MODE else logon_guids
        comparison.annotate(results)
        if sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Narrow the selection or use the timeline.")
        limits = comparison.CONTEXT
        if mode == wer.MODE:
            limits += " Counts compare only the filtered rows. UTC bounds exclude undated reports."
    if mode in (linux_inodes.MODE, mac_nodes.MODE):
        comparison = mac_nodes if mode == mac_nodes.MODE else linux_inodes
        comparison.annotate(results, key)
        if sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Select fewer cases or use the timeline.")
        limits = comparison.CONTEXT
    if mode in (disk_links.MODE, ntfs_links.MODE):
        limits = ntfs_links.CONTEXT if mode == ntfs_links.MODE else disk_links.CONTEXT
        disk_links.annotate(results)
        if sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Filter by target hash.")
    if mode == ext4_links.MODE:
        limits = ext4_links.CONTEXT
    if mode in CASE_REVIEWS:
        limits = CASE_REVIEWS[mode].CONTEXT
    if mode == download_review.MODE:
        limits = download_review.CONTEXT
    if mode == quarantine_attr.MODE:
        limits = ("Only complete nonzero event UUIDs are compared, ignoring letter case. "
                  "UTC bounds exclude undated observations. WhereFroms rows refer to a separate quarantine "
                  "attribute on the same APFS inode. The UUID belongs to that attribute. " + quarantine_attr.CAUTION)
    if mode == unified_log.MODE:
        unified_log.compare(results)
        limits = unified_log.CONTEXT + " Counts apply to filtered rows. UTC bounds exclude undated observations."
    if mode == mac_crashes.MODE:
        limits = mac_crashes.CONTEXT + " UTC bounds exclude undated observations."
    if mode == launchd.MODE:
        limits = ("Missing calendar fields are wildcards. Weekday 0 and 7 both mean Sunday. "
                  "Verify job state and execution separately. Older imports may record trigger presence only.")
    if mode == linux_trash.MODE:
        limits = linux_trash.CONTEXT + " " + trash_entries.CONTEXT
    if mode == linux_cron.MODE:
        limits = linux_cron.CONTEXT
    if mode == systemd_timers.MODE:
        limits = ("Resets apply within each file. Service leads match by name in the same case and directory. "
                  "Check overrides, enablement and execution separately.")
    if mode == hosts_file.MODE:
        hosts_file.annotate(results)
        if sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Narrow the selection or use the timeline.")
        limits = hosts_file.CONTEXT + " Counts and case letters apply to each name in the filtered results only."
    elif any(r["kind"] == hosts_file.KIND for r in results):
        limits += " " + hosts_file.CONTEXT
    if mode == "dhcp":
        limits = ("UTC bounds filter by lease obtained time and exclude undated rows. "
                  + case.registry_dhcp.CONTEXT)
    elif any(r["kind"] == case.registry_dhcp.KIND for r in results):
        limits += " " + case.registry_dhcp.CONTEXT
    if mode == "network-profiles":
        case.network_profiles.annotate(results)
        if sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Narrow the selection or use the timeline.")
        limits = ("Clear UTC bounds to include Registry snapshots. GUID leads use only the filtered rows in one case. "
                  "Check source computers independently. Events cannot establish Internet access or session duration. "
                  + case.network_profiles.CONTEXT)
    if mode == "releases":
        limits = ("Clear UTC bounds to see undated version declarations. Compare each file separately. "
                  "Windows labels can be stale. Check build values independently. Key timestamps cannot date installation. "
                  "Verify the booted system and host independently. Containers and alternate volumes may differ.")
    if mode == "host-label":
        limits = host_labels.LIMITS
    if mode == "timezones":
        limits = case.clock_settings.LIMITS
    if mode == "hostnames":
        limits = ("Clear UTC bounds to include undated settings. Compare each name and role separately. "
                  "Display names, local host names and templates may differ from the active host name. "
                  "Windows key timestamps cannot date individual values. Matching names alone cannot identify a device.")
    if mode == "packages":
        limits = ("Compare each source and host. An action alone cannot confirm completion, current installation "
                  "or execution. dpkg clocks have no offset. Clear UTC bounds to include undated rows.")
    if mode in ("packages", "macos") and any(r["kind"] == mac_receipts.KIND for r in results):
        mac_receipts.annotate(results, case.unix_artifacts.INSTALL)
        if sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Filter by package identifier or date.")
        limits += (" Receipt leads count only install history rows in these results with the same case and exact "
                   "package identifier. Check the volume and clocks separately. Display and receipt versions can differ.")
    if any(r.get("action") == where_froms.ACTION for r in results):
        limits += " " + where_froms.CAUTION
    if any(r["kind"] == quarantine.KIND for r in results):
        if mode != quarantine_attr.MODE:
            limits += " " + quarantine.CAUTION
        limits += " Check the selected database view and sidecar pairing in Evidence coverage. Row IDs can be reused."
    if mode == journal_sequences.MODE:
        journal_sequences.annotate(results, cases)
        if sum(len(json.dumps(r)) for r in results) > MAX_BYTES:
            raise ValueError("Over 12 MiB. Filter by sequence ID or reception time.")
        limits = journal_sequences.CONTEXT
    if mode in ROLE_REVIEWS:
        limits = ROLE_REVIEWS[mode].CAUTION
    if mode == linux_audit.MODE:
        limits = linux_audit.LIMITS
    elif any(r["kind"] == case.unix_artifacts.AUDIT for r in results):
        limits += (" Audit results are reports. A matching account, node or address cannot establish "
                   "a common identity or a completed session.")
    if any(r["kind"] == case.unix_artifacts.DOWNLOADS for r in results):
        limits += " " + case.unix_artifacts.safari_downloads.CAUTION
    if any(r["kind"] == case.unix_artifacts.SAFARI for r in results):
        limits += (" Check the selected Safari history view and any sidecar pairing. A URL host is a mention. "
                   "Verify load flags, synchronization and device of origin separately.")
    if any(r["kind"] == case.unix_artifacts.SESSIONS for r in results):
        limits += " " + case.unix_artifacts.linux_login.CAUTION
    if any(r["kind"] == case.unix_artifacts.LASTLOG2 for r in results):
        limits += (" Lastlog2 compares editable entries by exact account name. Check the database view, "
                   "WAL or journal pairing, account reuse and session logs independently.")
    if mode in DIRECTORY_MODES:
        stages = ["Authentication", "Privileges", "Accounts", "Groups", "Directory objects"]
        limits += (" Compare the recorded computer and domain on each row. Account events can be local. "
                   "A ticket request alone cannot establish a session. Verify audit outcomes in the original log.")
    flows = {}
    for r in results:
        d = r["details"]
        if r["kind"] != case.packets.KIND or "Flow" not in d:
            continue
        if (not all(k in d for k in ("SourceIp", "SourcePort", "DestinationIp", "DestinationPort", "Protocol"))
                or d.get("Direction") not in ("A to B", "B to A")
                or not re.fullmatch("[0-9]{1,10}", d.get("Transport payload bytes", ""))):
            continue
        key = r["case_index"], r["source"], r["sha256"], d["Flow"]
        a = f'{d["SourceIp"]} · {d["SourcePort"]}'
        b = f'{d["DestinationIp"]} · {d["DestinationPort"]}'
        forward = d["Direction"] == "A to B"
        flow = flows.setdefault(key, dict(case_index=r["case_index"], source=r["source"], sha256=r["sha256"],
                                          flow=d["Flow"], protocol=d["Protocol"], first=r["time"], a=a if forward else b,
                                          b=b if forward else a, ab=0, ba=0, packets=0))
        flow["ab" if forward else "ba"] += int(d["Transport payload bytes"])
        flow["packets"] += 1
        flow["last"] = r["time"]
    if flows:
        limits += (" Flow counts cover matched packets only. Each undated packet stands alone. A is the first observed endpoint. Transport payload "
                   "counts include retransmissions. A tuple cannot identify a process or prove receipt.")
    return dict(version=__version__, start=first, end=last, flows=list(flows.values()), generated=datetime.now(timezone.utc).isoformat(), mode=mode, value=value,
                cases=cases, records=results, stages=stages, limits=limits)


def export_csv(report):
    if report["mode"] == "memory-ranges":
        from . import capture_ranges
        return capture_ranges.export_csv(report)
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    columns = list(report["records"][0]) if report["records"] else []
    writer.writerow(["case_title", "mode", "value", "start", "end", "limits", *columns])
    for r in report["records"]:
        values = [report["cases"][r["case_index"]]["title"], report["mode"], report["value"],
                  report["start"], report["end"], report["limits"]]
        values.extend(json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v for v in r.values())
        writer.writerow(timeline._spreadsheet(v) for v in values)
    return output.getvalue().encode("utf-8-sig")
