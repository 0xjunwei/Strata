"""Print-ready findings for offline review. All case content is inert text."""
import json
import re
from collections import Counter, defaultdict
from html import escape

from . import hosts_file, launchd, link_clocks, linux_cron, linux_login, linux_pam, linux_trash, mac_crashes, mac_interfaces, mac_receipts, prefetch, quarantine_attr, systemd_timers, unified_log, unix_accounts, wer, where_froms


_LIMITS = {
    wer.KIND: wer.CONTEXT,
    mac_crashes.KIND: mac_crashes.CONTEXT,
    unified_log.KIND: unified_log.CONTEXT,
    linux_pam.KIND: linux_pam.CAUTION,
    "Linux login accounting": linux_login.CAUTION,
    launchd.KIND: "Job configuration cannot establish enablement or execution. Verify job state independently.",
    systemd_timers.KIND: systemd_timers.CONTEXT,
    linux_cron.KIND: linux_cron.CONTEXT,
    linux_trash.KIND: linux_trash.CONTEXT,
    hosts_file.KIND: hosts_file.CONTEXT,
    mac_receipts.KIND: mac_receipts.CONTEXT,
    mac_interfaces.KIND: mac_interfaces.CONTEXT,
    **dict.fromkeys(unix_accounts.KINDS, unix_accounts.CONTEXT),
    "Windows network profiles": "Local profile clocks have no UTC offset. The key last write can reflect other changes. "
                                "Matching labels alone cannot identify a network, computer or user.",
    "Windows DHCP settings": "Stored DHCP settings can be stale. Verify the host independently. "
                             "Scheduled expiry cannot establish a disconnect.",
    "Windows shutdown clock": "One stored SYSTEM value. Verify the hive view and computer independently. "
                              "The clock cannot establish a clean shutdown or identify the next boot.",
    "macOS quarantine": "Check the selected Launch Services view and sidecar pairing. Verify file receipt, "
                        "network activity and execution independently. Origin and data hosts can differ.",
    "Linux native journal": "Entry realtime is the reception clock. Verify the boot and clock independently. "
                            "Compressed fields are omitted and journal seals are not checked.",
    "Linux Audit authentication": "Session IDs can recur across boots and hosts. Verify the node, clock and account. "
                                  "Separate Audit reports cannot establish duration or command execution.",
    "macOS FSEvents": "Coalesced changes are possible. The recorded flags cannot establish a precise time, "
                      "actor or rename pair. Compare identifiers only within a verified volume history.",
    "Linux lastlog2": "An editable account entry cannot establish identity or a session. Check account reuse and authentication logs.",
    "macOS Safari history": "Check the selected database view and load flags. A host alone cannot establish a connection or user action.",
    "macOS Safari downloads": "List entries can have separate added and finished clocks. Verify file contents, transfer "
                               "outcome and any subsequent activity independently.",
    "Windows OS version": "A Windows product label can be stale. Check the build values and hive view. "
                          "The shared key last write cannot date installation.",
    "Windows timezone settings": "Verify the SYSTEM hive view. A shared key time cannot date a timezone change.",
    "Linux timezone declaration": "This text file can be stale. Verify the active timezone independently.",
    "Windows computer names": "A SYSTEM key timestamp can reflect other changes. Verify the hive view, "
                              "the active name and any rename independently.",
    "BAM/DAM": "SID-associated activity can reflect process start or exit. A package identifier cannot establish a file path.",
    "Task definitions": "The task file describes configuration at collection. A separate event is needed to establish a start.",
    "Registry services": "Configuration only. The key last write can reflect any change to the key. "
                         "Verify the host separately. This snapshot cannot establish installation, a start or a logon.",
    "Registry TaskCache": "Name and ID mappings can differ. Verify the hive view and logs before interpreting missing keys.",
    "Amcache": "Inventory supports recorded file presence. The key time cannot date a launch. Large-file hashes may cover only a prefix.",
    "SRUM network usage": "Intervals aggregate traffic. They cannot identify the files or prove receipt. ESE logs were not replayed.",
    "UserAssist": "Explorer activity in a profile. Check for corroborating process creation records.",
    "Prefetch": "Undated metadata cannot establish a run time. A run count can exceed the retained slots. A referenced path requires corroboration. A Prefetch hash is not a file digest.",
    "PCA launches": "Compatibility assistant path and time. Corroborate user context independently.",
    "Memory observations": "A kernel banner may be a cached copy. Check Volatility symbols, capture time, host and PID reuse. "
                           "An endpoint alone cannot establish direction or completion. Descriptor and File handle "
                           "observations cannot date an open, read or write. Pool scans may include stale entries and exited processes. "
                           "Task creation cannot date an ID change. Verify the user namespace and capture.",
    "Windows events": "Selected Windows logs and event IDs only. Corroborate the host, session, account and logon type before attributing an action.",
    "USN Journal": "A record can combine several reasons. A close flag alone cannot establish user activity.",
    "MFT": "A file record is a snapshot. Its timestamps cannot establish when a deletion occurred.",
    "Recycle Bin": "The recorded time refers to movement into the bin. Permanent deletion may occur later. A $R name match alone cannot verify file contents.",
    "Firewall records": "Verify the wall time and any supplied offset. Copies of a firewall line may recur. A PID or endpoint match alone cannot establish ownership or a completed connection.",
    "PowerShell transcripts": "A recorded header or time marker cannot prove who ran a command. Check the original wall time and any supplied offset or zone. Command bodies and output are omitted.",
    "Cloud transfers": "A client completion entry describes the recorded transfer. Confirm the date basis, file contents and recipient independently.",
    "Shortcuts": "Times belong to the recorded target. A tracker match alone cannot prove movement or execution.",
    "Jump Lists": "A DestList time dates an entry modification. Confirm any use of the target with independent evidence.",
    "RecentDocs": "MRU positions apply only within one key. Its shared time cannot date a reference or prove a file was opened.",
    "Browser visits": "History can include redirects, imported or synced visits. A URL or page title alone "
                      "cannot establish a local connection, user intent or download.",
    "Browser downloads": "The event time records the download start. Check the recorded state and corroborate "
                         "completion, file contents and later use separately.",
    "Zone.Identifier": "This stream contains editable, undated metadata. Its SHA-256 covers the stream alone. "
                       "Verify the file contents, transfer and any subsequent execution separately.",
}


def source_hash_label(kind):
    if kind in ("macOS Safari history", "Linux lastlog2", "macOS quarantine"):
        return "Main database SHA-256"
    if kind in ("Registry services", "Windows computer names", "Windows OS version", "Windows network profiles", "Windows DHCP settings", "Windows shutdown clock", "Windows timezone settings"):
        return "Main hive SHA-256"
    return "Zone.Identifier stream SHA-256" if kind == "Zone.Identifier" else "Source SHA-256"


def transcript_clock(kind, details):
    """Copy only stored clock provenance. Never reinterpret an older case."""
    if kind != "PowerShell transcripts" or not isinstance(details, dict):
        return {}
    from . import transcripts

    fields = {}
    machine = details.get("Machine")
    if isinstance(machine, str) and transcripts._machine(machine):
        fields["Machine"] = machine
    pid = details.get("PID")
    if type(pid) is int and 0 < pid <= 0xffffffff:
        fields["PID"] = pid
        fields["PID role"] = "Transcript host as reported in the header. A PID alone cannot identify the command writer."
    if details.get("Encoding") in ("utf-8", "utf-16-le", "utf-16-be"):
        fields["Encoding"] = details["Encoding"]
    for key in ("Recorded time", "Recorded precision", "Local time status", "Time basis",
                "IANA zone", "Timezone database", "UTC offset"):
        value = details.get(key)
        if isinstance(value, str) and 0 < len(value) <= 128:
            fields[key] = value
    for key in ("Session offset", "Byte offset", "Line"):
        value = details.get(key)
        if type(value) is int and 0 <= value < 2**64:
            fields[key] = value
    candidates = details.get("UTC candidates")
    if isinstance(candidates, list) and len(candidates) == 2 and all(
            isinstance(item, dict) and all(isinstance(item.get(k), str) and 0 < len(item[k]) <= 32
                                           for k in ("UTC", "UTC offset")) for item in candidates):
        fields["UTC candidates"] = [{"UTC": c["UTC"], "UTC offset": c["UTC offset"]} for c in candidates]
    return fields


def transcript_fields(record):
    clock = transcript_clock(record["kind"], record.get("clock"))
    candidates = clock.pop("UTC candidates", [])
    yield from clock.items()
    for i, item in enumerate(candidates, 1):
        yield f"UTC candidate {i}", f"{item['UTC']} (offset {item['UTC offset']})"


def transfer_citation(kind, details):
    """Carry the client state and supporting clock references, never SDK payloads."""
    if kind != "Cloud transfers" or not isinstance(details, dict):
        return {}
    from .transfers import client_action

    if not client_action(details):
        return {}
    fields = {}
    for key in ("Client", "Name scope", "Direction", "Transfer state", "Evidence", "Client callback",
                "Recorded time", "Time precision", "Time status", "Time basis"):
        value = details.get(key)
        if isinstance(value, str) and 0 < len(value) <= 256:
            fields[key] = value
    year = details.get("Inferred year")
    if type(year) is int and 1 <= year <= 9999:
        fields["Inferred year"] = year
    refs = details.get("Year evidence")
    if (isinstance(refs, list) and 1 <= len(refs) <= 2
            and all(isinstance(ref, str) and 0 < len(ref) <= 256 for ref in refs)):
        fields["Year evidence"] = refs
    return fields


def firewall_citation(kind, details):
    """Retain the observed line and its clock, without inferring socket ownership."""
    if kind != "Firewall records" or not isinstance(details, dict):
        return {}
    fields = {}
    for key in ("Recorded time", "Recorded precision", "Time basis", "UTC offset", "Local time status"):
        value = details.get(key)
        if isinstance(value, str) and 0 < len(value) <= 128:
            fields[key] = value
    if details.get("Direction") in ("SEND", "RECEIVE", "FORWARD"):
        fields["Direction"] = details["Direction"]
    for key, bits in (("PID", 32), ("Byte offset", 64), ("Record bytes", 32)):
        value = details.get(key)
        if type(value) is int and 0 <= value < 2**bits:
            fields[key] = value
    digest = details.get("Record SHA-256")
    if isinstance(digest, str) and re.fullmatch("[0-9a-fA-F]{64}", digest):
        fields["Record SHA-256"] = digest
    return fields


_EVENT_CLOCK = {
    "system_time_raw": "Recorded SystemTime",
    "creation_filetime": "Creation FILETIME",
    "creation_status": "Event creation status",
    "event_time_raw": "Recorded Sysmon UtcTime",
    "event_time_status": "Sysmon clock status",
}
_EVENT_FIELDS = ("Computer", "Provider", "Channel", "Event ID", *_EVENT_CLOCK.values())


def event_citation(kind, details):
    """Keep recorded event context without copying arbitrary event payloads."""
    if kind != "Windows events" or not isinstance(details, dict):
        return {}
    from .evtx import SERVICE_EVENTS, clock_citation, process_citation, service_citation, sysmon_channel, sysmon_roles

    fields = {}
    for key in ("Computer", "Provider", "Channel"):
        value = details.get(key)
        if isinstance(value, str) and 0 < len(value) <= 512 and value.isprintable():
            fields[key] = value
    code = details.get("Event ID")
    if type(code) is int and 0 <= code <= 0xffffffff:
        fields["Event ID"] = code
    provider = fields.get("Provider", "").lower()
    if type(code) is int and (provider, code) in SERVICE_EVENTS:
        channel = "security" if code == 4697 else "system"
        if details.get("Channel") is not None and fields.get("Channel", "").lower() != channel:
            fields["Service interpretation"] = "Unexpected channel. Verify the original service record."
        else:
            fields.update(service_citation(code, details))
            if code in (4697, 7045):
                role = ("Subject fields describe the installing account. ServiceAccount" if code == 4697
                        else "AccountName")
                fields["Service interpretation"] = (role + " identifies the configured service account. "
                                                    "Installation alone cannot establish a logon or service start.")
            elif code == 7036:
                fields["Service interpretation"] = "The display name alone cannot establish a service key or process."
            elif code == 7040:
                fields["Service interpretation"] = "A change in start type cannot establish that the service ran."
    if details.get("Category") == "Network profile":
        from .network_profiles import event_fields

        if profile := event_fields(details):
            fields.update(profile)
            fields["Profile interpretation"] = "Check the GUID against this host’s Registry. Internet access and session duration remain unverified."
    if details.get("Category") == "Task":
        from .tasks import scheduler_citation

        fields.update(scheduler_citation(details))
    if details.get("Category") in ("Logon", "RDP"):
        from .lead_access import access_citation
        from .logon_guids import citation

        fields.update(access_citation(details))
        fields.update(citation(details))
    if provider == "microsoft-windows-windows defender":
        from . import defender, evtx

        fields.update(defender.citation(details, evtx._field_names(details)))
    if code == 3 and provider == "microsoft-windows-sysmon":
        fields.update(process_citation(details))
    if (roles := sysmon_roles(details)) is not None:
        if sysmon_channel(details):
            fields.update(roles)
            fields["Process interpretation"] = (
                "Check the process lifetime and corroborate the reported change independently." if code == 25 else
                "Compare both process roles separately. A PID can be reused. An image or access mask alone "
                "cannot establish intent or a read of process memory.")
        else:
            fields["Process interpretation"] = "Unexpected channel. Verify the original Sysmon record."
    clocks = clock_citation(details)
    for key, label in _EVENT_CLOCK.items():
        if clocks.get(key) is not None:
            fields[label] = clocks[key]
    return fields


def memory_citation(kind, details):
    if kind != "Memory observations" or not isinstance(details, dict):
        return {}
    from .memory import citation

    return citation(details)


def service_configuration(kind, details):
    """Cite an undated SYSTEM snapshot without projecting command lines or arbitrary values."""
    if kind != "Registry services" or not isinstance(details, dict):
        return {}
    from .registry_services import ACCOUNT, START, TYPES

    fields = {}
    name = details.get("Service name")
    if (isinstance(name, str) and 0 < len(name) <= 256 and name.isprintable()
            and name not in (".", "..") and not re.search(r'[\\/:*?"<>|]', name)):
        fields["Service name"] = name
    account = details.get("Account")
    if isinstance(account, str) and ACCOUNT.fullmatch(account):
        fields["Account"] = account
    for key in ("Start value", "Type value"):
        value = details.get(key)
        if type(value) is int and 0 <= value <= 0xffffffff:
            fields[key] = value
    if details.get("Start mode") in (*START.values(), "Unknown", "Not recorded"):
        fields["Start mode"] = details["Start mode"]
    label = details.get("Service type")
    if (isinstance(label, str) and len(label) <= 256
            and all(part in (*TYPES.values(), "Unknown flags", "Unknown", "Not recorded")
                    for part in label.split(" + "))):
        fields["Service type"] = label
    fields.update(hive_fields(details, "SYSTEM"))
    fields["Interpretation"] = _LIMITS[kind]
    return fields


def hive_fields(details, hive):
    """Verify key clocks and replay references for one offline hive."""
    fields = {}
    for key, pattern in (
        ("Control set", r"(?ai:ControlSet)[0-9]{3}"),
        ("Key last write (UTC)", r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{7}Z"),
        ("Key last write FILETIME", r"[0-9]{1,20}"),
        ("Key last write FILETIME status", "Outside supported UTC range"),
    ):
        if key == "Control set" and hive != "SYSTEM":
            continue
        value = details.get(key)
        if isinstance(value, str) and re.fullmatch(pattern, value):
            fields[key] = value

    view = details.get("Registry view")
    if view in (None, "No replay recorded"):
        fields["Registry view"] = "No replay recorded"
    elif view in ("Replayed", "Partial replay"):
        fields["Registry view"] = view
        if details.get("Hive comparison") in ("Fields differ", "Key timestamp differs", "Replay only"):
            fields["Hive comparison"] = details["Hive comparison"]
        note = details.get("Registry recovery note")
        if isinstance(note, str) and re.fullmatch(
                r"The logs begin [0-9,]{1,13} sequences? after the main hive counter\. "
                r"Earlier changes may already be in the hive\. Compare with a main-only import\.", note):
            fields["Registry recovery note"] = note
        digest = details.get("Recovered hive SHA-256")
        if isinstance(digest, str) and re.fullmatch("[0-9A-Fa-f]{64}", digest):
            fields["Recovered hive SHA-256"] = digest
        logs = details.get("Applied Registry logs")
        if isinstance(logs, list) and 1 <= len(logs) <= 2 and all(_hive_log(log, hive) for log in logs):
            fields["Applied Registry logs"] = [
                {k: log[k] for k in ("name", "first", "last", "entries", "sha256")} for log in logs]
        if "Recovered hive SHA-256" not in fields or "Applied Registry logs" not in fields:
            fields["Replay warning"] = "Incomplete replay references. Verify the original hive and transaction logs."
    else:
        fields["Registry view"] = "Unrecognized. Verify the hive and transaction logs."
    return fields


def _hive_log(log, hive):
    return (isinstance(log, dict) and isinstance(log.get("name"), str)
            and re.fullmatch(re.escape(hive) + r"\.log[12]?", log["name"], re.I | re.ASCII)
            and isinstance(log.get("sha256"), str) and re.fullmatch("[0-9A-Fa-f]{64}", log["sha256"])
            and all(type(log.get(k)) is int and 0 <= log[k] <= 0xffffffff for k in ("first", "last", "entries"))
            and log["entries"] > 0)


def source_citations(kind, details):
    """Select the same bounded references for relationship paths and indicator samples."""
    citations = {}
    for name, select in (("event", event_citation), ("history", history_citation), ("clock", transcript_clock),
                         ("firewall", firewall_citation), ("memory", memory_citation), ("zone", zone_citation),
                         ("transfer", transfer_citation), ("service", service_configuration),
                         ("link_clocks", link_clocks.citation), ("prefetch", prefetch.citation)):
        if fields := select(kind, details):
            citations[name] = fields
    return citations


def citation_fields(record):
    kind = record["kind"]
    event = record.get("event")
    if kind == "Windows events" and isinstance(event, dict):
        from .defender import CITATION_FIELDS as defender_fields
        from .evtx import NETWORK_ENDPOINT_FIELDS, PROCESS_ROLE_FIELDS, SERVICE_CITATION_FIELDS
        from .lead_access import ACCESS_FIELDS
        from .tasks import CITATION_FIELDS as task_fields

        labels = (*_EVENT_FIELDS, "Logon GUID field", "LogonGuid", "TargetLogonGuid", "Image", "ProcessId", "ProcessGuid", *NETWORK_ENDPOINT_FIELDS,
                  "Network fields omitted", *SERVICE_CITATION_FIELDS, "Service fields omitted",
                  "Service interpretation", *defender_fields, *ACCESS_FIELDS, *task_fields, *PROCESS_ROLE_FIELDS)
        for label in dict.fromkeys(labels):
            if label in event:
                yield label, event[label]
    if service := service_configuration(kind, record.get("service")):
        for label, value in service.items():
            if label == "Applied Registry logs":
                for log in value:
                    yield "Transaction log", log["name"]
                    yield "Sequence range", f"{log['first']} – {log['last']} · {log['entries']} applied"
                    yield "Log SHA-256", log["sha256"]
            else:
                yield label, value
    yield from history_citation(kind, record.get("history")).items()
    yield from transcript_fields(record)
    if memory := memory_citation(kind, record.get("memory")):
        yield from memory.items()
        yield "Interpretation", _LIMITS[kind]
    if transfer := transfer_citation(kind, record.get("transfer")):
        references = transfer.pop("Year evidence", [])
        yield from transfer.items()
        for index, reference in enumerate(references, 1):
            yield f"Year evidence {index}", reference
        yield "Interpretation", _LIMITS[kind]
    if firewall := firewall_citation(kind, record.get("firewall")):
        yield from firewall.items()
        yield "Interpretation", _LIMITS[kind]
    yield from zone_citation(kind, record.get("zone")).items()
    if fields := link_clocks.citation(kind, record.get("link_clocks")):
        yield from fields.items()
        yield "Interpretation", _LIMITS[kind]
    if fields := prefetch.citation(kind, record.get("prefetch")):
        yield from fields.items()
        yield "Interpretation", _LIMITS[kind]


def zone_citation(kind, details):
    """Keep the stream and MFT provenance without carrying URLs into compact reports."""
    if kind != "Zone.Identifier" or not isinstance(details, dict):
        return {}
    citation = {"Hash scope": "Zone.Identifier stream"}
    value = details.get("ZoneId")
    if type(value) is int and 0 <= value < 2**32:
        citation["ZoneId"] = value
    zone = details.get("Zone")
    if isinstance(zone, str) and 0 < len(zone) <= 80:
        citation["Zone"] = zone
    storage = details.get("Stream storage")
    if storage in ("Resident", "Nonresident", "Export"):
        citation["Stream storage"] = storage
    if storage in ("Resident", "Nonresident"):
        limit = "Oversized field omitted. Inspect the full source record."
        if details.get("Citation limit") == limit:
            citation["Citation limit"] = limit
        limitation = details.get("Path limitation")
        if limitation in ("Several MFT names. Showing the first name only.", "No complete snapshot path."):
            citation["Path limitation"] = limitation
        for field in ("NTFS reference", "Target path", "MFT source"):
            value = details.get(field)
            if isinstance(value, str) and value:
                # Partial identifiers are unsafe to copy into a second search.
                if len(value) <= 32767:
                    citation[field] = value
                else:
                    citation["Citation limit"] = limit
        for field in ("MFT SHA-256", "Attribute list SHA-256"):
            digest = details.get(field)
            if isinstance(digest, str) and re.fullmatch(r"[a-fA-F0-9]{64}", digest):
                citation[field] = digest
        if "Attribute list SHA-256" in citation:
            from .paths import _valid
            for field in ("Attribute list base", "Stream FILE reference"):
                if _valid(details.get(field)):
                    citation[field] = details[field]
            for field in ("Attribute list instance", "Attribute list entries", "Attribute list offset",
                          "Attribute list bytes", "Attribute list entry offset", "Stream attribute instance"):
                value = details.get(field)
                if type(value) is int and 0 <= value <= 256 * 1024:
                    citation[field] = value
            if details.get("Attribute list storage") in ("Resident", "Nonresident"):
                citation["Attribute list storage"] = details["Attribute list storage"]
    return citation


def history_citation(kind, details):
    """Project only the reconstruction fields into bounded samples and path exports."""
    safari = kind == "macOS Safari history"
    accounts = kind == "Linux lastlog2"
    launch_services = kind == "macOS quarantine"
    if not isinstance(details, dict) or not (accounts or safari or launch_services or kind in ("Browser downloads", "Browser visits")):
        return {}
    view = details.get("History view")
    if view not in ("Committed WAL", "Rollback candidate"):
        return {}
    citation = {"History view": view}
    comparison = details.get("History comparison")
    if comparison in ("View only", "Changed from main", "Same as main"):
        citation["History comparison"] = comparison
    sidecar = details.get("History sidecar")
    if safari or launch_services:
        reference = details.get("History sidecar reference")
        if isinstance(reference, str) and re.fullmatch(r"APFS inode [0-9]{1,20} · directory record · container byte [0-9]{1,20}", reference):
            citation["History sidecar reference"] = reference
    if safari:
        locator = details.get("Main History locator")
        if isinstance(locator, str) and re.fullmatch(r"history_visits\.id=-?[0-9]{1,19}( · history_items\.id=-?[0-9]{1,19})?", locator):
            citation["Main History locator"] = locator
    names = ("history.db-wal", "history.db-journal") if safari else ("history-wal", "history-journal")
    if launch_services:
        from .quarantine import COMPARABLE, SIDECARS
        names = tuple(n.casefold() for n in SIDECARS)
        changed = details.get("Changed History fields")
        if (isinstance(changed, list) and 1 <= len(changed) <= len(COMPARABLE)
                and all(k in COMPARABLE for k in changed)):
            citation["Changed History fields"] = changed
    if accounts:
        names = ("lastlog2.db-wal", "lastlog2.db-journal")
        reference = details.get("History sidecar reference")
        locator = details.get("Main History locator")
        if isinstance(reference, str) and re.fullmatch(r"ext4 inode [0-9]{1,10} · parent inode [0-9]{1,10} · entry \+[0-9]{1,10}", reference):
            citation["History sidecar reference"] = reference
        if isinstance(locator, str) and re.fullmatch(r"Lastlog2 · rowid -?[0-9]{1,19}", locator):
            citation["Main History locator"] = locator
        changed = details.get("Changed History fields")
        if (isinstance(changed, list) and 1 <= len(changed) <= 4
                and all(k in ("Unix seconds", "Terminal", "Remote host", "PAM service") for k in changed)):
            citation["Changed History fields"] = changed
    if isinstance(sidecar, str) and sidecar.casefold() in names:
        citation["History sidecar"] = sidecar
    frame = details.get("WAL commit frame")
    if view == "Committed WAL" and type(frame) is int and 0 < frame < 2**32:
        citation["WAL commit frame"] = frame
    for key in ("History sidecar SHA-256", "History view SHA-256"):
        value = details.get(key)
        if isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{64}", value):
            citation[key] = value
    caution = details.get("History caution")
    if isinstance(caution, str) and caution:
        citation["History caution"] = caution if len(caution) <= 512 else caution[:511] + "…"
    return citation


# Prevent invisible direction changes in names and metadata from disguising extensions.
_UNSAFE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


def _text(value):
    if value is None:
        return "—"
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    return escape(_UNSAFE.sub(lambda m: f"\\u{ord(m[0]):04x}", str(value)))


def _fields(pairs):
    return "<dl>" + "".join(
        f"<div><dt>{_text(key)}</dt><dd><bdi>{_text(value)}</bdi></dd></div>" for key, value in pairs
    ) + "</dl>"


def _finding(number, entry):
    record = entry["record"]
    facts = [
        ("Observation", record["action"]),
        ("Event time (UTC)", record["time"] or "Undated"),
        ("Recorded path or name", record["path"]),
        ("Grouping key", record["entity"]),
    ]
    if record.get("path_status") or record.get("historical_path"):
        facts.extend([
            ("Volume path", record.get("historical_path")),
            ("Path status", record.get("path_status")),
            ("Path evidence", record.get("path_explanation")),
        ])
    facts.extend([
        ("Case record ID", record["id"]),
        ("Case source ID", record.get("source_id")),
        ("Source", record["source"]),
        ("Record locator", record["locator"]),
        (source_hash_label(record["kind"]), record["sha256"]),
    ])
    details = record.get("details")
    citation = history_citation(record["kind"], details)
    if citation:
        facts.extend(citation.items())
        details = {k: v for k, v in details.items() if k not in citation or v != citation[k]}
    metadata = ""
    clock = transcript_clock(record["kind"], details)
    if clock:
        metadata = "<h4>Local clock and frame</h4>" + _fields(
            transcript_fields({"kind": record["kind"], "clock": clock}))
        # Retain any other stored fields, including unfamiliar legacy forms.
        details = {k: v for k, v in details.items() if k not in clock or v != clock[k]}
    if record["kind"] == "Packet capture" and isinstance(details, dict):
        from .packets import address_records
        if records := address_records(details):
            metadata += "<h4>Direct DNS answers</h4>" + _fields(
                (f"Answer {r['Answer']}", f"{r['Type']} {r['Address']} · TTL (raw) {r['TTL (raw)']} · "
                 f"offset {r['DNS offset']} from DNS ID") for r in records)
            details = {k: v for k, v in details.items() if k != "DNS address records"}
    if record["kind"] == "Task definitions" and isinstance(details, dict):
        schedules = details.get("Trigger schedules")
        if (isinstance(schedules, list) and 1 <= len(schedules) <= 64
                and all(isinstance(s, dict) and type(s.get("number")) is int and s["number"] == i
                        and isinstance(s.get("type"), str) for i, s in enumerate(schedules, 1))):
            # Keep each trigger separate and preserve unfamiliar legacy keys.
            labels = {"type": "Trigger type", "enabled": "Trigger enabled", "months": "Months",
                      "days_of_month": "Days of month", "weeks_of_month": "Week positions",
                      "weekdays": "Weekdays", "pattern": "Calendar", "notes": "Parser notes",
                      "start": "Start boundary", "end": "End boundary", "start_basis": "Start basis",
                      "end_basis": "End basis", "start_utc": "Start boundary (UTC)", "end_utc": "End boundary (UTC)"}
            for trigger in schedules:
                fields = ((labels.get(k, k), ", ".join(v) if isinstance(v, list)
                           and v and all(isinstance(item, str) for item in v) else v)
                          for k, v in trigger.items() if k != "number")
                metadata += f"<h4>Configured trigger {trigger['number']}</h4>" + _fields(fields)
            details = {k: v for k, v in details.items() if k != "Trigger schedules"}
    if details:
        metadata += "<h4>Parser details</h4>" + _fields(details.items())
    limit = _LIMITS.get(record["kind"])
    if record["kind"] == "Packet capture" and record["action"] == "DNS response":
        limit = ("Review DNS answer coverage and the question type. Older indexes may lack answer coverage. "
                 "A response cannot establish receipt, caching or a connection.")
    if record["kind"] == "macOS APFS metadata" and record["action"] == quarantine_attr.ACTION:
        limit = quarantine_attr.CAUTION
    if record["kind"] == "macOS APFS metadata" and record["action"] == where_froms.ACTION:
        limit = where_froms.CAUTION
    if citation:
        limit += " Check the main file and sidecar hashes. Verify the locator in the reconstructed database view."
    caution = f'<p class="limit">{_text(limit)}</p>' if limit else ""
    return f"""<article>
<div class="label">Finding {number:02d} &nbsp; / &nbsp; {_text(record['kind'])}</div>
<h3><bdi>{_text(record['name'])}</bdi></h3>
<aside><h4>Investigator note</h4>
<p class="note">{_text(entry['note'] or 'No note recorded.')}</p>
<small>Saved (UTC) &nbsp; {_text(entry['saved_utc'])}</small></aside>
<h4>Evidence record</h4>{_fields(facts)}{caution}{metadata}</article>"""


def _image(image):
    if not image:
        return ""
    fs = image.get("filesystem", "NTFS")
    fields = [("Image format", image.get("format")), ("Logical disk bytes", image.get("disk_size")),
              ("Partition scheme", image.get("scheme")), (f"{fs} volume", image.get("volume")),
              ("Serial number" if fs == "NTFS" else "Filesystem UUID", image.get("serial")),
              ("Byte offset", image.get("offset")),
              ("Volume bytes", image.get("size"))]
    if image.get("gpt"):
        from . import gpt
        try:
            lines = list(gpt.lines(image["gpt"]))
        except (KeyError, TypeError, ValueError):
            lines = ["Unreadable GPT check metadata"]
        fields.extend(("Partition table", line) for line in lines)
    if member := image.get("member"):
        fields.extend([("ZIP disk member", member.get("name")), ("Member CRC-32", member.get("crc32")),
                       ("Member SHA-256", member.get("sha256"))])
    parts = [_fields([("Image component", part["name"]), ("Bytes", part["bytes"]), ("SHA-256", part["sha256"])])
             for part in image.get("parts", [])]
    warnings = "".join(f'<p class="warning">{_text(w)}</p>' for w in image.get("warnings", []))
    return "<h2>Disk image</h2>" + _fields(fields) + warnings + "".join(parts)


def _clock_totals(kind, inputs):
    """Only show a family breakdown when it accounts for every stored row."""
    from .case import CLOCK_FIELDS

    field = CLOCK_FIELDS.get(kind)
    if not field:
        return ""
    totals = Counter()
    for source in inputs:
        if not source["n"]:
            continue
        clock = source.get(field)
        counts = clock.get("counts") if isinstance(clock, dict) else None
        if not isinstance(counts, dict) or any(type(n) is not int or n <= 0 for n in counts.values()):
            return ""
        if sum(counts.values()) != source["n"]:
            return ""
        totals.update(counts)
    return "".join(f"<small>{_text(label)} {n:,}</small>" for label, n in sorted(totals.items()))


def _coverage_times(inputs, records):
    from . import instants

    span = instants.coverage_bounds(inputs)
    lines = []
    if span["first"]:
        for field, label in (("first", "First"), ("last", "Last")):
            point = span[field]
            reference = f'Source {point["source_id"]}' if point["source_id"] else "Source ID unavailable"
            if point["inputs"] > 1:
                reference += f' · {point["inputs"]:,} inputs tied'
            lines.append(f'<small><b>{label}</b> {_text(point["time"])} <span>{reference}</span></small>')
    elif not span["unverified_inputs"]:
        label = "Undated" if records else "No records" if inputs else "No input"
        lines.append(f"<small>{label}</small>")
    if span["unverified_inputs"]:
        lines.append(f'<small class="uncertain">Unverified time ranges excluded · {span["unverified_inputs"]:,}</small>')
    return "".join(lines)


def _folder(case):
    if not case.get("folder_notes"):
        return ""
    lines = [*case["folder_notes"], "Selection does not establish successful parsing or companion use. "
             "One input can produce multiple sources. Check source issues and hashes below."]
    return "<h2>Folder scan</h2>" + "".join(f"<p>{_text(line)}</p>" for line in lines)


def _coverage(case):
    groups = defaultdict(list, {kind: [] for kind in case["kinds"]})
    for source in case["sources"]:
        groups[source["kind"]].append(source)
    rows, warnings = [], []
    for kind, inputs in groups.items():
        records = sum(s["n"] for s in inputs)
        issues = sum(s["issues"] for s in inputs)
        bounds = _coverage_times(inputs, records)
        # A range in a legacy index cannot tell us how many records are dated.
        split = ""
        if records and all(type(s.get("undated")) is int and 0 <= s["undated"] <= s["n"]
                           for s in inputs if s["n"]):
            undated = sum(s["undated"] for s in inputs if s["n"])
            split = f"<small>{records - undated:,} dated · {undated:,} undated</small>"
        split += _clock_totals(kind, inputs)
        rows.append(f'<tr><th scope="row">{_text(kind)}{bounds}{split}</th><td>{len(inputs):,}</td>'
                    f'<td>{records:,}</td><td>{issues:,}</td></tr>')
        for source in inputs:
            if not source["issues"]:
                continue
            messages = source.get("warnings") or []
            if isinstance(messages, str):
                try:
                    messages = json.loads(messages)
                except ValueError:
                    messages = [messages]
            if not isinstance(messages, list):
                messages = [messages]
            items = "".join(f"<li>{_text(w)}</li>" for w in messages)
            if source["issues"] > len(messages):
                items += f'<li>{source["issues"] - len(messages):,} additional issues without saved messages</li>'
            warnings.append(f'<div class="warning"><b>{_text(kind)}</b> · <bdi>{_text(source["path"])}</bdi>'
                            f'<ul>{items}</ul></div>')
    return f"""<h2>Evidence coverage</h2>
<p>Counts and observed event times cover the whole case. Missing inputs, retention limits and parser issues can leave gaps.
An empty result cannot establish absence of activity.</p>
<p class="limit">Source numbers refer to this case’s JSON source list. When inputs share a UTC endpoint,
one source is cited. Equal timestamps cannot establish event order.</p>
<table class="reportCoverage"><thead><tr><th scope="col">Artifact family</th><th scope="col">Inputs</th>
<th scope="col">Records</th><th scope="col">Issues</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
{('<h3>Source warnings</h3>' + ''.join(warnings)) if warnings else ''}"""


_STYLE = """
:root{--navy:#183855;--slate:#405770;--link:#134f83;--accent:#286cac;--border:#c6d4e3;--panel:#f5f8fb}
*{box-sizing:border-box}
a:focus-visible,summary:focus-visible,:target{outline:2px solid var(--accent);outline-offset:4px}
body{margin:0;background:#edf1f6;color:#1b3048;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{max-width:930px;margin:32px auto;background:white;padding:40px 5%;border-top:5px solid var(--navy);overflow-wrap:anywhere}
header,footer{display:flex;align-items:baseline;justify-content:space-between;gap:10px;flex-wrap:wrap}
header{color:var(--navy);border-bottom:1px solid var(--border);padding-bottom:16px}
header strong{font-size:22px;letter-spacing:-.04em}
h1,h2,h3,h4,p,dl,ul{margin:0 0 .7em}
h1,h2,h3,h4,.label{break-after:avoid;line-height:1.25}
h1{font-size:2.1em;margin:24px 0 .3em;letter-spacing:-.025em}
h2{font-size:1.45em;margin:32px 0 14px}
h3{font-size:1.25em;margin-top:8px}
h4,.label{font-weight:700;text-transform:uppercase;letter-spacing:.095em;font-size:.78em;color:var(--link)}
article{border-top:2px solid var(--navy);padding:20px 0}
aside,.warning{border-left:3px solid var(--accent);background:#eef5fc;padding:14px 18px;margin:14px 0 20px}
.note,bdi{white-space:pre-wrap}
small,dt,.limit,footer{color:var(--slate);font-size:.9em}
dl{margin-bottom:16px}
dl div{display:grid;grid-template-columns:minmax(0,27%) 1fr;gap:16px;padding:6px 0;border-bottom:1px solid #d7e1ec}
dd{margin:0;min-width:0;font:.9em/1.5 ui-monospace,Consolas,monospace}
.limit{margin:0 0 20px}
.warning,.demo{color:#78430d;border-color:#bb781e;background:#fff7e7}
.demo{text-align:center;padding:7px;border:1px solid;font-size:.88em;text-transform:uppercase;letter-spacing:.13em;font-weight:bold}
ul{padding-left:18px;margin:6px 0 0}
table{border-collapse:collapse;width:100%;margin:16px 0 22px;font-variant-numeric:tabular-nums}
td,th{text-align:right;padding:7px 5px;border-bottom:1px solid #d7e1ec}
th:first-child{text-align:left}
.reportCoverage th small span{color:var(--link);margin-left:.5em}
.reportCoverage .uncertain{color:#864308;font-weight:600}
th small{display:block;font-weight:400;font-variant-numeric:tabular-nums}
thead th{color:var(--slate);font-weight:500;border-bottom:1px solid #94a9bf}
footer{padding-top:16px;border-top:1px solid var(--border);margin-top:28px}
@media screen and (max-width:620px){
 main{margin:0;padding:22px 16px}body{font-size:14px}dl div{display:block}dt{margin-bottom:3px}
 th,td{font-size:.9em;padding:5px 2px}
 .reportCoverage,.reportCoverage tbody{display:block}
 .reportCoverage thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
 .reportCoverage tbody tr{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));border-bottom:1px solid var(--border);padding:10px 0}
 .reportCoverage tbody th{grid-column:1/-1;border:none;font-size:1em}
 .reportCoverage th small{margin-top:5px;font-size:.95em}
 .reportCoverage th small span{display:block;margin-left:0}
 .reportCoverage td{border:none;text-align:left;background:var(--panel);padding:6px}
 .reportCoverage td::before{display:block;color:var(--slate)}
 .reportCoverage td:nth-child(2)::before{content:"Inputs"}
 .reportCoverage td:nth-child(3)::before{content:"Records"}
 .reportCoverage td:nth-child(4)::before{content:"Issues"}
}
@page{margin:16mm}
@media print{
 body{font-size:10pt;background:white}main{padding:0;margin:0;max-width:none}
 dl div,aside,tr,.warning{break-inside:avoid}
 header,h1,h2,h3,h4,.label{break-after:avoid-page}
 .demo:last-child{position:fixed;bottom:-11mm;left:0;right:0;margin:0;padding:0;border:0;font-size:8pt}
 article{padding:12pt 0}dl div{padding:3pt 0}
 p{widows:3;orphans:3}
}
"""


def render(report):
    """Render the same selected findings and case context as the JSON export."""
    case = report["case"]
    title = _text(case["title"])
    count = len(report["findings"])
    label = "finding" if count == 1 else "findings"
    demo = '<p class="demo">Demo case · Synthetic evidence</p>' if case.get("demo") else ""
    provenance = _fields([("Exported (UTC)", report["exported_utc"]),
                          ("Case database SHA-256", report["case_sha256"])])
    context = ('<p class="limit">Selected findings only. Case inventory and coverage omitted. '
               'Review the original case before drawing conclusions about coverage.</p>'
               if report.get("scope") == "selected" else _image(case.get("image")) + _folder(case) + _coverage(case))
    entries = "".join(_finding(i, item) for i, item in enumerate(report["findings"], 1))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="format-detection" content="telephone=no,email=no,address=no">
<title>{title} · STRATA findings</title><style>{_STYLE}</style></head><body><main>
{demo}<header><strong>STRATA</strong><span class="label">Findings report · v{_text(report['strata'])}</span></header>
<h1><bdi>{title}</bdi></h1>
<p>{count:,} selected {label} · Event times in UTC</p>{provenance}
<p class="limit">The database digest identifies the case file. Investigator notes are separate.
Confirm significant findings against the original artifacts. A shared path or name alone cannot establish file identity.</p>
<h2>Selected records</h2>{entries or '<p>No findings selected.</p>'}
{context}
<footer>Source hashes identify the acquired artifacts. Control and direction marks may appear as escaped code points.
Handle this report as sensitive case material.</footer>{demo}
</main></body></html>""".encode("utf-8")
