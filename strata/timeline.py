"""One query drives the cross-artifact timeline and its full exports."""
import csv
import io
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone

from . import __version__, apfs_links, case, core_report, disk_links, evtx, ext4_links, indicator_fields, inode_owners, instants, linux_login, linux_pam, linux_task_ids, ntfs_links, review, srum, unix_accounts, zone
from .observables import windows_key

EVENT_FAMILIES = frozenset(family for codes in evtx.PROVIDERS.values() for family, _ in codes.values())
EVENT_FILTERS = frozenset(("family", "event_id", "record_id", "log_source", "provider", "computer"))
SOURCE_FILTERS = EVENT_FILTERS | {"source_id", "memory_source", "memory_clock", "usn_file_id", "host_label", "uid", "pam_by", "task_ids", "pid", "principal", "ip", "history_source", "zone_id", "zone_anchor", "zone_key",
                                 "link_anchor", "link_key", "ext4_owner", "inode_owner"}

PAGE_SIZE = 75
ACTIONS = {
    "create": ("File created",),
    "modify": ("Data overwritten", "Data extended", "Data truncated",
               "Named data overwritten", "Named data extended", "Named data truncated"),
    "rename": ("Rename · old name", "Rename · new name"),
    "delete": ("File deleted",),
    "bin": ("Sent to Recycle Bin",),
    "bin-unresolved": ("Sent to Recycle Bin",),
    "download": ("Browser download", *case.unix_artifacts.safari_downloads.ACTIONS.values()),
    "visit": ("Browser visit", "Firefox visit recorded", case.unix_artifacts.SAFARI_VISIT),
    core_report.MODE: (core_report.ACTION,),
    linux_pam.MODE: linux_pam.ACTIONS,
    linux_login.MODE: tuple(linux_login.ACTIONS),
    "windows-processes": ("Memory process observed",),
    "kernel-modules": (case.memory.KERNEL,),
    case.wer.MODE: tuple(case.wer.ACTIONS.values()),
    case.unix_artifacts.unified_log.MODE: (case.unix_artifacts.unified_log.ACTION,),
    case.unix_artifacts.mac_crashes.MODE: tuple(case.unix_artifacts.mac_crashes.ACTIONS.values()),
    case.unix_artifacts.launchd.MODE: (case.unix_artifacts.launchd.ACTION,),
    case.unix_artifacts.systemd_timers.MODE: (case.unix_artifacts.systemd_timers.ACTION,
                                             case.unix_artifacts.systemd_timers.RESET),
    case.hosts_file.MODE: (case.hosts_file.ACTION,),
    case.unix_artifacts.mac_receipts.MODE: (case.unix_artifacts.mac_receipts.ACTION,),
    "network-interfaces": (case.unix_artifacts.mac_interfaces.ACTION,),
    "privacy": (case.unix_artifacts.tcc.ACTION,),
    "os-version": ("Linux release declared", "macOS version declared", case.registry_version.ACTION),
    "timezone-setting": (case.clock_settings.ACTION,),
    "configured-name": (case.configured_names.ACTION,),
    ext4_links.MODE: (ext4_links.ACTION,),
    disk_links.MODE: (ext4_links.ACTION, apfs_links.ACTION),
    "apfs-entry": (case.apfs.ENTRY,),
    "apfs-quarantine": (case.apfs.quarantine_attr.ACTION,),
    "apfs-wherefroms": (case.apfs.where_froms.ACTION,),
    "zone": (zone.ACTION,),
    "launch": ("Prefetch run", "PCA application launch", "UserAssist activity", "Process created",
               "BAM activity", "DAM activity"),
    "network": (srum.ACTION, evtx.SYSMON[3][1]),
    "firewall": ("Firewall allow", "Firewall drop"),
    "transfer": ("Upload started", "Upload completed", "Upload finished", "Upload failed", "Upload cancelled",
                 "Download started", "Download completed", "Download failed", "Download cancelled"),
    "uploaded": ("Upload completed",),
    "transcript": ("Transcript started", "Command time recorded", "Transcript ended"),
    "shortcut": ("Shortcut reference", "Jump List reference", "DestList reference", "Shortcut icon reference"),
    "references": ("Shortcut reference", "Jump List reference", "DestList reference",
                   "Shortcut icon reference", "RecentDocs reference"),
    ntfs_links.MODE: (ntfs_links.ACTION,),
    "snapshot": ("File record snapshot",),
    "dhcp": (case.registry_dhcp.ACTION,),
    "network-profiles": (case.network_profiles.ACTION,),
    "profile-events": tuple(case.network_profiles.EVENTS.values()),
    "registry": ("Run entry", "RunOnce entry", "Profile mapping", "Service configuration snapshot"),
    "tasks": ("Scheduled task definition", "TaskCache tree entry", "TaskCache task entry",
              *(a for codes in evtx.PROVIDERS.values() for family, a in codes.values() if family == "Task")),
}
_ACTIVITY_SOURCES = {"apfs-quarantine": case.apfs.KIND, "apfs-wherefroms": case.apfs.KIND,
                     ext4_links.MODE: case.ext4.KIND, ntfs_links.MODE: "MFT",
                     "apfs-entry": case.apfs.KIND, "firewall": case.firewall.KIND, "transfer": case.transfers.KIND,
                     case.wer.MODE: case.wer.KIND,
                     linux_pam.MODE: linux_pam.KIND,
                     linux_login.MODE: case.unix_artifacts.SESSIONS,
                     "bin-unresolved": "Recycle Bin",
                     "windows-processes": case.MEMORY,
                     "kernel-modules": case.MEMORY,
                     case.unix_artifacts.unified_log.MODE: case.unix_artifacts.unified_log.KIND,
                     case.unix_artifacts.mac_crashes.MODE: case.unix_artifacts.mac_crashes.KIND,
                     case.unix_artifacts.launchd.MODE: case.unix_artifacts.LAUNCH,
                     case.unix_artifacts.systemd_timers.MODE: case.unix_artifacts.systemd_timers.KIND,
                     case.hosts_file.MODE: case.hosts_file.KIND,
                     case.unix_artifacts.mac_receipts.MODE: case.unix_artifacts.mac_receipts.KIND,
                     "network-interfaces": case.unix_artifacts.mac_interfaces.KIND,
                     "privacy": case.unix_artifacts.PRIVACY,
                     "uploaded": case.transfers.KIND, "transcript": case.TRANSCRIPTS,
                     "dhcp": case.registry_dhcp.KIND, "network-profiles": case.network_profiles.KIND, "profile-events": case.EVENTS}
STATUSES = ("snapshot", "reconstructed", "partial", "unresolved")
USER_FIELDS = ("SubjectUserName", "TargetUserName", "AccountName", "User", "UserName", "ParentUser",
               "MemberName", "ServiceAccount", "TargetAccount", "SubjectUserSid", "TargetUserSid",
               "MemberSid", "TargetSid", "UserID", "Security_UserID", "Detection User", "User name",
               "Account", "Profile SID", "User SID", "Principal", "UserContext")
ADDRESS_FIELDS = ("IpAddress", "SourceIp", "DestinationIp", "ClientAddress", "Address",
                  "Local address", "Foreign address")
FIELDS = ("id", "time", "kind", "action", "name", "path", "entity", "historical_path",
          "path_status", "path_explanation", "source", "locator", "sha256", "details", "source_id")


def _second(value):
    dt = datetime.fromisoformat(value)
    # fromisoformat truncates after microseconds. Check the original
    # fraction so a nonzero seventh FILETIME digit cannot widen a filter.
    if dt.tzinfo or dt.microsecond or re.search(r"[.,][0-9]*[1-9]", value):
        raise ValueError("Use UTC to whole seconds.")
    return dt.isoformat(timespec="seconds")


def _address(value):
    ip = ipaddress.ip_address(value)
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def _log_source(db, value):
    return _source_id(db, value, case.EVENTS, "Windows log")


def _source_id(db, value, kind=None, label="case"):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):
        value = int(value)
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError(f"Use a positive {label} source ID.")
    source = db.execute("SELECT kind FROM sources WHERE id=?", (value,)).fetchone()
    if not source or (kind is not None and source[0] != kind):
        if kind is None:
            raise ValueError("Choose a source in this case.")
        raise ValueError(f"Choose a {label} in this case.")
    return value


def _event_test(predicate):
    # CASE short-circuits even when SQLite reorders the other WHERE terms.
    # A malformed sibling must not prevent reviewing intact records in that log.
    return f"CASE WHEN json_valid(e.details) THEN ({predicate}) END"


def _fold_provider(raw):
    # Receive the JSON token so an unpaired surrogate never crosses the SQLite
    # boundary as invalid UTF-8. SQLite NOCASE folds ASCII only.
    if not isinstance(raw, str) or not raw.startswith('"'):
        return None
    value = json.loads(raw)
    return value.casefold() if value.isprintable() and len(value) <= 256 else None


def _log_match(raw, source, key, needle, path, action, time=None, locator=None):
    if source == case.SRUM:
        # Reporting intervals carry a SID but no endpoint or account name.
        if key != "principal" or action != srum.ACTION:
            return 0
        fields = review.unique_metadata(raw)
        sid = srum.user_sid(fields.get("UserID")) if fields else None
        return int(bool(sid) and sid.lower() == needle)
    fields = review.unique_metadata(raw)
    if fields is None:
        return 0
    if action == core_report.ACTION or source in (case.wer.KIND, case.unix_artifacts.unified_log.KIND, case.unix_artifacts.mac_crashes.KIND, case.unix_artifacts.systemd_timers.KIND) or (
            source == case.unix_artifacts.LAUNCH and action == case.unix_artifacts.launchd.ACTION):
        return 0
    if source == case.unix_artifacts.TRASH:
        return 0
    if source == case.unix_artifacts.CRON:
        return int(key == "principal" and action == case.unix_artifacts.linux_cron.SYSTEM
                   and fields.get("Crontab", "System") == "System" and "Spool filename" not in fields
                   and fields.get("User") == needle)
    if source == case.hosts_file.KIND:
        return int(key == "ip" and case.hosts_file.verified(action, time, locator, path, fields)
                   and _address(fields["Recorded IP"]) == needle)
    if source == case.registry_dhcp.KIND:
        return int(key == "ip" and case.registry_dhcp.verified(action, time, locator, path, fields)
                   and any(value == needle for _, value in case.registry_dhcp.addresses(fields)))
    if source in unix_accounts.KINDS:
        return int(key == "principal" and path == needle and
                   unix_accounts.verified(source, action, time, locator, path, fields))
    if (source in indicator_fields.LINK_SOURCES or source in (case.packets.KIND, case.unix_artifacts.SAFARI, case.unix_artifacts.DOWNLOADS, case.unix_artifacts.QUARANTINE)
            or (source in (case.unix_artifacts.LASTLOG2, case.unix_artifacts.SESSIONS) and key == "ip")):
        # Keep literal IP mentions consistent with the indicator sweep.
        # Arguments, working directories and display text aren't endpoints.
        if key != "ip":
            return 0
        hosts = indicator_fields.fields({"ip"}, source, "", path, None, None, fields, action=action, locator=locator)
        return int(any(_address(value) == needle for _, value, _ in hosts))
    if source in (case.ZONE, case.VISITS, case.BROWSER, case.artifact_databases.FIREFOX):
        # A URL host is a mention. Do not treat its query string, userinfo,
        # redirect text or port as an address, a principal or a connection.
        if key != "ip":
            return 0
        hosts = indicator_fields.url_hosts({"ip"}, fields, zone=source == case.ZONE)
        return int(any(_address(value) == needle for _, value, _ in hosts))
    if key == "principal":
        if source in case.unix_artifacts.READERS:
            return int(fields.get("User") == needle)
        needle = windows_key(needle).replace("/", "\\")
        if source == case.EVENTS and (fields.get("Category") == "Defender" or evtx.sysmon_role_event(fields)):
            accounts = indicator_fields.fields({"account"}, source, "", path, None, None, fields, action=action)
            for _, value, _ in accounts:
                if value != value.strip():
                    continue
                name = windows_key(value)
                if needle in (name, name.split("\\")[-1], name.split("@")[0]):
                    return 1
            return 0
        for field in (("User", "RunAs user") if source == case.TRANSCRIPTS else USER_FIELDS):
            name = fields.get(field)
            if not isinstance(name, str) or not name:
                continue
            name = windows_key(name)
            # Volatility sessions may report DOMAIN/user. Preserve the
            # observation's spelling and normalize only during comparison.
            if field == "User name":
                name = name.replace("/", "\\")
            domain = fields.get({"SubjectUserName": "SubjectDomainName", "TargetUserName": "TargetDomainName",
                                 "AccountName": "AccountDomain"}.get(field, "DomainName"))
            if needle in (name, name.split("\\")[-1], name.split("@")[0]):
                return 1
            if isinstance(domain, str) and domain and needle == windows_key(domain)+"\\"+name:
                return 1
    else:
        for field in ADDRESS_FIELDS:
            if isinstance(fields.get(field), str):
                try:
                    if _address(fields[field]) == needle:
                        return 1
                except ValueError:
                    pass
    return 0


UID_KINDS = (*unix_accounts.KINDS, case.unix_artifacts.AUTH, case.unix_artifacts.LASTLOG, case.MEMORY)


def uid_number(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,10}", value) or int(value) >= 2**32 - 1:
        raise ValueError("Enter a decimal Unix UID from 0 to 4294967294.")
    return int(value)


def _uid_match(source, action, raw, uid, time=None, locator=None, path=None):
    """Match only the recorded UID role. Do not infer owners from names or other numeric IDs."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return False
    fields = review.unique_metadata(raw)
    if not fields:
        return False
    return bool(uid_role(source, action, fields, uid, time, locator, path))


def uid_role(source, action, fields, uid, time, locator, path):
    """One definition for the case, combined and cross-case investigation views."""
    value = fields.get("UID")
    if source == case.unix_artifacts.AUTH:
        if (action in ("PAM session opened", "PAM session closed")
                and isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value) and int(value) == uid):
            return "PAM session UID"
        return
    if type(value) is not int or value != uid:
        return
    if unix_accounts.verified(source, action, time, locator, path, fields):
        return "Listed account UID"
    if source == case.unix_artifacts.LASTLOG and action == "Last login slot recorded":
        return "Last login slot UID"
    if source == case.MEMORY:
        if action == case.memory.UNIX_ACTIONS["linux"] and fields.get("Platform") == "Linux":
            return "Task UID"
        if action == case.memory.UNIX_ACTIONS["mac"] and fields.get("Platform") == "macOS":
            return "Process UID"


def _registry(db, args, clauses, params, conditions):
    """Use exactly the same Registry selection for review, paging and export."""
    kind = args.get("kind")
    query, subset, order = (args.get(k) for k in ("registry_q", "registry_filter", "registry_sort"))
    if not (query or subset or order):
        return None
    if kind not in case.REGISTRY:
        raise ValueError("Choose a Registry artifact first.")
    if query:
        if len(query) > 512 or not query.strip():
            raise ValueError("Use 1–512 characters for the Registry search.")
        needle = query.strip().casefold().replace("/", "\\")

        def matches(raw, source):
            fields = json.loads(raw)
            return any(needle in str(v).casefold().replace("/", "\\")
                       for v in (source, *fields.values()) if v is not None)

        db.create_function("registry_match", 2, matches, deterministic=True)
        clauses.append("registry_match(e.details,s.path)")
        conditions["registry_q"] = query
    if subset:
        if kind == case.STARTUP and subset in ("Machine", "User"):
            clauses.append("json_extract(e.details,'$.Scope')=?")
        elif kind == case.SERVICES and subset in ("Boot", "System", "Automatic", "Manual", "Disabled"):
            clauses.append("""json_extract(e.details,'$."Start mode"')=?""")
        else:
            raise ValueError("Invalid Registry filter for this artifact.")
        params.append(subset)
        conditions["registry_filter"] = subset
    if order:
        if order not in ("name", "modified"):
            raise ValueError("Unknown Registry sort order.")
        conditions["registry_sort"] = order
        if order == "modified":
            return """ ORDER BY json_extract(e.details,'$."Key last write (UTC)"') DESC,e.id"""
        key = {case.STARTUP: "Value name", case.SERVICES: "Service name", case.PROFILES: "Profile path"}[kind]
        return f""" ORDER BY json_extract(e.details,'$."{key}"') COLLATE NOCASE,e.id"""


def _filter(db, args, *, times_only=False, coordinates_only=False):
    clauses = []
    params = []
    conditions = {}
    has_paths = (not times_only or args.get("q") or args.get("status")) and case._has_paths(db)
    join = " LEFT JOIN historical h ON h.event_id=e.id" if has_paths else ""
    columns = ("h.path AS historical_path, h.status AS path_status, h.explanation AS path_explanation"
               if has_paths else "NULL AS historical_path, NULL AS path_status, NULL AS path_explanation")
    if "time_scope" in args:
        scope = args["time_scope"]
        if scope not in ("dated", "undated"):
            raise ValueError("Choose dated or undated records.")
        if scope == "undated" and (args.get("start") or args.get("end")):
            raise ValueError("Clear both UTC bounds to review undated records.")
        # Test the indexed instant only. A local clock or a list of UTC
        # candidates in the details cannot put the record into UTC order.
        clauses.append("(e.time IS NULL)=1" if scope == "undated" else "e.time IS NOT NULL")
        conditions["time_scope"] = scope
    if "inode_owner" in args or "ext4_owner" in args:
        inode_owners.filter_rows(db, args, clauses, params, conditions)
    reg_order = _registry(db, args, clauses, params, conditions)
    activity_source = _ACTIVITY_SOURCES.get(args.get("activity"))
    network = args.get("activity") == "network"
    if network:
        clauses.append("((s.kind=? AND e.action=?) OR (s.kind=? AND e.action=?) OR s.kind=?)")
        params.extend((case.SRUM, srum.ACTION, case.EVENTS, evtx.SYSMON[3][1], case.packets.KIND))
    if args.get("activity") == "bin-unresolved":
        clauses.append("e.entity GLOB 'bin:*' AND e.path='' AND e.name=''")
    if args.get("activity") == ntfs_links.MODE:
        clauses.append(ntfs_links.SELECT)
    if args.get("activity") == disk_links.MODE:
        clauses.append("((s.kind=? AND e.action=?) OR (s.kind=? AND e.action=?))")
        params.extend((case.ext4.KIND, ext4_links.ACTION, case.apfs.KIND, apfs_links.ACTION))
    if args.get("activity") == linux_login.MODE:
        db.create_function("login_conflict", 3, linux_login.conflict, deterministic=True)
        clauses.append(_event_test("login_conflict(e.action,e.locator,e.details)=1"))
    if args.get("activity") == core_report.MODE:
        clauses.append("s.kind IN (?,?)")
        params.extend((case.unix_artifacts.JOURNAL, case.unix_artifacts.NATIVE_JOURNAL))
    if activity_source:
        clauses.append("s.kind=?")
        params.append(activity_source)
    if "host_label" in args:
        from . import host_labels
        needle = host_labels.key(args["host_label"])
        db.create_function("matches_host_label", 7, host_labels.matches, deterministic=True)
        clauses.append("s.kind IN (" + ",".join("?" for _ in host_labels.KINDS) + ")")
        params.extend(host_labels.KINDS)
        clauses.append("matches_host_label(s.kind,e.action,e.time,e.locator,e.path,"
                       + host_labels.METADATA_SQL + ",?)")
        params.extend((host_labels.MAX_METADATA, needle))
        conditions["host_label"] = args["host_label"]
    if "task_ids" in args:
        linux_task_ids.filter_rows(db, args["task_ids"], clauses, params)
        conditions["task_ids"] = args["task_ids"]
    if "pam_by" in args:
        linux_pam.filter_rows(db, args["pam_by"], clauses, params)
        conditions["pam_by"] = args["pam_by"]
    if "uid" in args:
        value = uid_number(args["uid"])
        db.create_function("matches_uid", 7, _uid_match, deterministic=True)
        # Bound untrusted case metadata before passing it to the Python callback.
        clauses.append("s.kind IN (" + ",".join("?" for _ in UID_KINDS) + ")")
        clauses.append("""CASE WHEN typeof(e.details)='text' AND length(CAST(e.details AS BLOB))<=?
                          THEN matches_uid(s.kind,e.action,CAST(e.details AS BLOB),?,e.time,e.locator,e.path) END""")
        params.extend((*UID_KINDS, 256 * 1024, value))
        conditions["uid"] = str(value)
    if "pid" in args:
        from . import timeline_pid
        pid = timeline_pid.number(args["pid"])
        db.create_function("matches_pid", 4, timeline_pid.matches, deterministic=True)
        clauses.append("s.kind IN (" + ",".join("?" for _ in timeline_pid.KINDS) + ")")
        params.extend(timeline_pid.KINDS)
        clauses.append("matches_pid(s.kind,e.action,e.details,?)")
        params.append(pid)
        conditions["pid"] = str(pid)
    if any(args.get(key) for key in EVENT_FILTERS):
        clauses.append("s.kind=?")
        params.append(case.EVENTS)
    elif args.get("principal") or args.get("ip"):
        kinds = [case.EVENTS, case.MEMORY, case.SRUM, case.SERVICES, case.PROFILES, case.BAM, case.TASK_XML, case.TRANSCRIPTS]
        kinds.extend(case.unix_artifacts.READERS)
        if args.get("ip") and not args.get("principal"):
            kinds.extend((case.registry_dhcp.KIND, case.firewall.KIND, case.ZONE, case.VISITS, case.BROWSER, case.artifact_databases.FIREFOX,
                          case.packets.KIND, *indicator_fields.LINK_SOURCES))
        clauses.append("s.kind IN (" + ",".join("?" for _ in kinds) + ")")
        params.extend(kinds)
    if args.get("principal") or args.get("ip"):
        db.create_function("log_match", 8, _log_match, deterministic=True)
    links_only = "link_anchor" in args or "link_key" in args or args.get("activity") == "shortcut"
    if "link_anchor" in args or "link_key" in args:
        from . import link_groups
        link_groups.select(db, args, clauses, conditions)
    if args.get("activity") == "shortcut":
        clauses.append("""((s.kind='Shortcuts' AND e.action IN ('Shortcut reference','Shortcut icon reference')) OR
                          (s.kind='Jump Lists' AND e.action IN ('Jump List reference','DestList reference',
                                                               'Shortcut icon reference')))""")
    grouped = "zone_anchor" in args or "zone_key" in args
    zone_only = grouped or "zone_id" in args or args.get("activity") == "zone"
    if zone_only:
        clauses.append("s.kind=? COLLATE BINARY AND e.action=? COLLATE BINARY")
        params.extend((case.ZONE, zone.ACTION))
    if grouped:
        from . import zone_groups
        zone_groups.select(db, args, clauses, params, conditions)
    if "zone_id" in args:
        value = args["zone_id"]
        predicate = "json_type(e.details,'$.ZoneId')='integer' AND json_extract(e.details,'$.ZoneId')"
        if value == "other":
            predicate += " BETWEEN 5 AND 4294967295"
        elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value) and int(value) < 2**32:
            predicate += "=?"
            params.append(int(value))
            value = str(int(value))
        else:
            raise ValueError("Choose a numeric ZoneId or other.")
        clauses.append(_event_test(predicate))
        conditions["zone_id"] = value
    if "source_id" in args:
        # Paths and hashes can be shared even within a single artifact family.
        sid = _source_id(db, args["source_id"])
        clauses.append("s.id=?")
        params.append(sid)
        conditions["source_id"] = str(sid)
    if "history_source" in args:
        from .navigation import profile_sources
        profile = profile_sources(db, args["history_source"])
        conditions["history_source"] = int(args["history_source"])
        clauses.append("s.id IN (" + ",".join("?" for _ in profile) + ")")
        params.extend(profile)
    if "history_change" in args:
        from .history_recovery import CHANGES
        value = args["history_change"]
        if ("history_source" not in args or not isinstance(value, str) or value not in CHANGES):
            raise ValueError("Choose a History profile and a supported comparison.")
        # Only select parser labels. A matching title, URL or path is irrelevant.
        conditions["history_change"] = value
        clauses.append(_event_test("""json_extract(e.details,'$."History comparison"')=?"""))
        params.append(CHANGES[value])
    if "memory_clock" in args:
        if args["memory_clock"] != "unresolved":
            raise ValueError("Choose unresolved memory clocks.")
        conditions["memory_clock"] = "unresolved"
        clauses.append("s.kind=?")
        params.append(case.MEMORY)
        # An exit or inode clock can be unresolved on an otherwise dated row.
        clauses.append(_event_test(" OR ".join(
            f"""json_type(e.details,'$."{role} time status"')='text'"""
            for role in case.memory.CLOCK_ROLES)))
    if "memory_source" in args:
        conditions["memory_source"] = _source_id(db, args["memory_source"], case.MEMORY, "memory export")
        clauses.append("s.id=?")
        params.append(conditions["memory_source"])
    if "log_source" in args:
        # Paths and event record numbers can recur in multiple collected logs.
        conditions["log_source"] = _log_source(db, args["log_source"])
        clauses.append("s.id=?")
        params.append(conditions["log_source"])
    if "computer" in args:
        from .log_coverage import valid_computer
        computer = args["computer"]
        if not valid_computer(computer):
            raise ValueError("Use a recorded computer name of up to 255 characters without whitespace.")
        # NOCASE folds ASCII letters only. A suffix or a rename is not an alias.
        clauses.append(_event_test("json_type(e.details,'$.Computer')='text' "
                                   "AND json_extract(e.details,'$.Computer') COLLATE NOCASE=?"))
        params.append(computer)
        conditions["computer"] = computer
    if "provider" in args:
        provider = args["provider"]
        if not isinstance(provider, str) or not provider.strip() or len(provider) > 256 or not provider.isprintable():
            raise ValueError("Use a Windows event provider name of up to 256 printable characters.")
        # Keep the original spelling in the export.
        db.create_function("fold_provider", 1, _fold_provider, deterministic=True)
        clauses.append(_event_test("json_type(e.details,'$.Provider')='text' "
                                   "AND fold_provider(e.details -> '$.Provider')=?"))
        params.append(provider.casefold())
        conditions["provider"] = provider
    for key in ("kind", "activity", "status", "start", "end", "q", "file", "reference", "usn_file_id",
                "family", "event_id", "record_id", "principal", "ip", "detail"):
        value = args.get(key)
        if key in SOURCE_FILTERS and key in args and (not isinstance(value, str) or not value.strip()):
            raise ValueError("Use a nonempty text filter.")
        if not value:
            continue
        if key == "family":
            if value not in EVENT_FAMILIES:
                raise ValueError("Unknown Windows event family.")
            clauses.append(_event_test("json_type(e.details,'$.Category')='text' "
                                       "AND json_extract(e.details,'$.Category')=?"))
            params.append(value)
        elif key == "record_id":
            if not re.fullmatch(r"[0-9]{1,20}", value) or not 0 < int(value) < 2**64:
                raise ValueError("Use a positive Windows event record number.")
            # The JSON token preserves all UInt64 digits. json_extract converts
            # values above SQLite's signed integer limit to a rounded REAL.
            clauses.append(_event_test("""json_type(e.details,'$."Record ID"')='integer'
                                           AND (e.details -> '$."Record ID"')=?"""))
            params.append(str(int(value)))
        elif key == "event_id":
            codes = value.split(",")
            if len(codes) > 16 or any(not re.fullmatch(r"[0-9]{1,5}", code.strip())
                                      or int(code) > 65535 for code in codes):
                raise ValueError("Use up to 16 comma-separated Windows event IDs.")
            marks = ",".join("?" for _ in codes)
            clauses.append(_event_test(f"""json_type(e.details,'$."Event ID"')='integer'
                                            AND json_extract(e.details,'$."Event ID"') IN ({marks})"""))
            params.extend(int(code) for code in codes)
        elif key in ("principal", "ip"):
            value = _address(value.strip()) if key == "ip" else value.strip()
            clauses.append(_event_test("log_match(e.details,s.kind,?,?,e.path,e.action,e.time,e.locator)=1"))
            params.extend([key, value])
        elif key == "detail":
            # Details are stored as json.dumps output. Match an escaped fragment
            # so a Windows path or Unicode username isn't interpreted as SQL.
            clauses.append("instr(lower(e.details),?)")
            params.append(json.dumps(value)[1:-1].lower())
        elif key == "kind":
            if value not in case.READERS:
                raise ValueError("Unknown artifact source")
            clauses.append("s.kind=?")
            params.append(value)
        elif key == "status":
            if value not in STATUSES:
                raise ValueError("Unknown path status")
            clauses.append("h.status=?" if has_paths else "0")
            if has_paths:
                params.append(value)
        elif key == "activity" and value not in ("zone", "shortcut", "network"):
            if value not in ACTIONS:
                raise ValueError("Unknown activity")
            reasons = ACTIONS[value]
            # One USN record may carry multiple reason flags simultaneously.
            clauses.append("(" + " OR ".join("instr(e.action,?)" for _ in reasons) + ")")
            params.extend(reasons)
        elif key in ("start", "end"):
            value = _second(value)
            if key == "start":
                clauses.append("e.time >= ?")
                # The prefix includes .000000001Z as well as .0000000Z.
                params.append(value + ".0000000")
            else:
                clauses.append("e.time <= ?")
                params.append(value + ".9999999Z")
        elif key == "file":
            value = int(value)
            clauses.append("e.entity=(SELECT entity FROM files WHERE id=?)")
            params.append(value)
        elif key == "usn_file_id":
            value = value.lower()
            if not re.fullmatch(r"[0-9a-f]{32}", value) or value in case.readers.UNUSABLE_IDS:
                raise ValueError("Enter 32 hexadecimal digits from a USN v3 file ID, excluding all zeros or all Fs.")
            clauses.append("""s.kind='USN Journal' AND e.entity='usn3:'||s.id||':'||?""")
            params.append(value)
        elif key == "reference":
            if not re.fullmatch(r"[0-9]{1,15}:[0-9]{1,5}", value):
                raise ValueError("Use an NTFS record and sequence number, for example 8:3.")
            record, sequence = map(int, value.split(":"))
            if record >= 1 << 48 or sequence >= 1 << 16:
                raise ValueError("NTFS reference is out of range.")
            value = f"{record}:{sequence}"
            clauses.append("e.entity=?")
            params.append("ntfs:" + value)
        elif key == "q":
            # Match the name at this observation, not every alias for its file.
            db.create_function("fold_text", 1, str.casefold, deterministic=True)
            expr = "COALESCE(h.path,e.path)" if has_paths else "e.path"
            needles = case.path_needles(db, value)
            # Narrow by distinct paths before touching the journal. The final
            # condition below still checks each individual historical name.
            if (has_paths and len(needles[0]) >= 3 and not any(args.get(k) for k in
                    ("file", "reference", "start", "end", *SOURCE_FILTERS))
                    and args.get("kind") in (None, "", "MFT", "USN Journal")
                    and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='search_paths'").fetchone()):
                targets = " OR ".join("instr(folded,?)" for _ in needles)
                clauses.append(f"e.entity IN (SELECT entity FROM search_paths WHERE {targets})")
                params.extend(needles)
            clauses.append("(" + " OR ".join(f"instr(fold_text({expr}),?)" for _ in needles) + ")")
            params.extend(needles)
        conditions[key] = value
    if conditions.get("end") and conditions.get("start", "") > conditions["end"]:
        raise ValueError("End precedes start.")
    # Keep restricted event searches on by_source. A chronological scan here
    # can otherwise deserialize millions of unrelated MFT and USN rows.
    narrow = (activity_source or network or zone_only or links_only or conditions.get("kind") not in (None, "MFT", "USN Journal")
              or SOURCE_FILTERS.intersection(conditions))
    if times_only and not narrow and "kind" not in conditions:
        # Timestamp-only queries don't need per-row lookups in the source table.
        sql = " FROM events e" + join
    elif narrow and not {"file", "reference", "start", "end"}.intersection(conditions):
        sql = " FROM sources s CROSS JOIN events e ON s.id=e.source_id" + join
    else:
        sql = " FROM events e JOIN sources s ON s.id=e.source_id" + join
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    if times_only:
        return "SELECT e.time" + sql, sql, params, conditions
    select = f"""SELECT e.id, e.time, s.kind, e.action, e.name, e.path, e.entity,
                 {columns}, s.path AS source, e.locator, s.sha256, e.details, CAST(s.id AS TEXT) AS source_id"""
    if coordinates_only:
        # Keep the same joins, predicates and ordering without materializing event payloads.
        select = """SELECT e.id, e.time, s.id AS source_id, CASE WHEN typeof(s.sha256)='text'
                    AND length(CAST(s.sha256 AS BLOB))=64 THEN s.sha256 END AS sha256"""
    # With either bound present SQLite can use the partial index on dated records.
    tick = instants.order(db, "e.time")
    order = (f" ORDER BY {tick}, e.id" if "start" in conditions or "end" in conditions
             else f" ORDER BY e.time IS NULL, {tick}, e.id")
    return select + sql + (reg_order or order), sql, params, conditions


def page(db, args):
    select, tables, params, filters = _filter(db, args)
    offset = max(0, int(args.get("offset", 0)))
    if not filters and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='source_totals'").fetchone():
        total = db.execute("SELECT COALESCE(sum(n), 0) FROM source_totals").fetchone()[0]
    else:
        total = db.execute("SELECT count(*)" + tables, params).fetchone()[0]
    records = case.event_rows(db, select + " LIMIT ? OFFSET ?", (*params, PAGE_SIZE, offset))
    return {"total": total, "offset": offset, "page_size": PAGE_SIZE, "records": records}


def _tick(value):
    # Never let SQLite round the seventh fractional digit into the next second.
    delta = datetime.fromisoformat(value[:19]) - datetime.min
    return delta.days * 86400 + delta.seconds


def _stamp(second):
    # The last padded bucket can extend past the largest representable date.
    last = datetime.max.toordinal() * 86400 - 1
    return (datetime.min + timedelta(seconds=min(second, last))).isoformat(timespec="seconds")


def _distribution(bins, undated):
    counts = [row["count"] for row in bins]
    return {"bins": bins, "dated": sum(counts), "undated": undated, "peak": max(counts, default=0)}


class _TimeBins:
    """SQLite aggregate for expensive filters. Keep at most 64 counters, never a row list."""
    def __init__(self):
        self.width = 1
        self.counts = {}
        self.undated = 0

    def step(self, value):
        if value is None:
            self.undated += 1
            return
        key = _tick(value) // self.width
        if key in self.counts:
            self.counts[key] += 1
            return
        self.counts[key] = 1
        # Buckets share a fixed origin, so adjacent pairs can be merged
        # exactly, even when records arrive out of chronological order.
        while max(self.counts) - min(self.counts) >= 64:
            merged = {}
            for k, n in self.counts.items():
                merged[k // 2] = merged.get(k // 2, 0) + n
            self.counts = merged
            self.width *= 2

    def bins(self):
        if self.counts:
            for key in range(min(self.counts), max(self.counts) + 1):
                start = key * self.width
                yield {"start": _stamp(start), "end": _stamp(start + self.width - 1),
                       "count": self.counts.get(key, 0)}

    def finalize(self):
        return json.dumps(_distribution(list(self.bins()), self.undated))


def histogram(db, args):
    """Count all matching observations in closed, whole-second UTC intervals."""
    _, tables, params, filters = _filter(db, args, times_only=True)
    if filters.keys() - {"start", "end", "time_scope"}:
        # Apply the exact timeline predicates once. No second pass over details,
        # GROUP BY sort or temporary table containing millions of timestamps.
        db.create_aggregate("time_bins", 1, _TimeBins)
        raw = db.execute("SELECT time_bins(e.time)" + tables, params).fetchone()[0]
        return json.loads(raw) if raw else _distribution([], 0)

    # For all events or a simple date range, stay on the covering indexes.
    # Separate MIN and MAX queries are single index seeks on by_time.
    undated = 0
    if not filters or filters.get("time_scope") == "undated":
        undated = db.execute("SELECT count(*) FROM events WHERE (time IS NULL)=1").fetchone()[0]
        if filters:
            return _distribution([], undated)
    scope = tables + (" AND " if filters else " WHERE ") + "e.time IS NOT NULL"
    first = db.execute("SELECT min(e.time)" + scope, params).fetchone()[0]
    if first is None:
        return _distribution([], undated)
    last = db.execute("SELECT max(e.time)" + scope, params).fetchone()[0]
    grid = _TimeBins()
    grid.step(first)
    grid.step(last)
    bins = list(grid.bins())
    for row in bins:
        bounds = max(first, row["start"] + ".0000000"), min(last, row["end"] + ".9999999Z")
        row["count"] = db.execute("SELECT count(*) FROM events WHERE time>=? AND time<=?", bounds).fetchone()[0]
    return _distribution(bins, undated)


def _spreadsheet(value):
    # Excel and similar applications interpret these leading characters as formulas.
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@"))
                                   or value.startswith(("\t", "\n", "\r"))):
        return "'" + value
    return value


def review_rows(rows):
    """Keep streamed results in FIELDS order, with the same checks as case.event_rows."""
    kind = FIELDS.index("kind")
    details = FIELDS.index("details")
    source = FIELDS.index("source")
    for row in rows:
        if row[kind] == case.SRUM:
            row = list(row)
            row[details] = srum.review_text(row[details])
        elif row[kind] in case.configured_names.KINDS:
            row = list(row)
            row[details] = case.configured_names.review_text(row[kind], row[source], row[details])
        yield row


def export(db, args, fmt):
    """Return a bounded-memory iterator of UTF-8 bytes. Pagination never limits exports."""
    select, _, params, conditions = _filter(db, args)
    rows = review_rows(db.execute(select, params))
    if fmt == "csv":
        return _csv(rows)
    if fmt != "json":
        raise ValueError("Unsupported export type")
    context = {"strata": __version__, "exported_utc": datetime.now(timezone.utc).isoformat(),
               "filters": conditions, "case": case.summary(db)}
    return _json(context, rows)


def _csv(rows):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(FIELDS)
    yield b"\xef\xbb\xbf"
    for row in rows:
        writer.writerow(_spreadsheet(v) for v in row)
        if out.tell() >= 65536:
            yield out.getvalue().encode()
            out.seek(0)
            out.truncate(0)
    yield out.getvalue().encode()


def _json(context, rows):
    yield (json.dumps(context, ensure_ascii=False)[:-1] + ', "records": [\n').encode()
    prefix = ""
    batch = bytearray()
    for row in rows:
        record = dict(zip(FIELDS, row))
        record["details"] = json.loads(record["details"])
        batch.extend((prefix + json.dumps(record, ensure_ascii=False)).encode())
        prefix = ",\n"
        if len(batch) >= 65536:
            yield bytes(batch)
            batch.clear()
    yield bytes(batch) + b"\n]}\n"
