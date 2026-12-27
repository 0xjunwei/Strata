"""Bounded, read-only Sysmon process trees, scoped to one recorded computer."""
import json
import ntpath
import re
from bisect import bisect_left
from collections import Counter, defaultdict
from uuid import UUID

from . import boots, case, evtx
from .log_coverage import computer_key, correlation_computer_key, valid_computer
from .observables import windows_key
from .review import distinct_fields

PAGE = 20
DEPTH = 24
MAX_SCAN = 500_000
MAX_RECORDS = 50_000
MAX_TEXT = 64 * 1024 * 1024
MAX_HOSTS = 256


def _guid(value):
    if not evtx.recorded_guid(value):
        return ""
    guid = UUID(value)
    return str(guid) if guid.int else ""


def _text(fields, key):
    value = fields.get(key)
    return str(value).strip() if isinstance(value, (str, int)) and not isinstance(value, bool) else ""


def _image(fields, key):
    value = fields.get(key)
    return value if isinstance(value, str) and value not in ("", "-") else ""


def _image_warning(created, reported):
    if not created or not reported:
        return "Image comparison incomplete. A path is missing."
    if windows_key(created.replace("/", "\\")) != windows_key(reported.replace("/", "\\")):
        return "Image paths differ. Compare both source records."
    return ""


def _pid(fields, key):
    value = _text(fields, key)
    if re.fullmatch(r"[0-9]{1,10}|0[xX][0-9a-fA-F]{1,8}", value):
        number = int(value, 16 if value.lower().startswith("0x") else 10)
        if number <= 0xffffffff:
            return str(number)
    return ""


def _observations(db, warnings):
    # Use the existing source_id index. Do not scan the NTFS timeline or assume
    # that the log has its original filename. Verify actual provider and ID below.
    sources = "SELECT id FROM sources WHERE kind=?"
    partial = db.execute(f"SELECT 1 FROM events WHERE source_id IN ({sources}) LIMIT 1 OFFSET ?",
                         (case.EVENTS, MAX_SCAN)).fetchone()
    events = f"SELECT id, time, details, action FROM events WHERE source_id IN ({sources})"
    params = [case.EVENTS]
    if partial:
        # A large Security log must not crowd out a named Sysmon log. This
        # order is only a scan priority. It cannot establish the provider.
        warnings.append(f"Partial case view. Scanned up to {MAX_SCAN:,} Windows events, Sysmon logs first.")
        events = """SELECT e.id, e.time, e.details, e.action FROM
                    (SELECT id FROM sources WHERE kind=?
                     ORDER BY instr(lower(path),'sysmon')=0,id LIMIT -1) s
                    CROSS JOIN events e ON e.source_id=s.id LIMIT ?"""
        params.append(MAX_SCAN)
    sql = f"""SELECT id, time, details, action FROM ({events}) WHERE action IN (?,?,?) LIMIT ?"""
    params.extend((evtx.SYSMON[1][1], evtx.SYSMON[3][1], evtx.SYSMON[5][1], MAX_RECORDS + 1))
    bad = unknown = size = 0
    for i, (eid, timestamp, raw, action) in enumerate(db.execute(sql, params)):
        size += len(raw or "")
        if i >= MAX_RECORDS or size > MAX_TEXT:
            warnings.append("Partial case view. The event or memory limit was reached.")
            break
        try:
            d = json.loads(raw, object_pairs_hook=distinct_fields)
        except (ValueError, TypeError, RecursionError):
            bad += 1
            continue
        if not isinstance(d, dict) or not isinstance(eid, int) or not 0 < eid < 2**53:
            bad += 1
            continue
        code = _text(d, "Event ID")
        if _text(d, "Provider").casefold() != "microsoft-windows-sysmon" or code not in ("1", "3", "5"):
            continue
        if action != evtx.SYSMON[int(code)][1] or not evtx.sysmon_channel(d):
            bad += 1
            continue
        host = d.get("Computer")
        if not valid_computer(host):
            unknown += 1
            continue
        if not isinstance(timestamp, str):
            timestamp = None
        if code == "3":
            d = evtx.network_observation(d)
        image = _image(d, "Image")
        node = {"id": eid, "record_id": _text(d, "Record ID"), "time": timestamp, "computer": host,
                "image": image, "name": ntpath.basename(image), "user": _text(d, "User"),
                "pid": _pid(d, "ProcessId"), "guid": _guid(d.get("ProcessGuid")),
                **evtx.clock_citation(d)}
        if code == "5":
            node["terminated"] = True
        elif code == "1":
            node.update(parent_guid=_guid(d.get("ParentProcessGuid")), parent_pid=_pid(d, "ParentProcessId"),
                        parent_image=_image(d, "ParentImage"))
        else:
            node.update(protocol=_text(d, "Protocol"), initiated=evtx.network_flag(d),
                        source_ip=_text(d, "SourceIp"), source_port=_text(d, "SourcePort"),
                        destination_ip=_text(d, "DestinationIp"), destination_port=_text(d, "DestinationPort"),
                        destination_host=_text(d, "DestinationHostname"),
                        omitted=_text(d, "Network fields omitted"))
        yield host, node
    if unknown:
        warnings.append(f"Excluded {unknown:,} records without a usable computer name.")
    if bad:
        warnings.append(f"Excluded {bad:,} malformed records.")


class _Lifetime:
    """Index one computer and one clock. PID boundaries can only contradict a GUID link."""

    def __init__(self, processes, terminations, resolve, time):
        self.time = time
        self.starts = defaultdict(list)
        self.pid_exits = defaultdict(list)
        self.exits = {}
        for p in processes:
            if p["pid"] not in ("", "0") and (stamp := time(p)):
                self.starts[p["pid"]].append((stamp, p["id"]))
        for stop in terminations:
            stamp = time(stop)
            if not stamp:
                continue
            candidate = (stamp, stop["id"])
            if stop["pid"] not in ("", "0"):
                self.pid_exits[stop["pid"]].append(candidate)
            match, _ = resolve(stop["guid"], stop["pid"])
            if match:
                key = match["id"]
                self.exits[key] = min(candidate, self.exits.get(key, candidate))
        for index in (self.starts, self.pid_exits):
            for group in index.values():
                group.sort()

    def reversed_exit(self, process):
        stop = self.exits.get(process["id"])
        if stop and (created := self.time(process)) and stop[0] < created:
            return stop[1]

    def conflict(self, owner, event, pid, role):
        created, when = self.time(owner), self.time(event)
        if not when:
            return None
        if created and when < created:
            return f"{role} predates recorded process creation", owner["id"]
        # A GUID-specific exit can contradict a link even without a start time.
        stop = self.exits.get(owner["id"])
        if stop and when > stop[0]:
            return f"{role} follows recorded process termination", stop[1]
        if not created:
            return None
        starts = self.starts.get(pid, ())
        # A second start at the same tick competes regardless of import order.
        # Skip only the proposed owner. Without a creation PID it may be absent from this index.
        pos = bisect_left(starts, created, key=lambda row: row[0])
        if pos < len(starts) and starts[pos][1] == owner["id"]:
            pos += 1
        if pos < len(starts) and when >= starts[pos][0]:
            if starts[pos][0] == created:
                return "another creation with this PID at the same time as process creation", starts[pos][1]
            return f"later creation with this PID at or before the {role}", starts[pos][1]
        exits = self.pid_exits.get(pid, ())
        pos = bisect_left(exits, created, key=lambda row: row[0])
        if pos < len(exits) and when > exits[pos][0]:
            if exits[pos][0] == created:
                return "exit with this PID at the same time as process creation", exits[pos][1]
            return f"recorded exit with this PID before the {role}", exits[pos][1]
        return None


def _link(processes, endpoints, terminations, *, startup, host):
    """No fallback to PID, image, timestamp, user or a GUID on another computer."""
    if not host:
        # Preserve the literal selection without assigning GUIDs between
        # events from computers that cannot be distinguished.
        reason = "unusable computer name"
        for process in processes:
            process.update(child_count=0, network_count=0, identity_warning=reason)
        for event in endpoints:
            event["reason"] = reason
        return {}, {p["id"]: reason for p in processes}, defaultdict(list), defaultdict(list), endpoints

    ids = Counter(p["guid"] for p in processes if p["guid"])
    unique = {p["guid"]: p for p in processes if ids[p["guid"]] == 1}
    parents, gaps = {}, {}
    children, traffic, unlinked = defaultdict(list), defaultdict(list), []

    def resolve(guid, pid):
        if not guid:
            return None, "missing or invalid GUID"
        if ids[guid] > 1:
            return None, "multiple creation events share this GUID"
        if guid not in unique:
            return None, "no creation event for this GUID"
        match = unique[guid]
        if pid and match["pid"] and pid != match["pid"]:
            return None, "conflicting PIDs for this GUID"
        return match, ""

    # A separate Sysmon clock can veto a match, never fill a gap in logged UTC.
    logged = _Lifetime(processes, terminations, resolve, lambda row: boots.logged_utc(row["time"]))
    payload = _Lifetime(processes, terminations, resolve, lambda row: evtx.sysmon_time(row["event_time_raw"]))

    def conflict(owner, event, role="connection"):
        if "identity_conflict_id" in owner:
            return owner["identity_warning"], owner["identity_conflict_id"]
        created, when = logged.time(owner), logged.time(event)
        if when and created and startup:
            if crossing := startup.first_between(host, created, when):
                return f"Logged UTC · startup at or between process creation and {role}", crossing[1]
        # For a child, only ParentProcessId can describe the proposed owner.
        pid = owner["pid"] or event.get("parent_pid", event["pid"])
        if boundary := logged.conflict(owner, event, pid, role):
            return "Logged UTC · " + boundary[0], boundary[1]
        if boundary := payload.conflict(owner, event, pid, role):
            return "Sysmon UtcTime · " + boundary[0], boundary[1]
        if not created or not when:
            event["lifetime_warning"] = "GUID lead only. Missing logged UTC prevents a full lifetime check."
        elif created == when:
            event["lifetime_warning"] = "GUID lead only. Equal logged times cannot establish order."

    for p in processes:
        p["identity_warning"] = resolve(p["guid"], p["pid"])[1]
        # A conflicting exit for this unique GUID cannot be repaired by a
        # second, later exit. Retain both source events for inspection.
        for index, basis in ((logged, "Logged UTC"), (payload, "Sysmon UtcTime")):
            if stop := index.reversed_exit(p):
                p["identity_warning"] = f"{basis} · termination for this GUID predates process creation"
                p["identity_conflict_id"] = stop
                break
        parent, reason = resolve(p["parent_guid"], p["parent_pid"])
        if parent:
            parents[p["id"]] = parent
        else:
            gaps[p["id"]] = reason

    # Quarantine cyclic links before building either direction of the tree.
    done = set()
    for p in processes:
        node, chain = p["id"], {}
        while node in parents and node not in done:
            if node in chain:
                for cyclic in list(chain)[chain[node]:]:
                    del parents[cyclic]
                    gaps[cyclic] = "cycle in recorded parent GUIDs"
                break
            chain[node] = len(chain)
            node = parents[node]["id"]
        done.update(chain)
    for p in processes:
        if parent := parents.get(p["id"]):
            if boundary := conflict(parent, p, "child creation"):
                gaps[p["id"]], p["parent_conflict_id"] = boundary
                del parents[p["id"]]
            else:
                if warning := _image_warning(parent["image"], p["parent_image"]):
                    p["parent_image_warning"] = warning
                children[parent["id"]].append(p)
    for event in endpoints:
        owner, reason = resolve(event["guid"], event["pid"])
        if owner and (boundary := conflict(owner, event)):
            reason, event["conflict_id"] = boundary
            owner = None
        if owner:
            if warning := _image_warning(owner["image"], event["image"]):
                event["image_warning"] = warning
            traffic[owner["id"]].append(event)
        else:
            event["reason"] = reason
            unlinked.append(event)
    for p in processes:
        p["child_count"] = len(children[p["id"]])
        p["network_count"] = len(traffic[p["id"]])
    return parents, gaps, children, traffic, unlinked


def _matches(p, links, text):
    if not text:
        return True
    if text.isascii() and text.isdigit():
        return str(int(text)) == p["pid"]
    if any(text in p[field].casefold() for field in ("guid", "image", "user")):
        return True
    return any(text in e[field].casefold() for e in links
               for field in ("source_ip", "destination_ip", "destination_host"))


def page(db, args):
    text = args.get("q", "").strip().casefold()
    if len(text) > 512:
        raise ValueError("Use a shorter search.")
    text = _guid(text) or text.replace("/", "\\")
    chosen = int(args["id"]) if args.get("id") else None
    host = computer_key(args.get("host"))
    if args.get("host") and not host:
        raise ValueError("Unknown computer.")
    warnings, names, groups = [], {}, defaultdict(list)
    terminations = defaultdict(list)
    for name, node in _observations(db, warnings):
        key = computer_key(name)
        if node.get("terminated"):
            terminations[key].append(node)
            continue
        if key not in names and len(names) >= MAX_HOSTS:
            warnings.append("Partial case view. The computer limit was reached.")
            break
        names.setdefault(key, name)
        groups[key].append(node)
        if not host and node["id"] == chosen:
            host = key
    host = host or min(names, default="")
    if host and host not in names:
        raise ValueError("Unknown computer.")
    rows = sorted(groups[host], key=lambda n: (boots.logged_utc(n["time"]) or "~", n["id"]))
    processes = [n for n in rows if "parent_guid" in n]
    endpoints = [n for n in rows if "protocol" in n]
    scope = correlation_computer_key(host, exact=True)
    if host and not scope:
        warnings.append("Unusable computer name. Records with this label may come from different computers. "
                        "Parent and network links are unavailable.")
    startup = boots.boundaries(db, exact=True) if scope else None
    if startup and startup.has_undated(scope):
        warnings.append(boots.UNDATED_STARTUP)
    parents, gaps, children, traffic, unlinked = _link(
        processes, endpoints, terminations[host], startup=startup, host=scope)
    connected = str(args.get("connected", "")) == "1"
    matches = [p for p in reversed(processes) if (p["network_count"] or not connected)
               and _matches(p, traffic[p["id"]], text)]
    result = {
        "host": names.get(host, ""), "hosts": [names[key] for key in sorted(names)], "host_usable": bool(scope),
        "warnings": warnings, "page_size": PAGE, "total": len(matches),
        "process_count": len(processes), "connection_count": len(endpoints),
        "gap_count": len(gaps), "ancestors": [], "gap": "",
    }

    def section(key, offset_key, items):
        offset = max(0, int(args.get(offset_key, 0)))
        offset = min(offset, (max(0, len(items) - 1) // PAGE) * PAGE)
        result[key] = items[offset:offset + PAGE]
        result[offset_key] = offset

    section("matches", "offset", matches)
    selected = next(iter(result["matches"]), None)
    if chosen is not None:
        selected = next((p for p in processes if p["id"] == chosen), None)
        if not selected:
            raise ValueError("Choose a process creation record on the selected computer.")
    result["selected"] = selected
    if selected:
        node = selected
        while node["id"] in parents and len(result["ancestors"]) < DEPTH:
            node = parents[node["id"]]
            result["ancestors"].append(node)
        result["ancestors"].reverse()
        if node["id"] in parents:
            result["gap"] = "Ancestor display limit reached. Select the oldest visible ancestor to continue."
        elif node["id"] in gaps:
            result["gap"] = "Parent unresolved · " + gaps[node["id"]]
    section("children", "child_offset", children[selected["id"]] if selected else [])
    section("network", "network_offset", traffic[selected["id"]] if selected else [])
    section("unlinked", "unlinked_offset", unlinked)
    result["unlinked_count"] = len(unlinked)
    return result
