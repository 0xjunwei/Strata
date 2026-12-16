"""Bounded, read-only Sysmon process trees, scoped to one recorded computer."""
import json
import ntpath
import re
from collections import Counter, defaultdict
from uuid import UUID

from . import case, evtx

PAGE = 20
DEPTH = 24
MAX_SCAN = 500_000
MAX_RECORDS = 50_000
MAX_TEXT = 64 * 1024 * 1024
MAX_HOSTS = 256


def _guid(value):
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]
    if not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-fA-F]{32}", text):
        return ""
    guid = UUID(text)
    return str(guid) if guid.int else ""


def _text(fields, key):
    value = fields.get(key)
    return str(value).strip() if isinstance(value, (str, int)) and not isinstance(value, bool) else ""


def _pid(fields, key):
    value = _text(fields, key)
    if re.fullmatch(r"[0-9]{1,10}|0[xX][0-9a-fA-F]{1,8}", value):
        return str(int(value, 16 if value.lower().startswith("0x") else 10))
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
    sql = f"""SELECT id, time, details FROM ({events}) WHERE action IN (?,?) LIMIT ?"""
    params.extend((evtx.SYSMON[1][1], evtx.SYSMON[3][1], MAX_RECORDS + 1))
    bad = unknown = size = 0
    for i, (eid, timestamp, raw) in enumerate(db.execute(sql, params)):
        size += len(raw or "")
        if i >= MAX_RECORDS or size > MAX_TEXT:
            warnings.append("Partial case view. The event or memory limit was reached.")
            break
        try:
            d = json.loads(raw)
        except (ValueError, TypeError, RecursionError):
            bad += 1
            continue
        if not isinstance(d, dict) or not isinstance(eid, int) or not 0 < eid < 2**53:
            bad += 1
            continue
        code = _text(d, "Event ID")
        if _text(d, "Provider").casefold() != "microsoft-windows-sysmon" or code not in ("1", "3"):
            continue
        host = _text(d, "Computer")
        if not host or host == "-" or len(host) > 255 or not host.isprintable():
            unknown += 1
            continue
        if not isinstance(timestamp, str):
            timestamp = None
        image = _text(d, "Image")
        node = {"id": eid, "record_id": _text(d, "Record ID"), "time": timestamp,
                "image": image, "name": ntpath.basename(image), "user": _text(d, "User"),
                "pid": _pid(d, "ProcessId"), "guid": _guid(d.get("ProcessGuid"))}
        if code == "1":
            node.update(parent_guid=_guid(d.get("ParentProcessGuid")), parent_pid=_pid(d, "ParentProcessId"),
                        parent_image=_text(d, "ParentImage"))
        else:
            node.update(protocol=_text(d, "Protocol"), initiated=_text(d, "Initiated"),
                        source_ip=_text(d, "SourceIp"), source_port=_text(d, "SourcePort"),
                        destination_ip=_text(d, "DestinationIp"), destination_port=_text(d, "DestinationPort"),
                        destination_host=_text(d, "DestinationHostname"))
        yield host, node
    if unknown:
        warnings.append(f"Excluded {unknown:,} records without a usable computer name.")
    if bad:
        warnings.append(f"Excluded {bad:,} malformed records.")


def _link(processes, endpoints):
    """No fallback to PID, image, timestamp, user or a GUID on another computer."""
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

    for p in processes:
        p["identity_warning"] = resolve(p["guid"], p["pid"])[1]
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
        if p["id"] in parents:
            children[parents[p["id"]]["id"]].append(p)
    for event in endpoints:
        owner, reason = resolve(event["guid"], event["pid"])
        if owner:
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
    host = args.get("host", "").strip().casefold()
    warnings, names, groups = [], {}, defaultdict(list)
    for name, node in _observations(db, warnings):
        key = name.casefold()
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
    rows = sorted(groups[host], key=lambda n: (n["time"] is None, n["time"], n["id"]))
    processes = [n for n in rows if "parent_guid" in n]
    endpoints = [n for n in rows if "protocol" in n]
    parents, gaps, children, traffic, unlinked = _link(processes, endpoints)
    connected = str(args.get("connected", "")) == "1"
    matches = [p for p in reversed(processes) if (p["network_count"] or not connected)
               and _matches(p, traffic[p["id"]], text)]
    result = {
        "host": names.get(host, ""), "hosts": [names[key] for key in sorted(names)],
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
