"""Compare Sysmon 3 UtcTime and packet clocks after selection. Never join identities."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime
import re

from . import evtx, packets, socket_packets

CONTEXT = (" Packet minus Sysmon UtcTime uses matching TCP or UDP endpoints in either order. "
           "The closest earlier, equal and later readings can be far apart. Logged UTC filters events "
           "but never replaces UtcTime. Verify host, capture, address reuse and clock accuracy. "
           "A shared pair cannot establish a connection, process identity or causation.")
_NS = 10**9


def candidate(data):
    provider = data.get("Provider")
    return (isinstance(provider, str) and provider.isascii() and provider.lower() == "microsoft-windows-sysmon"
            and type(data.get("Event ID")) is int and data["Event ID"] == 3 and evtx.sysmon_channel(data))


def event_pair(row, data):
    number = data.get("Record ID")
    if (row["action"] != "Network connection recorded" or type(number) is not int or not 0 < number < 2**64
            or row["locator"] != f"EVTX record {number} · event 3"
            or not isinstance(row["source"], str) or not row["source"]
            or not isinstance(row["sha256"], str) or not re.fullmatch("[0-9a-fA-F]{64}", row["sha256"])):
        return
    protocol = data.get("Protocol")
    if not isinstance(protocol, str) or not protocol.isascii() or protocol.upper() not in ("TCP", "UDP"):
        return
    fields = {"Protocol": protocol.upper()}
    for side in ("Source", "Destination"):
        port = data.get(side+"Port")
        if isinstance(port, str) and re.fullmatch("[1-9][0-9]{0,4}", port):
            port = int(port)
        fields[side+"Port"] = port
        fields[side+"Ip"] = data.get(side+"Ip")
    return socket_packets._pair(fields, True)


def _packet_ns(row):
    """Rebuild dated records from recorded clock fields. Do not borrow an adjacent packet's time."""
    d = row["details"]
    if not row["time"] or "Time status" in d:
        return
    block = d.get("Capture block")
    if block == "pcap":
        sec, frac = d.get("Recorded seconds", ""), d.get("Recorded fraction", "")
        if not all(re.fullmatch("[0-9]{1,10}", v) and int(v) < 2**32 for v in (sec, frac)):
            return
        units = d.get("Ticks per second")
        if units not in ("1000000", "1000000000"):
            return
        ticks = int(sec)*int(units)+int(frac)
        clock = packets._Clock(block, ticks, int(units), seconds=int(sec), fraction=int(frac))
    elif block == "pcapng enhanced":
        ticks = d.get("Recorded ticks", "")
        if not re.fullmatch("[0-9]{1,20}", ticks) or int(ticks) >= 2**64:
            return
        resolution = shift = None
        units = 10**6
        basis = d.get("Resolution basis", "")
        if basis != "pcapng default":
            if not re.fullmatch("if_tsresol 0x[0-9a-f]{2}", basis):
                return
            resolution = int(basis[-2:], 16)
            units = (2 if resolution & 128 else 10)**(resolution & 127)
        if d.get("Offset basis") == "if_tsoffset":
            value = d.get("Interface offset (s)", "")
            if not re.fullmatch("-?[0-9]{1,19}", value) or not -2**63 <= int(value) < 2**63:
                return
            shift = int(value)
        clock = packets._Clock(block, int(ticks), units, shift, resolution=resolution)
    else:
        return
    fields = {}
    stamp, ns = packets._time(clock, fields)
    if stamp == row["time"] and all(d.get(k) == str(v) for k, v in fields.items()):
        return ns


def _event_ns(row):
    d = row["details"]
    raw = d.get("UtcTime")
    stamp = evtx.sysmon_time(raw)
    if stamp:
        d["Sysmon UTC"] = stamp
        span = datetime.fromisoformat(stamp[:19]) - datetime(1970, 1, 1)
        return (span.days*86400 + span.seconds)*_NS + int(stamp[20:27])*100
    if "UtcTime" in d.get("Network fields omitted", "").split(", "):
        d["Clock comparison issue"] = "Ambiguous or omitted Sysmon UtcTime"
    else:
        d["Clock comparison issue"] = d.get("event_time_status") or "Missing Sysmon UtcTime"


def _seconds(ns):
    seconds, fraction = divmod(abs(ns), _NS)
    sign = "-" if ns < 0 else "+" if ns else ""
    return f"{sign}{seconds}.{fraction:09d}"


def _describe(rows, others, cases, label, flows=None):
    # Index distinct times, keeping every copy. A tie supplies a count and one
    # source example, never an implicit choice of a connection.
    # The endpoint index groups directions separately. Neither direction has
    # priority when timestamps tie or no usable clock is available.
    others = sorted(others, key=lambda item: (item[0]["case_index"], item[0]["id"]))
    by_time = defaultdict(list)
    for other, order, value in others:
        by_time[value].append((other, order))
    times = sorted(t for t in by_time if t is not None)
    forward = sum(order for _, order, _ in others)
    for row, order, value in rows:
        d = row["details"]
        stats = cases[row["case_index"]]
        d[label+" candidates"] = len(others)
        if not others:
            d["Packet clock review"] = "No matching packet"
            continue
        stats["clock_candidates"] += 1
        if flows is not None:
            d["Packet flows"] = flows
        same = forward if order else len(others)-forward
        d["Same endpoint order"] = same
        d["Reverse endpoint order"] = len(others)-same
        d[label+" clocks unresolved"] = len(by_time.get(None, []))
        if value is None or not times:
            d["Packet clock review"] = "Clock unresolved"
            stats["clock_unresolved"] += 1
            peer = others[0][0]
            d[label+" example"] = f"{chr(65+peer['case_index'])} · R{peer['id']}"
            continue
        d["Packet clock review"] = "Packet minus Sysmon UtcTime (s)"
        left, right = bisect_left(times, value), bisect_right(times, value)
        for role, index in (("Earlier", left-1), ("Equal", left if right > left else -1), ("Later", right)):
            if not 0 <= index < len(times):
                continue
            instant = times[index]
            peers = by_time[instant]
            example, orientation = peers[0]
            prefix = role+(" packet" if flows is not None else " Sysmon")
            d[prefix+" UTC"] = example["time"] if flows is not None else example["details"]["Sysmon UTC"]
            d[prefix+" delta (s)"] = _seconds(instant-value if flows is not None else value-instant)
            d[prefix+" (rows)"] = len(peers)
            d[prefix+" example"] = f"{chr(65+example['case_index'])} · R{example['id']}"
            d[prefix+" order"] = "Same" if orientation == order else "Reverse"


def annotate(events, endpoints, cases):
    if not events or not endpoints.has_packet:
        return False
    for stats in cases:
        stats.update(clock_candidates=0, clock_unresolved=0, clock_excluded=0)
    for row, issue in endpoints.excluded:
        if row["kind"] == packets.KIND:
            row["details"]["Packet clock review"] = issue
            cases[row["case_index"]]["clock_excluded"] += 1
    groups = defaultdict(list)
    for row, pair in events:
        if not pair:
            row["details"]["Packet clock review"] = "Unverified event or endpoints"
            cases[row["case_index"]]["clock_excluded"] += 1
            continue
        key, order = pair
        groups[key].append((row, order, _event_ns(row)))
    for key, records in groups.items():
        packets_by_order = endpoints.groups[key][1]
        frames, flows = [], set()
        for order, side in enumerate(packets_by_order):
            for row, source in side:
                value = _packet_ns(row)
                if value is None:
                    row["details"]["Clock comparison issue"] = (row["details"].get("Time status")
                                                               or "Capture clock unavailable or inconsistent")
                frames.append((row, order, value))
                flows.add((row["case_index"], source, row["details"]["Flow"]))
        _describe(records, frames, cases, "Packet", len(flows))
        _describe(frames, records, cases, "Sysmon")
    return True
