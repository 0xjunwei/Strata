"""Compare filtered memory sockets with packet headers. No lookup, clock join or PID join."""
from collections import defaultdict
import ipaddress
import re

from . import memory, packets

MODES = ("network", "ip", "tcp")
CONTEXT = (" Compare the protocol and both address/port pairs across the selected rows only. "
           "Local and foreign refer to the socket export. A match does not establish a shared host, "
           "session, process or time. Check namespace, address translation and endpoint reuse. "
           "Flow counts include copies and isolated undated packets.")
_OVERHEAD = {"pcap": 16, "pcapng simple": 16, "pcapng enhanced": 32}
_HASH = re.compile("[0-9a-fA-F]{64}")
_PROTO = re.compile(r"(TCP|UDP)(?:v([46]))?", re.I | re.ASCII)


def _pair(data, packet):
    protocol = data.get("Protocol")
    match = _PROTO.fullmatch(protocol) if isinstance(protocol, str) else None
    if not match or packet and protocol not in ("TCP", "UDP"):
        return
    fields = (("SourceIp", "SourcePort"), ("DestinationIp", "DestinationPort")) if packet else (
        ("Local address", "Local port"), ("Foreign address", "Foreign port"))
    ends = []
    for addr, port in fields:
        raw, number = data.get(addr), data.get(port)
        if (not isinstance(raw, str) or len(raw) > 45 or "%" in raw
                or type(number) is not int or not 1 <= number <= 65535):
            return
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return
        if ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
            return
        ends.append((ip, number))
    left, right = ends
    version = left[0].version
    if (version != right[0].version or left == right or match[2] and int(match[2]) != version
            or data.get("Family") not in (None, "AF_INET" if version == 4 else "AF_INET6")):
        return
    # Sorting makes the key independent of arrival order. Preserve which end
    # was local (socket) or source (packet) to distinguish the two directions.
    return (match[1].upper(), *sorted(ends)), left < right


def _cited(row, data, packet, size):
    source, digest, locator = (row[k] for k in ("source", "sha256", "locator"))
    if (type(size) is not int or size <= 0 or not isinstance(source, str) or not source
            or not isinstance(digest, str) or not _HASH.fullmatch(digest) or not isinstance(locator, str)):
        return False
    if packet:
        offset = re.fullmatch(r"Packet offset ([0-9]{1,19}) · interface ([0-9]{1,10}:[0-9]{1,10})", locator)
        count, digest = data.get("Captured bytes"), data.get("Packet SHA-256")
        # The packet locator addresses a record/block header, before the captured frame.
        block = data.get("Capture block")
        overhead = _OVERHEAD.get(block) if isinstance(block, str) else None
        return (offset and offset[2] == data.get("Interface") and type(count) is int and overhead
                and 0 < count <= packets.LIMIT and 24 <= int(offset[1]) <= size-count-overhead
                and type(data.get("Transport payload bytes")) is int and 0 <= data["Transport payload bytes"] <= count
                and isinstance(digest, str) and _HASH.fullmatch(digest)
                and type(data.get("Flow")) is int and 0 < data["Flow"] < 2**63
                and data.get("Direction") in ("A to B", "B to A"))
    span = memory.csv_citation(data)
    local, foreign = (memory._endpoint(data[side+" address"], data[side+" port"]) for side in ("Local", "Foreign"))
    return (row["path"] == f"{data['Protocol']} · Local {local} · Foreign {foreign}"
            and span and locator == f"CSV row {span['CSV first line']}"
            and int(span["CSV byte offset"])+span["CSV row bytes"] <= size
            and data.get("Direction") == "Not recorded"
            and data.get("CSV method") in ("netstat", "netscan", "sockstat"))


def _describe(groups, peers, cases, label, flows=None):
    """One citation per orientation, including the number of alternatives."""
    total = len(peers[0]) + len(peers[1])
    for order, rows in enumerate(groups):
        fields = {label+" rows": total}
        if not total:
            fields["Endpoint comparison"] = "No matching "+label.lower()
        else:
            if flows is not None:
                fields["Capture flows"] = flows
                multiple = "Multiple flows" if flows > 1 else None
            else:
                multiple = "Multiple socket rows" if total > 1 else None
            fields["Endpoint comparison"] = multiple or "Endpoint match"
            for role, candidates in (("source", peers[order]), ("destination", peers[1-order])):
                if candidates:
                    example, _ = candidates[0]
                    key = "Local matches packet "+role
                    fields[key+" (rows)"] = len(candidates)
                    fields[key+" example"] = f"{chr(65+example['case_index'])} · R{example['id']}"
        for row, source in rows:
            row["details"].update(fields)
            row["details"]["Endpoint source ID"] = str(source)
            if total:
                cases[row["case_index"]]["endpoint_matches"] += 1


class Comparison:
    """Store two orientations on each side of a tuple, never the cartesian product."""

    def __init__(self):
        self.groups = defaultdict(lambda: ([[], []], [[], []]))
        self.excluded = []
        self.has_socket = False
        self.has_packet = False

    def collect(self, row, data, source_id, size):
        packet = row["kind"] == packets.KIND
        if not packet and row["action"] != memory.NETWORK:
            return
        self.has_socket |= not packet
        self.has_packet |= packet
        pair = _pair(data, packet)
        if not pair:
            self.excluded.append((row, "Incomplete or ambiguous endpoints"))
        elif not _cited(row, data, packet, size):
            self.excluded.append((row, "Unverified source citation"))
        else:
            key, order = pair
            self.groups[key][packet][order].append((row, source_id))

    def annotate(self, cases):
        if not (self.has_socket and self.has_packet):
            return False
        for case in cases:
            case.update(endpoint_matches=0, endpoint_excluded=0)
        for row, issue in self.excluded:
            row["details"]["Endpoint comparison"] = issue
            cases[row["case_index"]]["endpoint_excluded"] += 1
        for sockets, frames in self.groups.values():
            flows = {(r["case_index"], source, r["details"]["Flow"]) for side in frames for r, source in side}
            _describe(sockets, frames, cases, "Packet", len(flows))
            _describe(frames, sockets, cases, "Socket")
        return True
