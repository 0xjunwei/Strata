"""Compare filtered memory sockets with packet headers. No lookup, clock join or PID join."""
from collections import defaultdict
import ipaddress
import ntpath
import re

from . import memory, packets

MODES = ("network", "ip", "tcp")
CONTEXT = (" Compare the protocol and both address/port pairs across the selected rows only. "
           "Local and foreign refer to the socket export. A match does not establish a shared host, "
           "session, process or time. Check namespace, address translation and endpoint reuse. "
           "Flow counts include copies and isolated undated packets. Compare NetNS only within one Linux "
           "export and local endpoint. A packet cannot identify the namespace.")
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


def _netns(row, data):
    """Only compare positive, typed namespace IDs from undated Linux sockstat observations."""
    plugin = memory._SOCKET_FILE.search(ntpath.basename(row["source"]).casefold())
    number = data.get("NetNS")
    if (plugin and plugin[1] and data.get("Platform") == "Linux" and data.get("CSV method") == "sockstat"
            and row["time"] is None and type(number) is int and 0 < number < 2**32
            and type(row["id"]) is int and 0 < row["id"] < 2**53
            and data.get("Family") in ("AF_INET", "AF_INET6")
            and (data["Protocol"], data.get("Socket type")) in (("TCP", "STREAM"), ("UDP", "DGRAM"))):
        return str(number)


def _references(rows):
    """A repeated or overlapping CSV citation cannot independently support a second value."""
    examples = {}
    missing = end = last = 0
    for row, number in sorted(rows, key=lambda item: int(item[0]["details"]["CSV byte offset"])):
        fields = row["details"]
        start = int(fields["CSV byte offset"])
        if start < end or fields["CSV first line"] <= last:
            return {}, len(rows)
        end = start + fields["CSV row bytes"]
        last = fields["CSV last line"]
        if number:
            examples.setdefault(number, f"{chr(65+row['case_index'])} · R{row['id']}")
        else:
            missing += 1
    return examples, missing


def _namespace_fields(multiple, missing):
    fields = {}
    if multiple:
        fields["Namespace review"] = "Different NetNS values"
        fields["NetNS groups with differences"] = multiple
    if missing:
        fields.setdefault("Namespace review", "NetNS unresolved")
        fields["Unresolved NetNS rows"] = missing
    return fields


def _namespaces(sockets, frames, namespaces, cases):
    if not namespaces or not any(frames):
        return
    # The same numbers can occur on different hosts. A server and client
    # can also inhabit different namespaces without competing for a packet end.
    groups = defaultdict(list)
    for order, side in enumerate(sockets):
        for row, source in side:
            key = row["case_index"], row["id"]
            if key in namespaces:
                groups[row["case_index"], source, order].append((row, namespaces[key]))
    if not groups:
        return
    conflicts = unresolved = 0
    sample = {}
    sample_order = None
    for (index, source, order), rows in groups.items():
        examples, missing = _references(rows)
        multiple = len(examples) > 1
        conflicts += multiple
        unresolved += missing
        fields = _namespace_fields(int(multiple), missing)
        fields["Distinct NetNS values"] = len(examples)
        if multiple:
            # Keep at most two contrasting examples per packet, and one alternative
            # per socket. All observations retain their own independent citations.
            choices = iter(examples.items())
            first, second = next(choices), next(choices)
            if not sample:
                sample = {"NetNS example source ID": str(source), "NetNS values in example group": len(examples),
                          "First NetNS": first[0], "First NetNS example": first[1],
                          "Second NetNS": second[0], "Second NetNS example": second[1]}
                sample_order = order
        for row, number in rows:
            details = row["details"]
            details.update(fields)
            if multiple and number:
                different, ref = second if number == first[0] else first
                details.update({"Alternative NetNS": different, "Alternative NetNS example": ref})
            if multiple:
                cases[index]["namespace_conflicts"] += 1
    fields = _namespace_fields(conflicts, unresolved)
    fields["NetNS comparison groups"] = len(groups)
    for order, side in enumerate(frames):
        for row, _ in side:
            row["details"].update(fields)
            if sample:
                row["details"].update(sample)
                row["details"]["NetNS local matches"] = "source" if order == sample_order else "destination"
                cases[row["case_index"]]["namespace_conflicts"] += 1


class Comparison:
    """Store two orientations on each side of a tuple, never the cartesian product."""

    def __init__(self):
        self.groups = defaultdict(lambda: ([[], []], [[], []]))
        self.excluded = []
        self.namespaces = {}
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
            if not packet and data.get("CSV method") == "sockstat":
                self.namespaces[row["case_index"], row["id"]] = _netns(row, data)

    def annotate(self, cases):
        if not (self.has_socket and self.has_packet):
            return False
        for case in cases:
            case.update(endpoint_matches=0, endpoint_excluded=0, namespace_conflicts=0)
        for row, issue in self.excluded:
            row["details"]["Endpoint comparison"] = issue
            cases[row["case_index"]]["endpoint_excluded"] += 1
        for sockets, frames in self.groups.values():
            flows = {(r["case_index"], source, r["details"]["Flow"]) for side in frames for r, source in side}
            _describe(sockets, frames, cases, "Packet", len(flows))
            _describe(frames, sockets, cases, "Socket")
            _namespaces(sockets, frames, self.namespaces, cases)
        return True
