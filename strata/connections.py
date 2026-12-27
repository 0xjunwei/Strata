"""Corroborate remote sessions in two independently indexed case databases."""
from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict, defaultdict
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from heapq import merge
from ipaddress import ip_address
from itertools import islice
import hashlib
import json
import ntpath
import re
from pathlib import Path

from . import __version__, boots, case, clock, evtx, observables
from .lineage import _guid
from .log_coverage import correlation_computer_key, local_computer_key
from .manager import readonly
from .review import distinct_fields

SYSMON = "microsoft-windows-sysmon"
SECURITY = "microsoft-windows-security-auditing"
WINRM = "microsoft-windows-winrm"
LSM = "microsoft-windows-terminalservices-localsessionmanager"
RCM = "microsoft-windows-terminalservices-remoteconnectionmanager"
CLIENT = {**dict.fromkeys(evtx.RDP_CLIENT_PROVIDERS, (1024, 1102, 1025)), WINRM: (6,), SYSMON: (3,)}
SERVER = {LSM: (21, 25), RCM: (1149,), WINRM: (91,), SYSMON: (3,)}
CONTEXT = {SECURITY: (4624, 4634, 4769)}
CLIENT_CONTEXT = {SYSMON: (22,), SECURITY: (4648,)}
LIMIT = 50000
ANCHORS = 1000
RDP_INCOMPLETE = "Remote authentication • incomplete account qualifiers"
RDP_CONFLICT = "Account qualifiers differ • context only"


def _supported_event(provider, code, action, fields):
    """Use the same event roles for cross-case matches and single-case leads."""
    category, expected = evtx.PROVIDERS[provider][code]
    raw = fields.get("Provider")
    if (not isinstance(raw, str) or not raw.isascii() or raw.lower() != provider
            or str(fields.get("Event ID")) != str(code)
            or fields.get("Category", category) != category or action != expected):
        return False
    if provider == SECURITY:
        return evtx.security_channel(fields)
    if provider == SYSMON:
        return evtx.sysmon_channel(fields)
    # ClientActiveXCore writes to the RDPClient operational log. A legacy
    # record may lack a channel, but a conflicting one cannot support a link.
    channel = fields.get("Channel")
    log = ("microsoft-windows-terminalservices-rdpclient"
           if provider in evtx.RDP_CLIENT_PROVIDERS else provider)
    return channel is None or (isinstance(channel, str) and channel.isascii()
                               and channel.lower() == log + "/operational")


def _access_image(value):
    """Use the same complete image in access leads, process citations and comparisons."""
    if not value or evtx._image_name(value) != value:
        return ""
    drive, tail = ntpath.splitdrive(value)
    if drive.startswith("\\\\") and not observables.link_share(drive):
        return ""
    parts = tail.removeprefix("\\").split("\\")
    return parts[-1] if all(observables.windows_component(part, 255) for part in parts) else ""


def _ip(value):
    if not isinstance(value, str) or "%" in value:
        return ""
    try:
        addr = ip_address(value)
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if not (addr.is_loopback or addr.is_unspecified or addr.is_multicast):
            return str(addr)
    except ValueError:
        pass
    return ""


def _number(value):
    text = str(value)
    if re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", text):
        return int(text, 16)
    return int(text) if re.fullmatch(r"[0-9]{1,20}", text) else 0


def _host(value):
    return local_computer_key(value)


def _target(value):
    """Parse an RDP host and optional decimal TCP port without resolving names."""
    if not isinstance(value, str):
        return None
    if address := _ip(value):
        # An unbracketed IPv6 literal includes its final group.
        return address, 3389
    match = re.fullmatch(r"(?:\[([^\[\]]+)\]|([^:\[\]\s]+))(?::([0-9]{1,5}))?", value)
    if not match:
        return None
    literal, name, suffix = match.groups()
    host = _ip(literal) if literal else _host(name)
    port = int(suffix) if suffix else 3389
    if host and 1 <= port <= 65535:
        return host, port
    return None


def _single(items):
    found = None
    for item in items:
        if found is not None:
            return None
        found = item
    return found


@dataclass(slots=True)
class Event:
    id: int
    time: str | None
    when: int | None  # 100 ns ticks, preserving the final FILETIME digit
    segment: int | None
    source: str
    sha: str
    code: int
    host: str
    data: dict
    locator: str | None

    def cite(self, role, *fields):
        return {"id": self.id, "time": self.time, "role": role, "computer": self.data["Computer"],
                "provider": self.data["Provider"], "event": self.code, "record": self.data.get("Record ID"),
                "channel": self.data.get("Channel"),
                "source": self.source, "sha256": self.sha, "locator": self.locator,
                **evtx.clock_citation(self.data),
                "fields": {k: self.data[k] for k in fields if k in self.data}}


class Evidence:
    def __init__(self, db, rules):
        self.db = db
        self.events = defaultdict(list)
        self.invalid = 0
        self.total = 0
        self.size = 0
        self.addresses = defaultdict(list)
        self.address_changes = defaultdict(list)
        self.process_times = defaultdict(list)
        self.undated_boundaries = {}
        row = db.execute("SELECT title, demo FROM info LIMIT 1").fetchone()
        if not row or not isinstance(row[0], str) or row[1]:
            raise ValueError("Use two evidence cases. Demo data is excluded from comparisons.")
        self.title, self.demo = row
        self.boundaries = boots.boundaries(db)
        self.load(rules)

    def load(self, rules, interval=None, process_ids=None, *, undated_owners=None):
        undated = undated_owners is not None
        actions = sorted({evtx.PROVIDERS[p][c][1] for p, codes in rules.items() for c in codes})
        # For short context windows use the time index. For the initial pass use
        # the source index so we never iterate millions of unrelated NTFS rows.
        link = "+e.source_id" if interval else "e.source_id"
        sql = f"""SELECT e.id, e.time, s.path, s.sha256, e.details, e.action,
                         CASE WHEN length(CAST(e.locator AS BLOB))<=4096 THEN e.locator END
                  FROM events e JOIN sources s ON s.id={link}
                  WHERE s.kind=? AND e.action IN ({','.join('?' * len(actions))})"""
        args = [case.EVENTS, *actions]
        if undated:
            sql += " AND e.time IS NULL"
        elif interval:
            sql += " AND e.time>=? AND e.time<?"
            args.extend(t.strftime("%Y-%m-%dT%H:%M:%S") for t in interval)
        for key, time, source, sha, raw, action, locator in self.db.execute(sql, args):
            try:
                if not isinstance(raw, str) or len(raw) > 65536 or not isinstance(key, int) or not 0 < key < 2**53:
                    raise ValueError
                d = json.loads(raw, object_pairs_hook=distinct_fields)
                if not isinstance(d, dict) or not all(isinstance(v, (int, str, type(None))) for v in d.values()):
                    raise ValueError
                code = int(d["Event ID"])
                host = correlation_computer_key(d["Computer"])
                provider = str(d["Provider"]).lower()
                if code not in rules.get(provider, ()):
                    continue
                if not _supported_event(provider, code, action, d):
                    raise ValueError
                # Earlier comparisons also accepted explicit UTC offsets.
                # Keep the original spelling in the evidence citation.
                stamp = boots.logged_utc(time)
                if not host or (not undated and not stamp):
                    raise ValueError
                when = None if undated else clock._ticks(stamp)
            except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
                self.invalid += 1
                continue
            if code == 3:
                d = evtx.network_observation(d)
                if not evtx.network_outbound(d) or not _ip(d.get("SourceIp")):
                    continue
            if process_ids is not None and (host, _number(d.get("ProcessId"))) not in process_ids:
                continue
            if undated:
                owner = host, _number(d.get("ProcessId")), _guid(d.get("ProcessGuid"))
                if owner not in undated_owners:
                    continue
                recorded = evtx.sysmon_time(d.get("UtcTime"))
                if not recorded:
                    continue
            self.total += 1
            self.size += len(raw)
            if self.total > LIMIT or self.size > 64 * 1024 * 1024:
                raise ValueError(f"Comparison limit reached ({LIMIT:,} relevant records or 64 MiB). Use a smaller collection.")
            location = locator if isinstance(locator, str) else None
            if undated:
                # Never place these observations in a startup interval, the
                # logged sequence or the set of records supporting a match.
                boundary = (*owner, code)
                previous = self.undated_boundaries.get(boundary)
                # Only the latest start and earliest exit can be needed.
                if not previous or (recorded > previous[0] if code == 1 else recorded < previous[0]):
                    row = Event(key, None, None, None, source, sha, code, host, d, location)
                    self.undated_boundaries[boundary] = recorded, row
                continue
            segment = self.boundaries.segment(host, when)
            self.events[code].append(Event(key, time, when, segment, source, sha, code, host, d, location))

    def _context(self, anchors, rules, process_ids=None):
        windows = []
        for anchor in anchors:
            # Cover the complete target lookback for RDP. Merge overlapping
            # windows so a single record is never counted twice.
            second = datetime.fromisoformat(anchor.time[:19])
            before, after = (120, 5) if anchor.code == 1025 else (10, 10)
            try:
                start = second - timedelta(seconds=before)
                end = second + timedelta(seconds=after + 1)
            except OverflowError as exc:
                raise ValueError("Session timestamp outside the supported comparison range.") from exc
            windows.append((start, end))
        intervals = []
        for start, end in sorted(windows):
            if intervals and start <= intervals[-1][1]:
                intervals[-1] = intervals[-1][0], max(intervals[-1][1], end)
            else:
                intervals.append((start, end))
        for period in intervals:
            self.load(rules, period, process_ids)

    def prepare(self, anchor_code, rules):
        anchors = self.events[anchor_code]
        local = anchors + self.events[1025] if anchor_code == 6 else anchors
        if len(local) > ANCHORS:
            raise ValueError(f"Over {ANCHORS:,} session anchors. Use a smaller collection.")
        self._context(anchors, rules)
        pids = {(e.host, _number(e.data.get("Execution_ProcessID"))) for e in local}
        self._context(local, {SYSMON: (1, 5)}, pids)
        if anchor_code == 6 and self.events[1025]:
            owners = set()
            for flow in self.events[3]:
                pid = _number(flow.data.get("ProcessId"))
                guid = _guid(flow.data.get("ProcessGuid"))
                if guid and (flow.host, pid) in pids and evtx.sysmon_time(flow.data.get("UtcTime")):
                    owners.add((flow.host, pid, guid))
            if owners:
                self.load({SYSMON: (1, 5)}, undated_owners=owners)
        for rows in self.events.values():
            rows.sort(key=lambda e: (e.when, e.id))
        self.authentication = {}
        self.targets = {}
        if anchor_code == 6:
            targets = RdpTargets()
            order = {1: 0, 1024: 1, 1102: 1, 1025: 2, 5: 3}
            for event in merge(*(self.events[n] for n in order), key=lambda e: (e.when, order[e.code])):
                for _, client_id, attempt in targets.advance(event.when):
                    self.targets[client_id] = attempt
                if event.code in (1, 5):
                    targets.retire(event.host, event.segment, _number(event.data.get("ProcessId")))
                else:
                    record = event.id if event.code == 1025 else event
                    targets.observe(event.host, event.segment, event.code, event.data, record)
            for _, client_id, attempt in targets.advance(None):
                self.targets[client_id] = attempt
        if anchor_code == 91:
            auth = RdpAuthentications()
            for event in merge(self.events[1149], self.events[21], self.events[25],
                               key=lambda e: (e.when, e.code != 1149)):
                link = auth.observe(event.when, event.host, event.segment, event.code, event.data, event)
                if link:
                    self.authentication[event.id] = link
        for code in (1, 5):
            for event in self.events[code]:
                pid = _number(event.data.get("ProcessId"))
                self.process_times[event.host, event.segment, pid, code].append(event.when)
        previous = {}
        for flow in self.events[3]:
            addr = _ip(flow.data["SourceIp"])
            self.addresses[flow.host, addr].append(flow)
            # A window with more than one computer must contain two adjacent
            # observations from different computers. Index only these changes.
            prior = previous.get(addr)
            if prior and prior.host != flow.host:
                self.address_changes[addr].append((prior, flow))
            previous[addr] = flow

    def pid_conflict(self, anchor, pid, *related):
        """Reject a crossed lifetime boundary. Its absence cannot prove identity."""
        times = [anchor.when, *(e.when for e in related)]
        first, last = min(times), max(times)
        if first == last:
            return False
        # Creation at the first observation or exit at the last is compatible.
        starts = self.process_times.get((anchor.host, anchor.segment, pid, 1), ())
        exits = self.process_times.get((anchor.host, anchor.segment, pid, 5), ())
        return (bisect_right(starts, first) < bisect_right(starts, last)
                or bisect_left(exits, first) < bisect_left(exits, last))

    def near(self, codes, anchor, seconds, local=True):
        # Only a local relationship depends on a shared interval. A tie with
        # startup is ambiguous. Never compare segment numbers across machines.
        if local and anchor.segment is None:
            return
        delta = seconds * clock.TICKS
        for code in codes:
            rows = self.events[code]
            left = bisect_left(rows, anchor.when - delta, key=lambda e: e.when)
            right = bisect_right(rows, anchor.when + delta, key=lambda e: e.when)
            if right - left > 5000 and seconds < 3600:
                raise ValueError("Too many simultaneous events. Narrow the evidence collection.")
            for i in range(left, right):
                if not local or (rows[i].host == anchor.host and rows[i].segment == anchor.segment):
                    yield rows[i]

    def address(self, anchor, addr, seconds):
        # Independent outbound traffic supports address association only.
        # This is not evidence of process or logon continuity.
        rows = self.addresses.get((anchor.host, addr), ())
        i = bisect_left(rows, anchor.when, key=lambda e: e.when)
        nearest = min(rows[max(0, i - 1):i + 1], key=lambda r: abs(r.when - anchor.when), default=None)
        span = seconds * clock.TICKS
        if not nearest or abs(nearest.when - anchor.when) > span:
            return None, None
        changes = self.address_changes.get(addr, ())
        i = bisect_left(changes, anchor.when - span, key=lambda pair: pair[0].when)
        if i < len(changes):
            before, after = changes[i]
            if after.when <= anchor.when + span:
                return nearest, before if before.host != anchor.host else after
        return nearest, None

    def summary(self, codes):
        return {"title": self.title, "demo": bool(self.demo), "invalid": self.invalid,
                "counts": {str(c): len(self.events[c]) for c in codes}}


def _address_note(row):
    return row.cite("Local IP observation • separate traffic", "SourceIp", "Initiated",
                    "Network fields omitted")


def _address_conflict(side, binding, peer, window):
    return {"conflict": f"Multiple computers reported this source IP in the {side} case within ±{window}",
            "conflict_side": side,
            side: [_address_note(binding), peer.cite("Same IP on another computer", "SourceIp", "Initiated",
                                                      "Network fields omitted")]}


def _account_parts(data, host, *, target=False):
    omitted = data.get("RDP fields omitted")
    if isinstance(omitted, str) and {"User", "DomainName"}.intersection(omitted.split(", ")):
        return None
    user = data.get("TargetUserName" if target else "User")
    domain = data.get("TargetDomainName" if target else "DomainName", "")
    parts = observables.account_components(user, domain, host)
    if parts:
        return observables.windows_key(parts[0]), observables.windows_key(parts[1])


def _rdp_auth_role(left, right):
    if not left or not right or left[0] != right[0]:
        return None
    if not left[1] or not right[1]:
        return RDP_INCOMPLETE
    if left[1] != right[1]:
        return RDP_CONFLICT
    return "Remote authentication"


RDP_TARGET_WINDOW = 120 * clock.TICKS


@dataclass
class _Target:
    when: int
    destination: tuple | None
    record: object
    conflict: int | None = None


class RdpTargets:
    """Consume an attempt once within its client process and activity.

    At a clock tie, process creations precede targets, then connections,
    then exits. Delay publishing the connections until the whole tick is
    known so two tied clients cannot win the same target by row order.
    """
    def __init__(self):
        self.pending = OrderedDict()
        self.by_pid = defaultdict(set)
        self.claimed = {}
        self.connections = []
        self.tick = None

    def _pop(self, key):
        entry = self.pending.pop(key, None)
        if entry:
            keys = self.by_pid[key[:3]]
            keys.remove(key)
            if not keys:
                del self.by_pid[key[:3]]
        return entry

    def retire(self, host, segment, pid):
        for key in self.by_pid.pop((host, segment, pid), ()):
            del self.pending[key]

    def advance(self, when):
        if when == self.tick:
            return ()
        if when is not None:
            before = when - RDP_TARGET_WINDOW
            while self.pending and next(iter(self.pending.values())).when < before:
                self._pop(next(iter(self.pending)))
        self.tick = when
        self.claimed.clear()
        ready, self.connections = self.connections, []
        return ready

    def observe(self, host, segment, code, data, record):
        pid = _number(data.get("Execution_ProcessID"))
        activity = _guid(data.get("Correlation_ActivityID"))
        key = host, segment, pid, activity, data["Provider"].lower()
        if code in (1024, 1102):
            if segment is None or not 0 < pid < 2**32 or not activity:
                return
            dest = _target(data.get("TargetServerName"))
            prior = self._pop(key)
            # Retain the newest competing timestamp, not an indefinite
            # conflict flag extended by repeated copies of the same target.
            conflict = None
            if prior:
                conflict = prior.when if prior.destination != dest else prior.conflict
            self.pending[key] = _Target(self.tick, dest, record, conflict)
            self.by_pid[key[:3]].add(key)
        elif code == 1025:
            attempt = self._pop(key)
            if key in self.claimed:
                self.claimed[key].destination = None
            if attempt:
                if attempt.conflict is not None and attempt.conflict >= self.tick - RDP_TARGET_WINDOW:
                    attempt.destination = None
                self.claimed[key] = attempt
            self.connections.append((host, record, attempt))


RDP_AUTH_WINDOW = 10 * clock.TICKS
RDP_AMBIGUOUS = ("Event 1149 support is ambiguous. Multiple authentications or session records "
                 "share the address, activity ID and user name within ten seconds.")


@dataclass
class _AuthLink:
    when: int
    record: object
    ambiguous: bool = False


class RdpAuthentications:
    """One-to-one 1149 context, ordered by logged UTC with 1149 first on ties.

    A session's link is provisional until the end of the scan. A later
    session can contest it, even outside the client comparison window.
    """

    def __init__(self):
        self.pending = OrderedDict()

    def expire(self, when):
        before = when - RDP_AUTH_WINDOW
        while self.pending and next(iter(self.pending.values()))[0].when < before:
            self.pending.popitem(last=False)

    def observe(self, when, host, segment, code, data, record):
        self.expire(when)
        before = when - RDP_AUTH_WINDOW
        address = _ip(data.get("Address"))
        activity = _guid(data.get("Correlation_ActivityID"))
        account = _account_parts(data, host)
        if segment is None or not address or not activity or not account:
            return
        # A different short name is ineligible. Distinct qualifiers for
        # the same name still compete and must be reviewed separately.
        key = host, segment, address, activity, account[0]
        latest, previous, claimed = self.pending.get(key, (None, None, None))
        if code == 1149:
            # Only the two newest times matter for counting backwards.
            # Keep the last claim across a new authentication as well.
            self.pending[key] = _AuthLink(when, record), latest.when if latest else None, claimed
            self.pending.move_to_end(key)
        elif latest:
            if claimed and claimed.when >= before:
                claimed.ambiguous = True
            if previous is not None and previous >= before:
                latest.ambiguous = True
            self.pending[key] = latest, previous, latest
            return latest


def _tcp_citation(flow):
    return flow.cite("Outbound TCP", "SourceIp", "SourcePort", "DestinationIp", "DestinationPort",
                     "Protocol", "Initiated", "ProcessId", "ProcessGuid", "Image", "Network fields omitted")


def _rdp_lifetime(client, start, pid, flows):
    """Check contradictory client observations before ranking by proximity.

    Only compare like clocks. Neither a missing creation nor an unknown GUID
    supplies an identity. Keep one concrete counterexample for review.
    """
    known = {}
    for flow in flows:
        if guid := _guid(flow.data.get("ProcessGuid")):
            known.setdefault(guid, []).append(flow)
            if len(known) > 1:
                return "Competing process GUIDs on outbound traffic", [_tcp_citation(v[0]) for v in known.values()]
    if not known:
        return
    guid, traffic = next(iter(known.items()))
    first, last = traffic[0], traffic[-1]  # near() yields each event type in logged order.
    payloads = [(stamp, flow) for flow in traffic if (stamp := evtx.sysmon_time(flow.data.get("UtcTime")))]
    if payloads:
        earliest = min(payloads, key=lambda item: item[0])
        latest = max(payloads, key=lambda item: item[0])

    def conflict(reason, process, flow):
        role = "Process created" if process.code == 1 else "Process exited"
        return reason, [process.cite(role, "ProcessId", "ProcessGuid", "Image"), _tcp_citation(flow)]

    # Limit context to this connection's own window, even when adjacent
    # anchors caused additional process records to be read.
    creation = None
    for proc in client.near((1, 5), start, 120):
        if proc.when > start.when + 5 * clock.TICKS or _number(proc.data.get("ProcessId")) != pid:
            continue
        owner = _guid(proc.data.get("ProcessGuid"))
        if proc.code == 1 and proc.when <= first.when:
            # At a tie, a competing owner cannot be discarded by row order.
            if creation is None or proc.when > creation.when or (owner and owner != guid):
                creation = proc
        if owner != guid:
            continue
        if proc.code == 1 and proc.when > first.when:
            return conflict("Traffic logged before process creation", proc, first)
        if proc.code == 5 and proc.when < last.when:
            return conflict("Traffic logged after process exit", proc, last)
        if payloads and (stamp := evtx.sysmon_time(proc.data.get("UtcTime"))):
            if proc.code == 1 and stamp > earliest[0]:
                return conflict("Sysmon UtcTime places traffic before process creation", proc, earliest[1])
            if proc.code == 5 and stamp < latest[0]:
                return conflict("Sysmon UtcTime places traffic after process exit", proc, latest[1])
    if payloads:
        # With no logged time, require the same computer, PID and GUID,
        # and compare only the independent Sysmon clocks. Ties are inconclusive.
        created = client.undated_boundaries.get((start.host, pid, guid, 1))
        exited = client.undated_boundaries.get((start.host, pid, guid, 5))
        if created and created[0] > earliest[0]:
            return conflict("Sysmon UtcTime places traffic before process creation", created[1], earliest[1])
        if exited and exited[0] < latest[0]:
            return conflict("Sysmon UtcTime places traffic after process exit", exited[1], latest[1])
    if creation and _guid(creation.data.get("ProcessGuid")) not in ("", guid):
        return conflict("Latest creation for this PID has a different process GUID", creation, first)


def _rdp(client, server, start, end):
    d = start.data
    pid = _number(d.get("Execution_ProcessID"))
    remote = _ip(end.data.get("Address"))
    link = client.targets.get(start.id)
    if (not link or not link.destination or not remote
            or not isinstance(end.data.get("User"), str) or not end.data["User"]):
        return
    attempt = link.record
    name, port = link.destination
    flows = []
    for flow in client.near((3,), start, 5):
        f = flow.data
        if (_number(f.get("ProcessId")) != pid or str(f.get("Protocol")).lower() != "tcp"
                or not re.fullmatch(r"[0-9]{1,5}", str(f.get("DestinationPort")))
                or int(f["DestinationPort"]) != port or _ip(f.get("SourceIp")) != remote):
            continue
        dest = _ip(f.get("DestinationIp"))
        if (dest and dest != remote and name in (dest, end.host, end.host.split(".")[0])
                and not client.pid_conflict(start, pid, attempt, flow)):
            flows.append(flow)
    if not flows or len({_ip(e.data["DestinationIp"]) for e in flows}) != 1:
        return
    flow = min(flows, key=lambda e: abs(e.when - start.when))
    dest = _ip(flow.data["DestinationIp"])
    binding, peer = server.address(end, dest, 86400)
    if not binding:
        return
    if issue := _rdp_lifetime(client, start, pid, flows):
        reason, records = issue
        return {"conflict": reason, "conflict_side": "client", "client": records}
    if peer:
        conflict = _address_conflict("server", binding, peer, "24 hours")
        conflict["server"].append(end.cite("Candidate server session", "Address", "SessionID", "User",
                                           "DomainName", "Correlation_ActivityID", "RDP fields omitted"))
        return conflict
    link = server.authentication.get(end.id)
    auth = link.record if link and not link.ambiguous else None
    left = [attempt.cite("RDP target", "TargetServerName", "Correlation_ActivityID", "Execution_ProcessID"),
            _tcp_citation(flow),
            start.cite("Client connected", "Correlation_ActivityID", "Execution_ProcessID")]
    right = [_address_note(binding)]
    principal = _account_parts(end.data, end.host)
    account = end.data["User"]
    domain = end.data.get("DomainName")
    if principal and principal[1] and domain and "\\" not in account and "@" not in account:
        # Display the session's spelling, never a qualifier borrowed from 1149.
        account = domain + "\\" + account
    role = auth and _rdp_auth_role(_account_parts(auth.data, end.host), principal)
    if role:
        right.append(auth.cite(role, "Address", "User", "DomainName", "Correlation_ActivityID"))
    if not principal:
        context = "Session account unresolved"
        note = " Check the session account fields. Event 1149 cannot corroborate this account."
    elif link and link.ambiguous:
        context = "Competing records"
        note = " " + RDP_AMBIGUOUS
    elif role == RDP_CONFLICT:
        context = "Domain conflict"
        note = " Event 1149 has a different account qualifier and cannot corroborate the session account."
    elif role == RDP_INCOMPLETE:
        context = "Incomplete account"
        note = " Event 1149 shares the user name, but the account qualifiers are incomplete."
    elif role:
        context = "Name and domain agree"
        note = " Event 1149 agrees on the qualified account. Verify the operator independently."
    else:
        context = "No supporting record"
        note = " No eligible event 1149 supports this session. Check coverage before drawing conclusions."
    kind = "Session reconnected" if end.code == 25 else "Session logon"
    right.append(end.cite(kind, "Address", "SessionID", "User", "DomainName", "Correlation_ActivityID",
                          "RDP fields omitted"))
    return {"protocol": "RDP", "outcome": kind, "account": account, "account_context": context,
            "source_ip": remote, "target_ip": dest, "client": left, "server": right,
            "basis": f"Client activity ID, process ID and TCP {port} agree with the target and the server’s "
                     "recorded client address. Server IP observed in outbound Sysmon traffic within 24 hours." + note}


def _agree(*accounts):
    """Require a name on every record and no competing explicit qualifiers."""
    return (all(accounts) and len({name for name, _ in accounts}) == 1
            and len({domain for _, domain in accounts if domain}) <= 1)


def _ticket_pairs(client, server, start, end, remote, account):
    """Yield eligible pairs without picking a winner by row order."""
    pid = _number(start.data.get("Execution_ProcessID"))
    if not 0 < pid < 2**32:
        return
    names = {end.host, end.host.split(".")[0], end.host.split(".")[0][:15]}
    services = {name + "$" for name in names}
    # Index by GUID and account qualifier to avoid a product of two busy logs.
    # None selects every qualifier. An empty string is a missing qualifier.
    requests = defaultdict(list)
    for cred in client.near((4648,), start, 5):
        guid = _guid(cred.data.get("TargetLogonGuid"))
        requested = _account_parts(cred.data, end.host, target=True)
        if (not guid or cred.data.get("Logon fields omitted")
                or _number(cred.data.get("ProcessId")) != pid
                or client.pid_conflict(start, pid, cred)
                or not _agree(requested, account)
                or _host(cred.data.get("TargetServerName")) not in names):
            continue
        requests[guid, None].append(cred)
        requests[guid, requested[1] or ""].append(cred)
    if not requests:
        return
    for ticket in server.near((4769,), end, 5):
        t = ticket.data
        guid = _guid(t.get("LogonGuid"))
        principal = _account_parts(t, end.host, target=True)
        if ((guid, None) not in requests or t.get("Logon fields omitted")
                or _ip(t.get("IpAddress")) != remote or not _agree(principal, account)
                or _host(t.get("ServiceName")) not in services
                or str(t.get("Status")).lower() not in ("0", "0x0")):
            continue
        for qualifier in ((principal[1], "") if principal[1] else (None,)):
            for cred in requests.get((guid, qualifier), ()):
                yield cred, ticket


def _winrm(client, server, start, end):
    pid = _number(end.data.get("Execution_ProcessID"))
    sid = observables.sid(end.data.get("Security_UserID"))
    if not 0 < pid < 2**32 or not sid:
        return
    providers = [e for e in server.near((1,), end, 10)
                 if _number(e.data.get("ProcessId")) == pid
                 and observables.windows_key(_access_image(e.data.get("Image"))) == "wsmprovhost.exe"]
    # A later provider start supersedes an earlier lifetime. Keep ties and
    # post-shell starts competing, independent of row order. Other process
    # boundaries are checked below so the conflict can be cited.
    latest = max((e.when for e in providers if e.when <= end.when), default=None)
    proc = _single(e for e in providers if e.when == latest or e.when > end.when)
    if not proc:
        return
    luid = _number(evtx.session_id(proc.data.get("LogonId")))
    account = _account_parts(proc.data, end.host)
    if not luid or not account:
        return
    auth = _single(e for e in server.near((4624,), end, 10)
                   if _number(evtx.session_id(e.data.get("TargetLogonId"))) == luid
                   and not e.data.get("Logon fields omitted")
                   and _number(e.data.get("LogonType")) == 3
                   and observables.sid(e.data.get("TargetUserSid")) == sid)
    if not auth:
        return
    principal = _account_parts(auth.data, end.host, target=True)
    if not _agree(account, principal):
        return
    remote = _ip(auth.data.get("IpAddress"))
    binding, peer = client.address(start, remote, 3600)
    if not binding:
        return
    # A provider logged after the shell can still compete within the
    # collection window. Never promote it to a match or silently discard it
    # to make a different shell appear unique.
    left = [_address_note(binding),
            start.cite("Client initialized", "Execution_ProcessID", "Security_UserID")]
    right = [auth.cite("Network logon", "LogonType", "IpAddress", "TargetUserName", "TargetDomainName",
                       "TargetUserSid", "TargetLogonId"),
             proc.cite("Provider process", "Image", "User", "ProcessId", "ProcessGuid", "LogonId"),
             end.cite("Server shell", "Execution_ProcessID", "Security_UserID")]
    if proc.when > end.when:
        return {"conflict": "Provider creation recorded after the shell", "server": right}
    if auth.when > proc.when:
        return {"conflict": "Network logon recorded after provider creation", "server": right}
    # A shell records a writer PID, not a process GUID. Another creation
    # or an exit at either endpoint leaves the PID owner unresolved.
    for event in server.near((1, 5), end, 10):
        if (event.id == proc.id or not proc.when <= event.when <= end.when
                or _number(event.data.get("ProcessId")) != pid):
            continue
        reason = ("Competing process creation for the provider PID" if event.code == 1 else
                  "Provider PID exit at or before the shell")
        right.append(event.cite("Conflicting server process", "Image", "User", "ProcessId",
                                "ProcessGuid", "LogonId"))
        return {"conflict": reason, "server": right}
    # The process ID and logon ID have separate lifetimes. Another 4624
    # can reuse the ID even if its account, SID or logon type differs.
    # Ties at either endpoint cannot establish which event came first.
    for event in server.near((4624, 4634), end, 10):
        if (event.id == auth.id or not auth.when <= event.when <= end.when
                or _number(evtx.session_id(event.data.get("TargetLogonId"))) != luid):
            continue
        reason = ("Logon session ended at or before the shell" if event.code == 4634 else
                  "Competing logon with the same ID at or before the shell")
        right.append(event.cite("Conflicting server record", "TargetLogonId", "LogonType",
                                "TargetDomainName", "TargetUserName", "TargetUserSid"))
        return {"conflict": reason, "server": right}
    if peer:
        return _address_conflict("client", binding, peer, "1 hour")
    basis = ("The server shell PID links to wsmprovhost.exe. Its logon ID and the shell SID match a type 3 logon. "
             "The source IP was observed on the client within one hour. Event 6 alone cannot identify a destination.")
    if not account[1] or not principal[1]:
        basis += " An account qualifier is missing. Verify the name against the recorded SID."
    pairs = _ticket_pairs(client, server, start, end, remote, account if account[1] else principal)
    extra = list(islice(pairs, 2))
    if len(extra) > 1:
        basis += " Multiple credential and ticket pairs qualify. No unique pair is cited."
    elif extra:
        cred, ticket = extra[0]
        left.append(cred.cite("Explicit credentials", "ProcessId", "TargetLogonGuid", "TargetServerName",
                              "TargetUserName", "TargetDomainName"))
        right.append(ticket.cite("Service ticket", "LogonGuid", "ServiceName", "TargetUserName",
                                 "TargetDomainName", "IpAddress", "Status"))
        basis += " An explicit logon attempt and service ticket also share a nonzero GUID."
    else:
        # A short (possibly truncated NetBIOS) name is a lead only. It cannot
        # substitute for the server-side session chain or address binding.
        client_pid = _number(start.data.get("Execution_ProcessID"))
        short = end.host.split(".")[0]
        dns = _single(r for r in client.near((22,), start, 5)
                      if 0 < client_pid < 2**32 and _number(r.data.get("ProcessId")) == client_pid
                      and not r.data.get("Network fields omitted")
                      and not client.pid_conflict(start, client_pid, r)
                      and _host(r.data.get("QueryName")) in (end.host, short, short[:15])
                      and str(r.data.get("QueryStatus")) == "0")
        if dns:
            left.append(dns.cite("DNS name lead", "ProcessId", "Image", "QueryName", "QueryStatus"))
            basis += " A same-PID DNS query resembles the server name. Short names may collide."
    return {"protocol": "WinRM", "outcome": "Shell recorded", "account": proc.data["User"], "source_ip": remote,
            "target_ip": None, "client": left, "server": right, "basis": basis}


def _candidate(result, end, client_count):
    """Keep a reviewable server anchor even for a conflict confined to the client."""
    if end.code == 91:
        anchor = end.cite("Candidate server shell", "Execution_ProcessID", "Security_UserID")
    else:
        anchor = end.cite("Candidate server session", "Address", "SessionID", "User", "DomainName",
                          "Correlation_ActivityID", "RDP fields omitted")
    candidate = {"anchor": anchor, "client_count": client_count}
    if "conflict" in result:
        side = result.get("conflict_side", "server")
        # Row numbers are local to each case. Omit only a duplicate server anchor.
        support = [r for r in result[side] if side == "client" or r["id"] != end.id]
        candidate.update(conflict=result["conflict"], conflict_side=side, conflict_evidence=support)
    return candidate


def _assemble(client, server, window):
    starts = sorted(client.events[1025] + client.events[6], key=lambda e: (e.when, e.id))
    if len(starts) > ANCHORS:
        raise ValueError(f"Over {ANCHORS:,} client anchors. Use a smaller collection.")
    candidates = defaultdict(list)
    refs = Counter()
    ends = {}
    checks = 0
    for start in starts:
        codes = (21, 25) if start.code == 1025 else (91,)
        correlate = _rdp if start.code == 1025 else _winrm
        for end in server.near(codes, start, window, local=False):
            if start.host.split(".")[0] == end.host.split(".")[0]:
                continue
            checks += 1
            if checks > 5000:
                raise ValueError("Too many competing sessions. Reduce the time tolerance.")
            result = correlate(client, server, start, end)
            if result:
                result.update(client_id=start.id, server_id=end.id, client_time=start.time, server_time=end.time,
                              client_host=start.data["Computer"], server_host=end.data["Computer"],
                              delta_ms=(end.when - start.when) / (clock.TICKS // 1000))
                candidates[start.id].append(result)
                refs[end.id] += 1
                ends[end.id] = end
    matches, unmatched = [], []
    for start in starts:
        group = candidates[start.id]
        reason = "Ambiguous" if group else "Insufficient corroboration"
        if len(group) == 1 and refs[group[0]["server_id"]] == 1:
            reason = group[0].get("conflict")
            if not reason:
                pair = group[0]
                for side, evidence, host in (("client", client, start.host),
                                             ("server", server, ends[pair["server_id"]].host)):
                    if evidence.boundaries.has_undated(host):
                        pair["basis"] += (f" An undated startup on the {side} prevents a full check "
                                          "for local identifier reuse. Review Boot activity.")
                matches.append(pair)
                continue
        if start.code == 1025:
            target = client.targets.get(start.id)
            if not target or not target.destination:
                reason = "No unique client target within 120 seconds for this activity and PID"
            anchor = start.cite("Client connected", "Correlation_ActivityID", "Execution_ProcessID",
                                "RDP fields omitted")
        else:
            anchor = start.cite("Client initialized", "Execution_ProcessID", "Security_UserID")
        item = {"anchor": anchor, "reason": reason, "candidate_ids": [e["server_id"] for e in group]}
        item["candidates"] = [_candidate(e, ends[e["server_id"]], refs[e["server_id"]]) for e in group]
        # Preserve the original single-conflict fields for existing JSON consumers.
        if len(group) == 1 and group[0].get("conflict") == reason:
            side = group[0].get("conflict_side", "server")
            item["conflict_side"] = side
            item["conflict_evidence"] = group[0][side]
        unmatched.append(item)
    return matches, unmatched


def compare(client, server, window=3):
    """Read two case files. Only mutually unique matches survive in this direction."""
    if type(window) is not int or not 1 <= window <= 60:
        raise ValueError("Choose a tolerance from 1 to 60 whole seconds.")
    a, b = Path(client).absolute(), Path(server).absolute()
    if a.is_symlink() or b.is_symlink() or a.samefile(b):
        raise ValueError("Choose two distinct case files without symbolic links.")
    with closing(readonly(a)) as left, closing(readonly(b)) as right:
        left.execute("BEGIN")
        right.execute("BEGIN")
        source = Evidence(left, CLIENT)
        target = Evidence(right, SERVER)
        source.prepare(6, CLIENT_CONTEXT)
        target.prepare(91, CONTEXT)
        matches, unmatched = _assemble(source, target, window)
        return {"strata": __version__, "window": window,
                "client": source.summary((1024, 1102, 1025, 6, 3)),
                "server": target.summary((21, 25, 1149, 91, 3)),
                "matches": matches, "unmatched": unmatched,
                "limits": "Only selected Windows records are compared. Conflicting event channels are excluded. "
                          "Missing or invalid computer names cannot support a link. "
                          "Times are recorded UTC without clock correction. "
                          "Local identifier links stop at startup markers on the same computer. PID links also stop at recorded "
                          "Sysmon process boundaries. RDP checks for conflicting process GUIDs and lifetime "
                          "evidence in the client window from 120 seconds before through 5 seconds after event 1025. "
                          "An undated boundary for the same computer, PID and GUID can contradict "
                          "traffic on the Sysmon clock alone. Gaps can hide PID reuse. Earlier indexes or "
                          "gaps can miss restarts. Separate IP observations can span a restart. "
                          "Check coverage, IP reassignment, shared addresses and clock differences. "
                          "A session does not establish who operated it or whether it was authorized."}


def fingerprint(result):
    """Detect a changed comparison when exporting after the analyst reviews it."""
    return hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
