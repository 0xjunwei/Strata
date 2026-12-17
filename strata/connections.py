"""Corroborate remote sessions in two independently indexed case databases."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import ip_address
import hashlib
import json
import ntpath
from pathlib import Path
from uuid import UUID

from . import __version__, boots, case, clock, evtx
from .manager import readonly

SYSMON = "microsoft-windows-sysmon"
SECURITY = "microsoft-windows-security-auditing"
WINRM = "microsoft-windows-winrm"
LSM = "microsoft-windows-terminalservices-localsessionmanager"
RCM = "microsoft-windows-terminalservices-remoteconnectionmanager"
CLIENT = {**dict.fromkeys(evtx.RDP_CLIENT_PROVIDERS, (1024, 1102, 1025)), WINRM: (6,), SYSMON: (3,)}
SERVER = {LSM: (21, 25), RCM: (1149,), WINRM: (91,), SYSMON: (3,)}
CONTEXT = {SYSMON: (1,), SECURITY: (4624, 4769)}
CLIENT_CONTEXT = {SYSMON: (22,), SECURITY: (4648,)}
LIMIT = 50000
ANCHORS = 1000


def _ip(value):
    try:
        addr = ip_address(str(value))
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if not (addr.is_loopback or addr.is_unspecified or addr.is_multicast):
            return str(addr)
    except ValueError:
        pass
    return ""


def _number(value):
    try:
        return int(str(value), 16 if str(value).lower().startswith("0x") else 10)
    except ValueError:
        return 0


def _guid(value):
    try:
        return UUID(str(value)).int
    except ValueError:
        return 0


def _host(value):
    return str(value or "").strip().rstrip(".").casefold()


def _target(value):
    value = _host(value)
    if _ip(value):
        return _ip(value)
    if value.startswith("["):
        value = value[1:].split("]", 1)[0]
    elif value.count(":") == 1:
        value = value.split(":", 1)[0]
    return _ip(value) or value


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
    time: str
    when: int  # 100 ns ticks, preserving the final FILETIME digit
    segment: int | None
    source: str
    sha: str
    code: int
    host: str
    data: dict

    def cite(self, role, *fields):
        return {"id": self.id, "time": self.time, "role": role, "computer": self.data["Computer"],
                "provider": self.data["Provider"], "event": self.code, "record": self.data.get("Record ID"),
                "channel": self.data.get("Channel"),
                "source": self.source, "sha256": self.sha,
                "fields": {k: self.data[k] for k in fields if k in self.data}}


class Evidence:
    def __init__(self, db, rules):
        self.db = db
        self.events = defaultdict(list)
        self.invalid = 0
        self.total = 0
        self.size = 0
        self.addresses = defaultdict(list)
        row = db.execute("SELECT title, demo FROM info LIMIT 1").fetchone()
        if not row or not isinstance(row[0], str) or row[1]:
            raise ValueError("Use two evidence cases. Demo data is excluded from comparisons.")
        self.title, self.demo = row
        self.boundaries = boots.boundaries(db)
        self.load(rules)

    def load(self, rules, interval=None):
        actions = sorted({evtx.PROVIDERS[p][c][1] for p, codes in rules.items() for c in codes})
        # For short context windows use the time index. For the initial pass use
        # the source index so we never iterate millions of unrelated NTFS rows.
        link = "+e.source_id" if interval else "e.source_id"
        sql = f"""SELECT e.id, e.time, s.path, s.sha256, e.details
                  FROM events e JOIN sources s ON s.id={link}
                  WHERE s.kind=? AND e.action IN ({','.join('?' * len(actions))})"""
        args = [case.EVENTS, *actions]
        if interval:
            sql += " AND e.time>=? AND e.time<?"
            args.extend(t.strftime("%Y-%m-%dT%H:%M:%S") for t in interval)
        for key, time, source, sha, raw in self.db.execute(sql, args):
            try:
                if not isinstance(raw, str) or len(raw) > 65536 or not isinstance(key, int) or not 0 < key < 2**53:
                    raise ValueError
                d = json.loads(raw)
                if not isinstance(d, dict) or not all(isinstance(v, (int, str, type(None))) for v in d.values()):
                    raise ValueError
                code = int(d["Event ID"])
                host = _host(d["Computer"])
                if code not in rules.get(str(d["Provider"]).casefold(), ()):
                    continue
                # Earlier comparisons also accepted explicit UTC offsets.
                # Keep the original spelling in the evidence citation.
                stamp = boots.logged_utc(time)
                if not host or host == "-" or not stamp:
                    raise ValueError
                when = clock._ticks(stamp)
            except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
                self.invalid += 1
                continue
            if code == 3 and (str(d.get("Initiated")).lower() not in ("1", "true") or not _ip(d.get("SourceIp"))):
                continue
            if code == 1 and ntpath.basename(str(d.get("Image"))).casefold() != "wsmprovhost.exe":
                continue
            self.total += 1
            self.size += len(raw)
            if self.total > LIMIT or self.size > 64 * 1024 * 1024:
                raise ValueError(f"Comparison limit reached ({LIMIT:,} relevant records or 64 MiB). Use a smaller collection.")
            segment = self.boundaries.segment(host, when)
            self.events[code].append(Event(key, time, when, segment, source, sha, code, host, d))

    def prepare(self, anchor_code, rules):
        anchors = sorted(self.events[anchor_code], key=lambda e: e.when)
        if len(anchors) > ANCHORS:
            raise ValueError(f"Over {ANCHORS:,} WinRM anchors. Use a smaller collection.")
        intervals = []
        for anchor in anchors:
            # Read whole seconds around the anchor. near() will check exact ticks.
            second = datetime.fromisoformat(anchor.time[:19])
            try:
                start, end = second - timedelta(seconds=10), second + timedelta(seconds=11)
            except OverflowError as exc:
                raise ValueError("WinRM timestamp outside the supported comparison range.") from exc
            if intervals and start <= intervals[-1][1]:
                intervals[-1] = intervals[-1][0], end
            else:
                intervals.append((start, end))
        for period in intervals:
            self.load(rules, period)
        for rows in self.events.values():
            rows.sort(key=lambda e: (e.when, e.id))
        for flow in self.events[3]:
            self.addresses[flow.host, _ip(flow.data["SourceIp"])].append(flow)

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
        if nearest and abs(nearest.when - anchor.when) <= seconds * clock.TICKS:
            return nearest

    def summary(self, codes):
        return {"title": self.title, "demo": bool(self.demo), "invalid": self.invalid,
                "counts": {str(c): len(self.events[c]) for c in codes}}


def _address_note(row):
    return row.cite("Local IP observation • separate traffic", "SourceIp", "Initiated")


def _rdp(client, server, start, end):
    d = start.data
    activity = _guid(d.get("Correlation_ActivityID"))
    pid = _number(d.get("Execution_ProcessID"))
    remote = _ip(end.data.get("Address"))
    if not activity or not pid or not remote or not isinstance(end.data.get("User"), str) or not end.data["User"]:
        return
    attempts = [e for e in client.near((1024, 1102), start, 120)
                if e.when <= start.when and _guid(e.data.get("Correlation_ActivityID")) == activity
                and _number(e.data.get("Execution_ProcessID")) == pid and e.data.get("TargetServerName")]
    if not attempts:
        return
    attempt = max(attempts, key=lambda e: (e.when, e.id))
    name = _target(attempt.data["TargetServerName"])
    flows = []
    for flow in client.near((3,), start, 5):
        f = flow.data
        if (_number(f.get("ProcessId")) != pid or str(f.get("Protocol")).lower() != "tcp"
                or _number(f.get("DestinationPort")) != 3389 or _ip(f.get("SourceIp")) != remote):
            continue
        dest = _ip(f.get("DestinationIp"))
        if dest and dest != remote and name in (dest, end.host, end.host.split(".")[0]):
            flows.append(flow)
    if not flows or len({_ip(e.data["DestinationIp"]) for e in flows}) != 1:
        return
    flow = min(flows, key=lambda e: abs(e.when - start.when))
    dest = _ip(flow.data["DestinationIp"])
    binding = server.address(end, dest, 86400)
    if not binding:
        return
    auth = _single(e for e in server.near((1149,), end, 10) if _ip(e.data.get("Address")) == remote
                   and _guid(e.data.get("Correlation_ActivityID"))
                   and _guid(e.data.get("Correlation_ActivityID")) == _guid(end.data.get("Correlation_ActivityID")))
    left = [attempt.cite("RDP target", "TargetServerName", "Correlation_ActivityID", "Execution_ProcessID"),
            flow.cite("Outbound TCP", "SourceIp", "DestinationIp", "DestinationPort", "ProcessId", "Image"),
            start.cite("Client connected", "Correlation_ActivityID", "Execution_ProcessID")]
    right = [_address_note(binding)]
    if auth:
        right.append(auth.cite("Remote authentication", "Address", "User", "Correlation_ActivityID"))
    kind = "Session reconnected" if end.code == 25 else "Session logon"
    right.append(end.cite(kind, "Address", "SessionID", "User", "Correlation_ActivityID"))
    return {"protocol": "RDP", "outcome": kind, "account": end.data["User"],
            "source_ip": remote, "target_ip": dest, "client": left, "server": right,
            "basis": "Client activity ID, process ID and TCP 3389 agree with the target and the server’s "
                     "recorded client address. Server IP observed in outbound Sysmon traffic within 24 hours."}


def _username(value):
    return str(value or "").casefold().split("\\")[-1].split("@")[0]


def _ticket(client, server, start, end, remote, user):
    """Additional context only. Neither a ticket nor event 4648 proves a shell."""
    pid = _number(start.data.get("Execution_ProcessID"))
    if not pid:
        return
    names = {end.host, end.host.split(".")[0], end.host.split(".")[0][:15]}
    for cred in client.near((4648,), start, 5):
        guid = _guid(cred.data.get("TargetLogonGuid"))
        if (not guid or _number(cred.data.get("ProcessId")) != pid
                or _username(cred.data.get("TargetUserName")) != _username(user)
                or _host(cred.data.get("TargetServerName")) not in names):
            continue
        for ticket in server.near((4769,), end, 5):
            t = ticket.data
            if (_guid(t.get("LogonGuid")) == guid and _ip(t.get("IpAddress")) == remote
                    and _username(t.get("TargetUserName")) == _username(user)
                    and _host(t.get("ServiceName")) in {name + "$" for name in names}
                    and str(t.get("Status")).lower() in ("0", "0x0")):
                return cred, ticket


def _winrm(client, server, start, end):
    pid = _number(end.data.get("Execution_ProcessID"))
    sid = _host(end.data.get("Security_UserID"))
    if not pid or not sid or sid in ("-", "s-1-0-0"):
        return
    proc = _single(e for e in server.near((1,), end, 10) if _number(e.data.get("ProcessId")) == pid)
    if not proc:
        return
    luid = _number(proc.data.get("LogonId"))
    user = proc.data.get("User")
    if not luid or not isinstance(user, str) or not _username(user):
        return
    auth = _single(e for e in server.near((4624,), end, 10)
                   if _number(e.data.get("TargetLogonId")) == luid and _number(e.data.get("LogonType")) == 3
                   and _host(e.data.get("TargetUserSid")) == sid
                   and _username(e.data.get("TargetUserName")) == _username(user))
    if not auth:
        return
    remote = _ip(auth.data.get("IpAddress"))
    binding = client.address(start, remote, 3600)
    if not binding:
        return
    left = [_address_note(binding),
            start.cite("Client initialized", "Execution_ProcessID", "Security_UserID")]
    right = [auth.cite("Network logon", "LogonType", "IpAddress", "TargetUserName", "TargetUserSid", "TargetLogonId"),
             proc.cite("Provider process", "Image", "User", "ProcessId", "LogonId"),
             end.cite("Server shell", "Execution_ProcessID", "Security_UserID")]
    basis = ("The server shell PID links to wsmprovhost.exe. Its logon ID and the shell SID match a type 3 logon. "
             "The source IP was observed on the client within one hour. Event 6 alone cannot identify a destination.")
    extra = _ticket(client, server, start, end, remote, user)
    if extra:
        cred, ticket = extra
        left.append(cred.cite("Explicit credentials", "ProcessId", "TargetLogonGuid", "TargetServerName", "TargetUserName"))
        right.append(ticket.cite("Service ticket", "LogonGuid", "ServiceName", "TargetUserName", "IpAddress"))
        basis += " An explicit logon attempt and service ticket also share a nonzero GUID."
    else:
        # A short (possibly truncated NetBIOS) name is a lead only. It cannot
        # substitute for the server-side session chain or address binding.
        client_pid = _number(start.data.get("Execution_ProcessID"))
        short = end.host.split(".")[0]
        dns = _single(r for r in client.near((22,), start, 5)
                      if client_pid and _number(r.data.get("ProcessId")) == client_pid
                      and _host(r.data.get("QueryName")) in (end.host, short, short[:15])
                      and str(r.data.get("QueryStatus")) == "0")
        if dns:
            left.append(dns.cite("DNS name lead", "ProcessId", "Image", "QueryName", "QueryStatus"))
            basis += " A same-PID DNS query resembles the server name. Short names may collide."
    return {"protocol": "WinRM", "outcome": "Shell recorded", "account": user, "source_ip": remote,
            "target_ip": None, "client": left, "server": right, "basis": basis}


def _assemble(client, server, window):
    starts = sorted(client.events[1025] + client.events[6], key=lambda e: (e.when, e.id))
    if len(starts) > ANCHORS:
        raise ValueError(f"Over {ANCHORS:,} client anchors. Use a smaller collection.")
    candidates = defaultdict(list)
    refs = Counter()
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
    matches, unmatched = [], []
    for start in starts:
        group = candidates[start.id]
        if len(group) == 1 and refs[group[0]["server_id"]] == 1:
            matches.append(group[0])
        else:
            unmatched.append({"anchor": start.cite("Client connected" if start.code == 1025 else "Client initialized"),
                              "reason": "Ambiguous" if group else "Insufficient corroboration",
                              "candidate_ids": [e["server_id"] for e in group]})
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
                "limits": "Only selected Windows records are compared. Times are recorded UTC without clock correction. "
                          "Local identifier links stop at startup markers on the same computer. Earlier indexes or "
                          "gaps can miss restarts. Separate IP observations can span a restart. "
                          "Check coverage, IP reassignment, shared addresses and clock differences. "
                          "A session does not establish who operated it or whether it was authorized."}


def fingerprint(result):
    """Detect a changed comparison when exporting after the analyst reviews it."""
    return hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
