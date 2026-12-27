"""Single-host Windows logon, process and remote session leads."""
from collections import OrderedDict, deque
from dataclasses import dataclass, field
import json
import re

from . import boots, case, clock, evtx
from .connections import (LSM, RCM, RDP_AMBIGUOUS, RDP_CONFLICT, RDP_INCOMPLETE, SECURITY, SYSMON, WINRM,
                          RdpAuthentications, RdpTargets, _access_image, _account_parts, _ip,
                          _rdp_auth_role, _supported_event)
from .leads import CoverageLimit
from .observables import account_components, sid, windows_key
from .lineage import _guid
from .log_coverage import correlation_computer_key
from .review import distinct_fields


EVENTS = {
    SECURITY: (4624, 4625, 4634, 4647), SYSMON: (1, 5), LSM: (21, 25), RCM: (1149,),
    **dict.fromkeys(evtx.RDP_CLIENT_PROVIDERS, (1024, 1025, 1102)), WINRM: (6,),
}
START = 30 * clock.TICKS
SESSION = 600 * clock.TICKS
RETRY = 300 * clock.TICKS
MAX_KEYS = 20_000


def _text(value):
    if isinstance(value, str):
        value = value.strip()
        if value.casefold() not in ("-", "n/a", "unknown") and len(value) <= 512 and value.isprintable():
            return value
    return ""


def _number(value):
    text = str(value)
    if re.fullmatch(r"[0-9]{1,20}|0[xX][0-9a-fA-F]{1,16}", text):
        n = int(text, 16 if text.lower().startswith("0x") else 10)
        if 0 < n < 2**64:
            return n
    return 0


def _account(name, domain, host):
    """Compare a DNS domain to its short form only for the computer's domain."""
    parts = account_components(name, "" if domain is None else domain, host)
    if not parts:
        return ""
    user, domain = parts
    return domain + "\\" + user if domain else user


ACCESS_FIELDS = (
    "LogonType", "AuthenticationPackageName", "TargetDomainName", "TargetUserName", "TargetUserSid",
    "TargetLogonId", "TargetLinkedLogonId", "ElevatedToken", "SubjectDomainName", "SubjectUserName",
    "SubjectUserSid", "SubjectLogonId", "IpAddress", "Status", "SubStatus", "Logon fields omitted",
    "AccountDomain", "AccountName", "LogonId", "SessionName", "ClientAddress", "User", "DomainName",
    "Address", "SessionID", "Correlation_ActivityID", "RDP fields omitted", "Access interpretation",
)


def access_citation(data):
    """Cite each outcome on its own, without assigning a failed target a session."""
    provider, code = data.get("Provider"), data.get("Event ID")
    if not isinstance(provider, str) or not provider.isascii() or type(code) is not int:
        return {}
    provider = provider.lower()
    if provider == SECURITY and code in (4624, 4625, 4634, 4778, 4779):
        if not evtx.security_channel(data):
            return {}
        fields = logon_citation(data)
        if code == 4625:
            note = ("Failed attempt. A nonzero SubjectLogonId refers to the requesting session. "
                    "This record does not establish a logon by the target account.")
        elif code in (4778, 4779):
            note = ("A station change records its own client address. Check the original logon "
                    "and session end separately.")
        elif code == 4634:
            note = "A logon ended. Check the host, startup boundaries and logon ID before linking earlier activity."
        else:
            note = "Verify the logon type and target account. A network logon alone cannot establish a desktop session."
    elif (provider, code) in ((RCM, 1149), (LSM, 21), (LSM, 25)):
        channel = data.get("Channel")
        if channel is not None and (not isinstance(channel, str) or not channel.isascii()
                                    or channel.lower() != provider + "/operational"):
            return {}
        fields = evtx.rdp_citation(data)
        note = ("Authentication alone cannot establish a session logon or reconnect." if code == 1149 else
                "A session number can be reused. Check the client address, account and activity ID separately.")
    else:
        return {}
    return {**fields, "Access interpretation": note}


def logon_citation(data):
    """Retain the role and exact spelling of the identifiers used in access leads."""
    code = _number(data.get("Event ID"))
    provider = str(data.get("Provider")).lower()
    if provider == SYSMON and code == 1 and evtx.sysmon_channel(data):
        fields = ("User", "LogonId", "ParentUser")
    elif provider == SECURITY and code == 4672 and evtx.security_channel(data):
        fields = ("SubjectUserName", "SubjectDomainName", "SubjectUserSid", "SubjectLogonId")
    elif provider == SECURITY and code in (4624, 4625) and evtx.security_channel(data):
        fields = ("TargetUserName", "TargetDomainName", "TargetUserSid", "LogonType", "IpAddress",
                  "AuthenticationPackageName")
        if code == 4625:
            fields += ("SubjectUserName", "SubjectDomainName", "SubjectUserSid", "SubjectLogonId", "Status", "SubStatus")
        if code == 4624:
            fields += ("TargetLogonId",)
            if _number(data.get("LogonType")) in (2, 10, 11):
                fields += ("TargetLinkedLogonId", "ElevatedToken")
    elif provider == SECURITY and code == 4634 and evtx.security_channel(data):
        fields = ("TargetUserName", "TargetDomainName", "TargetUserSid", "LogonType", "TargetLogonId")
    elif provider == SECURITY and code in (4778, 4779) and evtx.security_channel(data):
        fields = ("AccountName", "AccountDomain", "LogonId", "SessionName", "ClientAddress")
    else:
        return {}
    names = evtx._field_names(data)
    omitted = evtx.omitted_logon_fields(data)
    roles = {}
    for key in fields:
        value = data.get(key)
        if key in omitted or names.get(key.lower()) != key:
            continue
        if key.endswith("LogonId"):
            valid = evtx.session_id(value) is not None
        elif key == "LogonType":
            valid = evtx._uint32(value)
        elif key in ("Status", "SubStatus"):
            valid = evtx._unsigned_id(value, 32)
        elif key == "AuthenticationPackageName":
            valid = isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,127}", value)
        elif key == "SessionName":
            valid = isinstance(value, str) and re.fullmatch(r"[\w.$()# -]{1,128}", value)
        elif key == "ElevatedToken":
            valid = isinstance(value, str) and value.lower() in ("%%1842", "%%1843", "yes", "no", "true", "false")
        elif key in ("IpAddress", "ClientAddress"):
            valid = evtx.access_address(value) or (key == "ClientAddress" and value == "LOCAL")
        elif key in ("TargetUserSid", "SubjectUserSid"):
            valid = sid(value)
        else:
            valid = isinstance(value, str) and value != "-" and evtx.IDENTITY.fullmatch(value)
        if valid:
            roles[key] = value
    if omitted:
        roles["Logon fields omitted"] = ", ".join(omitted)
    return roles


def _startup_boundaries(db, check):
    try:
        return boots.boundaries(db, check)
    except ValueError as error:
        raise CoverageLimit(f"Could not check startup evidence. {error}") from error


def _rows(db, check):
    actions = sorted({evtx.PROVIDERS[p][n][1] for p, codes in EVENTS.items() for n in codes})
    # The source index excludes potentially millions of unrelated NTFS events.
    # Normalize optional subsecond digits. With equal event times the logon or
    # authentication record must be available before its dependent record.
    # For tied client records, apply process creations before targets, then
    # connections before exits. A tied session end blocks a process lead.
    # An endpoint alone cannot establish PID reuse.
    sql = f"""SELECT e.id, e.time, e.details, e.action FROM sources s CROSS JOIN events e ON e.source_id=s.id
              WHERE s.kind=? AND e.action IN ({','.join('?' * len(actions))})
                AND length(e.details)<=65536 AND length(e.time)<=40
              ORDER BY substr(e.time,1,19), CASE WHEN substr(e.time,20,1)='.'
                  THEN substr(rtrim(substr(replace(e.time,'+00:00','Z'),21,7),'Z') || '0000000',1,7) ELSE '0000000' END,
                  CASE WHEN e.action IN (?,?) THEN 0
                       WHEN e.action IN (?,?) THEN 1
                       WHEN e.action IN (?,?) THEN 3 WHEN e.action=? THEN 4
                       WHEN e.action=? THEN 5 ELSE 2 END, e.id"""
    check()
    params = (case.EVENTS, *actions, evtx.SECURITY[4624][1], evtx.PROVIDERS[RCM][1149][1],
              evtx.SECURITY[4634][1], evtx.SECURITY[4647][1],
              *(evtx.RDP_CLIENT[n][1] for n in (1024, 1102, 1025)), evtx.PROVIDERS[SYSMON][5][1])
    for index, (eid, time, raw, action) in enumerate(db.execute(sql, params)):
        if index % 256 == 0:
            check()
        try:
            fields = json.loads(raw, object_pairs_hook=distinct_fields)
            when = boots._ticks(time) if isinstance(time, str) else None
        except (ValueError, TypeError, OverflowError, RecursionError):
            continue
        if (not isinstance(fields, dict) or when is None
                or not isinstance(eid, int) or not 0 < eid < 2**53):
            continue
        host = correlation_computer_key(fields.get("Computer"))
        provider = _text(fields.get("Provider")).casefold()
        code = _number(fields.get("Event ID"))
        if host and code in EVENTS.get(provider, ()) and _supported_event(provider, code, action, fields):
            yield eid, when, host, code, fields


@dataclass
class _Desktop:
    user: str
    starts: int = 0
    reconnects: int = 0
    samples: list = field(default_factory=list)
    incomplete: bool = False
    conflict: bool = False


@dataclass
class _Logon:
    eid: int
    account: str
    address: str
    groups: dict = field(default_factory=dict)
    undated_startup: bool = False
    saw_provider: bool = False
    parent_only: bool = False

    def add(self, method, eid, image):
        records = self.groups.setdefault(method, [])
        if len(records) < 11:
            records.append((eid, image))

    def report(self, key, emit):
        host, luid, _ = key
        for method, records in self.groups.items():
            names = ", ".join(dict.fromkeys(image for _, image in records))
            limit = boots.UNDATED_STARTUP if self.undated_startup else "Startup evidence can be incomplete."
            limit += " The account and process context do not identify an operator or establish misuse."
            if method == "WinRM" and self.parent_only:
                limit += (" At least one child names a WinRM parent without a matching provider start. "
                          "The parent image alone cannot establish process identity.")
            emit(method.lower() + "-logon", f"{method} activity near a network logon",
                 f"{host} recorded a type 3 logon for {self.account} from {self.address}. "
                 f"Sysmon recorded {names} under the same logon ID {luid:#x}.",
                 limit, [self.eid, *(eid for eid, _ in records)])


def _expire(entries, before, report=None):
    while entries and next(iter(entries.values()))[0] < before:
        key, (_, value, *_) = entries.popitem(last=False)
        if report and value:
            value.report(key, report)


@dataclass
class _RetryRun:
    account: str
    failures: list
    successes: list = field(default_factory=list)
    total: int = 0
    missing_id: bool = False

    def add(self, eid, luid):
        self.total += 1
        self.missing_id |= not luid
        if len(self.successes) < 9:  # Reserve at least three citations for failures.
            self.successes.append(eid)

    def report(self, principal, emit):
        host, _, address = principal
        limit = "Automated retries and ordinary sign-in mistakes can produce this sequence."
        if self.missing_id:
            limit += " A success lacks a usable logon ID. Account and address alone cannot establish a session."
        if self.total > 1:
            limit += (f" {self.total:,} success records share the same time. "
                      "Duplicates are possible. The sequence cannot identify a unique success.")
        emit("network-retries", "Successful network logon after repeated failures",
             f"{host} recorded at least {len(self.failures)} failed type 3 logons for {self.account} "
             f"from {address} in the five minutes before a successful type 3 logon.",
             limit, (self.successes + self.failures)[:12])


class _Retries:
    """Compare observed outcomes independently of process and session identity."""

    def __init__(self):
        self.failures = OrderedDict()
        self.pending = {}
        self.tick = None

    def advance(self, when, emit):
        if when == self.tick:
            return
        for principal, run in self.pending.items():
            run.report(principal, emit)
        self.pending.clear()
        self.tick = when
        if when is not None:
            _expire(self.failures, when - RETRY)

    def observe(self, host, account, address, code, eid, luid, record):
        if "\\" not in account or account.endswith("$"):
            return
        principal = host, windows_key(account), address
        attempts = self.failures.pop(principal, (None, ()))[1]
        if attempts:
            while attempts and attempts[0][0] < self.tick - RETRY:
                attempts.popleft()
        if code == 4625:
            attempts = attempts or deque(maxlen=11)
            # A copied EVTX record must not inflate a failure cluster.
            if not any(t == self.tick or record and ref == record for t, _, ref in attempts):
                attempts.append((self.tick, eid, record))
            self.failures[principal] = self.tick, attempts
            return
        # _rows orders successes before failures within a tick. Consume a
        # sequence once and retain competing successes regardless of row order.
        if len(attempts) >= 3:
            self.pending[principal] = _RetryRun(account, [row for _, row, _ in attempts])
        if run := self.pending.get(principal):
            run.add(eid, luid)


class _Providers:
    """Keep concurrent WinRM providers distinct, including within one logon."""

    def __init__(self):
        self.live = OrderedDict()
        self.created = set()
        self.children = []
        self.tick = None

    def advance(self, when):
        if when == self.tick:
            return
        # All creations at this tick precede exits in _rows. Wait for every
        # creation before checking a parent so a tied reuse cannot win by ID.
        for key, guid, logon, elapsed, eid, image in self.children:
            parent = self.live.get(key)
            if parent:
                if not guid or parent[1] is not logon or parent[2] != guid:
                    continue
            elif logon.saw_provider or elapsed > START or key in self.created:
                continue
            else:
                logon.parent_only = True
            logon.add("WinRM", eid, image)
        self.children.clear()
        self.created.clear()
        self.tick = when
        if when is not None:
            _expire(self.live, when - SESSION)

    def observe(self, host, segment, pid, eid, data, entry):
        key = host, segment, pid
        repeated = key in self.created
        if pid:
            self.live.pop(key, None)
            self.created.add(key)
        if not entry or not entry[1]:
            return
        start, logon = entry
        elapsed = self.tick - start
        user = _account(data.get("User"), None, host)
        image = _access_image(data.get("Image"))
        if not image or elapsed < 0 or windows_key(user) != windows_key(logon.account):
            return
        parent = windows_key(_access_image(data.get("ParentImage")))
        if parent == "wmiprvse.exe" and elapsed <= START:
            logon.add("WMI", eid, image)
        elif windows_key(image) == "wsmprovhost.exe" and elapsed <= START:
            logon.add("WinRM", eid, image)
            logon.saw_provider = True
            if pid and not repeated:
                self.live[key] = self.tick, logon, _guid(data.get("ProcessGuid"))
        elif parent == "wsmprovhost.exe":
            # Without an observed provider the image can only support a
            # short-window lead. Never fall back to it after a lifetime ends.
            parent_pid = _number(data.get("ParentProcessId"))
            if parent_pid < 2**32:
                self.children.append(((host, segment, parent_pid), _guid(data.get("ParentProcessGuid")),
                                      logon, elapsed, eid, image))


def _client(clients, host, code, eid, attempt=None):
    target = attempt.destination if attempt else None
    group = clients.setdefault((host, code, target), [0, []])
    group[0] += 1
    if len(group[1]) < 12:
        group[1].append(eid)
        if target and len(group[1]) < 12:
            group[1].append(attempt.record)


def detect(db, emit, check):
    """Find leads on one case, with bounded per-window state and citations."""
    boundaries = _startup_boundaries(db, check)
    logons = OrderedDict()
    providers = _Providers()
    retries = _Retries()
    auth = RdpAuthentications()
    sessions = {}
    targets, clients = RdpTargets(), {}
    for eid, when, host, code, d in _rows(db, check):
        providers.advance(None if code == 5 else when)
        _expire(logons, when - SESSION, emit)
        retries.advance(when, emit)
        for client_host, client_id, attempt in targets.advance(when):
            _client(clients, client_host, 1025, client_id, attempt)
        auth.expire(when)
        if max(map(len, (logons, providers.live, providers.created, providers.children,
                         retries.failures, retries.pending, auth.pending, sessions, clients,
                         targets.pending, targets.connections))) >= MAX_KEYS:
            raise CoverageLimit("Too many concurrent logons or distinct remote session groups for access review.")

        segment = boundaries.segment(host, when) if code != 4625 else None
        if code == 6:
            _client(clients, host, code, eid)
            continue
        if code in (1024, 1102, 1025):
            targets.observe(host, segment, code, d, eid)
            continue

        if code in (21, 25, 1149):
            principal = _account_parts(d, host)
            link = auth.observe(when, host, segment, code, d, (eid, principal))
            if code == 1149:
                continue
            address = _ip(d.get("Address"))
            user = _account(d.get("User"), d.get("DomainName"), host)
            if not address or not _text(d.get("User")):
                continue
            # Preserve the recorded session even when its account cannot
            # be resolved. Keep it separate from any named account group.
            identity = windows_key(user) if principal else eid
            group = sessions.setdefault((host, identity, address), _Desktop(user if principal else ""))
            if code == 21:
                group.starts += 1
            else:
                group.reconnects += 1
            role = link and _rdp_auth_role(link.record[1], principal)
            group.conflict |= not principal or role == RDP_CONFLICT
            group.incomplete |= role == RDP_INCOMPLETE
            if len(group.samples) < 12:
                group.samples.append((eid, link, role))
            continue

        # LUIDs and PIDs can be reused after startup. Keep earlier leads but
        # never attach a process logged exactly at a startup marker.
        if code in (1, 5):
            if segment is None:
                continue
            # A termination or any later process creation with this PID ends
            # the old provider's lifetime, even if the new LUID is different.
            pid = _number(d.get("ProcessId"))
            if pid >= 2**32:
                pid = 0
            targets.retire(host, segment, pid)
            if code == 5:
                providers.live.pop((host, segment, pid), None)
            else:
                entry = logons.get((host, _number(d.get("LogonId")), segment))
                providers.observe(host, segment, pid, eid, d, entry)
            continue

        # A 4647 request is a conservative stop for this process lead,
        # not evidence of session termination. Some templates use Subject.
        role = "SubjectLogonId" if code == 4647 and "TargetLogonId" not in d else "TargetLogonId"
        luid = _number(d.get(role))
        key = host, luid, segment
        if code in (4634, 4647):
            ended = logons.pop(key, None)
            if ended and ended[1]:
                ended[1].report(key, emit)
            continue
        account = _account(d.get("TargetUserName"), d.get("TargetDomainName"), host)
        address = _ip(d.get("IpAddress"))
        omitted = d.get("Logon fields omitted")
        network = account and address and _number(d.get("LogonType")) == 3
        if network and (not omitted or omitted == "TargetLogonId"):
            retries.observe(host, account, address, code, eid, 0 if omitted else luid, _number(d.get("Record ID")))
        if code == 4625 or not luid:
            continue
        previous = logons.pop(key, None)
        if previous and previous[1]:
            previous[1].report(key, emit)
        # Even an unrelated successful logon with this LUID invalidates a join.
        if not network or omitted or previous and when - previous[0] <= START:
            if segment is not None:
                logons[key] = when, None
            continue
        if segment is not None:
            logons[key] = when, _Logon(eid, account, address, undated_startup=boundaries.has_undated(host))

    check()
    providers.advance(None)
    retries.advance(None, emit)
    for i, (key, (_, logon)) in enumerate(logons.items()):
        if i % 256 == 0:
            check()
        if logon:
            logon.report(key, emit)
    for (host, _, address), group in sessions.items():
        check()
        starts, reconnects = group.starts, group.reconnects
        account = f" for {group.user}" if group.user else ""
        limit = "A client address can represent a gateway or shared system."
        ids = []
        ambiguous = linked = False
        for eid, link, role in group.samples:
            ids.append(eid)
            if link and link.ambiguous:
                ambiguous = True
            elif role and role != RDP_CONFLICT and len(ids) < 12:
                linked = True
                ids.append(link.record[0])
        # A recorded logon or reconnect stands alone. Only an authentication
        # citation uses the activity ID across two local records.
        if linked and boundaries.has_undated(host):
            limit += " " + boots.UNDATED_STARTUP
        if ambiguous:
            limit += " " + RDP_AMBIGUOUS
        if group.conflict:
            limit += " Conflicting or ambiguous account fields cannot corroborate a session."
        if group.incomplete:
            limit += " An authentication record has incomplete account qualifiers. Check the short name separately."
        if not linked:
            limit += " No supporting event 1149 is cited. Check log coverage separately."
        emit("rdp-session", "Remote Desktop session activity",
             f"{host} recorded {starts} session logon{'s' if starts != 1 else ''} "
             f"and {reconnects} reconnection{'s' if reconnects != 1 else ''}{account} from {address}.",
             limit, ids[:12])
    for client_host, client_id, attempt in targets.advance(None):
        _client(clients, client_host, 1025, client_id, attempt)
    for (host, code, target), (count, ids) in clients.items():
        check()
        if code == 6:
            emit("winrm-client", "WinRM client initialized",
                 f"{host} recorded {count:,} WinRM client initialization events.",
                 "Initialization alone gives no destination or proof of a remote shell. Compare with server logs.",
                 ids)
        else:
            detail = "No unique target was linked to the client activity."
            if target:
                name, port = target
                suffix = f" on port {port}" if port != 3389 else ""
                detail = f"The client named {name}{suffix} under the same activity ID and PID within two minutes."
            limit = "Gaps can hide PID reuse. Verify the session and account against server events in Connections."
            if target and boundaries.has_undated(host):
                limit += " " + boots.UNDATED_STARTUP
            emit("rdp-client", "Remote Desktop client reported a connection",
                 f"{host} recorded {count:,} client connection events. {detail}", limit, ids)
