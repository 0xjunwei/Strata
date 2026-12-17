"""Single-host Windows logon, process and remote session leads."""
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import ntpath
import re

from . import boots, case, evtx
from .connections import LSM, RCM, SECURITY, SYSMON, WINRM, _ip
from .leads import CoverageLimit
from .lineage import _guid


EVENTS = {
    SECURITY: (4624, 4625, 4634, 4647), SYSMON: (1, 5), LSM: (21, 25), RCM: (1149,),
    **dict.fromkeys(evtx.RDP_CLIENT_PROVIDERS, (1024, 1025, 1102)), WINRM: (6,),
}
START = timedelta(seconds=30)
SESSION = timedelta(minutes=10)
RETRY = timedelta(minutes=5)
AUTH = timedelta(seconds=10)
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
    user = _text(name)
    domain = _text(domain)
    if "\\" in user:
        domain, user = user.rsplit("\\", 1)
    elif "@" in user:
        user, domain = user.rsplit("@", 1)
    if not user or user.casefold() == "anonymous logon":
        return ""
    if domain and domain.casefold() == host.partition(".")[2]:
        domain = domain.split(".", 1)[0]
    return domain + "\\" + user if domain else user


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
    sql = f"""SELECT e.id, e.time, e.details, e.action FROM sources s CROSS JOIN events e ON e.source_id=s.id
              WHERE s.kind=? AND e.action IN ({','.join('?' * len(actions))})
                AND length(e.details)<=65536 AND length(e.time)<=40
              ORDER BY substr(e.time,1,19), CASE WHEN substr(e.time,20,1)='.'
                  THEN substr(rtrim(substr(e.time,21,7),'Z') || '0000000',1,7) ELSE '0000000' END,
                  e.action NOT IN (?,?), e.id"""
    check()
    params = (case.EVENTS, *actions, evtx.SECURITY[4624][1], evtx.PROVIDERS[RCM][1149][1])
    for index, (eid, time, raw, action) in enumerate(db.execute(sql, params)):
        if index % 256 == 0:
            check()
        try:
            fields = json.loads(raw)
            when = datetime.fromisoformat(time)
        except (ValueError, TypeError, OverflowError, RecursionError):
            continue
        if (not isinstance(fields, dict) or when.tzinfo != timezone.utc
                or not isinstance(eid, int) or not 0 < eid < 2**53):
            continue
        host = _text(fields.get("Computer")).rstrip(".").casefold()
        provider = _text(fields.get("Provider")).casefold()
        code = _number(fields.get("Event ID"))
        if host and code in EVENTS.get(provider, ()) and evtx.PROVIDERS[provider][code][1] == action:
            # datetime truncates the seventh FILETIME digit. Keep the original
            # event timestamp for comparisons with recorded startup times.
            yield eid, when, host, code, fields, time


@dataclass
class _Logon:
    eid: int
    account: str
    address: str
    groups: dict = field(default_factory=dict)
    provider: tuple = ()

    def process(self, eid, data, elapsed):
        image = ntpath.basename(_text(data.get("Image")))
        parent = ntpath.basename(_text(data.get("ParentImage"))).casefold()
        if not image or elapsed < timedelta():
            return
        if parent == "wmiprvse.exe" and elapsed <= START:
            method = "WMI"
        elif image.casefold() == "wsmprovhost.exe" and elapsed <= START:
            method = "WinRM"
            self.provider = (_number(data.get("ProcessId")), _guid(data.get("ProcessGuid")))
        elif parent == "wsmprovhost.exe":
            # A later child requires a continuous process identity. A recycled
            # PID or a matching filename alone cannot extend the short window.
            if self.provider:
                pid, guid = self.provider
                if not guid or guid != _guid(data.get("ParentProcessGuid")):
                    return
                if not pid or pid != _number(data.get("ParentProcessId")):
                    return
            elif elapsed > START:
                return
            method = "WinRM"
        else:
            return
        records = self.groups.setdefault(method, [])
        if len(records) < 11:
            records.append((eid, image))
        return method == "WinRM" and image.casefold() == "wsmprovhost.exe"

    def report(self, key, emit):
        host, luid, _ = key
        for method, records in self.groups.items():
            names = ", ".join(dict.fromkeys(image for _, image in records))
            emit(method.lower() + "-logon", f"{method} activity after a network logon",
                 f"{host} recorded a type 3 logon for {self.account} from {self.address}. "
                 f"Sysmon recorded {names} under the same logon ID {luid:#x}.",
                 "Startup evidence can be incomplete. The account and process context do not identify "
                 "an operator or establish misuse.",
                 [self.eid, *(eid for eid, _ in records)])


def _expire(entries, before, report=None):
    while entries and next(iter(entries.values()))[0] < before:
        key, (_, value, *_) = entries.popitem(last=False)
        if report and value:
            value.report(key, report)


def detect(db, emit, check):
    """Find leads on one case, with bounded per-window state and citations."""
    boundaries = _startup_boundaries(db, check)
    logons = OrderedDict()
    providers = OrderedDict()
    failures = OrderedDict()
    auth = OrderedDict()
    sessions = {}
    attempts_by_id, clients = OrderedDict(), {}
    for eid, when, host, code, d, stamp in _rows(db, check):
        _expire(logons, when - SESSION, emit)
        _expire(providers, when - SESSION)
        _expire(failures, when - RETRY)
        _expire(auth, when - AUTH)
        _expire(attempts_by_id, when - timedelta(minutes=2))
        if max(map(len, (logons, providers, failures, auth, sessions, clients, attempts_by_id))) >= MAX_KEYS:
            raise CoverageLimit("Too many concurrent logons or distinct remote session groups for access review.")

        if code in (1024, 1102, 1025, 6):
            pid = _number(d.get("Execution_ProcessID"))
            activity = _guid(d.get("Correlation_ActivityID"))
            key = host, pid, activity, _text(d.get("Provider")).casefold()
            if code in (1024, 1102):
                target = _text(d.get("TargetServerName")).casefold()
                if pid and activity and target:
                    earlier = attempts_by_id.pop(key, None)
                    if earlier and earlier[1] != target:
                        target = ""  # Conflicting destinations in one activity.
                    attempts_by_id[key] = when, target, eid
                continue
            attempt = attempts_by_id.pop(key, None) if code == 1025 else None
            target = attempt[1] if attempt else ""
            client = clients.setdefault((host, code, target), [0, []])
            client[0] += 1
            if len(client[1]) < 12:
                client[1].append(eid)
                if target and len(client[1]) < 12:
                    client[1].append(attempt[2])
            continue

        if code in (21, 25, 1149):
            address = _ip(_text(d.get("Address")))
            user = _account(d.get("User"), None, host)
            if not address or not user:
                continue
            activity = _guid(d.get("Correlation_ActivityID"))
            ref = host, user.rsplit("\\", 1)[-1].casefold(), address, activity
            if code == 1149:
                if activity:
                    duplicate = auth.pop(ref, None)
                    auth[ref] = when, None if duplicate else eid
                continue
            group = sessions.setdefault((host, user.casefold(), address), [user, 0, 0, []])
            group[1 if code == 21 else 2] += 1
            ids = group[3]
            match = auth.pop(ref, (None, None))[1]
            if len(ids) < 12:
                ids.append(eid)
                if match and len(ids) < 12:
                    ids.append(match)
            continue

        # LUIDs and PIDs can be reused after startup. Keep earlier leads but
        # never attach a process logged exactly at a startup marker.
        segment = boundaries.segment(host, stamp) if code != 4625 else None
        if code in (1, 5):
            if segment is None:
                continue
            # A termination or any later process creation with this PID ends
            # the old provider's lifetime, even if the new LUID is different.
            pid = _number(d.get("ProcessId"))
            prior = providers.pop((host, pid, segment), None)
            if prior and prior[1].provider[0] == pid:
                prior[1].provider = (0, "")
            if code == 5:
                continue
            luid = _number(d.get("LogonId"))
            entry = logons.get((host, luid, segment))
            if entry and entry[1]:
                start, logon = entry
                user = _account(d.get("User"), None, host)
                if user.casefold() == logon.account.casefold():
                    if logon.process(eid, d, when - start) and pid:
                        providers[host, pid, segment] = when, logon
            continue

        luid = _number(d.get("TargetLogonId"))
        key = host, luid, segment
        if code in (4634, 4647):
            ended = logons.pop(key, None)
            if ended and ended[1]:
                ended[1].report(key, emit)
            continue
        account = _account(d.get("TargetUserName"), d.get("TargetDomainName"), host)
        address = _ip(_text(d.get("IpAddress")))
        network = _number(d.get("LogonType")) == 3 and account and address
        principal = host, account.casefold(), address
        if code == 4625:
            if network:
                attempts = failures.pop(principal, (None, deque(maxlen=11)))[1]
                # A copied EVTX record must not inflate a failure cluster.
                record = _number(d.get("Record ID"))
                if not any(t == when or record and ref == record for t, _, ref in attempts):
                    attempts.append((when, eid, record))
                failures[principal] = when, attempts
            continue
        if not luid:
            continue
        previous = logons.pop(key, None)
        if previous and previous[1]:
            previous[1].report(key, emit)
        # Even an unrelated successful logon with this LUID invalidates a join.
        if not network or previous and when - previous[0] <= START:
            if segment is not None:
                logons[key] = when, None
            continue
        if segment is not None:
            logons[key] = when, _Logon(eid, account, address)
        attempts = failures.pop(principal, (None, ()))[1]
        failed = [row for stamp, row, _ in attempts if when - RETRY <= stamp < when]
        if len(failed) >= 3 and "\\" in account and not account.endswith("$"):
            emit("network-retries", "Successful network logon after repeated failures",
                 f"{host} recorded at least {len(failed)} failed type 3 logons for {account} "
                 f"from {address} in the five minutes before a successful type 3 logon.",
                 "Automated retries and ordinary sign-in mistakes can produce this sequence.",
                 [eid, *failed])

    check()
    for i, (key, (_, logon)) in enumerate(logons.items()):
        if i % 256 == 0:
            check()
        if logon:
            logon.report(key, emit)
    for (host, _, address), (user, starts, reconnects, ids) in sessions.items():
        check()
        emit("rdp-session", "Remote Desktop session activity",
             f"{host} recorded {starts} session logon{'s' if starts != 1 else ''} "
             f"and {reconnects} reconnection{'s' if reconnects != 1 else ''} "
             f"for {user} from {address}.",
             "A recorded client address can represent a gateway or a shared system.", ids)
    for (host, code, target), (count, ids) in clients.items():
        check()
        if code == 6:
            emit("winrm-client", "WinRM client initialized",
                 f"{host} recorded {count:,} WinRM client initialization events.",
                 "Initialization alone gives no destination or proof of a remote shell. Compare with server logs.",
                 ids)
        else:
            detail = (f"The client named {target} in the same activity and process within two minutes."
                      if target else "No unique target was linked to the client activity.")
            emit("rdp-client", "Remote Desktop client reported a connection",
                 f"{host} recorded {count:,} client connection events. {detail}",
                 "Verify the destination session and account against server-side events in Connections.", ids)
