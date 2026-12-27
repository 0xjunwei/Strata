"""Match short process transitions across a user's linked Windows logons."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
import json
import ntpath

from . import boots, case, evtx
from .connections import SECURITY, SYSMON
from .lead_access import _account, _number, _startup_boundaries, _text
from .lead_process import SECOND, _path, _ticks, unique_start
from .leads import CoverageLimit
from .lineage import _guid, _pid
from .log_coverage import correlation_computer_key
from .observables import sid, windows_key
from .review import distinct_fields


MAX_RECORDS = 100_000
MAX_BYTES = 96 * 1024**2
PAIR = 5 * SECOND
LAUNCH = 30 * SECOND
SESSION = 7 * 86400 * SECOND


@dataclass
class _Row:
    eid: int
    when: int | None
    host: str
    data: dict
    segment: int | None

    def user(self, prefix=""):
        name = self.data.get(prefix + "UserName" if prefix else "User")
        return _account(name, self.data.get(prefix + "DomainName"), self.host)

    def session(self, prefix=""):
        return self.host, _number(self.data.get(prefix + "LogonId")), self.segment

    def key(self, prefix=""):
        return self.host, _guid(self.data.get(prefix + "ProcessGuid")), self.segment

    def pid_key(self):
        return self.host, self.segment, _pid(self.data, "ProcessId")

    def payload(self):
        return _ticks(evtx.sysmon_time(self.data.get("UtcTime")))

    def image(self):
        return ntpath.basename(_path(_text(self.data.get("Image"))))


def _rows(db, check, boundaries, provider, codes):
    actions = {code: evtx.PROVIDERS[provider][code][1] for code in codes}
    query = f"""SELECT e.id,e.time,e.action,e.details FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind=? AND e.action IN ({','.join('?' * len(actions))}) AND length(e.details)<=65536"""
    check()
    for index, (eid, stamp, action, raw) in enumerate(db.execute(query, (case.EVENTS, *actions.values()))):
        if index % 256 == 0:
            check()
        when = _ticks(stamp)
        if type(eid) is not int or not 0 < eid < 2**53 or not isinstance(raw, str):
            continue
        try:
            d = json.loads(raw, object_pairs_hook=distinct_fields)
        except (ValueError, RecursionError):
            continue
        if not isinstance(d, dict) or _text(d.get("Provider")).casefold() != provider:
            continue
        host = correlation_computer_key(d.get("Computer"))
        code = _number(d.get("Event ID"))
        if (host and actions.get(code) == action and d["Provider"].isascii()
                and (evtx.security_channel(d) if provider == SECURITY else evtx.sysmon_channel(d))):
            if when is None:
                # Only a boundary can disprove a link without a logged time.
                if provider == SYSMON and code in (1, 5):
                    yield code, _Row(eid, None, host, d, None), len(raw)
                continue
            # Apply the same partition to logons, privileges, process parents,
            # terminations and optional registry or child observations. A tie
            # with a startup marker cannot be assigned to either side.
            segment = boundaries.segment(host, when)
            if segment is not None:
                yield code, _Row(eid, when, host, d, segment), len(raw)


def _unique(index, key, row):
    # Reused IDs and overlapping copies of a log are ambiguous. Never choose
    # whichever record the database happened to return first.
    index[key] = row if key not in index else None


def _same_process(parent, data, prefix):
    """A GUID match is necessary. Reject contradictory paths, PIDs or users."""
    image = _text(data.get(prefix + "Image"))
    pid = _pid(data, prefix + "ProcessId")
    user = _account(data.get(prefix + "User"), "", parent.host)
    return (image and windows_key(image) == windows_key(_text(parent.data.get("Image")))
            and pid not in ("", "0") and pid == _pid(parent.data, "ProcessId")
            and windows_key(user) == windows_key(parent.user()))


def _processes(db, check, boundaries):
    starts, ends, changes = {}, {}, defaultdict(list)
    logged, payload = defaultdict(list), defaultdict(list)
    payload_ends = {}
    unresolved_guids = set()
    size = 0
    for index, (code, row, length) in enumerate(_rows(db, check, boundaries, SYSMON, (1, 5, 13))):
        size += length
        if index >= MAX_RECORDS or size > MAX_BYTES:
            raise CoverageLimit("Too many Sysmon process and registry records for linked logon review.")
        # A boundary can disprove continuity even if the GUID was lost.
        pid = row.pid_key()
        recorded = row.payload()
        if code in (1, 5) and pid[-1] not in ("", "0"):
            if row.when is not None:
                logged[pid].append(row.when)
            if recorded is not None:
                payload[pid].append(recorded)
        key = row.key()
        if row.when is None:
            # No startup partition can be assigned. An unresolved start or
            # exit for this host and GUID makes its lifetime uncertain.
            if key[1]:
                unresolved_guids.add((row.host, key[1]))
            continue
        if not key[1]:
            continue
        if code == 1:
            _unique(starts, key, row)
        elif code == 5:
            ends[key] = min(ends.get(key, row.when), row.when)
            if recorded is not None:
                payload_ends[key] = min(payload_ends.get(key, recorded), recorded)
        elif _text(row.data.get("TargetObject")):
            changes[key].append((row.when, row.eid, row))

    for index in (logged, payload):
        for times in index.values():
            times.sort()

    def live(start, observation):
        pid, key = start.pid_key(), start.key()
        if (pid[-1] in ("", "0") or start.when > observation.when
                or (start.host, key[1]) in unresolved_guids
                or key in ends and ends[key] <= observation.when
                or not unique_start(logged[pid], start.when, observation.when)):
            return False
        # Compare each clock only with its own boundaries. UtcTime can
        # contradict a logged link but cannot establish one on its own.
        began, seen = start.payload(), observation.payload()
        if seen is not None and key in payload_ends and payload_ends[key] <= seen:
            return False
        if began is None:
            return True
        until = seen if seen is not None else began
        # A PID alone can veto only an overlapping Sysmon clock interval.
        unknown = payload.get((start.host, None, pid[-1]), ())
        return (bisect_left(unknown, began) == bisect_right(unknown, until)
                and unique_start(payload[pid], began, until))

    parents, children, candidates = {}, defaultdict(list), []
    for index, child in enumerate(starts.values()):
        if index % 256 == 0:
            check()
        if not child or not child.session()[1] or not child.image():
            continue
        parent = starts.get(child.key("Parent"))
        if (not parent or not parent.image() or parent.eid == child.eid
                or not parent.session()[1] or "\\" not in child.user()
                or windows_key(parent.user()) != windows_key(child.user())
                or not _same_process(parent, child.data, "Parent")
                or not live(parent, child) or not live(child, child)):
            continue
        parents[child.eid] = parent
        if parent.session() == child.session():
            children[parent.eid].append(child)
        elif child.when - parent.when <= LAUNCH:
            candidates.append((parent, child))
    for group in changes.values():
        group.sort()
    return candidates, parents, children, changes


def _security(db, check, boundaries, wanted):
    logons, privileges, ends = {}, {}, {}
    size = 0
    for code, row, length in _rows(db, check, boundaries, SECURITY, (4624, 4634, 4647, 4672)):
        key = row.session("Subject" if code == 4672 else "Target")
        if code == 4647 and not key[1]:
            key = row.session("Subject")
        if key not in wanted:
            continue
        size += length
        if size > MAX_BYTES:
            raise CoverageLimit("Too many matching Security records for linked logon review.")
        if code == 4624:
            _unique(logons, key, row)
        elif code == 4672:
            _unique(privileges, key, row)
        else:
            ends[key] = min(ends.get(key, row.when), row.when)
    return logons, privileges, ends


def _proof(parent, child, logons, privileges, ends):
    low, high = parent.session(), child.session()
    standard, elevated, privilege = logons.get(low), logons.get(high), privileges.get(high)
    if not (standard and elevated and privilege):
        return
    if (_number(standard.data.get("TargetLinkedLogonId")) != high[1]
            or _number(elevated.data.get("TargetLinkedLogonId")) != low[1]
            or _text(standard.data.get("ElevatedToken")).casefold() not in ("%%1843", "no", "false")
            or _text(elevated.data.get("ElevatedToken")).casefold() not in ("%%1842", "yes", "true")
            or _number(standard.data.get("LogonType")) not in (2, 10, 11)
            or _number(standard.data.get("LogonType")) != _number(elevated.data.get("LogonType"))):
        return
    times = [r.when for r in (standard, elevated, privilege)]
    if (max(times) - min(times) > PAIR or max(times) > parent.when
            or child.when - min(times) > SESSION
            or any(k in ends and ends[k] <= child.when for k in (low, high))):
        return
    principal = _text(standard.data.get("TargetUserSid")).casefold()
    # Require a valid SID with at least two subauthorities.
    if not sid(principal) or principal.count("-") < 4:
        return
    for row, prefix in ((standard, "Target"), (elevated, "Target"), (privilege, "Subject")):
        # Older indexes may still carry conflicting aliases alongside a
        # plausible value. Every field used to support the lead must be unique.
        names = evtx._field_names(row.data)
        fields = [prefix + suffix for suffix in ("LogonId", "UserName", "DomainName", "UserSid")]
        if prefix == "Target":
            fields.extend(("TargetLinkedLogonId", "LogonType", "ElevatedToken"))
        if (row.data.get("Logon fields omitted") or any(names.get(k.lower(), k) != k for k in fields)
                or windows_key(row.user(prefix)) != windows_key(child.user())
                or _text(row.data.get(prefix + "UserSid")).casefold() != principal):
            return
    return standard, elevated, privilege


def _registry_between(ancestor, change, parent):
    observed = change.payload()
    if observed is None:
        return True
    start, end = ancestor.payload(), parent.payload()
    return (start is None or start <= observed) and (end is None or observed <= end)


def detect(db, emit, check):
    boundaries = _startup_boundaries(db, check)
    candidates, parents, children, changes = _processes(db, check, boundaries)
    if not candidates:
        return
    wanted = {p.session() for pair in candidates for p in pair}
    logons, privileges, ends = _security(db, check, boundaries, wanted)
    for parent, child in sorted(candidates, key=lambda pair: (pair[1].when, pair[1].eid)):
        check()
        proof = _proof(parent, child, logons, privileges, ends)
        if not proof:
            continue
        ids = [child.eid, parent.eid, *(r.eid for r in proof)]
        summary = (f"On {child.host}, Sysmon links {parent.image()} to its child {child.image()} "
                   f"under {child.user()}. Security records link the parent’s standard logon "
                   f"({parent.session()[1]:#x}) to the child’s elevated logon ({child.session()[1]:#x}) "
                   "and record special privileges on the latter.")
        # An optional registry observation must come from the verified ancestor.
        # Never include the target, registry value data or a command line.
        ancestor = parents.get(parent.eid)
        if ancestor and ancestor.session() == parent.session() and ancestor.when >= proof[0].when:
            group = changes.get(ancestor.key(), ())
            pos = bisect_right(group, (parent.when, 2**53))
            rows = [r.eid for t, _, r in group[max(0, pos - 3):pos]
                    if ancestor.when <= t and parent.when - t <= PAIR
                    and _same_process(ancestor, r.data, "") and _registry_between(ancestor, r, parent)]
            if rows:
                ids.extend([ancestor.eid, *rows])
                summary += (f" Sysmon also recorded registry activity by {ancestor.image()} "
                            f"within five seconds before it started {parent.image()}.")
        # Show only an unambiguous short continuation in the elevated session.
        node, chain = child, []
        for _ in range(3):
            if len(children[node.eid]) != 1:
                break
            node = children[node.eid][0]
            if (node.when - child.when > PAIR or node.eid in ids
                    or ends.get(node.session(), node.when + 1) <= node.when):
                break
            ids.append(node.eid)
            chain.append(node.image())
        if chain:
            summary += " The elevated process chain continues to " + " → ".join(chain) + "."
        limit = boots.UNDATED_STARTUP if boundaries.has_undated(child.host) else "Startup evidence can be incomplete."
        limit += (" Legitimate elevation can produce this pattern, and the records cannot establish "
                  "user consent, a UAC bypass or SYSTEM access.")
        emit("linked-elevation", "Process crossed into a linked elevated logon", summary, limit, ids)
