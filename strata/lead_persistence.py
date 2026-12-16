"""Review recorded task, service and Defender activity in a closed STRATA case."""
import json
import ntpath
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from . import case, evtx
from .leads import CoverageLimit


SCHEDULER = "microsoft-windows-taskscheduler"
AUDIT = "microsoft-windows-security-auditing"
DEFENDER = "microsoft-windows-windows defender"
TASKS = {SCHEDULER: {106, 140, 141, 100, 200}, AUDIT: {4698, 4702, 4699}}
SERVICES = {"service control manager": {7045, 7000, 7009, 7011},
            AUDIT: {4697, 4688}, "microsoft-windows-sysmon": {1}}
THREATS = {DEFENDER: {1006, 1007, 1116, 1117, 1118, 1119}}
MAX_GROUPS = 2048
MAX_INSTANCES = 8192
WINDOW = 30 * 10_000_000  # Windows timestamps use 100 ns ticks.


def _text(meta, key, maximum=512):
    value = meta.get(key)
    if type(value) is int and key in ("Event ID", "Threat ID", "Error Code", "ServiceTimeoutMs", "ServiceErrorCode"):
        value = str(value)
    if not isinstance(value, str) or len(value) > maximum or not value.isprintable():
        return ""
    value = value.strip()
    return "" if value.casefold() in ("-", "unknown", "n/a") else value


def _events(db, accepted, check):
    # Use the reader's labels to narrow the query, then verify the original
    # provider, event number and category. Never infer a host from a case name.
    labels = sorted({evtx.PROVIDERS[p][n][1] for p, codes in accepted.items() for n in codes})
    query = """SELECT e.id,e.time,e.details
        FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind=? AND e.action IN (%s) AND length(e.details)<=131072
        ORDER BY rtrim(e.time,'Z'), e.action IN ('Task started','Task action started'), e.id
    """ % ",".join("?" for _ in labels)
    check()
    for index, (eid, stamp, raw) in enumerate(db.execute(query, [case.EVENTS, *labels])):
        if index % 128 == 0:
            check()
        try:
            meta = json.loads(raw)
            if not isinstance(meta, dict):
                continue
            code = int(_text(meta, "Event ID", 5))
        except (TypeError, ValueError, RecursionError):
            continue
        provider = _text(meta, "Provider", 128).casefold()
        host = _text(meta, "Computer", 255)
        if (not host or code not in accepted.get(provider, ())
                or meta.get("Category") != evtx.PROVIDERS[provider][code][0]):
            continue
        when = None
        try:
            # Preserve the seventh fractional digit when two changes are close.
            moment = datetime.fromisoformat(stamp)
            if moment.utcoffset() == timedelta(0):
                seventh = int(stamp[26]) if stamp[26:27].isdigit() else 0
                when = ((moment - evtx.EPOCH) // timedelta(microseconds=1)) * 10 + seventh
        except (TypeError, ValueError):
            pass
        yield eid, when, host, code, meta


# Skip platform task trees and routine versioned updater registrations.
_ROUTINE = re.compile(r"(?:update|synchronization|reporting|browser agent).*"
                      r"(?:\{[0-9a-f-]{36}\}|S-1-\d+-[\d-]+|[0-9a-f]{16})$", re.I)


@dataclass
class _Task:
    primary: int
    when: int
    host: str
    name: str
    change: str
    account: str
    starts: int = 0
    actions: int = 0
    first: int = 0
    first_action: int = 0
    last: int = 0
    last_action: int = 0
    names: dict = field(default_factory=dict)

    def action(self, eid, details):
        self.actions += 1
        self.first_action = self.first_action or eid
        self.last_action = eid
        # Keep one supporting row for each of up to three distinct action
        # names. Older cases have no action field and cannot supply a target.
        if len(self.names) < 3:
            value = _text(details, "ActionName", 1024)
            name = value if evtx.GUID.fullmatch(value) else evtx._image_name(value)
            if name:
                self.names.setdefault(name.casefold(), (name, eid))

    def report(self, emit, deletion=None):
        summary = f"{self.host} recorded {self.change} of {self.name}."
        if self.account:
            summary += f" The event lists {self.account}."
        starts = "task start" if self.starts == 1 else "task starts"
        actions = "action start" if self.actions == 1 else "action starts"
        summary += f" Later records in this interval show {self.starts:,} {starts} and {self.actions:,} {actions}."
        ids = [self.primary, self.first, self.first_action]
        if self.names:
            summary += " Recorded action names include " + ", ".join(name for name, _ in self.names.values()) + "."
            ids.extend(eid for _, eid in self.names.values())
        if deletion:
            summary += " A deletion ended the interval."
        ids.extend([self.last_action, self.last, deletion])
        emit("task-change", "Scheduled task " + self.change, summary,
             "Start records cannot establish successful completion, intent or continued persistence.",
             list(dict.fromkeys(i for i in ids if i)))


def _tasks(db, emit, check):
    active = {}
    boundary = {}
    blocked = set()
    instances = {}
    for eid, when, host, code, d in _events(db, TASKS, check):
        name = _text(d, "TaskName")
        key = host.casefold(), name.casefold()
        if (not name.startswith("\\") or not name.strip("\\") or key in blocked
                or key[1].startswith(("\\microsoft\\windows\\", "\\microsoft\\office\\"))
                or key[1] == "\\createexplorershellunelevatedtask" or _ROUTINE.search(name)):
            continue
        if code in (100, 200):
            task = active.get(key)
            instance = _text(d, "InstanceId" if code == 100 else "TaskInstanceId", 80).casefold()
            if instance:
                ref = key, instance
                if code == 100:
                    if len(instances) >= MAX_INSTANCES and ref not in instances:
                        raise CoverageLimit("Too many distinct task instances to track task lifetimes.")
                    instances[ref] = task if task and when and when > task.when else None
                elif instances.get(ref, task) is not task:
                    continue  # A run already underway at the change belongs to an older definition.
            if task and when and when > task.when:
                if code == 100:
                    task.starts += 1
                else:
                    task.action(eid, d)
                task.first = task.first or eid
                task.last = eid
            continue
        if key not in boundary and len(boundary) >= MAX_GROUPS:
            raise CoverageLimit("Too many distinct task registrations or changes.")
        previous = active.pop(key, None)
        deleted = code in (141, 4699)
        if previous:
            previous.report(emit, eid if deleted and when and when > previous.when else None)
        if when is None:
            blocked.add(key)
        elif boundary.get(key) != when and not deleted:
            account = (_text(d, "SubjectUserName") if code in (4698, 4702)
                       else _text(d, "UserContext" if code == 106 else "UserName"))
            change = "registration" if code in (106, 4698) else "update"
            active[key] = _Task(eid, when, host, name, change, account)
        # Changes at the same instant have no reliable ordering. Closing the
        # prior interval without starting another also handles a tied deletion.
        boundary[key] = when
    for task in active.values():
        task.report(emit)


_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe",
           "mshta.exe", "rundll32.exe", "regsvr32.exe"}
_SYSTEM_PARENT = re.compile(r"[a-z]:\\windows\\system32\\services\.exe", re.I)


def _service_image(d):
    path = _text(d, "Service executable")
    # Some older imports retain a partial argument after the variable.
    if re.match(r"^%comspec%(?:\s|$)", path, re.I):
        return "%COMSPEC%"
    if not path.lower().endswith(".exe") or re.search(r'\.exe\s|["|<>]', path, re.I):
        return ""
    lower = path.casefold()
    if ntpath.basename(lower) in _SHELLS or lower.startswith("\\\\"):
        return path
    if re.match(r"^[a-z]:\\", lower):
        if "\\temp\\" in lower or not lower[3:].startswith(("windows\\", "program files\\", "program files (x86)\\")):
            return path
    return ""


@dataclass
class _Service:
    primary: int
    when: int
    host: str
    name: str
    image: str
    account: str
    process: int = 0
    child: str = ""
    faults: dict = field(default_factory=dict)

    def matches(self, host, image):
        if self.host.casefold() != host.casefold():
            return False
        configured = self.image.casefold()
        if configured == "%comspec%":
            configured = "cmd.exe"
        if configured in _SHELLS:
            return bool(re.fullmatch(r"[a-z]:\\windows\\(?:system32|syswow64)\\" + re.escape(configured), image))
        return configured == image

    def report(self, emit):
        ids = [self.primary]
        summary = f"{self.host} recorded installation of {self.name} with {self.image}."
        if self.account:
            summary += f" The configured service account was {self.account}."
        if self.process > 0:
            ids.append(self.process)
            summary += f" A services.exe child named {self.child} was recorded within 30 seconds."
        for eid, description in self.faults.values():
            ids.append(eid)
            summary += f" Service Control Manager recorded {description} for this service name."
        emit("service-install", "Unusual service installation", summary,
             "Installation and matching process timing cannot establish service ownership or persistence.", ids)


def _services(db, emit, check):
    pending = deque()
    for eid, when, host, code, d in _events(db, SERVICES, check):
        if not when:
            continue
        while pending and when - pending[0].when > WINDOW:
            pending.popleft().report(emit)
        if code in (7045, 4697):
            name, image = _text(d, "ServiceName"), _service_image(d)
            if name and image:
                if len(pending) >= MAX_GROUPS:
                    raise CoverageLimit("Too many simultaneous service installations.")
                account = _text(d, "ServiceAccount") or (_text(d, "AccountName") if code == 7045 else "")
                pending.append(_Service(eid, when, host, name, image, account))
        elif code in (7000, 7009, 7011):
            name = _text(d, "ServiceName").casefold()
            nearby = [s for s in pending if s.host.casefold() == host.casefold() and s.name.casefold() == name]
            if len(nearby) != 1:
                continue
            if code == 7000:
                reason = "a start failure"
                error = _text(d, "ServiceErrorCode", 32)
                if re.fullmatch(r"(?:%%)?[0-9]+|0x[0-9a-fA-F]+", error):
                    reason += f" (code {error})"
            else:
                reason = "a connection timeout" if code == 7009 else "a transaction timeout"
                duration = _text(d, "ServiceTimeoutMs", 10)
                if duration.isdecimal():
                    reason += f" ({duration} ms)"
            nearby[0].faults.setdefault(code, (eid, reason))
        elif pending:
            parent = _text(d, "ParentImage" if code == 1 else "ParentProcessName")
            image = _text(d, "Image" if code == 1 else "NewProcessName").casefold()
            if not image or not _SYSTEM_PARENT.fullmatch(parent):
                continue
            matches = [s for s in pending if when > s.when and s.matches(host, image)]
            for service in matches:
                # Both directions must be unique: one process for one install.
                service.process = eid if len(matches) == 1 and not service.process else -1
                service.child = ntpath.basename(image)
    for service in pending:
        service.report(emit)


@dataclass
class _Alert:
    host: str
    token: str
    threat: str
    path: str
    severity: str
    threat_id: str
    user: str
    detection_time: str
    detected: bool
    ids: list = field(default_factory=list)
    actions: list = field(default_factory=list)

    def report(self, emit):
        summary = f"{self.host} recorded {self.threat or 'a Defender alert'}"
        if self.threat_id:
            summary += f" (threat ID {self.threat_id})"
        if self.path:
            summary += f" for {self.path}"
        if self.severity:
            summary += f". Severity was {self.severity}"
        if self.user:
            summary += f". The Detection User field lists {self.user}"
        if self.token:
            summary += f". Detection ID {self.token}"
        if self.actions:
            summary += ". Defender recorded " + ", ".join(self.actions)
        emit("defender-detection" if self.detected else "defender-action",
             "Defender detection" if self.detected else "Defender action record", summary + ".",
             "These records alone cannot establish execution, successful remediation or later containment.",
             self.ids)


def _defender(db, emit, check):
    alerts = {}
    for eid, when, host, code, d in _events(db, THREATS, check):
        token = _text(d, "Detection ID", 128)
        threat, path = _text(d, "Threat Name"), _text(d, "Path", 1024)
        if not threat and not path and not token:
            continue
        key = host.casefold(), token.casefold()
        linkable = bool(token.strip("{}-0") and when is not None)
        detected = code in (1006, 1116)
        threat_id, detection_time = _text(d, "Threat ID"), _text(d, "Detection Time")
        alert = alerts.get(key) if linkable else None
        if alert and any(x and y and x.casefold() != y.casefold() for x, y in
                         ((alert.threat, threat), (alert.path, path), (alert.threat_id, threat_id),
                          (alert.detection_time, detection_time))):
            # A reused ID with conflicting fields cannot safely join later actions.
            alert.report(emit)
            alerts[key] = None
            alert = None
        if not alert:
            alert = _Alert(host, token, threat, path, _text(d, "Severity Name"), threat_id,
                           _text(d, "Detection User"), detection_time, detected)
            if detected and linkable and key not in alerts:
                if len(alerts) >= MAX_GROUPS:
                    raise CoverageLimit("Too many distinct Defender detection IDs.")
                alerts[key] = alert
        # Reserve space for action rows even when a signature recurs many times.
        if len(alert.ids) < (3 if detected else 12):
            alert.ids.append(eid)
            if not detected:
                action = _text(d, "Action Name", 80) or "unspecified"
                if code in (1118, 1119):
                    action += " (error)"
                error = _text(d, "Error Code", 32)
                if error:
                    action += f" [code {error}]"
                if action not in alert.actions:
                    alert.actions.append(action)
        if alerts.get(key) is not alert:
            alert.report(emit)
    for alert in alerts.values():
        if alert:
            alert.report(emit)


def detect(db, emit, check):
    """Yield review leads with primary and supporting event row IDs."""
    _tasks(db, emit, check)
    _services(db, emit, check)
    _defender(db, emit, check)
