"""Review recorded task, service and Defender activity in a closed STRATA case."""
import json
import ntpath
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from functools import cached_property
from itertools import groupby

from . import boots, case, clock, defender, evtx, task_xml
from .leads import CoverageLimit
from .observables import windows_key
from .review import distinct_fields
from .log_coverage import computer_key, correlation_computer_key, valid_computer


SCHEDULER = "microsoft-windows-taskscheduler"
AUDIT = "microsoft-windows-security-auditing"
DEFENDER = "microsoft-windows-windows defender"
_INSTANCE_FIELDS = {"InstanceId", "TaskInstanceId", "QueuedTaskInstanceId", "RunningTaskInstanceId"}
_TASK_ROLES = {code: _INSTANCE_FIELDS.intersection(fields)
               for code, (_, fields) in evtx.SCHEDULER_EVENTS.items() if _INSTANCE_FIELDS.intersection(fields)}
TASKS = {SCHEDULER: {106, 140, 141, *_TASK_ROLES}, AUDIT: {4698, 4702, 4699}}
SERVICES = {"service control manager": {7045, 7000, 7009, 7011},
            AUDIT: {4697, 4688}, "microsoft-windows-sysmon": {1}}
_TASK_CHANNELS = {SCHEDULER: evtx.SCHEDULER_CHANNEL, AUDIT: "security"}
_SERVICE_CHANNELS = {AUDIT: "security", "service control manager": "system",
                     "microsoft-windows-sysmon": "microsoft-windows-sysmon/operational"}
THREATS = {DEFENDER: defender.ALERTS}
_NO_MATCH = "The recorded computer name is unusable for matching. No other records were linked."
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


def _events(db, accepted, check, *, channels=None):
    # Use the reader's labels to narrow the query, then verify the original
    # provider, event number and category. Never infer a host from a case name.
    labels = sorted({evtx.PROVIDERS[p][n][1] for p, codes in accepted.items() for n in codes})
    # An undated change must block an uncertain task interval before
    # processing starts. Equal instants must tie even across UTC spellings.
    db.create_function("lead_logged_utc", 1, boots.logged_utc, deterministic=True)
    query = """SELECT e.id,lead_logged_utc(e.time) AS stamp,e.details,e.action
        FROM sources s CROSS JOIN events e ON e.source_id=s.id
        WHERE s.kind=? AND e.action IN (%s) AND length(e.details)<=131072
        ORDER BY stamp, e.action IN ('Task started','Task action started'),
                 e.action <> 'Service installed', e.id
    """ % ",".join("?" for _ in labels)
    check()
    for index, (eid, stamp, raw, action) in enumerate(db.execute(query, [case.EVENTS, *labels])):
        if index % 128 == 0:
            check()
        try:
            meta = json.loads(raw, object_pairs_hook=distinct_fields)
            if not isinstance(meta, dict):
                continue
            code = int(_text(meta, "Event ID", 5))
        except (TypeError, ValueError, RecursionError):
            continue
        provider = _text(meta, "Provider", 128).casefold()
        # Keep literal placeholders on standalone observations. The detectors
        # require a stronger computer key before joining separate records.
        host = meta.get("Computer")
        if (not valid_computer(host) or code not in accepted.get(provider, ())
                or meta.get("Category") != evtx.PROVIDERS[provider][code][0]):
            continue
        if channels:
            # Older cases may lack a channel. Never use an explicit conflict.
            channel = meta.get("Channel")
            if (action != evtx.PROVIDERS[provider][code][1]
                    or meta["Provider"].lower() != provider or not meta["Provider"].isascii()
                    or str(meta["Event ID"]) != str(code)
                    or (channel is not None and (not isinstance(channel, str) or not channel.isascii()
                                                 or channel.lower() != channels[provider]))):
                continue
        # Use the same 100 ns scale as startup boundaries, including for
        # older case timestamps with explicit zero offsets.
        when = clock._ticks(stamp) if stamp else None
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
    excluded: int = 0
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
            name = evtx._task_fields(200, {k: v for k, v in details.items()
                                           if type(v) in (str, int)}).get("ActionName")
            if name:
                self.names.setdefault(windows_key(name), (name, eid))

    def report(self, emit, deletion=None):
        summary = f"{self.host} recorded {self.change} of {self.name}."
        if self.account:
            summary += f" The event lists {self.account}."
        if not correlation_computer_key(self.host, exact=True):
            emit("task-change", "Scheduled task " + self.change, summary, _NO_MATCH, [self.primary])
            return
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
        limit = "Start records cannot establish successful completion, intent or continued persistence."
        if self.excluded:
            rows = "record" if self.excluded == 1 else "records"
            limit += (f" Excluded {self.excluded:,} action start {rows} because the instance ID also "
                      "appears before the change, at its boundary or without a usable time. "
                      "Check Scheduled tasks for the original records.")
        emit("task-change", "Scheduled task " + self.change, summary, limit,
             list(dict.fromkeys(i for i in ids if i)))


def _task_instances(code, details):
    # Use only the instance roles defined for this event. Event 324 can
    # establish two earlier observations, one running and one queued.
    names = evtx._field_names(details)
    for role in _TASK_ROLES[code]:
        if names.get(role.lower()) != role:
            continue
        value = _text(details, role, 80)
        if evtx.GUID.fullmatch(value):
            if value.strip("{}-0"):
                yield value.strip("{}").lower()
        elif value and code in (100, 200):
            # Preserve conservative exclusions for older opaque start IDs.
            yield value.casefold()


def _tasks(db, emit, check):
    active = {}
    boundary = {}
    blocked = set()
    instances = {}
    for eid, when, host, code, d in _events(db, TASKS, check, channels=_TASK_CHANNELS):
        name = d.get("TaskName")
        if not task_xml.valid_path(name):
            continue
        key = correlation_computer_key(host, exact=True), windows_key(name)
        if (key in blocked
                or key[1].startswith(("\\microsoft\\windows\\", "\\microsoft\\office\\"))
                or key[1] == "\\createexplorershellunelevatedtask" or _ROUTINE.search(name)):
            continue
        if code in _TASK_ROLES:
            if not key[0]:
                continue
            task = active.get(key)
            interval = task.primary if task and when is not None and when > task.when else None
            earlier = False
            for instance in _task_instances(code, d):
                ref = key, instance
                if len(instances) >= MAX_INSTANCES and ref not in instances:
                    raise CoverageLimit("Too many distinct task instances to track task lifetimes.")
                if instances.setdefault(ref, interval) != interval:
                    earlier = True
            # Triggers, requests and outcomes can limit attribution. Only
            # explicit starts contribute to the lead's start counts.
            if code not in (100, 200) or interval is None:
                continue
            if code == 200 and earlier:
                task.excluded += 1
                continue
            if code == 100:
                task.starts += 1
            else:
                task.action(eid, d)
            task.first = task.first or eid
            task.last = eid
            continue
        deleted = code in (141, 4699)
        change_record = None
        if not deleted and when is not None:
            account = (_text(d, "SubjectUserName") if code in (4698, 4702)
                       else _text(d, "UserContext" if code == 106 else "UserName"))
            change = "registration" if code in (106, 4698) else "update"
            change_record = _Task(eid, when, host, name, change, account)
        if not key[0]:
            if change_record:
                change_record.report(emit)
            continue
        if key not in boundary and len(boundary) >= MAX_GROUPS:
            raise CoverageLimit("Too many distinct task registrations or changes.")
        previous = active.pop(key, None)
        if previous:
            previous.report(emit, eid if deleted and when is not None and when > previous.when else None)
        if when is None:
            blocked.add(key)
        elif change_record and boundary.get(key) != when:
            active[key] = change_record
        # Changes at the same instant have no reliable ordering. Closing the
        # prior interval without starting another also handles a tied deletion.
        boundary[key] = when
    for task in active.values():
        task.report(emit)


_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe",
           "mshta.exe", "rundll32.exe", "regsvr32.exe"}
_SYSTEM_PARENT = re.compile(r"[a-z]:\\windows\\system32\\services\.exe", re.I | re.ASCII)


def _service_identifier(d, field):
    # Keep the same literal spelling policy for service keys and accounts.
    name = _text(d, field)
    return name if name == d.get(field) else ""


def _service_images(image):
    """Candidate configuration keys for one recorded child path."""
    keys = {image}
    name = ntpath.basename(image)
    if name in _SHELLS and re.fullmatch(r"[a-z]:\\windows\\(?:system32|syswow64)\\" + re.escape(name), image):
        keys.add(name)
    return keys


def _service_image(d):
    path = _text(d, "Service executable", 4096)
    if path != d.get("Service executable"):
        return ""
    # Some older imports retain a partial argument after the variable.
    if re.match(r"^%comspec%(?:\s|$)", path, re.I):
        return "%COMSPEC%"
    if not path.lower().endswith(".exe") or re.search(r'\.exe\s|["|<>]', path, re.I):
        return ""
    lower = windows_key(path)
    if ntpath.basename(lower) in _SHELLS or lower.startswith("\\\\"):
        return path
    if re.match(r"^[a-z]:\\", lower):
        if "\\temp\\" in lower or not lower[3:].startswith(("windows\\", "program files\\", "program files (x86)\\")):
            return path
    return ""


@dataclass
class _Service:
    primary: int
    when: int | None
    host: str
    name: str
    image: str
    account: str
    process: int = 0
    child: str = ""
    faults: list = field(default_factory=list)
    fault_count: int = 0
    cautions: set[str] = field(default_factory=set)
    conflict: bool = False

    @cached_property
    def key(self):
        return computer_key(self.host), windows_key(self.name)

    def same_startup(self, startup, when):
        if startup.separates(self.host, self.when, when):
            self.cautions.add("A startup at or between the records blocked a possible link.")
            return False
        return True

    @cached_property
    def image_key(self):
        return "cmd.exe" if self.image == "%COMSPEC%" else windows_key(self.image)

    def add_fault(self, code, eid, reason):
        """Reserve citations for the installation and a possible process."""
        self.fault_count += 1
        self.faults.append((code, eid, reason))
        if len(self.faults) <= 10:
            return
        # Three event types. Preserve the earliest and latest of each, then
        # prefer different error codes or durations over repeated descriptions.
        first, last, counts = {}, {}, defaultdict(int)
        for i, (kind, _, text) in enumerate(self.faults):
            first.setdefault(kind, i)
            last[kind] = i
            counts[text] += 1
        interior = (i for i in range(len(self.faults)) if i not in first.values() and i not in last.values())
        # Remove later duplicates first. Otherwise an earlier code change
        # can disappear merely because a different fault tied its timestamp.
        self.faults.pop(max(interior, key=lambda i: (counts[self.faults[i][2]], i)))

    def report(self, emit):
        if not self.image:
            return  # Routine installations only bound comparisons.
        ids = [self.primary]
        if self.name:
            summary = f"{self.host} recorded installation of {self.name} with {self.image}."
        else:
            summary = f"{self.host} recorded a service installation with {self.image}. The service name is unavailable."
        if self.account:
            summary += f" The configured service account was {self.account}."
        if self.process > 0:
            ids.append(self.process)
            summary += f" A services.exe child named {self.child} was recorded within 30 seconds."
        if self.faults:
            ids.extend(eid for _, eid, _ in self.faults)
            descriptions = dict.fromkeys(reason for _, _, reason in self.faults)
            summary += " Service Control Manager recorded " + ", ".join(descriptions) + " for this service name."
        limit = "Installation and matching process timing cannot establish service ownership or persistence."
        if self.fault_count > 1:
            limit += (f" Cited {len(self.faults)} of {self.fault_count:,} matching fault records. "
                      "Several records can describe one attempt. Check the timeline for the full sequence.")
        if not self.name:
            limit += " No process or fault was attributed without a usable service name."
        elif self.process < 0:
            limit += " Multiple installations or child records could match. No process was linked."
        if self.conflict:
            limit += " Another installation record for this name makes subsequent matches uncertain."
        if self.cautions:
            limit += " " + " ".join(sorted(self.cautions))
        emit("service-install", "Unusual service installation", summary, limit, ids)


def _services(db, emit, check):
    pending = deque()
    undated = set()
    undated_images = set()
    try:
        startup = boots.boundaries(db, check, exact=True)
    except ValueError:
        # Invalid or excessive boot records block service comparisons only.
        # Direct installations and unrelated task and alert checks still apply.
        startup = None
    for eid, when, host, code, d in _events(db, SERVICES, check, channels=_SERVICE_CHANNELS):
        while pending and when is not None and when - pending[0].when > WINDOW:
            pending.popleft().report(emit)
        if code in (7045, 4697):
            name, image = _service_identifier(d, "ServiceName"), _service_image(d)
            if not name and not image:
                continue
            account = _service_identifier(d, "AccountName" if code == 7045 else "ServiceAccount")
            service = _Service(eid, when, host, name, image, account)
            if not correlation_computer_key(host, exact=True):
                service.cautions.add(_NO_MATCH)
                service.report(emit)
                continue
            if when is None:
                if name:
                    undated.add(service.key)
                if image:
                    undated_images.add((service.key[0], service.image_key))
                if max(len(undated), len(undated_images)) > MAX_GROUPS:
                    raise CoverageLimit("Too many undated service installations.")
            if when is None or startup is None:
                service.cautions.add("Undated installation. Related records cannot be ordered." if when is None
                                     else "Startup checks unavailable. Related records were not linked.")
                service.report(emit)
                continue
            if len(pending) >= MAX_GROUPS:
                raise CoverageLimit("Too many simultaneous service installations.")
            if startup.has_undated(host):
                service.cautions.add("An undated startup on this computer cannot be placed in the sequence.")
            # Install records can describe a replacement or two logs of
            # one change. Neither arrival order nor an unusual path decides
            # which record owns a later fault or process. Keep earlier links.
            service.conflict = service.key in undated
            for other in pending:
                if name and other.key == service.key and not startup.separates(host, other.when, when):
                    other.conflict = service.conflict = True
            pending.append(service)
            continue
        if not pending or when is None:
            continue
        if code in (7000, 7009, 7011):
            name = windows_key(_service_identifier(d, "ServiceName"))
            if not name:
                continue
            nearby = [s for s in pending if s.image and not s.conflict and s.key == (computer_key(host), name)
                      and s.same_startup(startup, when)]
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
            if when == nearby[0].when:
                reason += " at the same logged time as installation"
            nearby[0].add_fault(code, eid, reason)
        else:
            parent_key, child_key = ("ParentImage", "Image") if code == 1 else ("ParentProcessName", "NewProcessName")
            parent, image = _text(d, parent_key), _text(d, child_key, 4096)
            if (not image or not _SYSTEM_PARENT.fullmatch(parent)
                    or image != d.get(child_key) or parent != d.get(parent_key)):
                continue
            # A tied, unnamed or undated install can compete for the same
            # child, even though it cannot itself establish a link.
            computer = computer_key(host)
            images = _service_images(windows_key(image))
            matches = [s for s in pending if s.key[0] == computer and s.image_key in images
                       and s.same_startup(startup, when)]
            unknown_time = any((computer, key) in undated_images for key in images)
            for service in matches:
                if service.conflict or not service.name or when <= service.when:
                    continue
                if unknown_time:
                    service.cautions.add("An undated installation could also match this child path.")
                unique = len(matches) == 1 and not unknown_time and not service.process
                service.process = eid if unique else -1
                service.child = ntpath.basename(image)
    for service in pending:
        service.report(emit)


@dataclass(frozen=True)
class _AlertSample:
    eid: int
    code: int
    action: str
    nonzero: bool

    @property
    def outcome(self):
        # Two detection event types and five action event types with
        # two error states each fit the twelve-record citation limit.
        return self.code, self.nonzero


@dataclass
class _Alert:
    host: str
    token: str
    threat: str
    path: str
    severity: str
    threat_id: str
    user: str
    detected: bool
    constraints: dict
    samples: list[_AlertSample]
    total: int = 1
    conflict: bool = False
    tied: bool = False

    def include(self, observation):
        # Keep the first detection as primary. Later action fields can
        # constrain a link without becoming facts about that detection.
        self.constraints.update(observation.constraints)
        self.total += 1
        sample = observation.samples[0]
        if observation.detected and len(self.samples) >= 3 and any(s.code == sample.code for s in self.samples):
            return
        if len(self.samples) >= 12:
            # Repeated actions must not hide a later error. Keep the first
            # occurrence of each outcome, including the primary detection.
            seen = set()
            replace = None
            for i, earlier in enumerate(self.samples):
                if earlier.outcome == sample.outcome:
                    return
                if earlier.outcome in seen:
                    replace = i
                seen.add(earlier.outcome)
            if replace is None:
                return
            self.samples.pop(replace)
        self.samples.append(sample)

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
        actions = dict.fromkeys(s.action for s in self.samples if s.action)
        if actions:
            summary += ". Defender recorded " + ", ".join(actions)
        limit = "These records alone cannot establish execution, successful remediation or later containment."
        if self.total > len(self.samples):
            limit += (f" The evidence sample shows {len(self.samples)} of {self.total:,} records."
                      " Check the timeline for the rest.")
        if not correlation_computer_key(self.host, exact=True):
            limit += " " + _NO_MATCH
        if self.tied:
            limit += " Records with the same logged time do not establish order."
        if self.conflict:
            limit += " Conflicting or ambiguous Defender fields prevent a reliable association. Check the separate records."
        emit("defender-detection" if self.detected else "defender-action",
             "Defender detection" if self.detected else "Defender action record", summary + ".", limit,
             [sample.eid for sample in self.samples])


def _alert_record(eid, host, code, data):
    token = _text(data, "Detection ID", 128)
    threat, path = _text(data, "Threat Name"), _text(data, "Path", 2048)
    if not threat and not path and not token:
        return None
    threat_id = _text(data, "Threat ID")
    detection_clock = defender.detection_clock(data)
    fields = {"threat": windows_key(threat), "path": windows_key(path), "id": threat_id,
              "time": boots.logged_utc(detection_clock.get("Detection Time")),
              "resource": _text(data, "Resource type")}
    # Recorded process details can contradict an ID association. They
    # never supply a missing detection ID or establish process identity.
    pid = data.get("Resource process ID")
    if type(pid) is int and 0 < pid <= 0xffffffff:
        fields["pid"] = pid
    start = _text(data, "Resource process start (raw)", 19)
    if re.fullmatch("[0-9]+", start) and 0 < int(start) <= 0x7fffffffffffffff:
        fields["start"] = int(start)
    detected = code in defender.DETECTIONS
    action, nonzero = "", False
    if not detected:
        action = _text(data, "Action Name", 96) or "unspecified"
        if code in defender.ACTION_ERRORS:
            action += " (error)"
        if error := _text(data, "Error Code", 32):
            if re.fullmatch(r"[0-9]{1,10}|0[xX][0-9a-fA-F]{1,8}", error):
                nonzero = int(error, 16 if error.lower().startswith("0x") else 10) != 0
            action += f" [code {error}]"
    return _Alert(host, token, threat, path, _text(data, "Severity Name"), threat_id,
                  _text(data, "Detection User"), detected, {k: v for k, v in fields.items() if v},
                  [_AlertSample(eid, code, action, nonzero)],
                  conflict=("Detection Time status" in detection_clock
                            or bool(defender.LINK_FIELDS & defender.omitted_fields(data))))


def _associate_alerts(alerts, key, batch, emit):
    # Check the entire instant before attaching any actions. Import order
    # cannot choose which of two simultaneous, conflicting records to join.
    previous = alerts.get(key)
    primary = previous or next((row for row in batch if row.detected), None)
    if primary and key not in alerts and len(alerts) >= MAX_GROUPS:
        raise CoverageLimit("Too many distinct Defender detection IDs.")
    known = previous.constraints.copy() if previous else {}
    conflict = (key in alerts and previous is None) or any(row.conflict for row in batch)
    for row in batch:
        for field, value in row.constraints.items():
            if known.setdefault(field, value) != value:
                conflict = True
    if conflict or not primary:
        if previous:
            previous.conflict = True
            previous.report(emit)
        if primary:
            # A later incomplete record cannot resolve a reused detection ID.
            alerts[key] = None
        for row in batch:
            row.conflict = conflict
            row.report(emit)
        return
    alerts[key] = primary
    if len(batch) > 1:
        primary.tied = True
    for row in batch:
        if row is not primary:
            primary.include(row)


def _defender(db, emit, check):
    alerts = {}
    for when, rows in groupby(_events(db, THREATS, check), key=lambda row: row[1]):
        groups = defaultdict(list)
        count = 0
        for eid, _, host, code, data in rows:
            row = _alert_record(eid, host, code, data)
            if not row:
                continue
            computer = correlation_computer_key(host, exact=True)
            if not computer or when is None or not row.token.strip("{}-0"):
                row.report(emit)
                continue
            count += 1
            if count > MAX_GROUPS:
                raise CoverageLimit("Too many simultaneous Defender observations.")
            # Optional GUID braces are presentation. Keep other legacy IDs literal.
            token = row.token.strip("{}") if evtx.GUID.fullmatch(row.token) else row.token
            groups[computer, token.lower()].append(row)
        for key, batch in groups.items():
            _associate_alerts(alerts, key, batch, emit)
    for alert in alerts.values():
        if alert:
            alert.report(emit)


def detect(db, emit, check):
    """Yield review leads with primary and supporting event row IDs."""
    _tasks(db, emit, check)
    _services(db, emit, check)
    _defender(db, emit, check)
