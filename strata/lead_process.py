"""Bounded, read-only Sysmon correlations. A Windows path is not a file ID.

Match activity within a computer and process GUID before grouping recurring
observations by image. Keep only the fields needed to check and explain links.
"""
import ipaddress
import json
import ntpath
import re
from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
from dataclasses import dataclass, field

from . import boots, case, evtx
from .leads import CoverageLimit
from .lineage import _guid, _pid, _text
from .log_coverage import correlation_computer_key
from .observables import windows_key
from .review import distinct_fields


MAX_EVENTS = 100_000
MAX_BYTES = 96 * 1024**2
SECOND = 10_000_000
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "cscript.exe", "wscript.exe"}
EXECUTABLE = (".exe", ".com", ".scr")
FILE_CHANGES = {"11", "23", "26"}


def _ticks(value):
    # Only recorded UTC strings, including legacy explicit UTC offsets.
    return boots._ticks(value) if isinstance(value, str) else None


def _path(value):
    if not isinstance(value, str):
        return ""
    value = value.replace("/", "\\")
    if (len(value) > 1024 or not value.isprintable() or not re.match(r"^[A-Za-z]:\\", value)
            or re.search(r'[<>:"|?*]', value[3:])):
        return ""
    return value if all(p and not p.endswith((" ", ".")) for p in value[3:].split("\\")) else ""


def _location(image):
    """Return 2 for atypical paths, 1 for common per-user app trees, 0 for installed apps."""
    rel = image[3:].casefold()
    if rel.startswith(("windows\\temp\\", "temp\\")) or "\\temp\\" in rel:
        return 2
    if rel.startswith(("windows\\", "program files\\", "program files (x86)\\")):
        return 0
    if ("\\appdata\\local\\" in rel and rel.count("\\") > 4
            or rel.startswith("programdata\\") and rel.count("\\") > 1):
        return 1
    return 2


def _endpoint(d):
    port = _text(d, "DestinationPort")
    if ("SourceIp" in _text(d, "Network fields omitted").split(", ")
            or not evtx.network_outbound(d)
            or _text(d, "Protocol").casefold() != "tcp" or not re.fullmatch("[0-9]{1,5}", port)
            or not 1 <= int(port) <= 65535):
        return ""
    value = _text(d, "DestinationIp")
    if "%" in value or len(value) > 45:
        return ""
    try:
        ip = ipaddress.ip_address(value)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            return ""
        source = _text(d, "SourceIp")
        if source and source != "-":
            src = ipaddress.ip_address(source)
            if ip == (getattr(src, "ipv4_mapped", None) or src):
                return ""
    except ValueError:
        return ""
    return f"[{ip}]:{int(port)}" if ip.version == 6 else f"{ip}:{int(port)}"


@dataclass
class _Process:
    pid: str
    image: str
    start: tuple = ()
    stop: int = 0
    payload_stop: int = 0
    ambiguous: bool = False

    def live(self, when):
        return (not self.ambiguous and (not self.start or self.start[0] < when)
                and (not self.stop or when < self.stop))


def _load(db, check):
    owners = {}
    boundaries = defaultdict(list)
    payload_boundaries = defaultdict(list)
    payload = {}
    file_times = defaultdict(list)
    rows = []
    count = size = 0
    sql = """SELECT e.id,e.time,e.details FROM sources s
             CROSS JOIN events e ON e.source_id=s.id WHERE s.kind=?"""
    for i, (eid, stamp, raw) in enumerate(db.execute(sql, (case.EVENTS,))):
        if i % 256 == 0:
            check()
        if not isinstance(raw, str) or not 0 < eid < 2**53:
            continue
        try:
            d = json.loads(raw, object_pairs_hook=distinct_fields)
        except (ValueError, RecursionError):
            continue
        if not isinstance(d, dict) or _text(d, "Provider").lower() != "microsoft-windows-sysmon":
            continue
        code = _text(d, "Event ID")
        if (code not in ("1", "3", "5") and code not in FILE_CHANGES) or not evtx.sysmon_channel(d):
            continue
        count += 1
        size += len(raw.encode("utf-8"))
        if count > MAX_EVENTS or size > MAX_BYTES:
            raise CoverageLimit(f"Sysmon process checks cover at most {MAX_EVENTS:,} relevant rows "
                                f"and {MAX_BYTES // 1024**2} MiB of their metadata.")
        if code == "3":
            d = evtx.network_observation(d)
        host = correlation_computer_key(d.get("Computer"), exact=True)
        guid = _guid(d.get("ProcessGuid"))
        if not host:
            continue
        owner = (host, guid)
        pid, image, when = _pid(d, "ProcessId"), _path(d.get("Image")), _ticks(stamp)
        # A PID alone cannot supply an owner, but a start or exit can
        # contradict continuity even when the GUID or image is missing.
        recorded = _ticks(evtx.sysmon_time(d.get("UtcTime")))
        if recorded is not None:
            payload[eid] = recorded
        if code in ("1", "5") and pid not in ("", "0"):
            if when is not None:
                boundaries[host, pid].append(when)
            if recorded is not None:
                payload_boundaries[host, pid].append(recorded)
        if code in FILE_CHANGES:
            detail = windows_key(_path(d.get("TargetFilename")))
            if not detail.endswith(EXECUTABLE):
                continue
            if recorded is not None:
                file_times[host, detail].append(recorded)
            # A deletion invalidates the path even without a known actor.
            if code != "11":
                if when is not None:
                    rows.append((when, eid, code, (host, ""), detail))
                continue
        if not guid or not image or pid in ("", "0") or when is None:
            # An unusable launch cannot justify a missing-launch fallback.
            if guid and code in ("1", "5"):
                owners.setdefault(owner, _Process("", "")).ambiguous = True
            # Even a write without a usable owner breaks the previous link.
            if code == "11" and when is not None:
                rows.append((when, eid, code, (host, ""), detail))
            continue
        proc = owners.setdefault(owner, _Process(pid, image))
        if proc.pid != pid or windows_key(proc.image) != windows_key(image):
            proc.ambiguous = True
        if code == "5":
            proc.stop = min(proc.stop or when, when)
            if recorded is not None:
                proc.payload_stop = min(proc.payload_stop or recorded, recorded)
            continue
        if code == "1":
            if proc.start:
                proc.ambiguous = True
            proc.start = (when, eid)
            detail = (_guid(d.get("ParentProcessGuid")), _pid(d, "ParentProcessId"),
                      _path(d.get("ParentImage")))
        elif code == "3":
            detail = _endpoint(d)
        if detail:
            rows.append((when, eid, code, owner, detail))
    # Any concurrent mutation blocks a prior write regardless of ingestion order.
    rows.sort(key=lambda row: (row[0], row[2] not in FILE_CHANGES, row[1]))
    for proc in owners.values():
        if proc.start and proc.payload_stop and payload.get(proc.start[1], 0) > proc.payload_stop:
            proc.ambiguous = True
    for index in (boundaries, payload_boundaries, file_times):
        for times in index.values():
            times.sort()
    return owners, rows, boundaries, payload, payload_boundaries, file_times


@dataclass
class _Group:
    count: int = 0
    ids: list = field(default_factory=list)
    examples: list = field(default_factory=list)

    def add(self, label, *ids):
        self.count += 1
        more = [i for i in ids if i not in self.ids]
        if len(self.ids) + len(more) <= 12:
            self.ids.extend(more)
            if label and len(self.examples) < 3 and label not in self.examples:
                self.examples.append(label)


def _display_path(image):
    """Group recurring temporary GUID folders only after the exact path join."""
    folder, name = ntpath.split(image)
    root, leaf = ntpath.split(folder)
    if ntpath.basename(root).casefold() == "temp" and _guid(leaf):
        return ntpath.join(root, "{GUID}", name)
    return image


def startup_boundaries(db, check):
    try:
        return boots.boundaries(db, check, exact=True)
    except ValueError as error:
        raise CoverageLimit(f"Could not check startup evidence. {error}") from error


def crossed_boundary(times, first, last):
    """Test for a recorded start or exit after the first observation through the last."""
    i = bisect_right(times, first)
    return i < len(times) and times[i] <= last


def unique_start(times, created, observed):
    """The creation must be the only PID boundary through this observation."""
    return bisect_right(times, observed) - bisect_left(times, created) == 1


def observation_interval(startup, host, times, when, *, creation=False):
    """Partition one host and PID by startup and process boundaries. Ties cannot order activity."""
    segment = startup.segment(host, when)
    if segment is None:
        return None
    slot = bisect_right(times, when)
    if slot and times[slot - 1] == when:
        if not creation or (slot > 1 and times[slot - 2] == when):
            return None
    return segment, slot


def _consistent_write(times, written, launched):
    """The separate Sysmon clock can veto, never establish, the logged order."""
    if written is None or launched is None:
        return True
    # The selected write must be the only change in this closed interval.
    # Include ties and late-logged overwrites or deletions.
    return (0 <= launched - written <= 3600 * SECOND
            and bisect_right(times, launched) - bisect_left(times, written) == 1)


def _tcp_intervals(records, limits):
    if not limits:
        return (records,)
    # Resolve copies before partitioning by PID lifetime. Otherwise a
    # clockless copy could cross a known boundary or count a second time.
    intervals = defaultdict(dict)
    for when, options in records.items():
        for recorded, eid in options.items():
            if recorded is None:
                if len(options) > 1:
                    continue
                slot = None
            else:
                slot = bisect_right(limits, recorded)
                if slot and limits[slot - 1] == recorded:
                    continue
            intervals[slot].setdefault(when, {})[recorded] = eid
    return intervals.values()


def _distinct_tcp(records, check):
    """Select the largest set of rows sharing neither logged nor known Sysmon times."""
    # Each logged tick has one or more observed payload clocks. Never let
    # a missing UtcTime at the same tick bypass a known duplicate.
    choices = {when: sorted(t for t in options if t is not None)
               for when, options in records.items()}
    limit = 64 * sum(map(len, choices.values()))
    comparisons = 0
    chosen, owner = {}, {}
    for index, (when, options) in enumerate(choices.items()):
        if index % 256 == 0:
            check()
        if not options:
            chosen[when] = None
            continue
        # Bipartite matching by augmenting paths. An earlier tick may have
        # another usable row, so keeping its first copy can undercount.
        previous = {when: None}
        queue = deque([when])
        while queue:
            logged = queue.popleft()
            for recorded in choices[logged]:
                comparisons += 1
                if comparisons % 1024 == 0:
                    check()
                if comparisons > limit:
                    raise CoverageLimit("Repeated TCP review exceeded the clock comparison limit.")
                if recorded not in owner:
                    while logged is not None:
                        owner[recorded] = logged
                        chosen[logged], recorded = recorded, chosen.get(logged)
                        logged = previous[logged]
                    queue.clear()
                    break
                other = owner[recorded]
                if other not in previous:
                    previous[other] = logged
                    queue.append(other)
    return [records[when][chosen[when]] for when in records if when in chosen]


def detect(db, emit, check):
    """Emit findings only after validating all available identities and lifetimes."""
    check()
    startup = startup_boundaries(db, check)
    owners, rows, boundaries, payload, payload_boundaries, file_times = _load(db, check)

    def live(host, proc, when, eid):
        if not proc.live(when):
            return False
        # Never mix a Sysmon UtcTime with a logged timestamp. An independent
        # contradiction can veto a lead, but cannot supply missing evidence.
        observed = payload.get(eid)
        if observed and proc.payload_stop and observed > proc.payload_stop:
            return False
        if not proc.start:
            return True
        created, start_id = proc.start
        began = payload.get(start_id)
        limits = payload_boundaries.get((host, proc.pid), ())
        if began and not unique_start(limits, began, observed or began):
            return False
        return (unique_start(boundaries.get((host, proc.pid), ()), created, when)
                and not startup.separates(host, created, when))

    groups = defaultdict(_Group)
    unanchored = defaultdict(dict)
    writes = {}
    for i, (when, eid, code, owner, detail) in enumerate(rows):
        if i % 256 == 0:
            check()
        host, guid = owner
        if code in FILE_CHANGES:
            # Never fall back past a deletion, tied mutation or unknown writer.
            key = (host, detail)
            valid = guid and live(host, owners[owner], when, eid) and writes.get(key, (None,))[0] != when
            writes[key] = (when, eid if valid else None, guid)
            continue
        proc = owners[owner]
        image = proc.image
        folded = windows_key(image)
        if proc.ambiguous or (proc.start and proc.stop and proc.start[0] >= proc.stop):
            continue
        if code == "1":
            if _location(image) == 2 and (host, folded) in writes:
                then, writer, writer_guid = writes[host, folded]
                if writer and writer_guid != guid and 0 < when - then <= 3600 * SECOND:
                    if _consistent_write(file_times.get((host, folded), ()), payload.get(writer), payload.get(eid)):
                        groups["write-then-run", host, _display_path(image)].add("", eid, writer)
            parent_guid, parent_pid, parent_image = detail
            parent = owners.get((host, parent_guid))
            if (ntpath.basename(folded) in SHELLS and parent and parent.start and live(host, parent, when, eid)
                    and parent.pid == parent_pid and windows_key(parent.image) == windows_key(parent_image)
                    and _location(parent.image)):
                groups["process-shell", host, parent.image].add(ntpath.basename(image), parent.start[1], eid)
            continue
        if not live(host, proc, when, eid):
            continue
        if code == "3":
            location = _location(image)
            uncommon = not detail.endswith((":80", ":443"))
            if not location and ntpath.basename(folded) not in SHELLS:
                continue
            if not proc.start:
                # Without a start, do not pool a series across a startup
                # or a different process taking this PID.
                times = boundaries.get((host, proc.pid), ())
                interval = observation_interval(startup, host, times, when)
                if location and interval is not None:
                    records = unanchored[owner, detail, interval]
                    records.setdefault(when, {}).setdefault(payload.get(eid), eid)
            elif location == 2 or uncommon:
                groups["process-tcp", host, image].add(detail, proc.start[1], eid)
    for i, (((host, guid), endpoint, interval), records) in enumerate(unanchored.items()):
        if i % 256 == 0:
            check()
        if len(records) < 3:
            continue
        proc = owners[host, guid]
        limits = payload_boundaries.get((host, proc.pid), ())
        for series in _tcp_intervals(records, limits):
            if len(series) < 3:
                continue
            distinct = _distinct_tcp(series, check)
            if len(distinct) >= 3:
                group = groups["recurrent-tcp", host, proc.image]
                group.add(endpoint, *distinct[:3])
                group.count += len(distinct) - 1

    for (rule, host, image), group in groups.items():
        check()
        label = ", ".join(group.examples)
        plural = "" if group.count == 1 else "s"
        if rule == "process-shell":
            title = "Executable launched a shell"
            fact = f"{group.count} child shell start{plural}, including {label}"
            limit = "Automation and application installers can also launch shells."
        elif rule == "process-tcp":
            title = "Process started and initiated TCP"
            fact = f"{group.count} outbound TCP observation{plural}, including {label}"
            limit = "An outbound observation cannot establish completion, purpose or contents of traffic."
        elif rule == "recurrent-tcp":
            title = "Repeated outbound TCP without a recorded start"
            fact = f"{group.count} repeated outbound TCP observations, including {label}"
            limit = ("Each series shares a process GUID, PID and image but lacks a matching launch record. "
                     "Counts use distinct logged times and, where available, distinct Sysmon UtcTime values "
                     "per series. An outbound observation cannot establish completion or contents of traffic.")
        else:
            title = "Executable written before launch"
            fact = f"{group.count} start{plural} within an hour of creation or overwrite at the same path"
            limit = ("Compared logged times on one host. The writer and launched process have distinct GUIDs. "
                     "Installers can produce this pattern. A reused path cannot establish file identity or causation.")
        if rule in ("process-shell", "process-tcp", "recurrent-tcp") and startup.has_undated(host):
            limit += " " + boots.UNDATED_STARTUP
        emit(rule, title, f"{host} • {image} — {fact}.", limit, group.ids)
