"""Review grouped writes and interprocess observations without a tool-name list."""
import json
import ntpath
from collections import defaultdict

from . import boots, case, evtx
from .lead_process import (
    SECOND, _path, _ticks, crossed_boundary, observation_interval, startup_boundaries, unique_start,
)
from .leads import CoverageLimit
from .lineage import _guid, _pid, _text
from .log_coverage import computer_key, correlation_computer_key
from .observables import windows_key
from .review import distinct_fields

WINDOW = 300 * SECOND
ARCHIVES = (".zip", ".7z", ".tar", ".rar", ".cab", ".tar.gz", ".tgz")
MAX_RECORDS = 100_000


def _rows(db, check):
    actions = tuple(evtx.SYSMON[k][1] for k in (1, 3, 5, 8, 10, 11, 25))
    args = [case.EVENTS, *actions]
    query = """SELECT e.id,e.time,e.details,e.action FROM sources s CROSS JOIN events e ON e.source_id=s.id
               WHERE s.kind=? AND e.action IN (""" + ",".join("?" for _ in actions) + ")"
    size = 0
    for idx, (eid, timestamp, raw, action) in enumerate(db.execute(query, args)):
        if idx % 512 == 0:
            check()
        size += len(raw or "")
        if idx >= MAX_RECORDS or size > 96 * 1024**2:
            raise CoverageLimit("Too many process events for a single review. Narrow the source log set.")
        try:
            d = json.loads(raw, object_pairs_hook=distinct_fields)
        except (ValueError, TypeError, RecursionError):
            continue
        if not isinstance(d, dict) or _text(d, "Provider").lower() != "microsoft-windows-sysmon":
            continue
        code = d.get("Event ID")
        if type(code) is not int or code not in evtx.SYSMON:
            continue
        category, label = evtx.SYSMON[code]
        if label != action or d.get("Category", category) != category:
            continue
        if not evtx.sysmon_channel(d):
            continue
        host = computer_key(d.get("Computer"))
        ticks = _ticks(timestamp)
        if not host:
            continue
        yield eid, host, ticks, _text(d, "Event ID"), d


def _compatible(times, first, last, window=None):
    # Missing Sysmon times cannot supply or replace a logged observation.
    if first is None or last is None:
        return True
    return (first <= last and (window is None or last - first <= window)
            and not crossed_boundary(times, first, last))


def _archive_order(event):
    # Every archive at this tick sees the same earlier writes and network
    # context. A simultaneous observation cannot supply earlier evidence.
    when, eid, code, _, _, target = event
    return when, not (code == "11" and windows_key(target).endswith(ARCHIVES)), eid


def _archives(rows, boundaries, payload, payload_boundaries, startup, emit, check):
    comparisons = 0
    for (host, _), events in rows.items():
        check()
        if len(events) < 4:
            continue
        identities = {(pid, windows_key(image)) for _, _, _, pid, image, _ in events}
        if len(identities) != 1 or sum(code == "1" for _, _, code, *_ in events) > 1:
            continue
        events.sort(key=_archive_order)
        starts = [(t, eid) for t, eid, code, *_ in events if code == "1"]
        start = starts[0][0] if starts else None
        stop = next((t for t, _, code, *_ in events if code == "5"), None)
        key = host, events[0][3]
        times = boundaries.get(key, ())
        limits = payload_boundaries.get(key, ())
        began = payload.get(starts[0][1]) if starts else None
        ended = min((payload[node] for _, node, code, *_ in events if code == "5" and node in payload),
                    default=None)
        # A competing PID boundary tied with creation on the Sysmon clock
        # cannot be ordered, even when later writes lack a payload time.
        if began is not None and (not unique_start(limits, began, began)
                                  or (ended is not None and ended < began)):
            continue
        interval = None
        if start is not None:
            interval = observation_interval(startup, host, times, start, creation=True)
            if interval is None:
                continue
        folders = defaultdict(dict)
        connection = None
        completed = {}
        for when, eid, code, pid, image, target in events:
            if stop is not None and when >= stop:
                break
            if start is not None and when <= start:
                continue
            current = observation_interval(startup, host, times, when)
            if current is None:
                continue
            if current != interval:
                if start is not None:
                    break
                # Without a launch, never carry writes or connections into
                # another startup interval or past an observed PID reuse.
                folders.clear()
                completed.clear()
                connection = None
                interval = current
            recorded = payload.get(eid)
            if not _compatible(limits, began, recorded) or (
                    ended is not None and recorded is not None and recorded > ended):
                continue
            if code == "3":
                connection = (when, eid)
                continue
            if code != "11" or not target:
                continue
            folder, leaf = ntpath.split(windows_key(target))
            files = folders[folder]
            archive = leaf.endswith(ARCHIVES)
            if folder in completed and (completed[folder] != when or not archive):
                files.clear()
                del completed[folder]
            if not archive:
                if leaf in files:
                    del files[leaf]
                files[leaf] = (when, eid)
                continue
            # One distinct name per write. A set of writes is only a staging
            # lead. No assumptions about archive contents or network transfer.
            recent = []
            for t, node in reversed(files.values()):
                if when - t > WINDOW:
                    break
                # Repeated archive records with inconsistent clocks can
                # revisit the same writes. Bound both work and cancellation.
                comparisons += 1
                if comparisons % 1024 == 0:
                    check()
                if comparisons > 20 * MAX_RECORDS:
                    raise CoverageLimit("Archive review exceeded the file comparison limit.")
                if t < when and _compatible(limits, payload.get(node), recorded, WINDOW):
                    recent.append(node)
            if len(recent) < 3:
                continue
            refs = [eid] + ([starts[0][1]] if starts else []) + recent[:9]
            summary = (f"{host} · {image} (PID {pid}) wrote {len(recent):,} distinct non-archive names in the same "
                       f"directory within five minutes before a write to {target}.")
            if (connection and 0 < when - connection[0] <= WINDOW
                    and _compatible(limits, payload.get(connection[1]), recorded, WINDOW)):
                refs.append(connection[1])
                summary += " Sysmon recorded outbound network activity in this interval."
            if not starts:
                summary += " No matching process start was observed."
            limit = ("Linked by host, process GUID, PID and image. Contents, direction of file transfer "
                     "and receipt are unverified. Backup and packaging tools can produce this pattern.")
            if startup.has_undated(host):
                limit += " " + boots.UNDATED_STARTUP
            emit("writes-before-archive", "File writes followed by an archive", summary, limit, refs)
            completed[folder] = when


def detect(db, emit, check):
    processes = defaultdict(list)
    incomplete = set()
    boundaries = defaultdict(list)
    activity = defaultdict(list)
    payload = {}
    payload_boundaries = defaultdict(list)
    for eid, host, ticks, code, d in _rows(db, check):
        if code == "3":
            d = evtx.network_observation(d)
            if not evtx.network_outbound(d):
                continue
        # Trimming a recorded path can manufacture a match or an archive extension.
        image = _path(d.get("Image"))
        if code in ("8", "10", "25"):
            roles = evtx.sysmon_roles(d)
            if roles is None:
                continue
            source = _text(roles, "Image" if code == "25" else "SourceImage")
            target = _text(roles, "TargetImage")
            if code == "10" and ntpath.basename(target).casefold() != "lsass.exe":
                continue
            # These are direct records. Keep undated observations separate
            # from the chronology, even for the same host and image pair.
            activity[host, code, source, target, ticks is None].append((ticks, eid))
            continue
        if not correlation_computer_key(host, exact=True):
            continue
        pid, guid = _pid(d, "ProcessId"), _guid(d.get("ProcessGuid"))
        recorded = _ticks(evtx.sysmon_time(d.get("UtcTime")))
        if code in ("1", "5") and pid not in ("", "0"):
            if ticks is not None:
                boundaries[host, pid].append(ticks)
            if recorded is not None:
                payload_boundaries[host, pid].append(recorded)
        if ticks is None or not guid or not image or pid in ("", "0"):
            # A known GUID with an unusable start or exit is different
            # from a process with no observed boundary at all.
            if guid and code in ("1", "5"):
                incomplete.add((host, guid))
            continue
        if recorded is not None:
            payload[eid] = recorded
        processes[host, guid].append((ticks, eid, code, pid, image, _path(d.get("TargetFilename"))))
    for owner in incomplete:
        processes.pop(owner, None)
    if any(len(events) >= 4 for events in processes.values()):
        for index in (boundaries, payload_boundaries):
            for times in index.values():
                times.sort()
        _archives(processes, boundaries, payload, payload_boundaries, startup_boundaries(db, check), emit, check)
    actions = {"8": ("Cross-process thread creation", "create-remote-thread"),
               "10": ("Access to an image named lsass.exe", "security-process-access"),
               "25": ("Process tampering event", "process-tampering")}
    for (host, code, source, target, undated), rows in activity.items():
        check()
        title, rule = actions[code]
        ids = [eid for _, eid in sorted(rows)]
        description = source or "Unknown image"
        if code != "25":
            description += " → " + (target or "Unknown target")
        if undated:
            description += " · Undated"
        emit(rule, title, f"{host} · {description} · {len(ids):,} Sysmon event {code} record(s).",
             "Grouped by reported image names. Verify the actual processes and their lifetimes. "
             "Record counts can include duplicates. A name or access mask alone cannot establish "
             "malicious intent or access to secret data.",
             ids if len(ids) <= 12 else ids[:6]+ids[-6:])
