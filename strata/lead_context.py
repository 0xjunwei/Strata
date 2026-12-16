"""Review grouped writes and interprocess observations without a tool-name list."""
import json
import ntpath
from collections import defaultdict

from . import case, evtx
from .lead_process import SECOND, _path, _ticks
from .leads import CoverageLimit
from .lineage import _guid, _pid, _text

WINDOW = 300 * SECOND
ARCHIVES = (".zip", ".7z", ".tar", ".rar", ".cab", ".tar.gz", ".tgz")
MAX_RECORDS = 100_000


def _rows(db, check):
    actions = tuple(evtx.SYSMON[k][1] for k in (1, 3, 5, 8, 10, 11, 25))
    args = [case.EVENTS, *actions]
    query = """SELECT e.id,e.time,e.details FROM sources s CROSS JOIN events e ON e.source_id=s.id
               WHERE s.kind=? AND e.action IN (""" + ",".join("?" for _ in actions) + ")"
    size = 0
    for idx, (eid, timestamp, raw) in enumerate(db.execute(query, args)):
        if idx % 512 == 0:
            check()
        size += len(raw or "")
        if idx >= MAX_RECORDS or size > 96 * 1024**2:
            raise CoverageLimit("Too many process events for a single review. Narrow the source log set.")
        d = json.loads(raw)
        if _text(d, "Provider").casefold() != "microsoft-windows-sysmon":
            continue
        host = _text(d, "Computer").casefold()
        ticks = _ticks(timestamp)
        if not host or ticks is None:
            continue
        yield eid, host, ticks, _text(d, "Event ID"), d


def _archives(rows, emit, check):
    for events in rows.values():
        check()
        if len(events) < 4:
            continue
        identities = {(pid, image.casefold()) for _, _, _, pid, image, _ in events}
        if len(identities) != 1 or sum(code == "1" for _, _, code, *_ in events) > 1:
            continue
        events.sort()
        starts = [(t, eid) for t, eid, code, *_ in events if code == "1"]
        start = starts[0][0] if starts else None
        folders = defaultdict(dict)
        connection = None
        for when, eid, code, pid, image, target in events:
            if start is not None and when < start:
                continue
            if code == "5":
                break
            if code == "3":
                connection = (when, eid)
                continue
            if code != "11" or not target:
                continue
            folder, leaf = ntpath.split(target.casefold())
            files = folders[folder]
            if not leaf.endswith(ARCHIVES):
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
                if t < when:
                    recent.append(node)
            if len(recent) < 3:
                continue
            refs = [eid] + ([starts[0][1]] if starts else []) + recent[:9]
            summary = (f"{image} (PID {pid}) wrote {len(recent):,} distinct non-archive names in the same "
                       f"directory within five minutes before a write to {target}.")
            if connection and 0 <= when - connection[0] <= WINDOW:
                refs.append(connection[1])
                summary += " The same process also initiated a network connection in this interval."
            emit("writes-before-archive", "File writes followed by an archive",
                 summary, "Linked by host, process GUID, PID and image. Contents, direction of file transfer "
                 "and receipt are unverified. Backup and packaging tools can produce this pattern.", refs)
            files.clear()


def detect(db, emit, check):
    processes = defaultdict(list)
    activity = defaultdict(list)
    for eid, host, ticks, code, d in _rows(db, check):
        image = _path(_text(d, "Image"))
        if code in ("8", "10", "25"):
            source = image if code == "25" else _text(d, "SourceImage")
            target = "" if code == "25" else _text(d, "TargetImage")
            if code == "10" and ntpath.basename(target).casefold() != "lsass.exe":
                continue
            activity[host, code, source, target].append((ticks, eid))
            continue
        pid, guid = _pid(d, "ProcessId"), _guid(_text(d, "ProcessGuid"))
        if not guid or not image or pid in ("", "0"):
            continue
        if code == "3" and _text(d, "Initiated").casefold() not in ("true", "1"):
            continue
        processes[host, guid].append((ticks, eid, code, pid, image, _path(_text(d, "TargetFilename"))))
    _archives(processes, emit, check)
    actions = {"8": ("Cross-process thread creation", "create-remote-thread"),
               "10": ("Access to the Windows security process", "security-process-access"),
               "25": ("Process tampering event", "process-tampering")}
    for (host, code, source, target), rows in activity.items():
        check()
        title, rule = actions[code]
        ids = [eid for _, eid in sorted(rows)]
        description = source or "Unknown image"
        if code != "25":
            description += " → " + (target or "Unknown target")
        emit(rule, title, f"{host} · {description} · {len(ids):,} Sysmon event {code} record(s).",
             "Grouped by reported images. This does not establish a common process lifetime, "
             "malicious intent or access to secret data. Check the original event and surrounding process activity.",
             ids if len(ids) <= 12 else ids[:6]+ids[-6:])
