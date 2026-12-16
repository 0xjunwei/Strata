"""Find atypical NTFS placements and subsequent SRUM accounting observations.

Never read a target file. A snapshot can establish a name at acquisition, but
only a dated journal creation or rename can anchor a network comparison.
"""
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
import json
import ntpath
import re

from . import case
from .lead_process import SECOND, _ticks
from .leads import CoverageLimit


WINDOW = 3600 * SECOND
PAIR_SECONDS = 300
MIN_SENT = 10 * 1024**2
_DUMP = re.compile(r"lsass(?:\.exe)?(?:\.[0-9]{1,10})?\.(?:dmp|mdmp)")
_DATABASE = "ntds.dit"
_HIVES = {"sam", "system", "security"}


def _details(raw):
    try:
        value = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _unusual(path, name):
    """Only complete local paths whose last component matches the indexed name."""
    if not isinstance(path, str) or not path.isprintable():
        return False
    drive, rel = ntpath.splitdrive(path.casefold())
    if (drive and not re.fullmatch("[a-z]:", drive)) or not rel.startswith("\\"):
        return False
    parts = rel[1:].split("\\")
    if parts[-1] != name or any(p in ("", ".", "..") or "/" in p or ":" in p for p in parts):
        return False
    if parts[0] in ("windows.old", "windowsimagebackup", "system volume information",
                    "$recycle.bin", "program files", "program files (x86)", "ntds"):
        return False
    if parts[0] == "windows" and parts[1:2] != ["temp"]:
        return False
    return not any(folder in rel for folder in (
        "\\microsoft\\windows\\wer\\", "\\appdata\\local\\crashdumps\\"))


def _names(db, check):
    names = {_DATABASE, "sam", "security"}
    # This prefix range uses the covering folded-name index.
    rows = db.execute("SELECT DISTINCT folded FROM events WHERE folded GLOB 'lsass*'")
    for i, (name,) in enumerate(rows):
        if i % 256 == 0:
            check()
        if _DUMP.fullmatch(name):
            names.add(name)
            if len(names) > 128:
                raise CoverageLimit("More than 128 candidate names for staging review.")
    return names


@dataclass
class _Placement:
    eid: int
    path: str
    name: str
    basis: str
    stamp: str | None
    when: int | None


def _candidates(db, check):
    # Keep the small indexed set of matching events first in the join.
    sql = """SELECT e.id,e.entity,e.folded,e.action,e.time,e.details,s.kind,h.path,h.status
              FROM events e CROSS JOIN sources s ON s.id=e.source_id
              CROSS JOIN historical h ON h.event_id=e.id
              WHERE {where}
                AND s.kind IN ('MFT','USN Journal') AND h.status IN ('snapshot','reconstructed')
                AND (e.action='File record snapshot' OR e.action GLOB 'File created*'
                     OR e.action GLOB '*Rename · new name*')
                AND length(e.details)<=16384 AND length(h.path)<=1024
              LIMIT 4097"""
    names = _names(db, check)
    query = sql.format(where=f"e.folded IN ({','.join('?' * len(names))})")
    anchors = set()
    for row in db.execute(query, sorted(names)):
        yield row
        _, _, name, _, stamp, _, kind, path, _ = row
        if kind == "USN Journal" and name in _HIVES and _unusual(path, name) and _ticks(stamp):
            anchors.add(datetime.fromisoformat(stamp[:19]))

    # SYSTEM also names accounts, folders and the live, frequently written
    # system hive. Use the time index only around a possible companion hive.
    query = sql.format(where="e.time>=? AND e.time<? AND e.name='SYSTEM' COLLATE NOCASE")
    end = ""
    for when in sorted(anchors):
        check()
        try:
            start = max(end, (when - timedelta(seconds=PAIR_SECONDS)).isoformat())
            end = (when + timedelta(seconds=PAIR_SECONDS + 1)).isoformat()
        except OverflowError:
            continue
        # Round outwards here, then compare exact parsed times in _groups.
        if start < end:
            yield from db.execute(query, (start, end))


def _placements(db, check):
    found = {}
    for i, row in enumerate(_candidates(db, check)):
        if i % 128 == 0:
            check()
        if i == 4096:
            raise CoverageLimit("More than 4,096 candidate NTFS records for staging review.")
        eid, entity, name, action, stamp, raw, source, path, status = row
        if not 0 < eid < 2**53 or not _unusual(path, name):
            continue
        d = _details(raw)
        if source == "MFT":
            if (status != "snapshot" or action != "File record snapshot" or
                    d.get("Directory") is not False or d.get("In use") is not True):
                continue
            basis, stamp, when = "MFT snapshot", None, None
        else:
            actions = str(action).split(" + ")
            when = _ticks(stamp)
            try:
                attrs = int(str(d.get("Attributes", "0")), 0)
            except ValueError:
                continue
            if not d or not when or attrs & 0x10:
                continue
            if "Rename · new name" in actions:
                basis = "USN rename"
            elif "File created" in actions:
                basis = "USN creation"
            else:
                continue
            if status == "snapshot":
                basis += " with snapshot parent names"
        # USN reasons accumulate until close. Keep the first dated observation
        # at this path, retaining separate names when the same file moved.
        key = entity, path.casefold()
        previous = found.get(key)
        if previous is None or (when and (previous.when is None or when < previous.when)):
            found[key] = _Placement(eid, path, name, basis, stamp, when)
    return list(found.values())


def _groups(placements):
    """Require a dated pair for ambiguous hive names, never a lone SYSTEM."""
    pending = defaultdict(dict)
    for item in sorted(placements, key=lambda p: (p.when is not None, p.when, p.eid)):
        if item.name not in _HIVES:
            yield (item,)
        elif item.when:
            folder = pending[ntpath.dirname(item.path).casefold()]
            folder[item.name] = item
            system = folder.get("system")
            other = max((p for k, p in folder.items() if k != "system"),
                        key=lambda p: p.when, default=None)
            if system and other and abs(system.when - other.when) <= PAIR_SECONDS * SECOND:
                yield (item, other if item is system else system)
                folder.clear()


def _network(db, stages, check):
    # Never infer a reporting interval from a gap or sum overlapping rows.
    # For each staged path retain one largest send-dominant observation.
    times = [group[0].when for group in stages]
    best = {}
    sql = """SELECT e.id,e.time,e.path,e.details FROM sources s
             CROSS JOIN events e ON e.source_id=s.id
             WHERE s.kind=? AND length(e.details)<=16384 AND length(e.path)<=4096
             LIMIT 100001"""
    for i, (eid, stamp, app, raw) in enumerate(db.execute(sql, (case.SRUM,))):
        if i % 256 == 0:
            check()
        if i == 100000:
            raise CoverageLimit("More than 100,000 SRUM records for staging review.")
        when = _ticks(stamp)
        if not when or not 0 < eid < 2**53 or not isinstance(app, str) or not app.isprintable():
            continue
        # Each row can support only the nearest preceding placement.
        index = bisect_left(times, when) - 1
        if index < 0 or when - times[index] > WINDOW:
            continue
        d = _details(raw)
        sent, received = d.get("Bytes sent"), d.get("Bytes received")
        if (type(sent) is not int or type(received) is not int or
                not 0 <= received < sent < 2**64 or sent < MIN_SENT):
            continue
        if index not in best or sent > best[index][0]:
            best[index] = sent, received, eid, stamp, app
    return best


def detect(db, emit, check):
    """Emit named staging leads independently of SRUM coverage."""
    check()
    if not case._has_paths(db):
        return
    placements = _placements(db, check)
    groups = list(_groups(placements))
    dated = [group for group in groups if group[0].when]
    traffic = _network(db, dated, check) if dated else {}
    for group in reversed(groups):
        check()
        stage = group[0]
        title = ("Directory database name outside system folders" if stage.name == _DATABASE else
                 "Process dump name outside crash folders" if _DUMP.fullmatch(stage.name) else
                 "Registry hive names together within five minutes")
        summary = " ".join(f"{s.basis} for {s.path} at {s.stamp}." if s.when
                           else f"The MFT snapshot includes an in-use record for {s.path}." for s in group)
        emit("sensitive-staging", title, summary,
             "Backups and diagnostics can produce these names, which alone cannot establish file contents or intent.",
             [s.eid for s in group])
    for index, (sent, received, eid, stamp, app) in traffic.items():
        check()
        stage = dated[index][0]
        emit("staging-network", "High outbound traffic in a later SRUM report",
             f"At {stamp}, SRUM recorded {sent:,} bytes sent and {received:,} received for {app}. "
             f"The nearest preceding placement within one hour was {stage.path} ({stage.basis} at {stage.stamp}). "
             "This is the highest send total paired with it among rows with at least 10 MiB sent and more sent than received.",
             "SRUM intervals may overlap the file event or have gaps, so timing alone cannot identify transferred files or recipients.",
             [eid, *(s.eid for s in dated[index])])
