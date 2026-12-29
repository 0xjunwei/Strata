"""Compare saved interpretations of the same physical transcript marker across cases."""
from dataclasses import dataclass
from datetime import datetime, timedelta
import re

from . import firewall, report, review, transcripts

LIMIT = 25_000
# Only the fields needed to check a marker. An oversized value cannot become a missing clock.
PROJECTION = """, CASE WHEN length(CAST(e.action AS BLOB))<=64 THEN e.action END,
    CASE WHEN length(CAST(e.locator AS BLOB))<=128 THEN e.locator END,
    CASE WHEN e.time IS NULL THEN NULL WHEN length(CAST(e.time AS BLOB))<=32 THEN e.time ELSE 0 END,
    CASE WHEN typeof(e.details)='text' AND length(CAST(e.details AS BLOB))<=8192 THEN CAST(e.details AS BLOB) END"""
LIMITS = ("Compare stored clock readings only for the same transcript SHA-256, marker, wall time and session. "
          "Both sides must pass all filters. No timezone rules were rerun. A difference cannot establish "
          "the correct clock, host identity or command execution.")


@dataclass(frozen=True)
class Reading:
    utc: str | None
    status: str
    candidates: tuple
    offset: str | None
    zone: str | None
    database: str | None


def _consistent(wall, offset, utc):
    # Check arithmetic against the saved offset only, including historical offsets with seconds.
    if not isinstance(offset, str) or not re.fullmatch(r"[+-](?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?", offset, re.ASCII):
        return False
    delta = timedelta(hours=int(offset[1:3]), minutes=int(offset[4:6]), seconds=int(offset[7:] or 0))
    try:
        return firewall.utc_second(wall - delta if offset[0] == "+" else wall + delta) == utc
    except OverflowError:
        return utc is None


def _marker(digest, action, locator, utc, raw):
    data = review.unique_metadata(raw)
    if not data or action not in ("Transcript started", "Command time recorded", "Transcript ended"):
        return
    clock = report.transcript_clock(transcripts.KIND, data)
    session, pos, line = (clock[k] for k in ("Session offset", "Byte offset", "Line"))
    stamp = clock["Recorded time"]
    if (not transcripts._CLOCK.fullmatch(stamp) or clock["Recorded precision"] != "second"
            or line < 1 or session > pos or (session == pos) != (action == "Transcript started")
            or locator != f"Line {line} · byte offset {pos}"):
        return
    wall = datetime.strptime(stamp, "%Y%m%d%H%M%S")
    key = digest, action, session, pos, line, stamp, clock["Encoding"]
    status, basis = clock["Local time status"], clock["Time basis"]
    for k in ("UTC candidates", "UTC offset", "IANA zone", "Timezone database"):
        if k in data and k not in clock:
            return
    zone, database, offset = (clock.get(k) for k in ("IANA zone", "Timezone database", "UTC offset"))
    candidates = tuple((c["UTC"], c["UTC offset"]) for c in clock.get("UTC candidates", ()))
    if (utc is not None) != (status in ("Unique", "Fixed offset")) or bool(candidates) != (status == "Ambiguous"):
        return
    if zone is not None:
        if (not database or not re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*", zone)
                or not re.fullmatch(r"IANA [0-9]{4}[a-z]+ \(tzdata\)", database)
                or basis != "Transcript wall time with analyst-supplied IANA zone"
                or status not in ("Unique", "Ambiguous", "Skipped", "Outside UTC range")
                or (status == "Unique") != bool(offset)):
            return
    elif database is not None:
        return
    elif offset:
        if (status not in ("Fixed offset", "Outside UTC range")
                or basis != "Transcript wall time with analyst-supplied fixed offset"):
            return
        firewall.validate_offset(offset)
    elif status != "Undated" or basis != "Transcript wall time, UTC offset unknown":
        return
    if offset and not _consistent(wall, offset, utc):
        return
    if candidates and (candidates[0][0] >= candidates[1][0] or
                       not all(_consistent(wall, off, when) for when, off in candidates)):
        return
    return key, Reading(utc, status, candidates, offset, zone, database)


def _difference(left, right):
    if left.utc != right.utc:
        return "Dated and undated" if None in (left.utc, right.utc) else "UTC differs"
    if left.utc is None and (left.status != right.status or left.candidates != right.candidates):
        return "Undated interpretations differ"
    return "Same UTC, different basis" if left.utc else "Same undated status, different basis"


class Comparison:
    """One reading per marker per case. Retain repeated rows, bound peer references to seven."""

    def __init__(self):
        self.groups = {}
        self.skipped = 0
        self.links = {}

    def add(self, index, row_id, digest, fields):
        try:
            marker = _marker(digest, *fields)
        except (KeyError, ValueError, OverflowError):
            marker = None
        if not marker or type(row_id) is not int or not 0 < row_id < 2**53:
            self.skipped += 1
            return
        key, reading = marker
        cases = self.groups.setdefault(key, {})
        stored, ids = cases.setdefault(index, (reading, []))
        ids.append(row_id)
        if stored != reading:
            cases[index] = None, ids

    def finish(self):
        shared = differing = 0
        for cases in self.groups.values():
            if any(reading is None for reading, _ in cases.values()):
                self.skipped += sum(len(ids) for _, ids in cases.values())
                continue
            if len(cases) < 2:
                continue
            shared += 1
            if len({reading for reading, _ in cases.values()}) == 1:
                continue
            differing += 1
            refs = {i: dict(case_index=i, id=min(ids), count=len(ids), utc=reading.utc, status=reading.status,
                            offset=reading.offset, zone=reading.zone, database=reading.database)
                    for i, (reading, ids) in cases.items()}
            for index, (reading, ids) in cases.items():
                peers = [dict(refs[i], difference=_difference(reading, other))
                         for i, (other, _) in cases.items() if i != index and reading != other]
                for key in ids:
                    self.links[index, key] = peers
        self.groups.clear()
        return dict(shared_markers=shared, differing_markers=differing, differing_rows=len(self.links),
                    skipped_rows=self.skipped, limits=LIMITS)
