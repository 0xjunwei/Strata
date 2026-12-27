"""Investigator-selected paths. Only adjacent, typed observations can be joined."""
import json
import secrets
import threading
from bisect import bisect_left
from collections import Counter, OrderedDict, defaultdict
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from . import __version__, boots, case, evtx, indicators, jobs, notebook, session_events
from .log_coverage import local_computer_key
from .review import distinct_fields, record_details
from .manager import readonly
from .relationship_keys import caution, extract
from .report import source_citations

MAX_STEPS = 24
PAGE = 30
MAX_HITS = 200_000


def _at(seq, index):
    if type(index) is not int or not 0 <= index < len(seq):
        raise ValueError("Select an available case, field or step.")
    return seq[index]


def _stamp(path):
    if path.is_symlink():
        raise ValueError("Choose the original case file.")
    return jobs.identity(path)


def _ref(row, side):
    path = row["historical_path"] if row["path_status"] in ("snapshot", "reconstructed") else None
    record = dict(case=side, id=row["id"], time=row["time"], kind=row["kind"], action=row["action"],
                  name=row["name"], source=row["source"], locator=row["locator"], sha256=row["sha256"],
                  path=path or row["path"], path_status=row["path_status"], record=row["details"].get("Record ID"))
    if row["kind"] == case.transfers.KIND:
        record["path"] = None
    record.update(source_citations(row["kind"], row["details"]))
    return record


def _same(a, b):
    if a.kind != b.kind or a.key != b.key:
        return False
    if a.kind in ("service", "task"):
        # Only an actual offline configuration permits a name-only comparison.
        # Two missing or invalid Computer fields never establish a shared host.
        configured = "Service name" if a.kind == "service" else "Task name"
        if (not a.scope and configured in a.fields) or (not b.scope and configured in b.fields):
            return True
        return bool(a.scope) and a.scope == b.scope
    return a.scope == b.scope


def _permitted(key, source, target):
    if source != target and not key.portable:
        raise ValueError("This identifier is local to the source case.")


class _LinkLimits:
    """Share startup boundaries across local links. Only logon IDs need session scans."""

    def __init__(self, db, check=None):
        self.starts = boots.boundaries(db, check)
        self.sessions_loaded = False

    def load_sessions(self, db, selected, check=None):
        self.ends = defaultdict(list)
        self.undated = Counter()
        self.logons = defaultdict(list)
        self.undated_logons = Counter()
        pending = []
        query = """SELECT e.id, e.time, e.action, e.details FROM sources s CROSS JOIN events e ON e.source_id=s.id
                   WHERE s.kind=? AND e.action IN (?,?)"""
        args = (case.EVENTS, evtx.SECURITY[4624][1], evtx.SECURITY[4634][1])
        count = 0
        for i, (eid, stamp, action, raw) in enumerate(db.execute(query, args)):
            if check and i % 256 == 0:
                check()
            if not isinstance(raw, str) or len(raw) > 131072:
                raise ValueError("Invalid logon or session end metadata. Check the original records.")
            data = json.loads(raw, object_pairs_hook=distinct_fields)
            roles = session_events.project(action, data)
            if not roles or roles[0]["kind"] not in ("logon", "end"):
                continue
            key = local_computer_key(data.get("Computer")), str(int(roles[0]["luid"], 16))
            if key not in selected:
                continue
            count += 1
            if count > MAX_HITS:
                raise ValueError("Too many matching logons or session ends. Review a smaller collection.")
            when = boots.logged_utc(stamp)
            if roles[0]["kind"] == "logon":
                if when:
                    pending.append((key, when, eid))
                else:
                    self.undated_logons[key] += 1
            elif when:
                self.ends[key].append(when)
            else:
                self.undated[key] += 1
        for times in self.ends.values():
            times.sort()
        # Partition only after every end is known. Row order cannot settle a tie.
        for i, (key, stamp, eid) in enumerate(pending):
            if check and i % 256 == 0:
                check()
            if (interval := self._interval(key, stamp)) is not None:
                self.logons[interval].append(eid)
        self.sessions_loaded = True

    def _interval(self, key, stamp):
        segment = self.starts.segment(key[0], stamp)
        if segment is not None:
            return key, segment, bisect_left(self.ends.get(key, ()), stamp)

    def warning(self, key, stamp):
        pair = key.scope, key.key
        rows = self.logons.get(self._interval(pair, stamp), ())
        notes = []
        if len(rows) > 1:
            notes.append(f"{len(rows):,} Security 4624 records share this logon ID on this computer "
                         f"within the checked interval (case rows #{min(rows)} and #{max(rows)}). "
                         "Duplicate logs or ID reuse are possible. A shared session is unconfirmed.")
        if self.undated_logons[pair]:
            notes.append(f"Undated Security 4624 records for this ID on this computer "
                         f"({self.undated_logons[pair]:,}) cannot be placed in a session interval.")
        return " ".join(notes)

    def crossing(self, key, a, b):
        if self.starts.separates(key.scope, a, b):
            return "startup"
        if key.kind != "session":
            return
        times = self.ends.get((key.scope, key.key))
        if not times:
            return
        first, last = boots.logged_utc(a), boots.logged_utc(b)
        if not first or not last:
            return
        # A 4634 can be the last observation of its session. Never follow
        # it forward to a later use of that number, in either search direction.
        low, high = sorted((first, last))
        i = bisect_left(times, low)
        if i < len(times) and times[i] < high:
            return "end"


@dataclass(frozen=True)
class PathReview:
    paths: tuple
    stamps: tuple
    # Triples of (case number, record ID, index of the chosen field on the previous row).
    steps: tuple
    generated: str

    def check(self):
        if tuple(map(_stamp, self.paths)) != self.stamps:
            raise ValueError("A case has changed. Start a new path from the original evidence.")

    def read(self):
        self.check()
        cases, rows, records, links = [], {}, [], []
        for side, path in enumerate(self.paths):
            with closing(readonly(path)) as db:
                title, demo = db.execute("SELECT title,demo FROM info").fetchone()
                cases.append(dict(title=title, demo=bool(demo)))
                ids = {eid for n, eid, _ in self.steps if n == side}
                for row in notebook.records(db, ids):
                    rows[side, row["id"]] = row
        if len({c["demo"] for c in cases}) > 1:
            raise ValueError("The practice case cannot be combined with an evidence case.")

        keys = []
        limits = {}
        for side, eid, field in self.steps:
            row = rows.get((side, eid))
            if not row:
                raise ValueError("Case row not found.")
            current = extract(row)
            if records:
                prior = records[-1]
                if (side, eid) == (prior["case"], prior["id"]):
                    raise ValueError("Select a different record.")
                key = _at(keys, field)
                _permitted(key, prior["case"], side)
                match = next((item for item in current if _same(item, key)), None)
                if not match:
                    raise ValueError("The records do not share this field value and scope.")
                scope = key.scope if key.scope == match.scope else ""
                note = caution(key.kind, prior["kind"], row["kind"], fields=key.fields + match.fields)
                if key.kind in ("session", "process"):
                    # Follow and export must enforce the same rule as candidate
                    # search, even when a caller supplies a row ID directly.
                    if side not in limits:
                        with closing(readonly(self.paths[side])) as db:
                            limits[side] = _LinkLimits(db)
                    bounds = limits[side]
                    if key.kind == "session" and not bounds.sessions_loaded:
                        selected = {(k.scope, k.key) for (n, _), r in rows.items() if n == side
                                    for k in extract(r, "session")}
                        with closing(readonly(self.paths[side])) as db:
                            bounds.load_sessions(db, selected)
                    crossing = bounds.crossing(key, prior["time"], row["time"])
                    if crossing == "end":
                        raise ValueError("A Security 4634 session end separates these records. "
                                         "Check the logon ID and account roles.")
                    if crossing == "startup":
                        raise ValueError("A startup marker intersects these records. "
                                         "Check Boot activity before comparing identifiers.")
                    if bounds.starts.has_undated(scope):
                        note = boots.UNDATED_STARTUP + " " + note
                    if not boots.logged_utc(prior["time"]) or not boots.logged_utc(row["time"]):
                        checks = "startup and session end times" if key.kind == "session" else "startup times"
                        note = f"A missing or invalid timestamp prevents checking {checks}. " + note
                    if key.kind == "session":
                        if bounds.undated[scope, key.key]:
                            note = "An undated Security 4634 prevents checking the full session interval. " + note
                        if warning := bounds.warning(key, boots.logged_utc(prior["time"]) or row["time"]):
                            note = warning + " " + note
                links.append(dict(kind=key.kind, label=key.label, value=key.value, scope=scope,
                                  to_value=match.value, canonical=key.key, from_fields=list(key.fields),
                                  to_fields=list(match.fields), caution=note))
            keys = current
            records.append(_ref(row, side))
        self.check()
        return dict(version=__version__, generated=self.generated, cases=cases, records=records, links=links), keys


def _candidates(db, key):
    """Use the case indexes for file references and names, and skip irrelevant source families."""
    cols = "e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,e.details,NULL,NULL,s.path,s.sha256,e.entity "
    if key.kind == "ntfs":
        yield ("Checking NTFS references", "SELECT " + cols +
               "FROM events e JOIN sources s ON e.source_id=s.id WHERE e.entity=?", ("ntfs:" + key.key,))
    elif key.kind in ("process", "activity", "session", "service", "task", "task_guid",
                      "sid", "account", "tcp", "registry"):
        if key.kind == "registry":
            kinds = list(case.REGISTRY_SOURCES)
        elif key.kind == "task_guid":
            kinds = [case.TASK_CACHE]
        elif key.kind == "task":
            kinds = [case.EVENTS, case.TASK_XML, case.TASK_CACHE]
        else:
            kinds = [case.EVENTS]
        if key.kind in ("sid", "account", "tcp"):
            kinds.append(case.MEMORY)
        if key.kind == "account":
            kinds.append(case.TRANSCRIPTS)
        if key.kind == "tcp":
            kinds.append(case.firewall.KIND)
        if key.kind in ("service", "account", "sid"):
            kinds.append(case.SERVICES)
        if key.kind == "sid":
            kinds.extend((case.SRUM, case.PROFILES, case.BAM))
        yield ("Checking structured fields", "SELECT " + cols +
               "FROM sources s CROSS JOIN events e ON e.source_id=s.id WHERE s.kind IN (" +
               ",".join("?" for _ in kinds) + ")", kinds)
    else:
        yield from indicators._queries(db, {(key.kind, key.key)})


def _scan(review, key, target, *, progress, stopped):
    review.check()
    hits = []
    focus = review.steps[-1][:2]
    _permitted(key, focus[0], target)
    limits = None
    anchor_time = None
    boot_excluded = end_excluded = undated_ends = 0
    missing_host = other_host = 0
    seen = 0

    def check():
        if stopped():
            raise jobs.Cancelled

    with closing(readonly(review.paths[target])) as db:
        db.set_progress_handler(lambda: int(stopped()), 5000)
        issues = db.execute("SELECT sum(issues) FROM sources").fetchone()[0] or 0
        if key.kind in ("session", "process"):
            check()
            progress(1, "Checking startup markers", seen)
            anchor = db.execute("SELECT time FROM events WHERE id=?", (focus[1],)).fetchone()
            if anchor is None:
                raise ValueError("Case row not found.")
            anchor_time = boots.logged_utc(anchor[0])
            limits = _LinkLimits(db, check)
            if key.kind == "session":
                progress(1, "Checking logons and session ends", seen)
                limits.load_sessions(db, {(key.scope, key.key)}, check)
                undated_ends = limits.undated[key.scope, key.key]
        for phase, sql, args in _candidates(db, key):
            progress(1, phase, seen)
            for eid, kind, name, path, action, time, _, raw, history, status, _, _, entity in db.execute(sql, args):
                if seen % 1024 == 0:
                    check()
                    progress(1, phase, seen)
                seen += 1
                if (target, eid) == focus:
                    continue
                row = dict(kind=kind, action=action, name=name, path=path, historical_path=history,
                           path_status=status, entity=entity, details=record_details(kind, raw))
                if not isinstance(row["details"], dict):
                    raise ValueError("Invalid case metadata. Search stopped.")
                for observed in extract(row, key.kind):
                    if _same(key, observed):
                        if limits and (crossing := limits.crossing(key, anchor_time, time)):
                            if crossing == "startup":
                                boot_excluded += 1
                            else:
                                end_excluded += 1
                            break
                        if len(hits) >= MAX_HITS:
                            raise ValueError(f"More than {MAX_HITS:,} rows match. Select a more specific field.")
                        # Display order and coverage use the same UTC interpretation
                        # as the boundary check. The citation keeps the raw timestamp.
                        stamp = boots.logged_utc(time) if limits else time
                        hits.append((stamp, eid, kind, observed.fields))
                        break
                    if key.kind in ("task", "service") and key.key == observed.key:
                        if key.scope and observed.scope:
                            other_host += 1
                        else:
                            missing_host += 1
                        break
    hits.sort(key=lambda item: (not item[0], item[0] or "", item[1]))
    review.check()
    coverage = dict(issues=issues, boot_excluded=boot_excluded, end_excluded=end_excluded,
                    boot_anchor_undated=limits is not None and anchor_time is None, undated_ends=undated_ends,
                    missing_host=missing_host, other_host=other_host,
                    undated_startup=boots.UNDATED_STARTUP if limits and limits.starts.has_undated(key.scope) else "",
                    logon_warning=limits.warning(key, anchor_time) if key.kind == "session" else "")
    return target, hits, coverage


def _page(review, result, args):
    target, hits, coverage = result
    offset = args.get("offset", 0)
    role, source = args.get("role", ""), args.get("kind", "")
    if type(offset) is not int or not 0 <= offset <= MAX_HITS or not all(isinstance(x, str) for x in (role, source)):
        raise ValueError("Invalid page filters.")
    kinds = Counter(hit[2] for hit in hits)
    roles = Counter(field for hit in hits for field in hit[3])
    matches = [h for h in hits if (not source or source == h[2]) and (not role or role in h[3])]
    dated = sum(bool(h[0]) for h in matches)
    selected = matches[offset:offset+PAGE]
    review.check()
    with closing(readonly(review.paths[target])) as db:
        rows = {r["id"]: _ref(r, target) for r in notebook.records(db, [h[1] for h in selected])}
    review.check()
    return dict(rows=[dict(rows[eid], fields=list(fields)) for _, eid, _, fields in selected],
                target=target, total=len(matches), all=len(hits), offset=offset, kinds=kinds, roles=roles,
                **coverage,
                undated=len(matches)-dated, first=matches[0][0] if dated else None,
                last=matches[dated-1][0] if dated else None)


class Explorer:
    """Bounded, view-scoped bookmarks. Never accept paths, labels or join values from the client."""

    def __init__(self):
        self.lock = threading.Lock()
        self.views = OrderedDict()
        self.searches = jobs.Searches()

    def _get(self, view, token):
        with self.lock:
            review = self.views.get((view, token))
            if not review:
                raise ValueError("Investigation path expired. Start again from a case record.")
            self.views.move_to_end((view, token))
            return review

    def _save(self, view, paths, stamps, steps):
        if len(steps) > MAX_STEPS:
            raise ValueError(f"Export this path before starting another. Limit {MAX_STEPS} records.")
        side, eid, _ = steps[-1]
        _at(paths, side)
        if type(eid) is not int or not 0 < eid < 1 << 63:
            raise ValueError("Enter a valid case row ID.")
        review = PathReview(paths, stamps, steps, datetime.now(timezone.utc).isoformat(timespec="seconds"))
        report, keys = review.read()
        token = secrets.token_urlsafe(18)
        with self.lock:
            self.views[view, token] = review
            if len(self.views) > 64:
                self.views.popitem(last=False)
        return dict(report, reviewed=token, keys=[asdict(item) for item in keys])

    def report(self, view, reviewed):
        # Rebuild and verify every link from the case rows, including on export.
        return self._get(view, reviewed).read()[0]

    def action(self, view, source, args, peer=None):
        action = args["action"]
        if action == "open":
            return self._save(view, (source,), (_stamp(source),), ((0, args["id"], None),))
        token = args["reviewed"]
        review = self._get(view, token)
        if source != review.paths[0]:
            raise ValueError("Case mismatch.")
        paths, stamps, steps = review.paths, review.stamps, review.steps
        if action == "attach":
            if peer is None or any(side for side, _, _ in steps):
                raise ValueError("Return to the first case before changing the second case.")
            stamp = _stamp(peer)
            if stamp[:2] == stamps[0][:2]:
                raise ValueError("Select a different second case.")
            return self._save(view, (source, peer), (stamps[0], stamp), steps)
        if action == "back":
            _at(steps, args["index"])
            return self._save(view, paths, stamps, steps[:args["index"]+1])
        if action == "inspect":
            review.check()
            with closing(readonly(_at(paths, args["target"]))) as db:
                records = notebook.records(db, [args["id"]])
            review.check()
            if not records:
                raise ValueError("Case row not found.")
            return records[0]
        if action == "follow":
            last = args["target"], args["id"], args["field"]
            return self._save(view, paths, stamps, steps + (last,))
        if action == "search":
            target = args["target"]
            _at(paths, target)
            key = _at(review.read()[1], args["field"])
            _permitted(key, steps[-1][0], target)
            return self.searches.start((view, token), _scan, review, key, target)
        if action in ("status", "cancel", "clear"):
            return self.searches.action((view, token), args["job"], action, include_result=False)
        if action == "page":
            return _page(review, self.searches.report((view, token), args["job"]), args)
        raise ValueError("Unknown relationship operation.")
