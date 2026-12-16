"""Run independent local checks and bind each result to its original evidence rows."""
import json
import sqlite3
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from itertools import zip_longest
from pathlib import Path

from . import __version__, case, evtx, notebook
from .jobs import Cancelled, identity
from .manager import readonly

GROUP_LIMIT = 80


class CoverageLimit(ValueError):
    """Skip an incomplete group and flag the coverage gap in every export."""


def _detectors():
    from . import lead_access, lead_context, lead_persistence, lead_privilege, lead_process, lead_staging
    return (("Process activity", lead_process.detect),
            ("Remote access", lead_access.detect),
            ("Privilege changes", lead_privilege.detect),
            ("Tasks, services and alerts", lead_persistence.detect),
            ("Collection and execution", lead_context.detect),
            ("Staging and transfers", lead_staging.detect))


def _reference(row):
    return dict(id=row["id"], time=row["time"], kind=row["kind"], action=row["action"],
                name=row["name"], source=row["source"], locator=row["locator"],
                sha256=row["sha256"], path=row["historical_path"] or row["path"],
                record=row["details"].get("Record ID"))


def _telemetry(db, check):
    # Coverage is about records actually indexed, not whether a sensor was
    # installed. Display useful zeros as well as observed provider/ID pairs.
    providers = {
        "microsoft-windows-sysmon": ("Sysmon", (1, 3, 8, 10, 11, 12, 13, 22, 25)),
        "microsoft-windows-security-auditing": ("Security", (4624, 4625, 4672, 4688, 5140, 5145)),
        "microsoft-windows-terminalservices-localsessionmanager": ("Terminal Services", (21, 25)),
        "microsoft-windows-winrm": ("WinRM", (6, 91)),
        "service control manager": ("Service Control Manager", (7045, 7000, 7009, 7011)),
        "microsoft-windows-taskscheduler": ("Task Scheduler", (106, 200, 201)),
        "microsoft-windows-windows defender": ("Defender", (1116, 1117)),
    }
    channels = {(provider, str(code)):dict(provider=label, code=code, action=evtx.PROVIDERS[provider][code][1],
                                          count=0, first=None, last=None)
                for provider, (label, codes) in providers.items() for code in codes}
    sql = """SELECT e.time,e.details FROM sources s CROSS JOIN events e ON e.source_id=s.id
             WHERE s.kind=?"""
    for i, (stamp, raw) in enumerate(db.execute(sql, (case.EVENTS,))):
        if i % 2048 == 0:
            check()
        details = json.loads(raw)
        item = channels.get((str(details.get("Provider")).casefold(), str(details.get("Event ID"))))
        if item is None:
            continue
        item["count"] += 1
        if stamp:
            item["first"] = min(stamp, item["first"] or stamp)
            item["last"] = max(stamp, item["last"] or stamp)
    return list(channels.values())


def _collect(db, progress, check):
    title = db.execute("SELECT title FROM info").fetchone()[0]
    totals = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='source_totals'").fetchone()
    counts = "source_totals" if totals else "(SELECT source_id, count(*) AS n FROM events GROUP BY source_id)"
    coverage = {}
    issues = 0
    for kind, n, warnings in db.execute(f"""SELECT s.kind, sum(coalesce(t.n,0)), sum(s.issues)
            FROM sources s LEFT JOIN {counts} t ON t.source_id=s.id GROUP BY s.kind"""):
        coverage[kind] = n
        issues += warnings or 0
    warnings = []
    if issues:
        warnings.append(f"Review {issues:,} import issues in Evidence coverage.")
    if not coverage.get(case.EVENTS):
        warnings.append("No Windows event records. Process and remote access checks are limited.")
    if not coverage.get(case.SRUM):
        warnings.append("No SRUM usage intervals. Staging cannot be paired with recorded application traffic.")
    if not coverage.get("USN Journal") or not case._has_paths(db):
        warnings.append("Journal paths are unavailable or incomplete.")
    marker = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='parser_info'").fetchone()
    indexed = db.execute("SELECT version FROM parser_info").fetchone()[0] if marker else None
    if not indexed and coverage.get(case.EVENTS):
        warnings.append("Older case. Reimport original logs to check additional Sysmon, service and task fields.")
    progress(1, "Checking event coverage", 0)
    telemetry = _telemetry(db, check)
    leads, groups = [], []
    for name, detector in _detectors():
        check()
        progress(1, name, len(leads))
        by_rule = defaultdict(list)
        count = 0

        def emit(rule, title, summary, limit, ids):
            nonlocal count
            ids = list(dict.fromkeys(ids))
            if not 1 <= len(ids) <= 12 or any(type(i) is not int or i < 1 for i in ids):
                raise ValueError("A lead must reference one to twelve valid case records.")
            count += 1
            if len(by_rule[rule]) < GROUP_LIMIT:
                by_rule[rule].append(dict(group=name, rule=rule, title=title, summary=summary, limit=limit, ids=ids))

        try:
            detector(db, emit, check)
        except CoverageLimit as error:
            warnings.append(f"{name} skipped. {error}")
            groups.append(dict(name=name, count=0, shown=0, skipped=True))
            continue
        # Interleave rules so that a frequent benign pattern cannot bury a rare one.
        rows = [r for batch in zip_longest(*by_rule.values()) for r in batch if r][:GROUP_LIMIT]
        groups.append(dict(name=name, count=count, shown=len(rows)))
        leads.extend(rows)
    refs = {}
    ids = list(dict.fromkeys(i for row in leads for i in row["ids"]))
    for offset in range(0, len(ids), 200):
        check()
        refs.update((r["id"], _reference(r)) for r in notebook.records(db, ids[offset:offset+200]))
    if len(refs) != len(ids):
        raise ValueError("An evidence record is unavailable. Verify the case and rerun the review.")
    for lead in leads:
        lead["records"] = [refs[i] for i in lead.pop("ids")]
        lead["time"] = lead["records"][0]["time"]
    leads.sort(key=lambda row: (not row["time"], row["time"] or "", row["records"][0]["id"]))
    if any(group["count"] > group["shown"] for group in groups):
        warnings.append(f"Showing up to {GROUP_LIMIT} leads per group, sampled across rules. Counts include hidden leads.")
    return dict(version=__version__, indexed=indexed, generated=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                title=title, total=sum(g["count"] for g in groups), groups=groups,
                warnings=warnings, leads=leads, coverage=coverage, telemetry=telemetry)


def scan(path, *, progress=lambda *args: None, stopped=lambda: False):
    def check():
        if stopped():
            raise Cancelled
    check()
    path = Path(path).resolve(strict=True)
    before = identity(path)
    with closing(readonly(path)) as db:
        db.set_progress_handler(lambda: int(stopped()), 5000)
        try:
            db.execute("BEGIN")
            data = _collect(db, progress, check)
        except sqlite3.OperationalError:
            check()
            raise
    check()
    if identity(path) != before:
        raise ValueError("The case changed during review. Check the case before running again.")
    return data
