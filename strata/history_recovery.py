"""Select a source-scoped, read-only SQLite view for history, lastlog2 or Launch Services.

Only private, inert copies are passed to the page readers. Copied sidecars
never receive a SQLite-recognized companion name. The main database and the
chosen view always have separate hashes, even if already checkpointed.
"""
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
import os
from typing import Callable

from . import downloads, history_journal, history_wal, quarantine, visits

NAMES = ("history-wal", "history-journal")
QUARANTINE = quarantine.NAME.casefold()
QUARANTINE_NAMES = tuple(name.casefold() for name in quarantine.SIDECARS)
SAFARI_NAMES = ("history.db-wal", "history.db-journal")
LASTLOG2_NAMES = ("lastlog2.db-wal", "lastlog2.db-journal")
LIMIT = 512 * 1024 * 1024
CHANGES = {"added": "View only", "changed": "Changed from main", "unchanged": "Same as main"}
LABELS = {"wal": "Committed WAL", "rollback": "Rollback candidate"}


@dataclass(frozen=True)
class Companion:
    name: str
    open: Callable
    reference: str = ""


@dataclass(frozen=True)
class Inputs:
    members: list[Companion]
    unique: bool = True
    verify: Callable = lambda: None


@dataclass(frozen=True)
class View:
    main: downloads.Snapshot
    selected: downloads.Snapshot
    report: dict
    fields: dict
    warning: str = ""


def _copy(member, path, info, check):
    with member.open() as source:
        length = source.seek(0, os.SEEK_END)
        info["bytes"] = length
        if length < 0 or length > LIMIT:
            raise ValueError("Outside the 512 MiB recovery limit")
        source.seek(0)
        digest = hashlib.sha256()
        with path.open("xb") as dest:
            while dest.tell() < length:
                check()
                block = source.read(min(1024 * 1024, length - dest.tell()))
                if not block:
                    raise ValueError("Incomplete sidecar copy")
                dest.write(block)
                digest.update(block)
            if dest.tell() != length or source.read(1):
                raise ValueError("Sidecar size changed while copying")
        info["sha256"] = digest.hexdigest()


def _check_database(snapshot, check, allowed):
    """Apply the same SQLite restrictions and table checks as the corresponding reader."""
    def probe(db, warn, check):
        if db.execute("PRAGMA main.quick_check(1)").fetchone() != ("ok",):
            raise ValueError("SQLite quick_check failed")
        if allowed == LASTLOG2_NAMES:
            from .unix_artifacts import lastlog2_schema
            lastlog2_schema(db)
            yield {"lastlog2"}
            return
        if allowed == QUARANTINE_NAMES:
            quarantine.schema(db)
            yield {"LSQuarantineEvent"}
            return
        if allowed == SAFARI_NAMES:
            from .unix_artifacts import safari_schema
            safari_schema(db)
            yield {"history_visits"}
            return
        sources = set()
        for name in ("downloads", "visits", "urls", "downloads_url_chains", "visit_source"):
            columns = downloads._columns(db, name)
            if name == "downloads" and "id" in columns and {"target_path", "current_path", "full_path"} & columns:
                sources.add("downloads")
            if name == "visits" and {"id", "url", "visit_time"} <= columns:
                sources.add("visits")
            if name == "urls" and "visits" in sources and not {"id", "url"} <= columns:
                sources.remove("visits")
        yield sources

    with closing(downloads._history(snapshot.path, None, check, probe)) as result:
        return next(result)


def _file(path, check):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while data := f.read(1024 * 1024):
            check()
            digest.update(data)
        return downloads.Snapshot(path, f.tell(), digest.hexdigest())


def _dimensions(main, facts):
    """Distinguish the size declared by SQLite from physical allocation."""
    with main.path.open("rb") as stream:
        header = stream.read(100)
    if len(header) != 100 or header[:16] != b"SQLite format 3\0":
        return ""
    page = int.from_bytes(header[16:18], "big")
    page = 65536 if page == 1 else page
    pages = int.from_bytes(header[28:32], "big")
    if page < 512 or page & (page - 1):
        return ""
    physical, tail = divmod(main.size, page)
    facts.update({"Main page size": page, "Main physical pages": physical})
    if tail:
        facts["Partial page bytes"] = tail
    if not pages or header[24:28] != header[92:96]:
        facts["Main header pages"] = "Unconfirmed"
        return "SQLite cannot confirm the main header page count."
    facts["Main header pages"] = pages
    difference = main.size - pages * page
    if difference > 0:
        facts["Bytes beyond declared size"] = difference
        return f"{difference:,} bytes beyond the declared main size. Extra bytes do not establish additional records."
    if difference < 0:
        facts["Missing main bytes"] = -difference
        return f"Main file is {-difference:,} bytes shorter than its declared size."
    return ""


def prepare(main, inputs, mode, check, *, allowed=NAMES):
    """Select a validated candidate or explain why the main file was retained."""
    check()
    sidecars = []
    report = dict(state="main", mode=mode, sidecars=sidecars, view_sha256=main.sha256,
                  view_bytes=main.size, facts={}, comparison=None)
    fields = {"History view": "Main database"}
    dimensions = _dimensions(main, report["facts"])

    def baseline(reason, *, skipped=False):
        if dimensions:
            reason += " " + dimensions
        report["reason"] = reason
        if skipped:
            report["state"] = "skipped"
        if skipped or dimensions:
            fields["History caution"] = reason
        return View(main, main, report, fields, fields.get("History caution", ""))

    if not inputs.members:
        return baseline("No adjacent WAL or rollback journal found.")
    for member in inputs.members:
        entry = dict(name=member.name, bytes=None, sha256=None)
        if member.reference:
            entry["reference"] = member.reference
        sidecars.append(entry)
    names = ", ".join(x["name"] for x in sidecars[:3])
    if mode == "main":
        return baseline(f"{names} present. Main database only selected. Sidecars were not read.", skipped=True)
    if (not inputs.unique or len({s["name"].casefold() for s in sidecars}) != len(sidecars)
            or any(s["name"].casefold() not in allowed for s in sidecars)
            or (allowed == QUARANTINE_NAMES and any(s["name"] not in quarantine.SIDECARS for s in sidecars))
            or (allowed == LASTLOG2_NAMES and any(s["name"] not in allowed for s in sidecars))):
        return baseline(f"{names} present. Ambiguous names or unresolved parent. No pairing.", skipped=True)
    if main.size > LIMIT:
        return baseline(f"{names} present. Main database exceeds the 512 MiB recovery limit.", skipped=True)

    active = []
    for i, (member, item) in enumerate(zip(inputs.members, sidecars)):
        check()
        path = main.path.parent / f"aux-{i}.bin"
        try:
            _copy(member, path, item, check)
        except Exception as exc:
            check()
            item["error"] = str(exc)[:110] if isinstance(exc, ValueError) else f"Cannot read file ({type(exc).__name__})"
            continue
        if item["bytes"]:
            if item["name"].casefold() == allowed[1]:
                with path.open("rb") as stream:
                    if stream.read(8) == bytes(8):
                        report["facts"]["Rollback journal header"] = "First eight bytes are zero"
            active.append((item, path))
    errors = [s["error"] for s in sidecars if "error" in s]
    if errors:
        return baseline(f"{names} · {errors[0]}. Pairing skipped.", skipped=True)
    if not active:
        return baseline(f"{names} empty. No pages to apply.")
    if len(active) != 1:
        return baseline(f"{names} both contain data. Conflicting journal modes. No pairing.", skipped=True)

    item, source = active[0]
    state = "wal" if item["name"].casefold() == allowed[0] else "rollback"
    if state == "rollback" and "Rollback journal header" in report["facts"]:
        return baseline(f"{item['name']} · Zeroed rollback journal header. No verifiable transaction.", skipped=True)
    if state == "rollback" and mode != "both":
        return baseline(f"{names} present. Rollback reconstruction requires explicit selection.", skipped=True)
    output = main.path.parent / "selected.sqlite"
    engine = history_wal if state == "wal" else history_journal
    try:
        facts = engine.recover(main.path, source, output, check)
        selected = _file(output, check)
        try:
            supported = _check_database(selected, check, allowed)
        except ValueError as exc:
            raise ValueError("Candidate failed SQLite or table validation") from exc
        if not supported:
            raise ValueError("No supported History tables in candidate")
        try:
            prior = _check_database(main, check, allowed)
        except ValueError:
            prior = None
        if prior is not None and not prior <= supported:
            raise ValueError("Candidate lacks a supported History table found in the main database")
    except (ValueError, OSError) as exc:
        check()
        why = str(exc)[:180] if isinstance(exc, ValueError) else f"Input or output error ({type(exc).__name__})"
        return baseline(f"{item['name']} · {why}. Kept the main database.", skipped=True)

    reason = ("Latest verified commit in the continuous WAL prefix. Verify that both files belong together."
              if state == "wal" else
              "Possible pre-transaction state. The journal cannot establish whether rollback was pending.")
    warning = " ".join(filter(None, (facts.get("Caution"), dimensions)))
    if prior is None:
        warning = (warning + " Main database validation failed. Comparison unavailable.").strip()
    if warning:
        warning = f"{item['name']} · {warning}"
        reason += " " + warning
    report.update(state=state, reason=reason, view_bytes=selected.size,
                  view_sha256=selected.sha256, facts={**report["facts"], **facts}, main_checked=prior is not None)
    fields.update({"History view": LABELS[state], "History view SHA-256": selected.sha256,
                   "History sidecar": item["name"], "History sidecar SHA-256": item["sha256"],
                   "History caution": reason})
    if allowed in (SAFARI_NAMES, LASTLOG2_NAMES, QUARANTINE_NAMES):
        fields["Database view"] = LABELS[state]
        if item.get("reference"):
            fields["History sidecar reference"] = item["reference"]
    if state == "wal":
        fields["WAL commit frame"] = facts["Commit frame"]
    return View(main, selected, report, fields, warning)


def compare(db, sid, first, view, visit_reader, incomplete, check, *, allowed=NAMES, provenance=None):
    """Merge two monotonically ordered, source-local ID streams.

    Only update existing event details. A failed or lossy comparison must not
    leave partial labels or turn missing observations into claims of deletion.
    """
    if view.selected is view.main:
        return None
    if incomplete or not view.report["main_checked"]:
        return {"state": "unavailable", "reason": "Reader issues or an unverified main database."}

    if allowed == LASTLOG2_NAMES:
        return _compare_accounts(db, sid, first, view, check)
    safari = allowed == SAFARI_NAMES
    launch_services = allowed == QUARANTINE_NAMES

    def stop(message):
        raise ValueError("Cannot establish a complete baseline")

    def number(locator):
        if launch_services:
            return int(locator.rsplit(" ", 1)[1])
        if safari:
            # The joined history item can change without changing the visit ID.
            return int(locator.split("=", 1)[1].split(" ", 1)[0])
        return int(locator.rsplit("=", 1)[1])

    def baseline(conn, warn, check):
        if launch_services:
            from .unix_artifacts import _events
            yield from _events(conn, warn, check)
            return
        if safari:
            from .unix_artifacts import _safari_rows
            yield from _safari_rows(conn, warn, check)
            return
        table = "visits" if visit_reader else "downloads"
        if downloads._columns(conn, table):
            reader = visits._records if visit_reader else downloads._records
            yield from reader(conn, warn, check)

    counts = dict(state="complete", added=0, changed=0, unchanged=0, main_only=0)
    def missing(record):
        counts["main_only"] += 1
        if counts["main_only"] <= 12:
            counts.setdefault("main_only_locators", []).append(record[2])

    db.execute("SAVEPOINT history_compare")
    try:
        with closing(downloads._history(view.main.path, stop, check, baseline)) as before:
            old = next(before, None)
            rows = db.execute("""SELECT id,locator,path,time,details FROM events
                                 WHERE id>=? AND source_id=? ORDER BY id""", (first, sid))
            for key, locator, path, time, details in rows:
                check()
                current = json.loads(details)
                while old and number(old[2]) < number(locator):
                    missing(old)
                    old = next(before, None)
                if not old or (number(locator) != number(old[2]) if safari else locator != old[2]):
                    category = "added"
                else:
                    prior_path, _, _, meta, prior_time = old
                    keys = (current.keys() - view.fields.keys()) | meta.keys()
                    if safari or launch_services:
                        keys -= {"Database view", *(provenance or {})}
                        if locator != old[2]:
                            current["Main History locator"] = old[2]
                    changes = sorted(k for k in keys if k not in current or k not in meta or current[k] != meta[k])
                    if not (visit_reader or safari or launch_services) and prior_path != path:
                        changes.append("Recorded path")
                    if time != prior_time:
                        changes.append("Event time (UTC)")
                    category = "changed" if changes else "unchanged"
                    if changes:
                        current["Changed History fields"] = changes
                    old = next(before, None)
                counts[category] += 1
                current["History comparison"] = CHANGES[category]
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(current), key))
            while old:
                check()
                missing(old)
                old = next(before, None)
    except ValueError:
        db.execute("ROLLBACK TO history_compare")
        counts = {"state": "unavailable", "reason": "Main database reader reported incomplete evidence."}
    db.execute("RELEASE history_compare")
    return counts


def _compare_accounts(db, sid, first, view, check):
    """Match the exact account key in one pair. REPLACE can move or reuse a rowid."""
    from .unix_artifacts import _lastlog2_rows

    def stop(message):
        raise ValueError("Incomplete Lastlog2 comparison")

    counts = dict(state="complete", added=0, changed=0, unchanged=0, main_only=0)
    fields = ("Unix seconds", "Terminal", "Remote host", "PAM service")
    selected, seen = {}, set()
    # Both readers cap rows and name lengths. Also bound the total stored name characters.
    budget = 8 * 1024 * 1024
    db.execute("SAVEPOINT account_compare")
    try:
        for key, user in db.execute("SELECT id,path FROM events WHERE id>=? AND source_id=?", (first, sid)):
            check()
            budget -= len(user)
            if budget < 0 or user in selected:
                stop(None)
            selected[user] = key
        with closing(downloads._history(view.main.path, stop, check, _lastlog2_rows, label="Lastlog2")) as rows:
            for user, _, locator, prior, _ in rows:
                budget -= len(user)
                if budget < 0 or user in seen:
                    stop(None)
                seen.add(user)
                key = selected.pop(user, None)
                if key is None:
                    counts["main_only"] += 1
                    if counts["main_only"] <= 12:
                        counts.setdefault("main_only_locators", []).append(locator)
                    continue
                raw, = db.execute("SELECT details FROM events WHERE id=?", (key,)).fetchone()
                current = json.loads(raw)
                changes = [k for k in fields if current.get(k) != prior.get(k)]
                category = "changed" if changes else "unchanged"
                counts[category] += 1
                current["History comparison"] = CHANGES[category]
                current["Main History locator"] = locator
                if changes:
                    current["Changed History fields"] = changes
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(current), key))
        for key in selected.values():
            check()
            raw, = db.execute("SELECT details FROM events WHERE id=?", (key,)).fetchone()
            current = json.loads(raw)
            current["History comparison"] = CHANGES["added"]
            db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(current), key))
        counts["added"] = len(selected)
    except ValueError:
        db.execute("ROLLBACK TO account_compare")
        counts = dict(state="unavailable", reason="Incomplete main read, ambiguous account keys or comparison limit.")
    db.execute("RELEASE account_compare")
    return counts
