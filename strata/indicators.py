"""Exact field matches across immutable case indexes. No content or network lookups."""
import ntpath
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from . import __version__, case, instants, observables, quarantine, review
from .indicator_fields import LINK_CAUTION, LINK_SOURCES, MODULE_CAUTION, TRANSFER_CAUTION, fields
from .manager import readonly
from .jobs import Cancelled, identity
from .report import source_citations

LIMIT = 25
# Bound large repeated path and source values per indicator, per case.
# Keep complete examples only. The match count is independent of this limit.
_SAMPLE_CHARS = 128 * 1024


def _matches():
    return dict(count=0, first=None, last=None, undated=0, by_source={}, by_field={}, samples=[])


def _sample_size(item):
    """Count the text in the complete sample, including nested source citations."""
    if isinstance(item, str):
        return len(item)
    if isinstance(item, dict):
        return sum(map(_sample_size, item.values()))
    if isinstance(item, list):
        return sum(map(_sample_size, item))
    return 0


def _record(bucket, kind, row, observed, field, details):
    eid, _, name, path, action, time, locator, _, history, status, source, digest, _ = row
    bucket["count"] += 1
    if time:
        bucket["first"] = min(bucket["first"] or time, time, key=instants.key)
        bucket["last"] = max(bucket["last"] or time, time, key=instants.key)
    else:
        bucket["undated"] += 1
    counts = bucket["by_source"]
    counts[kind] = counts.get(kind, 0) + 1
    if kind == case.apfs.KIND and action == case.apfs.where_froms.ACTION:
        hosts = list(case.apfs.where_froms.hosts(details))
        if (len(hosts) == 2 and hosts[0][0] == hosts[1][0]
                and observables.key(*hosts[0][:2]) == observables.key(*hosts[1][:2])):
            field = "Item 1 and 2 host"
    if kind == quarantine.KIND:
        hosts = list(quarantine.hosts(details))
        if len(hosts) == 2 and hosts[0][0] == hosts[1][0] and hosts[0][3] == hosts[1][3]:
            field = "Origin and data URL host"
    if kind == case.unix_artifacts.SESSIONS and field == "Remote host":
        # The sweep counts one hit per record. Keep both roles when they agree.
        login = case.unix_artifacts.linux_login
        address = login.literal(observed)
        if address is not None:
            for candidate in login.CANDIDATES:
                if address == login.literal(details.get(candidate)):
                    field += " and " + candidate
    fields_seen = bucket["by_field"]
    fields_seen[field] = fields_seen.get(field, 0) + 1
    if bucket.get("sample_limited"):
        return
    samples = bucket["samples"]
    replace = None
    if len(samples) >= LIMIT:
        if counts[kind] > 1 and fields_seen[field] > 1:
            return
        # Preserve examples of field roles, e.g. a DNS query vs a destination IP.
        represented = set()
        for i, sample in enumerate(samples):
            pair = (sample["kind"], sample["field"])
            if pair in represented:
                replace = i
                break
            represented.add(pair)
        else:
            return

    record = details.get("Record ID")
    sample = dict(id=eid, time=time, action=action, kind=kind, name=name,
                  path=history if history and status in ("snapshot", "reconstructed") else path,
                  source=source, sha256=digest, locator=locator, observed=observed, field=field,
                  record=str(record) if type(record) in (int, str) else None)
    if kind == case.transfers.KIND:
        sample["path"] = None  # The timeline display target is only a client filename.
    sample.update(source_citations(kind, details))
    used = sum(_sample_size(item) for i, item in enumerate(samples) if i != replace)
    if used + _sample_size(sample) > _SAMPLE_CHARS:
        bucket["sample_limited"] = True
        return
    if replace is not None:
        samples.pop(replace)
    samples.append(sample)


def _queries(db, wanted, *, source_span=False):
    # STRATA stores folded NTFS basenames at import. A resolved historical
    # path uses that same leaf, so a basename lookup can skip millions of USNs.
    # The persisted index uses full Unicode folding. Only use it to find
    # candidates, then recheck their original spelling with observables.key.
    leaves = sorted({ntpath.basename(value.rstrip("\\")).casefold() for kind, value in wanted
                     if kind in ("filename", "path")})
    hashes = any(k == "sha256" for k, _ in wanted)
    history = case._has_paths(db)
    columns = """e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,e.details,"""
    suffix = ",s.path,s.sha256,e.entity" + (",s.id,s.bytes " if source_span else " ")
    yield ("Reading artifacts", "SELECT " + columns + "NULL,NULL" + suffix +
           """FROM sources s CROSS JOIN events e ON e.source_id=s.id
              WHERE s.kind NOT IN ('MFT','USN Journal') ORDER BY s.id,e.id""", ())
    if not leaves and not hashes:
        return
    base = ("SELECT " + columns + ("h.path,h.status" if history else "NULL,NULL") + suffix +
            "FROM events e JOIN sources s ON s.id=e.source_id " +
            ("LEFT JOIN historical h ON h.event_id=e.id " if history else ""))
    # A single MFT record may contain both a requested name and hash. Keep
    # these two query streams disjoint even when the two fields both match.
    if leaves:
        condition = "e.folded IN (" + ",".join("?" for _ in leaves) + ")"
        yield ("Checking NTFS names", base + "WHERE " + condition +
               " AND s.kind IN ('MFT','USN Journal')", leaves)
    if hashes:
        query = base + """WHERE s.kind='MFT' AND instr(e.details,'"File SHA-256"')>0"""
        if leaves:
            query += " AND NOT " + condition
        yield ("Checking file hashes", query, leaves)


def _search(db, wanted, progress, stopped):
    result = [_matches() for _ in wanted]
    title = db.execute("SELECT title FROM info").fetchone()
    if not title:
        raise ValueError("Missing case information.")
    warnings = []
    sources = {}
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='source_totals'").fetchone():
        counts = "source_totals"
    else:
        counts = "(SELECT source_id,count(*) AS n FROM events GROUP BY source_id)"
    issues = 0
    for kind, n, count in db.execute(
            f"SELECT s.kind,sum(coalesce(t.n,0)),sum(s.issues) FROM sources s "
            f"LEFT JOIN {counts} t ON s.id=t.source_id GROUP BY s.kind"):
        sources[kind] = n
        issues += count or 0
    if issues:
        warnings.append(f"{issues:,} source issues were recorded during import. Review Evidence coverage.")
    kinds = frozenset(k for k, _ in wanted)
    if "sha256" in kinds:
        warnings.append("Only recorded file hashes are searchable. Source artifact digests are excluded.")
    if "path" in kinds:
        warnings.append("Paths are exact. Drive letters are not inferred for volume-relative NTFS paths.")
    if not case._has_paths(db) and "path" in kinds:
        warnings.append("This case has no historical path index.")
    if ("tcp" in kinds or "ip" in kinds) and not any(sources.get(key) for key in (case.EVENTS, case.MEMORY, case.firewall.KIND, case.packets.KIND)):
        warnings.append("No Windows events or memory observations are present.")
    if not sources.get(case.EVENTS) and kinds.intersection(("service", "task", "account", "domain")):
        warnings.append("No Windows events are present.")
    if ((sources.get(case.TASK_XML) or sources.get(case.TASK_CACHE))
            and kinds.intersection(("task", "registry", "path", "filename", "ip", "domain"))):
        warnings.append("Task definitions and TaskCache describe configuration. Check the host and task "
                        "identifier independently. A name or configured program cannot establish execution.")
    if any(sources.get(kind) for kind in case.REGISTRY):
        if kinds.intersection(("service", "registry", "account", "path", "filename", "ip", "domain")):
            warnings.append("Registry service, startup and profile entries show configuration only. "
                            "They cannot establish execution, a connection or account use. "
                            "Key timestamps apply to all values in a key.")
    if sources.get(case.BAM) and kinds.intersection(("registry", "account", "path", "filename")):
        warnings.append("BAM/DAM activity is associated with a SID. It cannot identify the person who "
                        "initiated the activity or establish a process start time.")
    if sources.get(case.unix_artifacts.SESSIONS) and kinds.intersection(("ip", "domain")):
        warnings.append(case.unix_artifacts.linux_login.CAUTION)
    if sources.get(case.unix_artifacts.LASTLOG2) and kinds.intersection(("ip", "domain")):
        warnings.append("Lastlog2 remote hosts are editable account metadata. Check session logs and the selected database view.")
    if (any(sources.get(k) for k in (case.VISITS, case.artifact_databases.FIREFOX, case.unix_artifacts.SAFARI))
            and kinds.intersection(("ip", "domain"))):
        warnings.append("A host in browser history may come from a redirect, sync or import. "
                        "Corroborate local network activity independently.")
    if sources.get(case.apfs.KIND) and kinds.intersection(("ip", "domain")):
        warnings.append(case.apfs.where_froms.CAUTION)
    if sources.get(quarantine.KIND) and kinds.intersection(("ip", "domain")):
        warnings.append(quarantine.CAUTION)
    if sources.get(case.unix_artifacts.AUDIT) and "ip" in kinds:
        warnings.append(case.unix_artifacts.linux_audit.CAUTION)
    if sources.get(case.unix_artifacts.DOWNLOADS) and kinds.intersection(("ip", "domain")):
        warnings.append(case.unix_artifacts.safari_downloads.CAUTION)
    if sources.get(case.ZONE) and kinds.intersection(("ip", "domain", "filename", "path", "sha256")):
        warnings.append("Zone.Identifier is editable, undated metadata. An exported filename may differ from the "
                        "original. Verify transfers and connections independently. Stream hashes identify metadata only.")
    if any(sources.get(kind) for kind in LINK_SOURCES) and kinds.intersection(("ip", "domain", "filename", "path")):
        warnings.append(LINK_CAUTION)
    if sources.get(case.AMCACHE) and kinds.intersection(("registry", "path", "filename", "sha256")):
        warnings.append("Amcache file inventory does not establish execution or identify a user. "
                        "Amcache SHA-1 values are excluded from SHA-256 matching.")
    if "registry" in kinds and not any(sources.get(kind) for kind in case.REGISTRY_SOURCES):
        warnings.append("No registry snapshots are present.")

    @lru_cache(maxsize=2048)
    def identify(k, value):
        try:
            return wanted.get((k, observables.key(k, value)))
        except ValueError:
            return None

    seen = ambiguous_srum = 0
    for phase, statement, parameters in _queries(db, wanted):
        progress(phase, seen)
        for row in db.execute(statement, parameters):
            if seen % 2048 == 0:
                if stopped():
                    raise Cancelled
                progress(phase, seen)
            seen += 1
            _, kind, name, path, action, _, _, raw, historical_path, status, _, _, entity = row
            if kind == case.SRUM:
                info = review.unique_metadata(raw)
                if info is None:
                    ambiguous_srum += 1
                    info = {}  # Application paths are indexed independently.
            else:
                info = review.record_details(kind, raw) if raw else {}
            if not isinstance(info, dict):
                raise ValueError("Invalid record metadata.")
            matched = set()
            for k, value, field in fields(kinds, kind, name, path, historical_path, status, info,
                                          entity=entity, action=action, time=row[5], locator=row[6]):
                index = identify(k, value)
                if index is not None and index not in matched:
                    _record(result[index], kind, row, value, field, info)
                    matched.add(index)
    if any("Candidate executable path" in b["by_field"] for b in result):
        warnings.append("Prefetch paths are accessed names. Several run slots can cite the same entry. "
                        "Verify the executable location independently.")
    if any("Client filename" in b["by_field"] for b in result):
        warnings.append(TRANSFER_CAUTION)
    if any("Module name" in b["by_field"] or "Module path" in b["by_field"] for b in result):
        warnings.append(MODULE_CAUTION)
    if any(case.hosts_file.KIND in b["by_source"] for b in result):
        warnings.append(case.hosts_file.CONTEXT)
    if any(case.registry_dhcp.KIND in b["by_source"] for b in result):
        warnings.append(case.registry_dhcp.CONTEXT)
    if ambiguous_srum:
        warnings.append(f"{ambiguous_srum:,} SRUM rows have invalid or ambiguous metadata. "
                        "Check the original intervals. Their user fields were excluded from comparison.")
    if any(bucket.get("sample_limited") for bucket in result):
        warnings.append("Large indicator samples reached the text limit. Counts include all matches. "
                        "Open the timeline to inspect additional records.")
    for bucket in result:
        bucket["samples"].sort(key=lambda r: (not r["time"], instants.key(r["time"]), r["id"]))
    return dict(title=title[0], total=sum(sources.values()), coverage=sources,
                candidates=seen, warnings=warnings, results=result)


def scan(paths, indicators, *, progress=lambda *args: None, stopped=lambda: False):
    """Return full counts and bounded, traceable examples for one or two cases."""
    paths = [Path(p).resolve(strict=True) for p in paths]
    if not 1 <= len(paths) <= 2:
        raise ValueError("Choose one or two STRATA cases.")
    before = [identity(p) for p in paths]
    if len(paths) == 2 and before[0][:2] == before[1][:2]:
        raise ValueError("Select a different second case.")
    wanted = {(item["kind"], item["key"]): i for i, item in enumerate(indicators)}
    if not wanted or len(wanted) != len(indicators):
        raise ValueError("Supply one or more distinct indicators.")
    cases = []
    for number, path in enumerate(paths, 1):
        if stopped():
            raise Cancelled
        progress(number, "Checking case", 0)
        with closing(readonly(path)) as db:
            db.set_progress_handler(lambda: int(stopped()), 5000)
            try:
                db.execute("BEGIN")
                cases.append(_search(db, wanted, lambda *args: progress(number, *args), stopped))
            except sqlite3.OperationalError:
                if stopped():
                    raise Cancelled from None
                raise
    if stopped():
        raise Cancelled
    if before != [identity(p) for p in paths]:
        raise ValueError("The case changed during the search. Reopen it and try again.")
    return dict(version=__version__, generated=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                indicators=[{k: item[k] for k in ("kind", "value", "label")} for item in indicators],
                cases=cases, limit=LIMIT)
