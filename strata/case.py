"""Build a SQLite case from one selected disk volume or an extracted collection."""
import errno
import hashlib
import json
import ntpath
import os
import re
import sqlite3
import stat
from contextlib import ExitStack, closing, contextmanager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from typing import NamedTuple
from urllib.parse import urlsplit

from . import __version__, amcache, bam, downloads, evtx, filehash, firewall, memory, pca, prefetch, readers, srum, transfers, userassist
from . import clock_settings, configured_names, network_profiles, observables, registry_comparison, registry_names, registry_recovery, registry_services, registry_startup, registry_version
from . import apfs, artifact_databases, device_history, ext4, packets, ntfs_history, history_recovery, task_cache, task_xml, transcripts, unix_accounts, unix_artifacts, visits, zone, zone_ntfs
from .images import open_image
from . import folder_coverage, gzip_logs, hosts_file, instants, memory_layout, raw_memory, registry_dhcp, registry_shutdown, wer
from .paths import build_paths, _valid as valid_reference

ZONE = zone.KIND
BROWSER = "Browser downloads"
VISITS = "Browser visits"
EVENTS = "Windows events"
MAX_WARNINGS = 6
MAX_WARNING_LENGTH = 300
MEMORY = "Memory observations"
SRUM = "SRUM network usage"
PCA = "PCA launches"
PREFETCH = "Prefetch"
USERASSIST = "UserAssist"
BAM = "BAM/DAM"
AMCACHE = "Amcache"
TRANSCRIPTS = transcripts.KIND
CLOCK_FIELDS = {packets.KIND: "packet_clock", unix_artifacts.JOURNAL: "journal_clock",
                unix_artifacts.NATIVE_JOURNAL: "journal_clock", unix_artifacts.unified_log.KIND: "unified_clock",
                TRANSCRIPTS: "transcript_clock", transfers.KIND: "transfer_clock", firewall.KIND: "firewall_clock"}
TASK_XML = "Task definitions"
TASK_CACHE = "Registry TaskCache"
SERVICES = "Registry services"
STARTUP = "Registry startup"
PROFILES = "Registry profiles"
REGISTRY = (STARTUP, SERVICES, PROFILES)
REGISTRY_SOURCES = (*REGISTRY, BAM, AMCACHE, TASK_CACHE, configured_names.WINDOWS, registry_version.KIND, network_profiles.KIND, registry_shutdown.KIND, clock_settings.WINDOWS, registry_dhcp.KIND)
# One physical hive can support several independent artifact inventories.
HIVE_READERS = {"RecentDocs": (USERASSIST, STARTUP), PROFILES: (STARTUP, TASK_CACHE, registry_version.KIND, network_profiles.KIND),
                SERVICES: (BAM, configured_names.WINDOWS, registry_shutdown.KIND, clock_settings.WINDOWS, registry_dhcp.KIND)}
HIVES = ("RecentDocs", SERVICES, PROFILES, AMCACHE)
HIVE_LOGS = {name + suffix: name for name in ("system", "software", "ntuser.dat", "amcache.hve")
             for suffix in (".log", ".log1", ".log2")}
HISTORY_SIDECARS = history_recovery.NAMES
HISTORY_INPUTS = {BROWSER: "history", unix_artifacts.SAFARI: "history.db", unix_artifacts.LASTLOG2: "lastlog2.db",
                  unix_artifacts.QUARANTINE: history_recovery.QUARANTINE}
HISTORY_FAMILIES = {"history": HISTORY_SIDECARS, "history.db": history_recovery.SAFARI_NAMES,
                    "lastlog2.db": history_recovery.LASTLOG2_NAMES,
                    history_recovery.QUARANTINE: history_recovery.QUARANTINE_NAMES}
EXTRA = {**artifact_databases.READERS, wer.KIND: wer.read, packets.KIND: packets.read, device_history.BAGS: device_history.bags,
         device_history.SYSTEM: device_history.system, ntfs_history.LOG: ntfs_history.logfile,
         ntfs_history.SHADOW: ntfs_history.shadows, ext4.KIND: ext4.read, apfs.KIND: apfs.read, **unix_artifacts.READERS}
NAMES = {**artifact_databases.NAMES, "report.wer": wer.KIND, "usrclass.dat": device_history.BAGS, "$logfile": ntfs_history.LOG,
         "$logfile.bin": ntfs_history.LOG}
READERS = {**EXTRA, "MFT": readers.mft, "USN Journal": readers.usn, "Recycle Bin": readers.recycle,
           "Shortcuts": readers.lnk, "Jump Lists": readers.jumps, "RecentDocs": readers.recent,
           ZONE: zone.read, BROWSER: downloads.read, VISITS: visits.read, EVENTS: evtx.read, MEMORY: memory.read,
           transfers.KIND: transfers.read, firewall.KIND: firewall.read,
           TRANSCRIPTS: transcripts.read,
           SRUM: srum.read, PCA: pca.read, PREFETCH: prefetch.read, USERASSIST: userassist.read,
           SERVICES: registry_services.read, STARTUP: registry_startup.read_machine,
           registry_shutdown.KIND: registry_shutdown.read,
           registry_dhcp.KIND: registry_dhcp.read,
           clock_settings.WINDOWS: clock_settings.windows,
           configured_names.WINDOWS: registry_names.read, registry_version.KIND: registry_version.read,
           network_profiles.KIND: network_profiles.read,
           PROFILES: registry_startup.read_profiles, BAM: bam.read, AMCACHE: amcache.read,
           TASK_CACHE: task_cache.read, TASK_XML: task_xml.read}

SCHEMA = """
CREATE TABLE provenance (image TEXT);
CREATE TABLE info (title TEXT, demo INTEGER);
CREATE TABLE sources (id INTEGER PRIMARY KEY, kind TEXT, path TEXT, bytes INTEGER, sha256 TEXT,
                      issues INTEGER DEFAULT 0, warnings TEXT DEFAULT '[]');
CREATE TABLE browser_profiles (downloads INTEGER PRIMARY KEY, visits INTEGER UNIQUE);
CREATE TABLE memory_csv (source_id INTEGER PRIMARY KEY, report TEXT NOT NULL);
CREATE TABLE source_clocks (source_id INTEGER PRIMARY KEY, report TEXT NOT NULL);
CREATE TABLE history_recovery (source_id INTEGER PRIMARY KEY, report TEXT NOT NULL);
CREATE TABLE events (id INTEGER PRIMARY KEY, source_id INTEGER, entity TEXT, name TEXT,
                     folded TEXT, path TEXT, action TEXT, time TEXT, locator TEXT, details TEXT);
"""
# Cases are immutable after import. Keep the per-source inventory small enough
# to open without scanning a multi-gigabyte timeline on every request.
_SOURCE_TOTALS = """
CREATE TABLE source_totals AS
    SELECT source_id, count(*) AS n, min({tick}){suffix} AS first, max({tick}){suffix} AS last, count(*) - count(time) AS undated
    FROM events GROUP BY source_id;
"""
SOURCE_TOTALS = _SOURCE_TOTALS.format(tick="time", suffix="")
# The boot review and same-host correlation guards share this partial index.
# The set comes exclusively from the compiled parser definitions.
BOOT_PREDICATE = "action IN (" + ",".join(
    "'" + label.replace("'", "''") + "'" for _, _, label in evtx.BOOT_EVENTS.values()) + ")"
_INDEXES = """
CREATE INDEX boot_activity ON events(id) WHERE """ + BOOT_PREDICATE + """;
CREATE INDEX by_entity ON events(entity,{tick});
CREATE INDEX by_name ON events(folded);
CREATE INDEX by_source ON events(source_id);
CREATE INDEX visit_locator ON events(source_id,locator) WHERE action='Browser visit';
CREATE INDEX visit_url ON events(source_id,entity,time,id) WHERE action='Browser visit';
CREATE INDEX computer_changes ON events(id) WHERE action='Computer name change recorded';
CREATE INDEX clock_changes ON events(id) WHERE action='System time change recorded';
CREATE INDEX wtmp_clocks ON events(source_id,id) WHERE action='Linux clock reading recorded';
CREATE INDEX {chronology} ON events(time IS NULL, {tick}, id);
CREATE INDEX by_time ON events(time) WHERE time IS NOT NULL;
CREATE TABLE files AS
    WITH totals AS (SELECT entity, count(*) AS n FROM events GROUP BY entity)
    SELECT e.id, e.entity, e.name, e.path, t.n, e.time AS last FROM totals t JOIN events e ON e.id=(
        SELECT id FROM events WHERE entity=t.entity ORDER BY {tick} DESC,id DESC LIMIT 1
    );
CREATE INDEX file_ids ON files(id);
CREATE INDEX file_entities ON files(entity);
CREATE INDEX latest ON files({latest} DESC, id DESC);
CREATE TABLE search_paths (
    entity TEXT, folded TEXT, PRIMARY KEY (entity, folded)
) WITHOUT ROWID;
INSERT OR IGNORE INTO search_paths
    SELECT e.entity, fold(COALESCE(h.path, e.path))
    FROM events e LEFT JOIN historical h ON h.event_id=e.id;
""" + _SOURCE_TOTALS + """
CREATE UNIQUE INDEX totals_by_source ON source_totals(source_id);
CREATE TABLE inventory_totals AS
    SELECT s.kind, count(*) AS inputs, sum(coalesce(t.n,0)) AS n, sum(s.issues) AS issues,
           min({first}){suffix} AS first, max({last}){suffix} AS last
    FROM sources s LEFT JOIN source_totals t ON t.source_id=s.id GROUP BY s.kind;
"""


def _indexes(precise):
    return _INDEXES.format(tick=instants.sql_key("time", precise), latest=instants.sql_key("last", precise),
                           first=instants.sql_key("t.first", precise), last=instants.sql_key("t.last", precise),
                           chronology="chronology_ns" if precise else "chronology", suffix="||'Z'" if precise else "")


INDEXES = _indexes(False)


class ImportCancelled(Exception):
    """The caller stopped an import before the case was published."""


class _Progress:
    """Keep cancellation checks frequent while keeping ordinary updates infrequent."""

    def __init__(self, callback=lambda _: None, cancel=None):
        self.callback = callback
        self.cancel = cancel
        self.next_update = 0
        self.nanoseconds = False
        self.gzip_remaining = gzip_logs.MAX_TOTAL

    def check(self):
        if self.cancel is not None and self.cancel.is_set():
            raise ImportCancelled("Import cancelled")

    def __call__(self, message, *, force=True):
        self.check()
        now = monotonic()
        if force or now >= self.next_update:
            self.next_update = now + 0.5
            self.callback(message)
            self.check()

    def digest(self, stream, size, label):
        digest = hashlib.sha256()
        length = 0
        while block := stream.read(1024 * 1024):
            digest.update(block)
            length += len(block)
            if size >= 4 * 1024 * 1024:
                percent = min(100, length * 100 // size)
                self(f"Hashing {label} · {percent}% ({length:,} of {size:,} bytes)",
                     force=length == size)
            else:
                self.check()
        if length != size:
            raise ValueError(f"Expected {size} bytes, received {length}")
        return digest.hexdigest()

    @contextmanager
    def database(self, staging):
        # Python 3.12+ can keep executescript() inside the import transaction.
        # Otherwise each table/index can trigger its own durable commit on disk.
        # Preserve legacy transaction handling on Python 3.11.
        options = {"autocommit": False} if hasattr(sqlite3, "LEGACY_TRANSACTION_CONTROL") else {}
        with closing(sqlite3.connect(staging, **options)) as db:
            if self.cancel is not None:
                db.set_progress_handler(self.cancel.is_set, 10000)
            try:
                yield db
            except sqlite3.OperationalError as exc:
                if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
                    self.check()
                raise


def _task_name(parts):
    """Require the scheduler directory, including when the file has no extension."""
    for i in range(len(parts) - 3):
        # The scheduler location uses fixed ASCII directory names. Broad
        # Unicode case folding would also admit unrelated lookalike paths.
        if (observables.windows_key(parts[i]) == "windows"
                and observables.windows_key(parts[i+1]) == "system32"
                and observables.windows_key(parts[i+2]) == "tasks"):
            relative = parts[i+3:]
            if any(not p or p in (".", "..") or any(c in p for c in "\\/:\0") for p in relative):
                return None
            return "\\" + "\\".join(relative)


def identify(p):
    if zone.exported_target(p.name):
        return ZONE
    if _task_name(p.parts):
        return TASK_XML
    name = p.name.casefold()
    if transcripts.supported(name):
        return TRANSCRIPTS
    if name.endswith((".pcap", ".pcapng", ".cap")):
        return packets.KIND
    if name in NAMES:
        return NAMES[name]
    if name == "megasync.log":
        return transfers.KIND
    if name == "srudb.dat":
        return SRUM
    if name == "pcaapplaunchdic.txt":
        return PCA
    if prefetch.supported(name):
        return PREFETCH
    if name.endswith(".csv") and memory.supported(p.name):
        return MEMORY
    if name.endswith(".evtx"):
        return EVENTS
    if name in ("$mft", "$mft.bin", "mft.bin"):
        return "MFT"
    if name in ("$j", "$usnjrnl:$j", "$usnjrnl_$j", "$usnjrnl.$j", "$j.bin"):
        return "USN Journal"
    if re.fullmatch(r"\$i[a-z0-9]{6}(?:\..*)?", name) or (
        name.startswith("$i") and "$recycle.bin" in (s.casefold() for s in p.parts)
    ):
        return "Recycle Bin"
    if name.endswith(".lnk"):
        return "Shortcuts"
    if name.endswith((".automaticdestinations-ms", ".customdestinations-ms")):
        return "Jump Lists"
    if name == "ntuser.dat":
        return "RecentDocs"
    if name == "system":
        return SERVICES
    if name == "software":
        return PROFILES
    if name == "amcache.hve":
        return AMCACHE
    if name == "history":
        return BROWSER


def _history_candidate(ancestors, opener):
    """Preserve malformed profile inputs, skip unrelated text logs named History."""
    if "user data" in ancestors:
        return True
    try:
        with opener() as stream:
            return stream.read(16) == b"SQLite format 3\0"
    except (ImportCancelled, sqlite3.Error):
        raise
    except Exception:
        # Let ingest isolate and report an unreadable candidate like other inputs.
        return True


def _bin_name(siblings, name):
    """Require one metadata entry and one companion for a suffix in this folder."""
    key = observables.windows_key(name)
    siblings[key] = readers.AMBIGUOUS_BIN_PAIR if key in siblings else name


def _companion(kind, name, siblings):
    if kind == "Recycle Bin":
        suffix = observables.windows_key(name[2:])
        metadata = siblings.get("$i" + suffix)
        partner = siblings.get("$r" + suffix)
        if partner and metadata is readers.AMBIGUOUS_BIN_PAIR:
            return readers.AMBIGUOUS_BIN_PAIR
        if metadata == name:
            return partner


def _link(path):
    if os.name == "nt":
        try:
            return bool(path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        except FileNotFoundError:
            return False
    return path.is_symlink()


def _regular(st):
    reparse = getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    return stat.S_ISREG(st.st_mode) and not reparse


def _open_regular(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0))
    with ExitStack() as stack:
        stack.callback(os.close, fd)
        status = os.fstat(fd)
        if not _regular(status):
            raise ValueError("Expected a regular evidence file.")
        result = os.fdopen(fd, "rb")
        stack.pop_all()
        return result


def _history_inventory(folder, main="history"):
    """Capture the whole equivalence class, including case-colliding names."""
    files = {}
    for p in folder.iterdir():
        if p.name.casefold() in (main, *HISTORY_FAMILIES[main]):
            status = p.lstat()
            if _regular(status) and not _link(p):
                files[p.name] = _memory_stamp(status)
    return files


def _local_history(path):
    main = path.name.casefold()
    original = _history_inventory(path.parent, main)

    def stable():
        if path.name not in original or _history_inventory(path.parent, main) != original:
            raise ValueError("History inputs changed during collection. Records discarded")

    entries = [history_recovery.Companion(n, lambda p=path.parent/n: _open_regular(p))
               for n in sorted(original) if n.casefold() in HISTORY_FAMILIES[main]]
    mains = sum(n.casefold() == main for n in original)
    return history_recovery.Inputs(entries, mains == 1, stable)


def collect(root, *, check=lambda: None, counts=None):
    def fail(exc):
        raise exc
    root = Path(root)
    found = []
    if counts is None:
        counts = folder_coverage.start()
    for folder, dirs, files in os.walk(root, onerror=fail):
        check()
        siblings = {}
        for entry in files:
            if entry[:2].lower() in ("$i", "$r"):
                item = Path(folder) / entry
                if not _link(item) and item.is_file():
                    _bin_name(siblings, entry)
        for entry in dirs:
            if entry[:2].lower() == "$r" and not _link(Path(folder) / entry):
                _bin_name(siblings, entry)
        in_bin = any(x.casefold() == "$recycle.bin" for x in Path(folder).parts)
        before = len(dirs)
        dirs[:] = sorted(d for d in dirs if not _link(Path(folder) / d)
                         and not (in_bin and d.casefold().startswith("$r")))
        counts["pruned_dirs"] += before - len(dirs)
        counts["entries"] += len(files)
        in_fsevents = any(part.casefold() == ".fseventsd"
                          for part in (root.name, *Path(folder).relative_to(root).parts))
        # Classify after matching companions, regardless of sibling sort order.
        pending, companions = set(), set()
        for name in sorted(files):
            check()
            p = Path(folder) / name
            if not _regular(p.lstat()):
                counts["skipped"] += 1
                continue
            pending.add(name)
            if in_bin and name.casefold().startswith("$r"):
                continue
            relative = p.relative_to(root).parts
            if root.name == ".fseventsd" and len(relative) == 1:
                relative = (root.name, *relative)
            kind = hosts_file.KIND if hosts_file.windows_path(relative) else unix_artifacts.identify(relative) or identify(p)
            if kind:
                if kind in unix_artifacts.READERS and _link(p):
                    continue
                if kind == ZONE and (not _regular(p.lstat()) or (os.name == "nt" and ":" in name)):
                    continue
                if kind == BROWSER and p.parent != root and not _history_candidate(
                        (part.casefold() for part in p.parent.parts), lambda: _open_regular(p)):
                    continue
                partner = _local_history(p) if kind in HISTORY_INPUTS else _companion(kind, name, siblings)
                if kind == TASK_XML:
                    partner = _task_name(p.parts)
                if kind in HIVES:
                    partner = tuple(sorted(p.parent / f for f in files
                                           if HIVE_LOGS.get(f.casefold()) == name.casefold()
                                           and not _link(p.parent / f) and (p.parent / f).is_file()))
                found.append((kind, p, partner))
                pending.remove(name)
                counts["primary"] += 1
                if kind in HIVES:
                    companions.update(log.name for log in partner)
                elif kind in HISTORY_INPUTS:
                    companions.update(member.name for member in partner.members)
                elif kind == "Recycle Bin" and isinstance(partner, str):
                    companions.add(partner)
        for name in pending:
            check()
            key = name.casefold()
            if name in companions:
                counts["companions"] += 1
            elif in_bin and key.startswith("$r"):
                counts["skipped"] += 1
            else:
                counts["unrecognized"] += 1
                sidecar = key in HIVE_LOGS or any(key in names for names in HISTORY_FAMILIES.values())
                counts[folder_coverage.hint(key, in_fsevents, sidecar)] += 1
    if sum(k == "MFT" for k, _, _ in found) > 1 or sum(k == "USN Journal" for k, _, _ in found) > 1:
        raise ValueError("Use one volume per case. Multiple $MFT or $J inputs found")
    return found


def _memory_stamp(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def inspect_memory(folder, names=None):
    """List only direct Volatility CSV children. Never follow links or junctions."""
    folder = Path(folder)
    if folder.is_symlink() or getattr(folder, "is_junction", lambda: False)() or not folder.is_dir():
        raise ValueError("Choose the original directory containing the Volatility CSV exports.")
    found = {}
    for path in sorted(folder.iterdir()):
        if not memory.supported(path.name):
            continue
        st = path.lstat()
        if _regular(st):
            found[path.name] = _memory_stamp(st)
    if not found:
        raise ValueError("No supported Volatility CSV exports found directly in this folder. Check the filenames.")
    if names is None:
        return found
    if (not isinstance(names, (list, tuple)) or not names or
            any(not isinstance(name, str) or name not in found for name in names) or len(set(names)) != len(names)):
        raise ValueError("Select one or more inspected memory CSV files from the same host.")
    return {name: found[name] for name in sorted(names)}


@contextmanager
def _verified_memory(path, expected):
    """Keep identity failures outside the reader's recoverable parse warnings."""
    def check_path():
        current = path.lstat()
        if not _regular(current) or _memory_stamp(current) != expected:
            raise ValueError("Memory CSV evidence changed. Inspect the folder again.")

    check_path()
    with _open_regular(path) as stream:
        opened = _memory_stamp(os.fstat(stream.fileno()))
        check_path()
        # Windows can report different device IDs and change times for a
        # path and a handle. Confirm the binding with a second handle.
        if opened != expected:
            if opened[1:4] != expected[1:4]:  # File ID, size and modification time
                raise ValueError("Memory CSV evidence changed before opening.")
            with _open_regular(path) as other:
                if _memory_stamp(os.fstat(other.fileno())) != opened:
                    raise ValueError("Memory CSV evidence changed before opening.")
                check_path()
        yield stream
        if _memory_stamp(os.fstat(stream.fileno())) != opened:
            raise ValueError("Memory CSV evidence changed while reading.")
        check_path()


def _check_memory(folder, files):
    if inspect_memory(folder, list(files)) != files:
        raise ValueError("Memory CSV evidence changed. Inspect the folder again.")


def _ingest_memory(db, folder, files, progress):
    _check_memory(folder, files)
    for i, name in enumerate(files, 1):
        progress(f"Reading memory CSV · {i:,} of {len(files):,}")
        with _verified_memory(folder / name, files[name]) as stream:
            ingest(db, MEMORY, "Memory/" + name, lambda: nullcontext(stream), local=True, progress=progress)


class _ZoneStreams:
    """Queue stream descriptors alongside the private, unpublished case.

    A random fs.mft.get during the sequential MFT pass can move its input
    cursor. Delay reads until import stability checks and path reconstruction
    finish. The separate staging database never enters the published case.
    """
    def __init__(self, db, folder):
        self.db = db
        self.folder = folder
        self.count = 0
        self.staged = False

    def _stage(self):
        if not self.staged:
            self.db.execute("ATTACH DATABASE ? AS streams", (str(Path(self.folder) / "streams.sqlite"),))
            self.db.execute("""CREATE TABLE streams.queue (
                event_id INTEGER, identity TEXT, locator TEXT, name TEXT, size TEXT, data BLOB,
                error TEXT, record_hash BLOB, runs TEXT, allocated TEXT, listed_ref TEXT)""")
            self.db.execute("""CREATE TABLE streams.related (
                base TEXT, ref TEXT, event_id INTEGER, raw BLOB, PRIMARY KEY(base,ref)) WITHOUT ROWID""")
            self.staged = True

    def related(self, base, ref, block):
        # An extension can precede its base. Preserve exact, pre-fixup bytes
        # from the same scan, never reopen a supplied path for list lookups.
        self._stage()
        self.db.execute("""INSERT INTO streams.related
                           VALUES (?,?,(SELECT max(id) FROM main.events),?)""", (base, ref, block))

    def _listed(self, item, sid, fs):
        from . import zone_list

        records, names = {}, []
        rows = self.db.execute("""SELECT ref, event_id, raw FROM streams.related
                                 WHERE base=? LIMIT 129""", (item.identity,))
        for ref, event, raw in rows:
            if len(records) >= 128:
                raise ValueError("More than 128 FILE records in this attribute group")
            r = readers.detached_file(raw)
            records[ref] = r
            names.extend((event, fn.file_name) for fn in r.attributes.FILE_NAME if fn.flags != 2)
        resolved, fields = zone_list.resolve(item, records, fs)
        # Only a single existing FILE_NAME observation in this exact group
        # can identify the snapshot path. The stream may live elsewhere.
        target = None
        if len(names) == 1 and names[0][1] == resolved.name:
            path = self.db.execute("""
                SELECT h.path FROM historical h JOIN events e ON h.event_id=e.id
                WHERE e.id=? AND e.source_id=? AND e.entity=? AND e.name=? AND h.status='snapshot'""",
                (names[0][0], sid, "ntfs:" + item.identity, resolved.name)).fetchone()
            if path:
                target = path[0]
        return resolved, fields, target, len(names) > 1

    def add(self, item):
        self._stage()
        # The sink runs after all non-DOS names in this FILE. Link the last
        # name to its path row, checking the source, identity and any sibling
        # names again below before attributing a path to an entire stream.
        self.db.execute("""INSERT INTO streams.queue VALUES (
                        (SELECT max(id) FROM main.events),?,?,?,?,?,?,?,?,?,?)""",
                        (item.identity, item.locator, item.name, str(item.size), item.data,
                         item.error, item.record_hash, json.dumps(item.runs), str(item.allocated), item.listed_ref))
        self.count += 1

    def ingest(self, progress, fs=None):
        from io import BytesIO

        if not self.count:
            return
        db = self.db
        sid, mft, digest = db.execute("SELECT id,path,sha256 FROM sources WHERE kind='MFT'").fetchone()
        progress("Checking Zone.Identifier streams")
        entries = db.execute("""
            SELECT q.identity, q.locator, q.name, q.size, q.data, q.error, q.record_hash, q.runs,
                   q.allocated, q.listed_ref, h.path, p.entity=e.entity
            FROM streams.queue q
            LEFT JOIN events e ON e.id=q.event_id AND e.source_id=? AND e.entity='ntfs:'||q.identity
            LEFT JOIN events p ON p.id=e.id-1 AND p.source_id=e.source_id
            LEFT JOIN historical h ON h.event_id=e.id AND h.status='snapshot' AND e.name=q.name
            ORDER BY q.rowid""", (sid,))
        for i, row in enumerate(entries, 1):
            progress(f"Zone.Identifier · {i:,} of {self.count:,}", force=False)
            ref, locator, name, size, data, error, digest_bytes, runs, allocated, listed_ref, path, several = row
            item = zone_ntfs.Candidate(ref, locator, name, int(size), data, error, digest_bytes,
                                       tuple(map(tuple, json.loads(runs))), int(allocated), listed_ref)
            entity = "ntfs:" + item.identity
            target = None if several else path
            list_fields = {}
            if listed_ref:
                target = None
            try:
                if listed_ref:
                    item, list_fields, target, several = self._listed(item, sid, fs)
                raw = zone_ntfs.read_bytes(item, fs)
            except ValueError as exc:
                source = f"[{entity}] {target or item.name or '(unnamed)'}:Zone.Identifier"
                # Unsupported, stale or truncated data must remain visible.
                db.execute("""INSERT INTO sources(kind,path,issues,warnings)
                              VALUES (?,?,1,?)""",
                           (ZONE, source, json.dumps([f"{item.locator} · {exc}"])))
                continue
            source = f"[{entity}] {target or item.name}:Zone.Identifier"
            context = {**list_fields, "NTFS reference": item.identity, "MFT source": mft, "MFT SHA-256": digest,
                       "Stream storage": "Resident" if item.data is not None else "Nonresident",
                       "Hash scope": "Zone.Identifier stream"}
            if target:
                context["Target path"] = target
            elif several:
                context["Path limitation"] = "Several MFT names. Showing the first name only."
            else:
                context["Path limitation"] = "No complete snapshot path."
            options = dict(target=target or item.name, identity=item.identity,
                           locator=item.locator + " · [ZoneTransfer]", context=context)
            ingest(db, ZONE, source, lambda: BytesIO(raw), options, progress=progress)


class _Hive(NamedTuple):
    size: int
    digest: str
    report: dict
    details: dict
    raw: object


def _bin_content(opener, local, progress, warn):
    """Verify only a unique allocated sibling. Never interpret the original path as input."""
    try:
        with opener() as data:
            before = _memory_stamp(os.fstat(data.fileno())) if local else None
            size = data.seek(0, 2)
            if not 0 <= size <= 256 * 1024**2:
                raise ValueError
            data.seek(0)
            digest = progress.digest(data, size, "Recycle Bin content")
            if local and before != _memory_stamp(os.fstat(data.fileno())):
                raise ValueError
            return {"Paired $R SHA-256": digest, "Paired $R bytes": size}
    except (ImportCancelled, sqlite3.Error):
        raise
    except Exception:
        warn("Cannot verify paired $R content. It may be unavailable, changed or over 256 MiB.")
        return {}


def ingest(db, kind, label, opener, partner=None, local=False, *, progress=None, hive=None, bin_content=None, bin_reference=None,
           history_mode="wal", browser=None, zones=None, command_lines=False, firewall_offset=None,
           transcript_offset=None, transcript_zone=None, provenance=None, volume_uuid=None, raw_system=None, layout=None):
    progress = progress or _Progress()
    progress.check()
    sid = db.execute("INSERT INTO sources(kind,path) VALUES (?,?)",
                     (kind, label)).lastrowid
    warnings = []
    issues = 0
    count = 0
    comparison = None
    browser_report = None
    database = HISTORY_INPUTS.get(kind)
    dns_responses = {}
    clock_counts = {}
    clock_basis = {}

    def warn(message):
        nonlocal issues
        progress.check()
        if comparison:
            comparison.stop("The replayed hive reader reported a warning. Compare the sources manually.")
        issues += 1
        if len(warnings) < MAX_WARNINGS:
            warnings.append(str(message)[:MAX_WARNING_LENGTH])

    def emit(path, action, locator, meta, identity=None, time=None):
        nonlocal count
        progress.check()
        if time and len(time) == 30:
            progress.nanoseconds = True
        if kind == VISITS:
            from .navigation import visit_entity
            entity = visit_entity(sid, path)
            # A URL may carry credentials, tokens or a large data: payload.
            # Keep it in details. A title belongs to urls, not to the visit time.
            try:
                host = urlsplit(path).hostname
            except ValueError:
                host = None
            name = (host or "Browser visit")[:255]
            title = meta.get("Title", "")
            path = name + (" · " + title[:300] if title else "")
        elif kind == MEMORY and action == memory.DESCRIPTOR:
            name = path.rsplit("/", 1)[-1] or path  # Backslashes are literal on Unix.
        elif kind == EVENTS and meta.get("Category") == network_profiles.FAMILY:
            name = path  # A recorded profile label may itself contain slashes.
        elif kind in (*unix_accounts.KINDS, unix_artifacts.CRON, hosts_file.KIND, wer.KIND, unix_artifacts.mac_crashes.KIND, unix_artifacts.unified_log.KIND,
                      unix_artifacts.mac_interfaces.KIND, unix_artifacts.LASTLOG2, *unix_artifacts.PACKAGES, *unix_artifacts.RELEASES, *configured_names.KINDS, network_profiles.KIND, *clock_settings.KINDS):
            name = path  # A display label can contain slashes. It is not a path.
        else:
            name = (path.rsplit("/", 1)[-1] or "/") if kind in (*unix_artifacts.DISKS, unix_artifacts.FSEVENTS, unix_artifacts.TRASH) else readers.target_name(path)
        unresolved_bin = kind == "Recycle Bin" and path == "" and meta.get("Original path status") != "Recorded"
        if (not name and not unresolved_bin) or "\0" in path:
            raise ValueError("Missing or invalid target name")
        if kind == EVENTS:
            for label in ("Logon", "RDP", "Network", "Task", "Defender", "Directory"):
                if omitted := meta.get(label + " fields omitted"):
                    warn(f"{locator} · ambiguous {label} fields omitted · {omitted}")
            # Repeated profile names cannot group connections across sources.
            entity = (f"artifact:{sid}:{count}" if meta["Category"] == network_profiles.FAMILY else
                      "event:" + meta["Category"] + ":" + observables.windows_key(path))
        elif unresolved_bin:
            # Missing paths cannot group unrelated metadata by a shared display label.
            entity = f"bin:{sid}:{count}"
        elif kind == apfs.KIND and action == apfs.ENTRY and identity is None:
            # Even repeated unavailable file IDs are separate source observations.
            entity = f"artifact:{sid}:{count}"
        elif kind in unix_artifacts.DISKS:
            prefix = "apfs" if kind == apfs.KIND else "ext4"
            entity = f"{prefix}:{sid}:{identity}"
        elif kind in EXTRA:
            entity = f"artifact:{sid}:{count}"
        elif kind == "USN Journal" and "File ID bytes" in meta:
            # Scope opaque v3 IDs to one source, including when two sources share a hash.
            key = f"row-{count}" if identity in readers.UNUSABLE_IDS else identity
            entity = f"usn3:{sid}:{key}"
        elif kind == TRANSCRIPTS:
            # The header identifies a transcript session, not a process lifetime or a file.
            entity = f"transcript:{sid}:{meta['Session offset']}"
        elif kind == firewall.KIND:
            entity = f"firewall:{sid}:{count}"
        elif kind == transfers.KIND:
            entity = f"transfer:{sid}:{count}"
        elif action == "Shortcut icon reference":
            entity = f"icon:{sid}:{count}"
        elif kind == ZONE and not identity:
            # An exported stream can share a filename with an unrelated target.
            entity = f"zone:{sid}:{count}"
        elif kind == TASK_XML:
            entity = f"task:{sid}:{count}"
        elif kind in REGISTRY_SOURCES:
            # A program may be configured by multiple users, values or services.
            # Keep each observation independent even with duplicate locators.
            entity = f"registry:{sid}:{count}"
        elif kind in (PREFETCH, USERASSIST, PCA, SRUM):
            entity = f"observation:{sid}:{observables.windows_key(path)}"
        elif kind == MEMORY:
            # A PID, image name or endpoint can recur across captures and hosts.
            # The source and row identify one observation, never a process lifetime.
            entity = f"memory:{sid}:{locator}"
        elif kind != VISITS:
            # Keep the broader casefolded index below for candidate searches.
            entity = "ntfs:" + identity if identity else "path:" + observables.windows_key(path)
        if kind == "Recycle Bin" and isinstance(partner, str) and bin_content:
            meta.update(_bin_content(bin_content, local, progress, warn))
            if "Paired $R bytes" in meta:
                meta["Paired size matches"] = meta["Original size"] == meta["Paired $R bytes"]
                if bin_reference:
                    meta["Paired $R NTFS reference"] = bin_reference
        stored = {**meta, **hive.details} if hive else meta
        if provenance and (kind in unix_artifacts.READERS or kind == wer.KIND):
            stored = {**meta, **provenance}
        if browser:
            stored = {**stored, **browser.fields}
        row_id = db.execute("""INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                   (sid, entity, name, name.casefold(), path, action, time, locator, json.dumps(stored))).lastrowid
        if kind in CLOCK_FIELDS:
            # Count emitted observations, independently of warning sampling.
            # A transfer file can contain several inferred and unresolved dates.
            if not clock_counts:
                if kind == transfers.KIND:
                    clock_basis["Time basis"] = transfers.CLOCK_POLICY
                elif kind == packets.KIND:
                    clock_basis["Time basis"] = "Unix UTC from capture clocks. UTC order requires an exact nanosecond conversion."
                else:
                    clock_basis.update({key: meta[key] for key in
                                        ("Time basis", "IANA zone", "Timezone database") if key in meta})
                    fixed = {firewall.KIND: firewall_offset, TRANSCRIPTS: transcript_offset}.get(kind)
                    if fixed is not None:
                        clock_basis["UTC offset"] = fixed
            if kind == packets.KIND:
                status = "Exact UTC" if time else meta["Time status"]
                if review := meta.get("DNS answer review"):
                    dns_responses[review] = dns_responses.get(review, 0) + 1
            else:
                status = meta["Time status" if kind in (transfers.KIND, unix_artifacts.JOURNAL, unix_artifacts.NATIVE_JOURNAL,
                                                         unix_artifacts.unified_log.KIND) else "Local time status"]
            clock_counts[status] = clock_counts.get(status, 0) + 1
        if comparison:
            comparison.observe(row_id, path, action, locator, meta, time)
        count += 1
        if count % 256 == 0:
            progress(f"Reading {kind} · {count:,} records", force=False)

    try:
        with opener() as f, ExitStack() as temporary:
            before = os.fstat(f.fileno()) if local else None
            data = f
            if hive:
                size, digest, report = hive.size, hive.digest, hive.report.copy()
                db.execute("""CREATE TABLE IF NOT EXISTS registry_recovery
                           (source_id INTEGER PRIMARY KEY, report TEXT NOT NULL)""")
                if report["state"] in ("skipped", "partial"):
                    warn(report["reason"])
            elif database or kind == VISITS:
                if browser is None:
                    if kind in unix_artifacts.READERS and f.seek(0, os.SEEK_END) > artifact_databases.LIMIT:
                        raise ValueError("Database exceeds 1 GiB")
                    inputs = partner or history_recovery.Inputs([])
                    inputs.verify()
                    main = temporary.enter_context(downloads.snapshot(f, progress.check))
                    if f.seek(0, os.SEEK_END) != main.size:
                        raise ValueError("Incomplete SQLite database copy")
                    if inputs.members:
                        progress(f"Checking SQLite database · {label}", force=False)
                    browser = history_recovery.prepare(main, inputs, history_mode, progress.check,
                                                       allowed=HISTORY_FAMILIES[database or "history"])
                    inputs.verify()
                    if local and _memory_stamp(before) != _memory_stamp(os.fstat(f.fileno())):
                        raise ValueError("Input changed while copying History. Records discarded")
                # The acquisition identity always describes the physical main.
                # Keep both readers on the same independently identified view.
                size, digest = browser.main.size, browser.main.sha256
                data = browser.selected
                browser_report = browser.report.copy()
                if browser.warning:
                    warn(browser.warning)
            else:
                size = f.seek(0, os.SEEK_END)
                f.seek(0)
                if kind == unix_artifacts.unified_log.KIND and size > unix_artifacts.unified_log.MAX_FILE:
                    db.execute("UPDATE sources SET bytes=? WHERE id=?", (size, sid))
                    raise ValueError("Unified Log export exceeds 1 GiB.")
                if kind in (ZONE, wer.KIND):
                    limit = zone.LIMIT if kind == ZONE else wer.MAX_BYTES
                    if size > limit:
                        db.execute("UPDATE sources SET bytes=? WHERE id=?", (size, sid))
                        raise ValueError("Zone.Identifier exceeds the 64 KiB limit" if kind == ZONE
                                         else "WER report exceeds 1 MiB.")
                    # Parse exactly the bytes we hash, even for local exports.
                    from io import BytesIO
                    raw = f.read(limit + 1)
                    if len(raw) != size:
                        raise ValueError("Incomplete Zone.Identifier stream" if kind == ZONE else "Incomplete WER report.")
                    data = BytesIO(raw)
                    digest = hashlib.sha256(raw).hexdigest()
                else:
                    digest = progress.digest(f, size, label)
                f.seek(0)
            db.execute("UPDATE sources SET bytes=?, sha256=? WHERE id=?", (size, digest, sid))
            if hive:
                f.seek(0)
            if kind == BROWSER and downloads.has_visits(data, progress.check):
                visit_sid = ingest(db, VISITS, label, lambda: nullcontext(data), progress=progress,
                                   browser=browser)
                db.execute("INSERT INTO browser_profiles VALUES (?,?)", (sid, visit_sid))
            options = {"partner": partner} if kind == "Recycle Bin" else {}
            if kind in unix_artifacts.DISKS:
                from io import BytesIO
                if kind == apfs.KIND:
                    options["volume_uuid"] = volume_uuid

                def artifact(family, path, raw, fields, *, partner=None):
                    details = {k: fields[k] for k in ("Inode", "Inode byte offset", "Inode generation", "Filesystem UUID",
                                                       "Container UUID", "Checkpoint XID", "Volume XID") if k in fields}
                    ingest(db, family, path, lambda: BytesIO(raw), partner, progress=progress,
                           provenance=details, history_mode=history_mode)

                options["artifact"] = artifact
            if kind == ZONE:
                if partner:
                    options.update(partner)
                else:
                    target = zone.exported_target(label)
                    if not target:
                        raise ValueError("Invalid exported stream name")
                    options.update(target=target, context={"Stream storage": "Export",
                                   "Hash scope": "Zone.Identifier stream"})
            if kind == "MFT" and zones is not None:
                options["zone_sink"] = zones.add
                options["list_sink"] = zones.related
            if kind == TRANSCRIPTS:
                options.update(utc_offset=transcript_offset, zone=transcript_zone, check=progress.check)
            if kind == firewall.KIND:
                options.update(utc_offset=firewall_offset, check=progress.check)
            if kind == EVENTS:
                from .log_coverage import Tally
                if command_lines:
                    options["command_lines"] = True
                options["coverage"] = {}
                options["tally"] = Tally()
            if kind in (PREFETCH, "Jump Lists"):
                options["filename"] = ntpath.basename(label)
            if raw_system:
                options.update(system=raw_system, digest=digest, layout=layout)
            elif kind == MEMORY:
                options.update(filename=label, provenance=provenance, csv_report={})
            if kind in (unix_artifacts.CRON, unix_artifacts.TRASH):
                options["source"] = label
            if kind in (*unix_artifacts.CONFIGS, unix_artifacts.SESSIONS, unix_artifacts.mac_receipts.KIND):
                options["filename"] = label.rsplit("/", 1)[-1]
            if kind == TASK_XML:
                options["task_name"] = partner or _task_name(label.replace("/", "\\").split("\\"))
            if kind in ("MFT", "USN Journal", BROWSER, VISITS, EVENTS, MEMORY, PREFETCH, PCA, SRUM, USERASSIST, transfers.KIND,
                        TASK_XML, *REGISTRY_SOURCES, *EXTRA):
                options["check"] = progress.check
            progress(f"Reading {kind}", force=size >= 4 * 1024 * 1024)
            reader = raw_memory.read if raw_system else READERS[kind]
            if kind == STARTUP and re.fullmatch(
                    r"(?:\[ntfs:\d+:\d+\] )?ntuser\.dat", ntpath.basename(label), re.I):
                reader = registry_startup.read_user
            if hive and report["applied"]:
                comparison = registry_comparison.Comparison(progress.check)
                try:
                    hive.raw.seek(0)
                    reader(hive.raw, comparison.baseline, comparison.main_warning, **options)
                except (ImportCancelled, sqlite3.Error):
                    raise
                except registry_comparison.Unavailable as exc:
                    comparison.stop(str(exc))
                except Exception:
                    comparison.stop("The main hive reader could not complete the comparison.")
            if browser:
                first = db.execute("SELECT COALESCE(MAX(id), 0)+1 FROM events").fetchone()[0]
                prior_issues = issues
            fs_log = kind == unix_artifacts.FSEVENTS
            if fs_log or (kind in (unix_artifacts.AUTH, unix_artifacts.AUDIT, unix_artifacts.DPKG, unix_artifacts.SESSIONS)
                          and label.endswith(".gz")):
                progress("Validating gzip log", force=False)
                decoded, fields = gzip_logs.decode(data, size, digest, progress, concatenated=fs_log)

                def decoded_emit(path, action, locator, meta, **kwargs):
                    emit(path, action, gzip_logs.PREFIX + locator, {**meta, **fields}, **kwargs)

                with decoded:
                    reader(decoded, decoded_emit, lambda message: warn(gzip_logs.PREFIX + message), **options)
            # Windows dump maps contribute no payload observations or timeline events.
            elif not (layout and layout.system == "windows"):
                reader(data, emit, warn, **options)
            if browser:
                browser_report["comparison"] = history_recovery.compare(
                    db, sid, first, browser, kind == VISITS, issues != prior_issues, progress.check,
                    allowed=HISTORY_FAMILIES[database or "history"], provenance=provenance)
            if local and not browser:
                after = os.fstat(f.fileno())
                if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                    db.execute("DELETE FROM events WHERE source_id=?", (sid,))
                    clock_counts.clear()
                    dns_responses.clear()
                    warn("Input changed while reading. Records discarded")
                    options.pop("coverage", None)
                    options.pop("csv_report", None)
                    if zones is not None:
                        zones.count = 0
            if options.get("csv_report"):
                db.execute("INSERT INTO memory_csv VALUES (?,?)", (sid, json.dumps(options["csv_report"])))
            if "coverage" in options:
                options["tally"].save(db, sid, options["coverage"])
    except (sqlite3.Error, ImportCancelled):
        raise
    except gzip_logs.InvalidLog as exc:
        warn(str(exc))
    except Exception as exc:  # Isolate corrupt inputs and report failures in the source inventory.
        if raw_system or kind in unix_artifacts.DISKS:
            raise
        warn(f"{type(exc).__name__}: {exc}")
    if clock_counts:
        summary = dict(basis=clock_basis, counts=clock_counts)
        if dns_responses:
            summary["dns_responses"] = dns_responses
        db.execute("INSERT INTO source_clocks VALUES (?,?)", (sid, json.dumps(summary)))
    if browser_report:
        db.execute("INSERT INTO history_recovery VALUES (?,?)", (sid, json.dumps(browser_report)))
    if hive:
        if comparison:
            report["comparison"] = comparison.finish(db)
        db.execute("INSERT INTO registry_recovery VALUES (?,?)", (sid, json.dumps(report)))
    db.execute("UPDATE sources SET issues=?,warnings=? WHERE id=?", (issues, json.dumps(warnings), sid))
    return sid


def _recovery_details(report):
    if not report["applied"]:
        return {}
    logs = [{key: log[key] for key in ("name", "sha256", "first", "last", "entries")}
            for log in report["logs"] if log["status"] == "applied"]
    logs.sort(key=lambda item: (item["first"] - report["first"]) & 0xffffffff)
    details = {"Registry view": "Replayed", "Applied Registry logs": logs,
               "Recovered hive SHA-256": report["derived_sha256"]}
    if report["state"] == "partial":
        details.update({"Registry view": "Partial replay", "Registry recovery note": report["reason"]})
    return details


def _ingest_hive(db, kind, label, opener, logs, *, progress=None, registry_replay=True, local=False):
    """Hash the physical source once, and give all readers the same verified view."""
    progress = progress or _Progress()
    roles = (kind, *HIVE_READERS.get(kind, ()))
    if kind == SERVICES:
        roles += (device_history.SYSTEM,)
    elif kind == "RecentDocs":
        roles += (device_history.BAGS,)
    with ExitStack() as stack:
        progress.check()
        try:
            raw = stack.enter_context(opener())
            before = os.fstat(raw.fileno()) if local else None
            size = raw.seek(0, 2)
            raw.seek(0)
            digest = progress.digest(raw, size, label)
        except (ImportCancelled, sqlite3.Error):
            raise
        except Exception:
            # Keep the original per-reader error handling for unreadable inputs.
            for role in roles:
                ingest(db, role, label, opener, local=local, progress=progress)
            return
        progress(f"Checking Registry transactions · {label}")
        try:
            view, report = registry_recovery.prepare(
                raw, size, digest, logs, enabled=registry_replay, check=progress.check, local=local)
        except (ImportCancelled, sqlite3.Error):
            raise
        except Exception as exc:
            view = raw
            report = dict(state="skipped", reason=f"Registry recovery unavailable ({type(exc).__name__}).",
                          applied=0, logs=[], primary=None, secondary=None, derived_sha256=None)
        if view is not raw:
            stack.callback(view.close)
        hive = _Hive(size, digest, report, _recovery_details(report), raw)
        ids = [ingest(db, role, label, lambda: nullcontext(view), progress=progress, hive=hive)
               for role in roles]
        if local:
            after = os.fstat(raw.fileno())
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                for sid in ids:
                    db.execute("DELETE FROM events WHERE source_id=?", (sid,))
                    db.execute("DELETE FROM registry_recovery WHERE source_id=?", (sid,))
                    db.execute("UPDATE sources SET issues=1,warnings=?,sha256=NULL WHERE id=?",
                               (json.dumps(["Hive changed while reading. Records discarded."]), sid))


def _additional_artifacts(db, fs, progress, *, registry_replay=True, history_mode="wal", command_lines=False,
                          transcript_offset=None, transcript_zone=None):
    """Discover secondary artifacts from live MFT names. Never mount or follow reparse targets."""
    def stream(entity):
        segment, sequence = map(int, entity.removeprefix("ntfs:").split(":"))
        record = fs.mft.get(segment)
        if not (record.header.Flags & 1) or record.header.SequenceNumber != sequence:
            raise ValueError("Stale MFT reference")
        if record.is_reparse_point():
            raise ValueError("Skipped reparse point")
        return closing(record.open())

    candidates = db.execute(f"""
        SELECT e.entity, e.name, e.details, h.path, h.status, e.path
        FROM events e JOIN historical h ON h.event_id=e.id
        WHERE e.action='File record snapshot' AND
        (e.folded IN ('hosts','ntuser.dat','software','system','amcache.hve') OR e.folded LIKE '%.lnk' OR e.folded LIKE '%destinations-ms'
         OR e.folded LIKE '$i%' OR e.folded LIKE '$r%' OR e.folded LIKE '%.evtx'
         OR (h.status='snapshot' AND h.path LIKE '%\\Windows\\System32\\Tasks\\%')
         OR e.folded LIKE '%.pf' OR e.folded IN ({','.join('?' for _ in HIVE_LOGS)})
         OR e.folded GLOB 'powershell_transcript.*.txt'
         OR e.folded IN ({','.join('?' for _ in NAMES)})
         OR e.folded IN ('history', 'history-wal', 'history-journal', 'srudb.dat', 'pcaapplaunchdic.txt', 'megasync.log'))
    """, (*HIVE_LOGS, *NAMES))
    items, siblings, hive_logs = [], {}, {}
    contents = {}
    history_logs, history_mains = {}, {}
    for entity, name, data, full, status, raw_name in candidates:
        progress.check()
        meta = json.loads(data)
        if not meta["In use"]:
            continue
        parent = meta["Parent reference"]
        folded = name.casefold()
        if full and status == "snapshot" and not meta["Directory"] and _task_name(full.split("\\")):
            if "$recycle.bin" not in full.casefold().split("\\"):
                items.append((TASK_XML, entity, full, parent, name))
            continue
        if folded == "history" or folded in HISTORY_SIDECARS:
            if meta["Directory"] or name != raw_name:
                continue
            if folded == "history":
                history_mains[parent] = history_mains.get(parent, 0) + 1
            else:
                history_logs.setdefault(parent, []).append(
                    history_recovery.Companion(name, lambda ref=entity: stream(ref), entity))
                continue
        if folded.startswith(("$r", "$i")) and name == raw_name and valid_reference(parent):
            if folded.startswith("$r") or not meta["Directory"]:
                _bin_name(siblings.setdefault(parent, {}), name)
                if folded.startswith("$r") and not meta["Directory"]:
                    contents[parent, name] = entity
        if folded.startswith("$r"):
            continue
        if meta["Directory"]:
            continue
        if folded in HIVE_LOGS:
            if parent:
                hive_logs.setdefault((parent, HIVE_LOGS[folded]), []).append(
                    (name, lambda ref=entity: stream(ref)))
            continue
        if folded == "hosts":
            if not (name == raw_name and status == "snapshot" and full
                    and hosts_file.windows_path(full.split("\\"))):
                continue
            kind = hosts_file.KIND
        else:
            kind = identify(Path(name))
        # Volatility exports are deliberately supplied in an evidence folder.
        if not kind or kind in (MEMORY, ZONE, packets.KIND):
            continue
        if kind == wer.KIND and name != raw_name:
            continue
        if kind == ntfs_history.LOG and (folded != "$logfile" or not entity.startswith("ntfs:2:")):
            continue
        if kind == EVENTS and not evtx.supported_log(name):
            continue
        ancestors = full.casefold().split("\\")[:-1] if full else []
        if kind in (SERVICES, PROFILES) and (
                status != "snapshot" or ancestors[-2:] != ["system32", "config"]):
            continue
        if kind == AMCACHE and (
                status != "snapshot" or ancestors[-3:] != ["windows", "appcompat", "programs"]):
            continue
        if "$recycle.bin" in ancestors and any(part.startswith("$r") and part != "$recycle.bin"
                                               for part in ancestors):
            continue
        if kind == BROWSER and not _history_candidate(ancestors, lambda: stream(entity)):
            continue
        label = full if full and status == "snapshot" else f"[{entity}] {full or name}"
        # Only the complete FILE_NAME can identify a sibling, never a
        # basename taken from a malformed value containing separators.
        items.append((kind, entity, label, parent, raw_name if kind == "Recycle Bin" else name))

    for i, (kind, entity, label, parent, name) in enumerate(items, 1):
        progress(f"Reading additional artifacts · {i:,} of {len(items):,}", force=i == 1)
        if kind in HIVES:
            _ingest_hive(db, kind, label, lambda: stream(entity), hive_logs.get((parent, name.casefold()), []),
                         progress=progress, registry_replay=registry_replay)
            continue
        partner = _companion(kind, name, siblings.get(parent, {}))
        if kind == BROWSER:
            # Both the segment and sequence must agree. Never pair unresolved
            # locations by a reconstructed path or a matching main-file digest.
            valid = (valid_reference(parent) and history_mains.get(parent) == 1
                     and not label.startswith("[ntfs:"))
            partner = history_recovery.Inputs(history_logs.get(parent, []), valid)
        sibling = contents.get((parent, partner)) if kind == "Recycle Bin" and isinstance(partner, str) else None
        ingest(db, kind, label, lambda: stream(entity), partner, progress=progress, history_mode=history_mode,
               provenance={"NTFS reference": entity} if kind in (hosts_file.KIND, wer.KIND) else None,
               bin_content=(lambda: stream(sibling)) if sibling else None, bin_reference=sibling,
               command_lines=command_lines, transcript_offset=transcript_offset, transcript_zone=transcript_zone)


def _ingest_image(db, path, fmt, number, progress, *, zones, registry_replay=True, history_mode="wal",
                  command_lines=False, transcript_offset=None, transcript_zone=None, shadow=None,
                  hash_disk_range=False):
    progress("Opening disk image")
    with open_image(path, fmt, progress=progress) as image, ExitStack() as stack:
        volume = image.select(number)
        metadata = image.metadata(volume, progress, hash_stream=progress.digest)
        from .images import RangeStream
        if hash_disk_range:
            # Hash decoded base bytes, before any filesystem or shadow reconstruction.
            if not (0 <= volume.offset < volume.offset + volume.size <= image.size):
                raise ValueError("The selected range exceeds the disk.")
            progress("Hashing selected disk range", force=True)
            stream = RangeStream(image.stream, volume.offset, volume.size)
            digest = progress.digest(stream, volume.size, "selected disk range")
            metadata["range_hash"] = dict(scope="Base disk range", offset=volume.offset,
                                          bytes=volume.size, sha256=digest)
        if volume.filesystem in ("ext4", "APFS"):
            disk = apfs if volume.filesystem == "APFS" else ext4
            if shadow is not None or command_lines or transcript_offset is not None or transcript_zone is not None:
                raise ValueError(f"Windows import options cannot be applied to {volume.filesystem}.")
            progress(f"Reading {volume.filesystem} volume {volume.number} at byte {volume.offset:,}")
            metadata["warnings"].append(disk.SCOPE)
            ingest(db, disk.KIND, f"{volume.filesystem} volume {volume.number} · {volume.serial}",
                   lambda: nullcontext(RangeStream(image.stream, volume.offset, volume.size)),
                   progress=progress, volume_uuid=volume.serial, history_mode=history_mode)
            _reconstruct(db, progress)
            db.execute("INSERT INTO provenance VALUES (?)", (json.dumps(metadata),))
            return
        if shadow:
            progress("Opening selected shadow copy")
            fs = ntfs_history.snapshot(image, volume, shadow, stack, metadata)
        else:
            fs = image.filesystem(volume)
        progress(f"Reading NTFS volume {volume.number} at byte {volume.offset:,}")
        ingest(db, "MFT", r"\$MFT", lambda: nullcontext(fs.mft.fh), progress=progress, zones=zones)
        if not db.execute("SELECT 1 FROM events LIMIT 1").fetchone():
            issues = db.execute("SELECT warnings FROM sources").fetchone()[0]
            raise ValueError(f"No MFT records could be read. {issues}")
        if fs.usnjrnl is not None:
            progress("Reading the USN change journal")
            ingest(db, "USN Journal", r"\$Extend\$UsnJrnl:$J", lambda: nullcontext(fs.usnjrnl.fh),
                   progress=progress)
        try:
            catalog = None if shadow else ntfs_history.shadow_data(
                RangeStream(image.stream, volume.offset, volume.size), progress.check)
        except (ValueError, EOFError, OSError) as error:
            metadata["warnings"].append(f"Could not inspect shadow catalog ({type(error).__name__})")
        else:
            if catalog:
                ingest(db, ntfs_history.SHADOW, "VSS header and catalog", lambda: catalog, progress=progress)
        _reconstruct(db, progress)
        zones.ingest(progress, fs)
        metadata["file_hashes"] = filehash.collect(db, fs, progress)
        progress("Locating additional artifacts")
        _additional_artifacts(db, fs, progress, registry_replay=registry_replay, history_mode=history_mode,
                              command_lines=command_lines, transcript_offset=transcript_offset,
                              transcript_zone=transcript_zone)
        db.execute("INSERT INTO provenance VALUES (?)", (json.dumps(metadata),))


def _reconstruct(db, progress):
    progress("Reconstructing historical paths")
    build_paths(db, report=lambda n: progress(f"Reconstructing historical paths · {n:,} records", force=False))


def _publish(staging, output, progress):
    progress.check()
    try:
        os.link(staging, output)
    except OSError as exc:
        # Some removable drives (including exFAT) lack hard links.
        if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.ENOSYS, errno.EXDEV, errno.EINVAL):
            raise
        with staging.open("rb") as src, output.open("xb") as dest:
            created = os.fstat(dest.fileno())
            try:
                while block := src.read(1024 * 1024):
                    progress.check()
                    dest.write(block)
                dest.flush()
                progress.check()
            except BaseException:
                dest.close()
                if output.exists() and os.path.samestat(created, output.lstat()):
                    output.unlink()
                raise


def build(root, output, demo=False, *, fmt="auto", volume=None, progress=lambda _: None,
          title=None, cancel=None, memory_dir=None, memory_files=None, expected_memory=None, registry_replay=True,
          history_mode="wal", command_lines=False, firewall_offset=None, transcript_offset=None, transcript_zone=None,
          volatility=False, shadow=None, memory_os=None, expected_primary=None, hash_disk_range=False):
    """Import into a new case. Set the optional threading.Event to cancel before publication."""
    progress = _Progress(progress, cancel)
    progress.check()
    if history_mode not in ("wal", "main", "both"):
        raise ValueError("Choose a valid History mode.")
    if type(command_lines) is not bool:
        raise ValueError("Choose whether to preserve event command lines.")
    if not isinstance(registry_replay, bool):
        raise ValueError("Registry replay must be a boolean.")
    root = Path(root).absolute()
    if fmt == "memory":
        memory_layout.check_local(root)
    output = Path(output).absolute()
    if _link(root) or not (root.is_file() or root.is_dir()):
        raise ValueError("Supply a regular image file or an extracted evidence directory")
    if type(hash_disk_range) is not bool or hash_disk_range and (fmt == "memory" or not root.is_file()):
        raise ValueError("Range hashing requires a disk image and a boolean option.")
    if shadow is not None:
        shadow = ntfs_history.store_id(shadow)
        if not root.is_file() or fmt == "memory" or memory_dir is not None:
            raise ValueError("Use a disk image without attached memory for a separate historical case.")
    raw_memory.validate(memory_os, fmt == "memory", firewall_offset)
    if type(volatility) is not bool or (volatility and (fmt != "memory" or memory_dir is not None)):
        raise ValueError("Run Volatility on a memory capture without attached CSVs.")
    if fmt == "memory":
        if not root.is_file() or volume is not None:
            raise ValueError("Select one memory capture or firewall log without a disk volume.")
        if transcript_offset is not None or transcript_zone is not None:
            raise ValueError("A transcript offset or zone only applies to disk images or artifact folders.")
        firewall.validate_offset(firewall_offset)
    elif firewall_offset is not None:
        raise ValueError("A firewall offset only applies to a memory capture or firewall log.")
    transcripts.validate_clock(transcript_offset, transcript_zone)
    inputs = None
    if (memory_files is not None or expected_memory is not None) and memory_dir is None:
        raise ValueError("--memory-file requires --memory-dir.")
    if memory_dir is not None:
        if root.is_dir():
            raise ValueError("--memory-dir applies only to disk images and memory captures.")
        memory_dir = Path(memory_dir).absolute()
        if output.resolve().is_relative_to(memory_dir.resolve()):
            raise ValueError("Save the case outside the memory evidence directory.")
        memory_inputs = inspect_memory(memory_dir, memory_files)
        if expected_memory is not None and memory_inputs != expected_memory:
            raise ValueError("Memory CSV evidence changed after inspection. Inspect it again.")
    if root.is_dir():
        if output.resolve().is_relative_to(root.resolve()):
            raise ValueError("Choose a new case path outside the evidence directory")
        if volume is not None or fmt != "auto":
            raise ValueError("--volume and --format apply only to images")
        progress("Scanning evidence directory")
        counts = folder_coverage.start()
        inputs = collect(root, check=progress.check, counts=counts)
        if expected_primary is not None and [p for _, p, _ in inputs] != expected_primary:
            raise ValueError("Folder inputs changed after inspection. Inspect the folder again.")
        if not inputs:
            raise ValueError("No supported artifacts found. " + " ".join(folder_coverage.describe(counts)))
    elif expected_primary is not None:
        raise ValueError("The selected directory changed. Inspect it again.")
    if output.is_symlink() or output.exists():
        raise FileExistsError(f"Case already exists: {output}")
    # Keep incomplete cases private. Publish with a non-overwriting hard link on success.
    with TemporaryDirectory(prefix=".strata-", dir=output.parent) as folder:
        staging = Path(folder) / "case.sqlite"
        staging.touch(mode=0o600)
        with progress.database(staging) as db:
            db.executescript(SCHEMA)
            db.execute("CREATE TABLE parser_info (version TEXT NOT NULL)")
            db.execute("INSERT INTO parser_info VALUES (?)", (__version__,))
            if title is None:
                title = "Northwind" if demo else root.name
            db.execute("INSERT INTO info VALUES (?, ?)", (title, demo))
            zones = _ZoneStreams(db, folder)
            if inputs is None:
                if fmt == "memory":
                    before = _memory_stamp(root.lstat())
                    system = memory_os or "windows"
                    unix = system in raw_memory.PLATFORMS
                    with _open_regular(root) as stream:
                        layout = memory_layout.inspect(stream, progress.check)
                    if layout:
                        if system != layout.system:
                            raise ValueError("Choose the matching capture platform for this segmented file.")
                        if firewall_offset is not None:
                            raise ValueError("A firewall offset does not apply to segmented memory.")
                        if volatility:
                            raise ValueError("Disable Volatility for segmented memory. Analyze a verified layer separately.")
                    kind = MEMORY if unix or layout else firewall.KIND
                    sid = ingest(db, kind, root.name, lambda: _open_regular(root),
                                 local=True, progress=progress, firewall_offset=firewall_offset,
                                 raw_system=system if kind == MEMORY else None, layout=layout)
                    if before != _memory_stamp(root.lstat()):
                        raise ValueError("Capture changed during analysis. Results discarded.")
                    digest, = db.execute("SELECT sha256 FROM sources WHERE id=?", (sid,)).fetchone()
                    if not digest:
                        raise ValueError("Cannot verify the selected memory capture.")
                    db.execute("CREATE TABLE memory_runs(source_id INTEGER PRIMARY KEY, report TEXT NOT NULL)")
                    if kind == firewall.KIND:
                        # The Windows reader also accepts a standalone firewall log.
                        # Record the input route, without claiming it contains RAM.
                        info = memory_layout.WINDOWS_INPUT
                    else:
                        if isinstance(layout, memory_layout.BitmapDump):
                            info = {"Platform selected": "Windows", "Mode": "Bitmap dump · metadata only",
                                    "Scope": "Clear bits have no file bytes. They cannot establish whether RAM "
                                             "was installed. No payload scan or timeline events."}
                        elif isinstance(layout, memory_layout.CompleteDump):
                            info = {"Platform selected": "Windows", "Mode": "Complete dump · metadata only",
                                    "Scope": "Physical page runs and numeric header fields. No payload scan or timeline events. "
                                             "Declared ranges cannot establish full RAM coverage."}
                        elif isinstance(layout, memory_layout.Minidump):
                            info = {"Platform selected": "Windows", "Mode": "Minidump · metadata only",
                                    "Scope": "Memory list and optional system, exception and process fields. No payload scan or "
                                             "timeline events. Verify host, OS and process separately."}
                        else:
                            info = {"Platform selected": raw_memory.PLATFORMS[system],
                                    "Mode": ("Segmented memory" if layout else "Flat RAM") + " · kernel banners",
                                    "Scope": "Undated strings only. Verify active kernel and symbols separately."}
                        if layout:
                            info.update(layout.summary())
                            memory_layout.save(db, sid, layout, info)
                    db.execute("INSERT INTO memory_runs VALUES (?,?)", (sid, json.dumps(info)))
                    if volatility:
                        from .volatility import analyze
                        analyze(db, root, Path(folder), progress, system, digest)
                        if before != _memory_stamp(root.lstat()):
                            raise ValueError("Capture changed during offline analysis. Results discarded.")
                    _reconstruct(db, progress)
                else:
                    _ingest_image(db, root, fmt, volume, progress, zones=zones, registry_replay=registry_replay,
                                  history_mode=history_mode, command_lines=command_lines,
                                  transcript_offset=transcript_offset, transcript_zone=transcript_zone, shadow=shadow,
                                  hash_disk_range=hash_disk_range)
                if memory_dir is not None:
                    _ingest_memory(db, memory_dir, memory_inputs, progress)
            else:
                folder_coverage.save(db, counts)
                for i, (kind, p, partner) in enumerate(inputs, 1):
                    progress(f"Reading {kind} · input {i:,} of {len(inputs):,}", force=i == 1)
                    if kind in HIVES:
                        logs = [(log.name, lambda path=log: _open_regular(path)) for log in partner]
                        _ingest_hive(db, kind, p.relative_to(root).as_posix(), lambda: _open_regular(p), logs,
                                     progress=progress, registry_replay=registry_replay, local=True)
                        continue
                    companion = None
                    if kind == "Recycle Bin" and isinstance(partner, str):
                        sibling = p.with_name(partner)
                        if not _link(sibling) and sibling.is_file():
                            companion = lambda: _open_regular(sibling)
                    ingest(db, kind, p.relative_to(root).as_posix(),
                           lambda: _open_regular(p) if kind in (BROWSER, ZONE, TRANSCRIPTS, "MFT", *unix_artifacts.READERS) else p.open("rb"),
                           partner, True, bin_content=companion, progress=progress, history_mode=history_mode, command_lines=command_lines,
                           transcript_offset=transcript_offset, transcript_zone=transcript_zone,
                           zones=zones if kind == "MFT" else None)
                _reconstruct(db, progress)
                zones.ingest(progress)
            progress("Indexing the case")
            db.create_function("fold", 1, str.casefold, deterministic=True)
            db.executescript(_indexes(progress.nanoseconds))
            db.execute("CREATE INDEX path_status ON historical(status)")
            from . import programs, sessions, tasks
            progress("Indexing program observations")
            programs.build_index(db, progress.check)
            progress("Comparing scheduled task evidence")
            tasks.build_index(db, progress.check)
            progress("Reconstructing logon sessions")
            sessions.build_index(db, progress.check)
            db.commit()
            result = summary(db)
            if hash_disk_range and not (result["image"] or {}).get("range_hash"):
                raise ValueError("Could not validate the selected disk range hash.")
        progress("Saving case")
        if memory_dir is not None:
            _check_memory(memory_dir, memory_inputs)
        _publish(staging, output, progress)
    return result


def rows(db, sql, params=()):
    cur = db.execute(sql, params)
    fields = [desc[0] for desc in cur.description]
    return [dict(zip(fields, row)) for row in cur.fetchall()]


def event_rows(db, sql, params=()):
    """Prepare individual case rows for review without altering the index."""
    result = rows(db, sql, params)
    for row in result:
        if row["kind"] == SRUM:
            row["details"] = srum.review_text(row["details"])
        elif row["kind"] in configured_names.KINDS:
            row["details"] = configured_names.review_text(row["kind"], row.get("source"), row["details"])
    return result


def _has_paths(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='historical'").fetchone()


def summary(db):
    from itertools import groupby

    result = rows(db, "SELECT * FROM info")[0]
    if (counts := folder_coverage.read(db)) is not None:
        result["folder_coverage"] = counts
        result["folder_notes"] = folder_coverage.describe(counts)
    result["files"] = db.execute("SELECT COUNT(*) FROM files").fetchone()[0]
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='source_totals'").fetchone():
        # Older cases have only the range and total. Never rescan their event tables for this count.
        columns = {row[1] for row in db.execute("PRAGMA table_info(source_totals)")}
        extra = ", t.undated" if "undated" in columns else ""
        result["sources"] = rows(db, f"""
            SELECT s.*, COALESCE(t.n, 0) AS n, t.first, t.last{extra} FROM sources s
            LEFT JOIN source_totals t ON t.source_id=s.id ORDER BY s.kind,s.path""")
    else:
        tick = instants.order(db, "e.time")
        suffix = "" if tick == "e.time" else "||'Z'"
        result["sources"] = rows(db, f"""
            SELECT s.*, count(e.id) AS n, min({tick}){suffix} AS first, max({tick}){suffix} AS last
            FROM sources s LEFT JOIN events e ON e.source_id=s.id GROUP BY s.id ORDER BY s.kind,s.path""")
    result["coverage_ranges"] = {
        kind: instants.coverage_bounds(inputs)
        for kind, inputs in groupby(result["sources"], key=lambda s: s["kind"])
    }
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='log_ranges'").fetchone():
        ranges = {row["source_id"]: row for row in rows(db, "SELECT * FROM log_ranges")}
        for source in result["sources"]:
            if source["id"] in ranges:
                source["log_range"] = ranges[source["id"]]
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='registry_recovery'").fetchone():
        reports = dict(db.execute("SELECT source_id,report FROM registry_recovery"))
        for source in result["sources"]:
            if source["id"] in reports:
                source["registry"] = json.loads(reports[source["id"]])
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='history_recovery'").fetchone():
        histories = dict(db.execute("SELECT source_id,report FROM history_recovery"))
        for source in result["sources"]:
            if source["id"] in histories:
                source["history"] = json.loads(histories[source["id"]])
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_csv'").fetchone():
        reports = dict(db.execute("SELECT source_id,report FROM memory_csv"))
        for source in result["sources"]:
            if source["kind"] == MEMORY and source["id"] in reports:
                source["memory_csv"] = json.loads(reports[source["id"]])
    memory_layout.attach_reports(db, result["sources"])
    # Read the original transcript-only inventory too. Never reconstruct
    # clock decisions for an older case from warnings or current rules.
    tables = {name for name, in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('source_clocks','transcript_clocks')")}
    if tables:
        if "source_clocks" in tables:
            fields = CLOCK_FIELDS
            clocks = dict(db.execute("SELECT source_id,report FROM source_clocks"))
        else:
            fields = {TRANSCRIPTS: "transcript_clock"}
            clocks = dict(db.execute("SELECT source_id,report FROM transcript_clocks"))
        for source in result["sources"]:
            field = fields.get(source["kind"])
            if field and source["id"] in clocks:
                source[field] = json.loads(clocks[source["id"]])
    result["kinds"] = list(READERS)
    result["image"] = None
    result["path_counts"] = {}
    if _has_paths(db):
        image = db.execute("SELECT image FROM provenance").fetchone()
        result["image"] = json.loads(image[0]) if image else None
        if isinstance(result["image"], dict) and "range_hash" in result["image"]:
            from . import disk_check
            try:
                result["image"]["range_hash"] = disk_check.range_hash(disk_check.inventory(db))
            except ValueError:
                result["image"]["range_hash"] = None
        result["path_counts"] = dict(db.execute("SELECT status, count(*) FROM historical GROUP BY status"))
    return result


def path_needles(db, value):
    """Search literal Unix descriptor and FSEvents paths alongside Windows separators."""
    q = value.casefold()
    if "/" not in q or db.execute("SELECT 1 FROM sources WHERE kind IN (?,?)", unix_artifacts.DISKS).fetchone():
        return (q,)
    windows = q.replace("/", "\\")
    if db.execute("SELECT 1 FROM sources WHERE kind IN (?,?)", (unix_artifacts.FSEVENTS, MEMORY)).fetchone():
        return windows, q
    return (windows,)


def search(db, q="", offset=0):
    where, params = "", ()
    if q:
        params = path_needles(db, q)
        # Scan distinct, pre-folded names and paths instead of re-parsing every event.
        table = "search_paths" if _has_paths(db) else "events"
        targets = f"SELECT entity FROM {table} WHERE " + " OR ".join("instr(folded,?)" for _ in params)
        where = f"WHERE entity IN ({targets})"
    latest = instants.order(db, "last")
    return rows(db, f"SELECT * FROM files {where} ORDER BY {latest} DESC,id DESC LIMIT 60 OFFSET ?",
                (*params, offset))


def history(db, file_id, related=False, offset=0):
    row = db.execute("SELECT entity FROM files WHERE id=?", (file_id,)).fetchone()
    if not row:
        return []
    entity = row[0]
    if related:
        if entity.startswith(("visit:", "bin:")):
            return []
        # The persisted index folds some distinct spellings together. Recheck
        # every current or former name before applying the page boundary.
        db.create_function("windows_name", 1, observables.windows_key, deterministic=True)
        condition = """e.entity<>? AND e.action<>'Browser visit'
            AND e.folded IN (SELECT folded FROM events WHERE entity=?)
            AND windows_name(e.name) IN (SELECT windows_name(name) FROM events WHERE entity=?)"""
        params = (entity, entity, entity)
    else:
        condition = "e.entity=?"
        params = (entity,)
    columns, join = "", ""
    if _has_paths(db):
        columns = ", h.path AS historical_path, h.status AS path_status, h.explanation AS path_explanation"
        join = "LEFT JOIN historical h ON h.event_id=e.id"
    return event_rows(db, f"""SELECT e.*, s.kind, s.path AS source, s.sha256 {columns}
        FROM events e JOIN sources s ON s.id=e.source_id {join} WHERE {condition}
        ORDER BY e.time IS NULL, {instants.order(db, 'e.time')}, e.id LIMIT 100 OFFSET ?""",
        (*params, offset))
