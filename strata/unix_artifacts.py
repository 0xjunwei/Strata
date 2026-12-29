"""Selected Linux and macOS metadata. Never evaluate paths, commands or plist contents."""
import ipaddress
import math
import plistlib
import re
import struct
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from xml.parsers.expat import ExpatError

from . import fsevents, journal_export, native_journal
from . import hosts_file, launchd, mac_crashes, mac_interfaces, systemd_timers, tcc, unix_accounts
from . import quarantine as quarantine_events
from . import linux_audit
from . import safari_downloads
from . import artifact_databases, clock_settings, configured_names, downloads, install_history, instants, os_release, registry_version

JOURNAL = journal_export.KIND
NATIVE_JOURNAL = native_journal.KIND
AUTH = "Linux authentication"
AUDIT = linux_audit.KIND
SESSIONS = "Linux login accounting"
CLOCK_READING = "Linux clock reading recorded"
CLOCK_TYPES = {4: "OLD_TIME", 3: "NEW_TIME"}
LASTLOG = "Linux lastlog"
LASTLOG2 = "Linux lastlog2"
LASTLOG2_ACTION = "Last login entry recorded"
SERVICE = "Linux systemd services"
CRON = "Linux cron"
DPKG = "Linux dpkg history"
INSTALL = "macOS install history"
RELEASE = "Linux OS release"
SYSTEM_VERSION = "macOS system version"
LAUNCH = launchd.KIND
QUARANTINE = quarantine_events.KIND
PRIVACY = tcc.KIND
FSEVENTS = fsevents.KIND
SAFARI = "macOS Safari history"
DOWNLOADS = safari_downloads.KIND
SAFARI_VISIT = "Safari visit recorded"
EXT4 = "Linux ext4 metadata"
APFS = "macOS APFS metadata"
DISKS = (EXT4, APFS)
LINUX = (unix_accounts.PASSWD, AUTH, AUDIT, JOURNAL, NATIVE_JOURNAL, SESSIONS, LASTLOG, LASTLOG2, SERVICE, systemd_timers.KIND, CRON, DPKG, RELEASE, configured_names.LINUX, clock_settings.LINUX)
MACOS = (unix_accounts.DSLOCAL, mac_interfaces.KIND, mac_crashes.KIND, LAUNCH, QUARANTINE, PRIVACY, FSEVENTS, INSTALL, SYSTEM_VERSION, SAFARI, DOWNLOADS, configured_names.MACOS)
HOSTNAMES = (configured_names.LINUX, configured_names.MACOS)
RELEASES = (RELEASE, SYSTEM_VERSION, registry_version.KIND)
PACKAGES = (DPKG, INSTALL)
PLATFORMS = {"linux": LINUX, "macos": MACOS, "ext4": (EXT4,), "apfs": (APFS,),
             "releases": RELEASES, "hostnames": configured_names.KINDS, "timezones": clock_settings.KINDS}
CONFIGS = (SERVICE, systemd_timers.KIND, CRON, LAUNCH)
FIELDS = frozenset((
    *linux_audit.FIELDS,
    *os_release.FIELDS, *configured_names.FIELDS, *journal_export.FIELDS,
    "Computer", "User", "Program", "SourceIp", "SourcePort", "Method", "Invalid user reported",
    "Log PID", "Session ID", "UID", "Time status", "Time basis", "Recorded timestamp", "UTC offset",
    "Record type", "Layout", "Terminal", "Remote host", "Unix seconds", "Microseconds", "Context",
    "Clock marker", "Record number", "Byte offset", "PAM service",
    "ExecStart present", "Type", "Group", "Restart", "Schedule", "Label", "Encoding", "RunAtLoad",
    "Disabled", "KeepAlive", "StartInterval present", "StartCalendarInterval present", "Program present",
    "ProgramArguments present", "Database view", "Agent", "Agent bundle ID", "Quarantine type", "Event identifier",
    *safari_downloads.FIELDS,
    "Visit ID", "History item ID", "Web host", "Host status", "Scheme", "Load successful flag", "Synthesized flag",
    "Filesystem UUID", "Inode", "Inode generation", "Inode byte offset", "Size", "Mode", "Links",
    "Directory", "Parent inode", "Directory entry offset", "Nanoseconds", "Precision",
    "i_extra_isize", "Seconds word", "Seconds offset in inode", "Extra word", "Extra offset in inode", "Epoch bits",
    "Container UUID", "Checkpoint XID", "Volume XID",
    "Package", "Architecture", "Installed version", "Available version", "Package state",
    "Display name", "Display version", "Package identifiers", "Installer label", "Date bits",
))
_LINE = 65536
_MAX = 250_000
_ACCOUNT = r"[A-Za-z0-9_.][A-Za-z0-9_.$@+-]{0,254}"


def identify(parts):
    """Use collection-relative components, never a directory above the chosen root."""
    name = parts[-1]
    if len(parts) >= 2 and parts[-2] == ".fseventsd" and re.fullmatch(r"[0-9a-fA-F]{16}", name):
        return FSEVENTS
    if name.endswith(".ips") and (len(parts) == 1 or "DiagnosticReports" in parts[:-1]):
        return mac_crashes.KIND
    if name.endswith((".journal", ".journal~")):
        return NATIVE_JOURNAL
    if name == "journal.export" or name.endswith(".journal-export"):
        return JOURNAL
    if hosts_file.identify(parts):
        return hosts_file.KIND
    if tuple(parts[-2:]) == ("etc", "passwd"):
        return unix_accounts.PASSWD
    if (tuple(parts[-7:-1]) == ("var", "db", "dslocal", "nodes", "Default", "users")
            and name.endswith(".plist") and len(name) > 6):
        return unix_accounts.DSLOCAL
    if tuple(parts[-2:]) == ("etc", "timezone"):
        return clock_settings.LINUX
    if tuple(parts[-2:]) == ("etc", "hostname"):
        return configured_names.LINUX
    if tuple(parts[-4:]) == ("Library", "Preferences", "SystemConfiguration", "preferences.plist"):
        return configured_names.MACOS
    if tuple(parts[-4:]) == mac_interfaces.LOCATION:
        return mac_interfaces.KIND
    if tuple(parts[-2:]) == ("etc", "os-release") or tuple(parts[-3:]) == ("usr", "lib", "os-release"):
        return RELEASE
    if tuple(parts[-4:]) == ("System", "Library", "CoreServices", "SystemVersion.plist"):
        return SYSTEM_VERSION
    if tuple(parts[-3:]) == ("var", "log", "lastlog"):
        return LASTLOG
    if tuple(parts[-4:]) == ("var", "lib", "lastlog", "lastlog2.db"):
        return LASTLOG2
    log = name.removesuffix(".gz")
    if re.fullmatch(r"(?:auth\.log|secure)(?:\.[0-9]+|-[0-9]{8})?", log):
        return AUTH
    if re.fullmatch(r"audit\.log(?:\.[0-9]+)?", name):
        return AUDIT
    if re.fullmatch(r"dpkg\.log(?:\.[0-9]+)?", log):
        return DPKG
    if re.fullmatch(r"[wb]tmp(?:\.[0-9]+|-[0-9]{8})?", log):
        return SESSIONS
    if tuple(parts[-3:-1]) in (("systemd", "system"), ("systemd", "user")):
        if name.endswith(".timer"):
            return systemd_timers.KIND
        if name.endswith(".service"):
            return SERVICE
    if tuple(parts[-2:]) == ("etc", "crontab") or (tuple(parts[-3:-1]) == ("etc", "cron.d")
                                                   and re.fullmatch(r"[a-zA-Z0-9_-]+", name)):
        return CRON
    if name.endswith(".plist") and len(parts) > 1 and parts[-2] in ("LaunchAgents", "LaunchDaemons"):
        return LAUNCH
    if name == "InstallHistory.plist":
        return INSTALL
    if tuple(parts[-4:]) == ("Library", "Application Support", "com.apple.TCC", "TCC.db"):
        return PRIVACY
    if name == "com.apple.LaunchServices.QuarantineEventsV2":
        return QUARANTINE
    if tuple(parts[-2:]) == ("Safari", "Downloads.plist"):
        return DOWNLOADS
    if name == "History.db" and (tuple(parts[-2:-1]) == ("Safari",) or (
            tuple(parts[-4:-2]) == ("Safari", "Profiles")
            and re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", parts[-2]))):
        return SAFARI


def _lines(stream, warn, check):
    for number in range(1, _MAX+1):
        check()
        pos = stream.tell()
        line = stream.readline(_LINE+1)
        if not line:
            return
        loc = f"Line {number} · byte offset {pos}"
        if len(line) > _LINE:
            warn(loc + " · oversized line skipped")
            while line and not line.endswith(b"\n"):
                check()
                line = stream.readline(_LINE)
            continue
        try:
            text = line.rstrip(b"\r\n").decode("utf-8")
            if "\0" in text:
                raise ValueError
        except ValueError:
            warn(loc + " · unsupported text encoding")
            continue
        yield loc, text
    if stream.read(1):
        warn("Line limit reached. Remaining records omitted.")


def _utc(dt, fraction=""):
    return dt.isoformat(timespec="seconds").split("+")[0] + "." + instants.fraction(fraction) + "Z"


_PREFIX = re.compile(
    r"(?P<stamp>[A-Z][a-z]{2} +[0-9]{1,2} [0-9:]{8}|[0-9]{4}-[0-9-]{5}T\S{8,40}) +"
    r"(?P<host>[A-Za-z0-9_.:-]{1,255}) +(?P<app>sshd(?:-session)?|login|su|sudo|systemd-logind)"
    r"(?:\[(?P<pid>[0-9]{1,10})\])?: +(?P<message>.*)")
_ISO = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
                  r"(?:\.([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?")
_SSH = re.compile(r"(Accepted|Failed) (password|publickey|keyboard-interactive(?:/pam)?|none|hostbased)"
                  rf" for (invalid user )?({_ACCOUNT}) from (\S{{1,48}}) port ([0-9]{{1,5}})(?: |$)")
_PAM = re.compile(r"pam_unix\((sshd|sudo|su|su-l|login):session\): session (opened|closed)"
                  rf" for user ({_ACCOUNT})(?:\(uid=([0-9]{{1,10}})\))?(?: |$)")


def _log_time(stamp, meta, warn, loc):
    meta["Recorded timestamp"] = stamp
    meta["Time basis"] = "Recorded wall time"
    if stamp[0].isalpha():
        meta["Time status"] = "Year and offset unknown"
        return
    try:
        match = _ISO.fullmatch(stamp)
        if not match:
            raise ValueError
        local, fraction, offset = match.groups()
        fraction = fraction or ""
        if not offset:
            meta["Time status"] = "Offset unknown"
            return
        dt = datetime.fromisoformat(local + offset).astimezone(timezone.utc)
        if dt.year < 1601:
            meta["Time status"] = "Outside UTC range"
            warn(loc + " · timestamp outside supported range")
            return
    except (ValueError, OverflowError):
        meta["Time status"] = "Invalid timestamp"
        warn(loc + " · invalid timestamp")
        return
    meta.update({"UTC offset": offset, "Time basis": "Recorded ISO timestamp with explicit offset"})
    if offset == "-00:00":
        meta["Time basis"] = "RFC 3339 UTC instant · local offset unknown"
    return _utc(dt, fraction)


def auth(stream, emit, warn, *, check):
    count = 0
    for loc, line in _lines(stream, warn, check):
        header = _PREFIX.fullmatch(line)
        if not header:
            continue
        stamp, host, app, pid, message = header.groups()
        meta = {"Computer": host, "Program": app}
        if pid:
            meta["Log PID"] = pid
        if app in ("sshd", "sshd-session") and (match := _SSH.match(message)):
            result, method, invalid, user, ip, port = match.groups()
            if bool(invalid) and result == "Accepted":
                warn(loc + " · contradictory SSH outcome")
                continue
            action = "SSH authentication " + result.lower()
            meta.update({"Method": method, "Invalid user reported": bool(invalid),
                         "Context": "An authentication result alone does not establish a session."})
            try:
                if not 1 <= int(port) <= 65535 or "%" in ip:
                    raise ValueError
                ipaddress.ip_address(ip)
                meta.update({"SourceIp": ip, "SourcePort": int(port)})
            except ValueError:
                warn(loc + " · SSH endpoint omitted")
        elif (match := _PAM.match(message)):
            service, verb, user, uid = match.groups()
            if service.removesuffix("-l") != app.removesuffix("-session"):
                warn(loc + " · inconsistent PAM service")
                continue
            action = "PAM session " + verb
            if uid:
                meta["UID"] = uid
        elif app == "systemd-logind" and (match := re.fullmatch(
                rf"New session ([A-Za-z0-9_-]{{1,32}}) of user ({_ACCOUNT})\.", message)):
            session, user = match.groups()
            meta["Session ID"] = session
            action = "Login session reported"
        else:
            continue
        meta["User"] = user
        when = _log_time(stamp, meta, warn, loc)
        emit(user, action, loc, meta, time=when)
        count += 1
    if not count:
        warn("No supported authentication or session messages found.")


def _text(value, maximum=255):
    return isinstance(value, str) and 0 < len(value) <= maximum and value.isprintable()


def utmp_time(seconds, micros):
    if 0 < seconds < 2**31 and 0 <= micros < 1_000_000:
        return _utc(datetime(1970, 1, 1) + timedelta(seconds=seconds), f"{micros:06d}")


def sessions(stream, emit, warn, *, check, filename):
    """Linux glibc little-endian 384-byte utmp records, including 32-bit timeval."""
    failed = filename.startswith("btmp")
    for i in range(_MAX):
        check()
        block = stream.read(384)
        if not block:
            return
        loc = f"Record {i+1} · byte offset {384*i}"
        if len(block) < 384:
            warn(loc + " · incomplete login record")
            return
        kind, pid = struct.unpack_from("<h2xi", block)
        if kind in (0, 1, 5, 6, 9) and not failed:
            continue
        marker = None if failed else CLOCK_TYPES.get(kind)
        if not marker and (kind not in ((6, 7) if failed else (2, 7, 8)) or pid < 0):
            warn(loc + " · unsupported login record or layout")
            continue
        seconds, micros = struct.unpack_from("<ii", block, 340)
        when = utmp_time(seconds, micros)
        meta = {"Record type": kind, "Layout": "Linux utmp · 384 bytes · little-endian",
                "Unix seconds": seconds, "Microseconds": micros, "Time basis": "ut_tv · Unix UTC"}
        if marker:
            meta.update({"Clock marker": marker, "Record number": i+1, "Byte offset": 384*i,
                         "Precision": "Microseconds", "Context": "Clock reading only. Verify adjacent wtmp records."})
            if when is None:
                meta["Time status"] = "Invalid or unset clock reading"
                warn(loc + " · unresolved " + marker + " reading")
            emit(marker, CLOCK_READING, loc, meta, time=when)
            continue
        meta["Log PID"] = pid
        for label, raw in (("Terminal", block[8:40]), ("User", block[44:76]), ("Remote host", block[76:332])):
            value = raw.partition(b"\0")[0].decode("utf-8", "replace")
            if value and _text(value, 256) and "\ufffd" not in value:
                meta[label] = value
        if when is None:
            meta["Time status"] = "Invalid or unset login clock"
            warn(loc + " · unresolved login time")
        action = "Failed login recorded" if failed else {
            2: "Boot recorded", 7: "Login recorded", 8: "Session end recorded"}[kind]
        emit(meta.get("User") or meta.get("Terminal") or action, action, loc, meta, time=when)
    if stream.read(1):
        warn("Login record limit reached.")


def lastlog(stream, emit, warn, *, check):
    """glibc x86-64 lastlog, indexed by numeric UID. Empty slots are sparse holes."""
    slot = struct.Struct("<I32s256s")
    size = stream.seek(0, 2)
    if size % slot.size:
        warn("Unexpected lastlog length. Expected whole 292-byte slots. No UID mapping attempted.")
        return
    stream.seek(0)
    count = size // slot.size
    for uid in range(min(count, _MAX)):
        check()
        raw = stream.read(slot.size)
        if len(raw) != slot.size:
            warn("Short lastlog read. Remaining slots omitted.")
            return
        if not raw.strip(b"\0"):
            continue
        seconds, terminal, host = slot.unpack(raw)
        loc = f"Slot {uid} · byte offset {uid*slot.size}"
        meta = {"Layout": "Linux lastlog · 292 bytes · little-endian", "UID": uid,
                "Time basis": "ll_time · Unix UTC", "Unix seconds": seconds, "Precision": "seconds",
                "Context": "Latest recorded slot only. UID reuse and incomplete updates are possible. Verify the account separately."}
        for field, data in (("Terminal", terminal), ("Remote host", host)):
            value = data.partition(b"\0")[0]
            if not value:
                continue
            text = value.decode("utf-8", "replace")
            if _text(text, 256) and "\ufffd" not in text:
                meta[field] = text
            else:
                warn(loc + " · unreadable " + field.lower() + " omitted")
        when = None
        if seconds:
            when = _utc(datetime(1970, 1, 1) + timedelta(seconds=seconds))
        else:
            meta["Time status"] = "Unset lastlog clock"
            warn(loc + " · unset clock in nonempty slot")
        emit(f"UID {uid}", "Last login slot recorded", loc, meta, time=when)
    if count > _MAX:
        warn("Lastlog slot limit reached. Higher UID slots omitted.")


def _lastlog2_rows(db, warn, check):
    """util-linux liblastlog2, one replaceable entry keyed by account name."""
    columns = downloads._columns(db, "Lastlog2")
    required = {"name": "TEXT", "time": "INTEGER", "tty": "TEXT", "remotehost": "TEXT", "service": "TEXT"}
    schema = {name.lower(): (kind.upper(), pk) for _, name, kind, _, _, pk, _ in
              db.execute("PRAGMA main.table_xinfo(Lastlog2)") if isinstance(kind, str)}
    if columns != required.keys() or any(schema.get(k) != (t, int(k == "name")) for k, t in required.items()):
        raise ValueError("Unsupported Lastlog2 schema or ambiguous primary key")
    # Limit each field before returning it to Python. Keep NULL and empty
    # optional values distinct from invalid storage classes or oversized data.
    text = ", ".join(f"CASE WHEN {col} IS NULL THEN NULL "
                     f"WHEN typeof({col})='text' AND length(CAST({col} AS BLOB))<=1024 THEN {col} ELSE 0 END"
                     for col in ("Name", "TTY", "RemoteHost", "Service"))
    query = f"""SELECT rowid, CASE WHEN typeof(Time)='integer' THEN Time END, {text}
                FROM main.Lastlog2 NOT INDEXED ORDER BY rowid LIMIT ?"""
    for index, (rid, seconds, user, *optional) in enumerate(db.execute(query, (_MAX+1,))):
        check()
        if index == _MAX:
            warn("Lastlog2 row limit reached. Remaining rows omitted.")
            break
        loc = f"Lastlog2 · rowid {rid}"
        if not _text(user) or user.strip() != user:
            warn(loc + " · missing or invalid account name. Row omitted.")
            continue
        meta = {"User": user, "Time basis": "Lastlog2.Time · Unix UTC", "Precision": "seconds",
                "Database view": "Main database only · WAL excluded",
                "Context": "Account snapshot only. Entries can be imported or edited. "
                           "Verify the account, session and remote host separately."}
        for label, value in zip(("Terminal", "Remote host", "PAM service"), optional):
            if value is None or value == "":
                continue
            if _text(value, 256):
                meta[label] = value
            else:
                warn(loc + " · invalid or oversized " + label.lower() + " omitted")
        when = None
        if seconds is not None:
            meta["Unix seconds"] = seconds
            if 0 < seconds < 253402300800:
                when = _utc(datetime(1970, 1, 1) + timedelta(seconds=seconds))
        if when is None:
            meta["Time status"] = "Missing or non-integer time" if seconds is None else "Nonpositive or out of range"
            warn(loc + " · unresolved lastlog2 time")
        yield user, LASTLOG2_ACTION, loc, meta, when


def lastlog2(stream, emit, warn, *, check):
    artifact_databases._database(stream, emit, warn, check, _lastlog2_rows)


_CONFIG = {"Time basis": "Undated configuration snapshot",
           "Context": "A configuration does not establish enablement, execution or persistence."}


def service(stream, emit, warn, *, check, filename):
    # Read individual files only. Do not resolve specifiers, drop-ins or continuations.
    section = None
    meta = dict(_CONFIG)
    running = False
    anchor = None
    for loc, text in _lines(stream, warn, check):
        line = text.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if running or line.endswith("\\"):
            if not running:
                warn(loc + " · multiline directive omitted")
            running = line.endswith("\\")
            continue
        if line.startswith("["):
            section = line
            if section == "[Service]" and not anchor:
                anchor = loc
            continue
        key, eq, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not eq or section != "[Service]":
            continue
        if key == "ExecStart" and value:
            meta["ExecStart present"] = True
        if key in ("Type", "User", "Group", "Restart") and re.fullmatch(_ACCOUNT, value):
            if key in meta:
                warn(loc + " · repeated service directive")
                meta[key] = None
            else:
                meta[key] = value
    if not anchor:
        raise ValueError("No [Service] section found")
    emit(filename, "systemd service configured", anchor, {k: v for k, v in meta.items() if v is not None})


def cron(stream, emit, warn, *, check, filename):
    for loc, text in _lines(stream, warn, check):
        line = text.strip()
        if not line or line.startswith("#") or re.match(r"[A-Za-z_][A-Za-z_0-9]*\s*=", line):
            continue
        width = 1 if line.startswith("@") else 5
        fields = line.split(None, width+2)
        if len(fields) != width+2 or not re.fullmatch(_ACCOUNT, fields[width]) or not (
                width == 1 and fields[0] in ("@reboot", "@yearly", "@annually", "@monthly",
                                             "@weekly", "@daily", "@midnight", "@hourly") or
                width == 5 and all(re.fullmatch(r"[0-9*,/-]{1,80}", word) for word in fields[:5])):
            warn(loc + " · unsupported system cron entry")
            continue
        emit(filename, "System cron entry recorded", loc,
             {**_CONFIG, "Schedule": " ".join(fields[:width]), "User": fields[width]})


_DPKG_ACTIONS = {"install", "upgrade", "configure", "trigproc", "disappear", "remove", "purge", "status"}
_DPKG_STATES = {"not-installed", "config-files", "half-installed", "unpacked", "half-configured",
                "triggers-awaited", "triggers-pending", "installed"}
_PACKAGE = re.compile(r"([a-z0-9][a-z0-9+.-]{1,254})(?::([a-z0-9][a-z0-9-]{0,62}))?")
_VERSION = re.compile(r"(?:<none>|[0-9][A-Za-z0-9.+:~-]{0,254})")


def dpkg(stream, emit, warn, *, check):
    """Keep dpkg action and status rows separate, including identical local clocks."""
    for loc, text in _lines(stream, warn, check):
        parts = text.split(" ", 5)
        if not text or len(parts) >= 3 and parts[2] in ("startup", "conffile"):
            continue
        if len(parts) != 6 or parts[2] not in _DPKG_ACTIONS:
            warn(loc + " · unsupported dpkg record")
            continue
        date, clock, action, a, b, c = parts
        status = action == "status"
        pkg = _PACKAGE.fullmatch(b if status else a)
        if (not pkg or status and a not in _DPKG_STATES or not _VERSION.fullmatch(c)
                or not status and not _VERSION.fullmatch(b)):
            warn(loc + " · invalid dpkg fields")
            continue
        stamp = date + " " + clock
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}", stamp):
            warn(loc + " · unsupported dpkg timestamp")
            continue
        meta = {"Package": pkg[1], "Installed version": c if status else b,
                "Recorded timestamp": stamp, "Time basis": "dpkg local wall time", "Precision": "Seconds",
                "Time status": "Offset unknown",
                "Context": "Actions and reported states are distinct. Verify completion and execution separately."}
        try:
            datetime.fromisoformat(stamp)
        except ValueError:
            meta["Time status"] = "Invalid timestamp"
            warn(loc + " · invalid dpkg timestamp")
        if pkg[2]:
            meta["Architecture"] = pkg[2]
        if status:
            meta["Package state"] = a
        else:
            meta["Available version"] = c
        emit(pkg[0], "dpkg " + action + " recorded", loc, meta)


class _Unique(dict):
    def __setitem__(self, key, value):
        if not isinstance(key, str) or key in self:
            raise ValueError("Duplicate or invalid plist key")
        super().__setitem__(key, value)


def launch(stream, emit, warn, *, check, filename):
    check()
    raw = stream.read(1024**2 + 1)
    if len(raw) > 1024**2:
        raise ValueError("Launch plist exceeds 1 MiB")
    try:
        if not raw.startswith(b"bplist"):
            launchd.check_xml(raw)
        data = plistlib.loads(raw, dict_type=_Unique)
    except (ValueError, ExpatError, plistlib.InvalidFileException, OverflowError, RecursionError,
            TypeError, IndexError, struct.error):
        raise ValueError("Malformed launch plist or duplicate key") from None
    if not isinstance(data, dict) or not _text(data.get("Label")):
        raise ValueError("Missing or invalid launch label")
    meta = {**_CONFIG, "Label": data["Label"], "Encoding": "Binary plist" if raw.startswith(b"bplist") else "XML plist"}
    if _text(data.get("UserName")):
        meta["User"] = data["UserName"]
    for key in ("RunAtLoad", "Disabled", "KeepAlive"):
        if type(data.get(key)) is bool:
            meta[key] = data[key]
        elif key == "KeepAlive" and isinstance(data.get(key), dict):
            meta[key] = "Conditional"
        elif key in data:
            warn(key + " · unsupported value")
    for key in ("StartInterval", "StartCalendarInterval", "Program", "ProgramArguments"):
        if key in data:
            meta[key + " present"] = True
    emit(filename, "launchd job configured", "Root dictionary · Label", meta)
    launchd.schedules(data, meta["Encoding"], filename, emit, warn, check)


def _apple_time(raw, meta):
    """Preserve the SQLite number and convert its round-trip decimal without rounding."""
    if type(raw) not in (int, float) or not math.isfinite(raw):
        return None
    meta["Recorded timestamp"] = str(raw)
    if -63113904000 <= raw < 252423993600:
        ticks = Decimal(str(raw)) * 1_000_000_000
        if ticks == int(ticks):
            seconds, fraction = divmod(int(ticks), 1_000_000_000)
            instant = datetime(2001, 1, 1) + timedelta(seconds=seconds)
            if instant.year >= 1601:
                return _utc(instant, f"{fraction:09d}")


def _events(db, warn, check):
    yield from quarantine_events.events(db, warn, check, limit=_MAX, convert_time=_apple_time)


def quarantine(stream, emit, warn, *, check):
    artifact_databases._database(stream, emit, warn, check, _events)


def _safari_columns(db, table, required):
    columns = downloads._columns(db, table)
    # A single integer rowid alias gives an unambiguous locator and bounded item lookup.
    primary = [(name.lower(), kind.upper()) for _, name, kind, _, _, pk, _ in
               db.execute(f"PRAGMA main.table_xinfo({table})") if pk and isinstance(kind, str)]
    if (not required <= columns or primary != [("id", "INTEGER")]
            or any(row[3] == "pk" for row in db.execute(f"PRAGMA main.index_list({table})"))):
        raise ValueError("Unsupported Safari " + table + " schema or ambiguous primary key")
    return columns


def _safari_rows(db, warn, check):
    from .indicator_fields import url_host

    visits = _safari_columns(db, "history_visits", {"id", "history_item", "visit_time"})
    _safari_columns(db, "history_items", {"id", "url"})
    flags = {"load_successful": "Load successful flag", "synthesized": "Synthesized flag"}
    optional = ", ".join(
        f"CASE WHEN typeof(v.{name}) IN ('integer','null') THEN v.{name} ELSE -1 END"
        if name in visits else "NULL" for name in flags)
    query = f"""SELECT v.id, CASE WHEN typeof(v.history_item)='integer' THEN v.history_item END,
                       CASE WHEN typeof(v.visit_time) IN ('integer','real') THEN v.visit_time END, i.id,
                       CASE WHEN length(CAST(i.url AS BLOB))<=65536 THEN i.url END, {optional}
                FROM main.history_visits v LEFT JOIN main.history_items i
                ON typeof(v.history_item)='integer' AND i.id=v.history_item
                ORDER BY v.id LIMIT ?"""
    for index, (visit, reference, raw, item, url, *values) in enumerate(db.execute(query, (_MAX+1,))):
        check()
        if index == _MAX:
            warn("Safari visit limit reached. Remaining rows omitted.")
            break
        loc = f"history_visits.id={visit}"
        meta = {"Visit ID": str(visit), "Database view": "Main database only · WAL excluded",
                "Time basis": "visit_time · seconds since 2001-01-01 UTC",
                "Context": "A history row alone cannot establish interaction, a connection or the device of origin."}
        if type(reference) is int:
            meta["History item ID"] = str(reference)
        host = None
        if type(reference) is not int or reference != item:
            meta["Host status"] = "Unresolved history item"
            warn(loc + " · unresolved history item")
        else:
            loc += f" · history_items.id={item}"
            if not isinstance(url, str) or not url or not url.isprintable():
                meta["Host status"] = "Missing, invalid or oversized URL"
            elif not re.match(r"https?://", url, re.I | re.ASCII):
                meta["Host status"] = "Outside HTTP and HTTPS scope"
            else:
                meta["Scheme"] = url.partition(":")[0].lower()
                host = url_host(url)
                if host:
                    meta["Web host"] = host
                else:
                    meta["Host status"] = "Invalid HTTP or HTTPS host"
            if not host and meta["Host status"] != "Outside HTTP and HTTPS scope":
                warn(loc + " · " + meta["Host status"])
        for label, value in zip(flags.values(), values):
            if type(value) is int and value in (0, 1):
                meta[label] = value
            elif value is not None:
                warn(loc + " · invalid " + label)
        when = _apple_time(raw, meta)
        if type(raw) is float:
            meta["Date bits"] = struct.pack(">d", raw).hex()
        if not when:
            meta["Time status"] = "Missing, outside range, invalid or finer than 1 ns"
            warn(loc + " · unresolved Safari timestamp")
        yield host or f"Safari visit {visit}", SAFARI_VISIT, loc, meta, when


def safari(stream, emit, warn, *, check):
    artifact_databases._database(stream, emit, warn, check, _safari_rows)


READERS = {unix_accounts.PASSWD: unix_accounts.passwd, unix_accounts.DSLOCAL: unix_accounts.dslocal,
           AUTH: auth, AUDIT: linux_audit.read, SESSIONS: sessions, LASTLOG: lastlog, SERVICE: service, CRON: cron,
           clock_settings.LINUX: clock_settings.linux,
           configured_names.LINUX: configured_names.linux, configured_names.MACOS: configured_names.macos,
           SAFARI: safari, DOWNLOADS: safari_downloads.read, JOURNAL: journal_export.read, LASTLOG2: lastlog2,
           RELEASE: os_release.linux, SYSTEM_VERSION: os_release.macos,
           hosts_file.KIND: hosts_file.read, systemd_timers.KIND: systemd_timers.read,
           mac_crashes.KIND: mac_crashes.read,
           mac_interfaces.KIND: mac_interfaces.read, PRIVACY: tcc.read, FSEVENTS: fsevents.read, NATIVE_JOURNAL: native_journal.read,
           LAUNCH: launch, QUARANTINE: quarantine, DPKG: dpkg, INSTALL: install_history.read}
