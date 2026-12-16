"""Bounded, read-only Sysmon correlations. A Windows path is not a file ID.

Match activity within a computer and process GUID before grouping recurring
observations by image. Keep only the fields needed to check and explain links.
"""
import ipaddress
import json
import ntpath
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from . import case
from .leads import CoverageLimit
from .lineage import _guid, _pid, _text


MAX_EVENTS = 100_000
MAX_BYTES = 96 * 1024**2
SECOND = 10_000_000
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "cscript.exe", "wscript.exe"}
EXECUTABLE = (".exe", ".com", ".scr")


def _ticks(value):
    # Keep the seventh FILETIME digit, including for write/run ordering.
    if not isinstance(value, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z", value):
        return None
    try:
        dt = datetime.fromisoformat(value[:19])
        seconds = dt.toordinal() * 86400 + dt.hour * 3600 + dt.minute * 60 + dt.second
        return seconds * SECOND + int(value[20:-1].ljust(7, "0"))
    except ValueError:
        return None


def _path(value):
    value = value.replace("/", "\\")
    if (len(value) > 1024 or not value.isprintable() or not re.match(r"^[A-Za-z]:\\", value)
            or re.search(r'[<>:"|?*]', value[3:])):
        return ""
    return value if all(p and not p.endswith((" ", ".")) for p in value[3:].split("\\")) else ""


def _location(image):
    """Return 2 for atypical paths, 1 for common per-user app trees, 0 for installed apps."""
    rel = image[3:].casefold()
    if rel.startswith(("windows\\temp\\", "temp\\")) or "\\temp\\" in rel:
        return 2
    if rel.startswith(("windows\\", "program files\\", "program files (x86)\\")):
        return 0
    if ("\\appdata\\local\\" in rel and rel.count("\\") > 4
            or rel.startswith("programdata\\") and rel.count("\\") > 1):
        return 1
    return 2


def _endpoint(d):
    port = _text(d, "DestinationPort")
    if (str(d.get("Initiated")).casefold() not in ("true", "1")
            or _text(d, "Protocol").casefold() != "tcp" or not re.fullmatch("[0-9]{1,5}", port)
            or not 1 <= int(port) <= 65535):
        return ""
    value = _text(d, "DestinationIp")
    if "%" in value or len(value) > 45:
        return ""
    try:
        ip = ipaddress.ip_address(value)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            return ""
        source = _text(d, "SourceIp")
        if source and source != "-":
            src = ipaddress.ip_address(source)
            if ip == (getattr(src, "ipv4_mapped", None) or src):
                return ""
    except ValueError:
        return ""
    return f"[{ip}]:{int(port)}" if ip.version == 6 else f"{ip}:{int(port)}"


@dataclass
class _Process:
    pid: str
    image: str
    start: tuple = ()
    stop: int = 0
    ambiguous: bool = False

    def live(self, when):
        return (not self.ambiguous and (not self.start or self.start[0] < when)
                and (not self.stop or when < self.stop))


def _load(db, check):
    owners = {}
    rows = []
    count = size = 0
    sql = """SELECT e.id,e.time,e.details FROM sources s
             CROSS JOIN events e ON e.source_id=s.id WHERE s.kind=?"""
    for i, (eid, stamp, raw) in enumerate(db.execute(sql, (case.EVENTS,))):
        if i % 256 == 0:
            check()
        if not isinstance(raw, str) or not 0 < eid < 2**53:
            continue
        try:
            d = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(d, dict) or _text(d, "Provider").casefold() != "microsoft-windows-sysmon":
            continue
        code = _text(d, "Event ID")
        if code not in ("1", "3", "5", "11"):
            continue
        count += 1
        size += len(raw.encode("utf-8"))
        if count > MAX_EVENTS or size > MAX_BYTES:
            raise CoverageLimit(f"Sysmon process checks cover at most {MAX_EVENTS:,} relevant rows "
                                f"and {MAX_BYTES // 1024**2} MiB of their metadata.")
        host, guid = _text(d, "Computer").casefold(), _guid(d.get("ProcessGuid"))
        if not host or host == "-" or len(host) > 255 or not host.isprintable():
            continue
        owner = (host, guid)
        pid, image, when = _pid(d, "ProcessId"), _path(_text(d, "Image")), _ticks(stamp)
        if code == "11":
            detail = _path(_text(d, "TargetFilename"))
            if not detail.casefold().endswith(EXECUTABLE):
                continue
        if not guid or not image or pid in ("", "0") or when is None:
            # An unusable launch cannot justify a missing-launch fallback.
            if guid and code in ("1", "5"):
                owners.setdefault(owner, _Process("", "")).ambiguous = True
            # Even a write without a usable owner breaks the previous link.
            if code == "11" and when is not None:
                rows.append((when, eid, code, (host, ""), detail))
            continue
        proc = owners.setdefault(owner, _Process(pid, image))
        if proc.pid != pid or proc.image.casefold() != image.casefold():
            proc.ambiguous = True
        if code == "5":
            proc.stop = min(proc.stop or when, when)
            continue
        if code == "1":
            if proc.start:
                proc.ambiguous = True
            proc.start = (when, eid)
            detail = (_guid(d.get("ParentProcessGuid")), _pid(d, "ParentProcessId"),
                      _path(_text(d, "ParentImage")))
        elif code == "3":
            detail = _endpoint(d)
        if detail:
            rows.append((when, eid, code, owner, detail))
    # A concurrent write blocks a prior write regardless of ingestion order.
    rows.sort(key=lambda row: (row[0], row[2] != "11", row[1]))
    return owners, rows


@dataclass
class _Group:
    count: int = 0
    ids: list = field(default_factory=list)
    examples: list = field(default_factory=list)

    def add(self, label, *ids):
        self.count += 1
        more = [i for i in ids if i not in self.ids]
        if len(self.ids) + len(more) <= 12:
            self.ids.extend(more)
            if label and len(self.examples) < 3 and label not in self.examples:
                self.examples.append(label)


def _display_path(image):
    """Group recurring temporary GUID folders only after the exact path join."""
    folder, name = ntpath.split(image)
    root, leaf = ntpath.split(folder)
    if ntpath.basename(root).casefold() == "temp" and _guid(leaf):
        return ntpath.join(root, "{GUID}", name)
    return image


def detect(db, emit, check):
    """Emit findings only after validating all available identities and lifetimes."""
    check()
    owners, rows = _load(db, check)
    groups = defaultdict(_Group)
    unanchored = defaultdict(dict)
    writes = {}
    for i, (when, eid, code, owner, detail) in enumerate(rows):
        if i % 256 == 0:
            check()
        host, guid = owner
        if code == "11":
            # Keep only the most recent write. A tie or invalid writer must
            # block any older write from being attributed to this launch.
            key = (host, detail.casefold())
            valid = guid and owners[owner].live(when) and writes.get(key, (None,))[0] != when
            writes[key] = (when, eid if valid else None, guid)
            continue
        proc = owners[owner]
        image = proc.image
        folded = image.casefold()
        if proc.ambiguous or (proc.start and proc.stop and proc.start[0] >= proc.stop):
            continue
        if code == "1":
            if _location(image) == 2 and (host, folded) in writes:
                then, writer, writer_guid = writes[host, folded]
                if writer and writer_guid != guid and 0 < when - then <= 3600 * SECOND:
                    groups["write-then-run", host, _display_path(image)].add("", eid, writer)
            parent_guid, parent_pid, parent_image = detail
            parent = owners.get((host, parent_guid))
            if (ntpath.basename(folded) in SHELLS and parent and parent.start and parent.live(when)
                    and parent.pid == parent_pid and parent.image.casefold() == parent_image.casefold()
                    and _location(parent.image)):
                groups["process-shell", host, parent.image].add(ntpath.basename(image), parent.start[1], eid)
            continue
        if not proc.live(when):
            continue
        if code == "3":
            location = _location(image)
            uncommon = not detail.endswith((":80", ":443"))
            if not location and ntpath.basename(folded) not in SHELLS:
                continue
            if not proc.start:
                if location:
                    unanchored[owner, detail].setdefault(when, eid)
            elif location == 2 or uncommon:
                groups["process-tcp", host, image].add(detail, proc.start[1], eid)
    for i, (((host, guid), endpoint), records) in enumerate(unanchored.items()):
        if i % 256 == 0:
            check()
        if len(records) >= 3:
            image = owners[host, guid].image
            group = groups["recurrent-tcp", host, image]
            group.add(endpoint, *list(records.values())[:3])
            group.count += len(records) - 1

    for (rule, host, image), group in groups.items():
        check()
        label = ", ".join(group.examples)
        plural = "" if group.count == 1 else "s"
        if rule == "process-shell":
            title = "Executable launched a shell"
            fact = f"{group.count} child shell start{plural}, including {label}"
            limit = "Automation and application installers can also launch shells."
        elif rule == "process-tcp":
            title = "Process started and initiated TCP"
            fact = f"{group.count} outbound TCP observation{plural}, including {label}"
            limit = "A connection record does not establish the purpose or contents of traffic."
        elif rule == "recurrent-tcp":
            title = "Repeated outbound TCP without a recorded start"
            fact = f"{group.count} repeated outbound TCP observations, including {label}"
            limit = "Each series shares a process GUID, PID and image but lacks a matching launch record."
        else:
            title = "Executable written before launch"
            fact = f"{group.count} start{plural} within an hour of creation or overwrite at the same path"
            limit = "Installers also write and run programs, and the path alone cannot verify file contents."
        emit(rule, title, f"{host} • {image} — {fact}.", limit, group.ids)
