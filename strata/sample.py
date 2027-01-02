"""Small synthetic binary fixtures for the demo. No real case data."""
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from struct import pack, pack_into

from . import memory, sample_evtx, sample_registry
from .readers import EPOCH, LINK


hive = sample_registry.ntuser


def stamp(clock):
    delta = datetime.fromisoformat("2026-03-12T" + clock).replace(tzinfo=timezone.utc) - EPOCH
    return int(delta.total_seconds()) * 10_000_000


def wide(text):
    return text.encode("utf-16-le")


def align(n):
    return (n + 7) & ~7


def usn(name, file, mask, clock, number=1, seq=3, parent=5, directory=False):
    text = wide(name)
    size = align(60 + len(text))
    return (pack("<IHHQQqQIIIIHH", size, 2, 0, file | seq << 48, parent | 1 << 48,
                 number, stamp(clock), mask, 0, 0, 16 if directory else 32, len(text), 60) + text).ljust(size, b"\0")


def usn3(name, file_id, parent_id, number=1, mask=0x100, ticks=None):
    text = wide(name)
    size = align(76 + len(text))
    return (pack("<IHH16s16sqQIIIIHH", size, 3, 0, file_id, parent_id, number,
                 stamp("12:00") if ticks is None else ticks, mask, 0, 0, 32, len(text), 76) + text).ljust(size, b"\0")


def capture():
    """Exact nanoseconds around an undated pcapng simple packet, no live capture."""
    def block(kind, body):
        body += bytes(-len(body) % 4)
        return pack("<II", kind, len(body)+12) + body + pack("<I", len(body)+12)

    section = block(0x0a0d0d0a, pack("<IHHq", 0x1a2b3c4d, 1, 0, -1))
    options = pack("<HHB3xHHqHH", 9, 1, 9, 14, 8, -2, 0, 0)
    interface = block(1, pack("<HHI", 101, 0, 0)+options)
    body = b"OMIT_SYNTHETIC_BODY"
    udp = pack(">HHHH", 40000, 40001, 8+len(body), 0) + body
    frame = pack(">BBHHHBBHII", 69, 0, 20+len(udp), 1, 0, 64, 17, 0, 0xc0000201, 0xc0000202) + udp
    size = len(frame)

    def enhanced(ns):
        high, low = divmod(1_700_000_002_000_000_000 + ns, 1 << 32)
        return block(6, pack("<5I", 0, high, low, size, size) + frame)

    return section + interface + enhanced(100) + enhanced(101) + block(3, pack("<I", size)+frame) + enhanced(102)


def _resident(code, value, instance, name=""):
    label = wide(name)
    start = align(24 + len(label))
    n = align(start + len(value))
    head = pack("<IIBBHHHIHBB", code, n, 0, len(label)//2, 24 if name else 0, 0, instance,
                len(value), start, 0, 0)
    return ((head + label).ljust(start, b"\0") + value).ljust(n, b"\0")


def _block(index, seq, directory, attributes, base=0):
    block = bytearray(1024)
    data = attributes + b"\xff" * 4 + bytes(4)
    assert 56 + len(data) <= 1022
    pack_into("<4sHHQHHHHIIQ", block, 0, b"FILE", 48, 3, 0, seq, 0 if base else 1, 56,
              3 if directory else 1, 56 + len(data), 1024, base)
    pack_into("<I", block, 44, index)
    block[56:56+len(data)] = data
    block[50:52] = block[510:512]
    block[48:50] = block[510:512] = block[1022:1024] = b"ab"
    return block


def file_record(index, name, clock, seq=3, parent=5, directory=False, zone=None, *, attribute_list=None):
    times = pack("<4Q", *[stamp(clock)] * 4)
    fn = pack("<Q", parent | 1 << 48) + times + bytes(24) + bytes([len(wide(name))//2, 1]) + wide(name)
    data = _resident(16, times + bytes(40), 0)
    if attribute_list is not None:
        data += _resident(32, attribute_list, 2)
    data += _resident(48, fn, 1)
    if zone:
        data += _resident(128, zone, 2, "Zone.Identifier")
    return _block(index, seq, directory, data)


def reparse_record(index, target, label, *, name="Alias", mount=False, relative=False, reverse=False,
                   directory=None, alias=None, point=None, flags=0x400, extra=b""):
    """Synthetic FILE with a resident reparse value, independent of the host filesystem."""
    directory = mount if directory is None else directory
    tag = 0xA0000003 if mount else 0xA000000C
    times = pack("<4Q", *[stamp("10:00:01")]*4)
    attrs = _resident(16, times + pack("<I", flags) + bytes(36), 0)
    for i, item in enumerate((name, alias) if alias else (name,), 1):
        fn = pack("<Q", 5 | 1 << 48) + times + bytes(16) + pack("<II", flags, tag)
        attrs += _resident(48, fn + bytes([len(wide(item))//2, 1]) + wide(item), i)
    if point is None:
        sub, text = wide(target), wide(label)
        strings = (text + bytes(2) + sub if reverse else sub + bytes(2) + text) + bytes(2)
        data = pack("<4H", len(text)+2 if reverse else 0, len(sub), 0 if reverse else len(sub)+2, len(text))
        data += (b"" if mount else pack("<I", int(relative))) + strings
        point = pack("<IHH", tag, len(data), 0) + data
    return _block(index, 3, directory, attrs + _resident(192, point, 3) + extra)


def _receipt(index, extension, name, content):
    # Two FILE segments, one logical file. The stream is in the extension.
    base = index | 3 << 48
    owner = extension | 2 << 48
    def entry(kind, instance, ref, label=""):
        length = align(26 + len(wide(label)))
        head = pack("<IHBBQQH", kind, length, len(label), 26, 0, ref, instance)
        return (head + wide(label)).ljust(length, b"\0")
    listing = entry(16, 0, base) + entry(48, 1, base) + entry(128, 0, owner, "Zone.Identifier")
    first = file_record(index, name, "08:04:15", attribute_list=listing)
    other = _block(extension, 2, False, _resident(128, content, 0, "Zone.Identifier"), base)
    return first, other


def link(target):
    return (LINK + pack("<II", 136, 32) + bytes(48) + pack("<H", len(wide(target))//2)
            + wide(target) + bytes(4))


def tracked_link(target, number):
    """Two links may record a common target on a volume with many objects."""
    from uuid import UUID

    volume = pack("<4I", 21, 3, 0x71DE083A, 16) + b"DATA\0"
    path = target.encode("ascii") + b"\0"
    start = 28 + len(volume)
    info = pack("<7I", start+len(path)+1, 28, 1, 28, start, 0, start+len(path)) + volume + path + b"\0"
    tracker = pack("<4I16s", 96, 0xA0000003, 88, 0, b"LAB-DESK")
    pair = (UUID("10000000-4aca-4b38-ad68-340000000015").bytes_le
            + UUID(f"20000000-40a1-4cb6-bc19-{number:012d}").bytes_le)
    header = LINK + pack("<IIQQQII", 0x82, 32, stamp("08:04:15"), 0, stamp("09:38:20"), 8712, 0)
    return header + pack("<I", 1) + bytes(12) + info + tracker + pair * 2 + bytes(4)


def bin_item(path, clock):
    value = wide(path + "\0")
    return pack("<QQQI", 2, 8712, stamp(clock), len(value)//2) + value


def _tasks(root):
    folder = root / "Windows" / "System32" / "Tasks" / "Northwind"
    folder.mkdir(parents=True)
    for title, enabled, image in (("Daily report", "true", "report.exe"), ("Old cleanup", "false", "tidy.exe")):
        repeat = ("<Repetition><Interval>PT1H</Interval><Duration>PT8H</Duration>"
                  "<StopAtDurationEnd>false</StopAtDurationEnd></Repetition>" if enabled == "true" else "")
        xml = rf"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><URI>\Northwind\{title}</URI></RegistrationInfo>
  <Triggers><LogonTrigger>{repeat}<Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="User"><UserId>NORTHWIND\Robin</UserId></Principal></Principals>
  <Settings><Enabled>{enabled}</Enabled><Hidden>false</Hidden></Settings>
  <Actions Context="User"><Exec><Command>C:\Northwind\{image}</Command></Exec></Actions>
</Task>"""
        (folder / title).write_bytes(xml.encode("utf-16"))
    name = (("TaskName", r"\Northwind\Daily report"),)
    instance = name + (("InstanceId", "{2FA37B59-8445-422F-9903-D173C70F030E}"),
                       ("UserContext", r"NORTHWIND\Robin"))
    entries = ((110, 106, name, "2026-03-12T08:45:01.0000000Z"),
               (111, 119, instance[:2]+(("UserName", r"NORTHWIND\Robin"),), "2026-03-12T09:02:00.0050000Z"),
               (112, 100, instance, "2026-03-12T09:02:00.0150000Z"),
               (113, 129, name+(("Path", r"C:\Northwind\report.exe"), ("ProcessID", "3280"),
                                ("Priority", "7")), "2026-03-12T09:02:00.1250000Z"),
               (114, 102, instance, "2026-03-12T09:02:02.7500000Z"),
               (115, 203, name+(("ActionName", r"C:\Northwind\report.exe"), ("ResultCode", "2147942402"),
                                ("TaskInstanceId", "{6DD2B8F1-0993-4771-9CAD-75C7CEC13A49}")),
                "2026-03-12T12:20:10.0000000Z"),
               (116, 411, (), "2026-03-12T12:21:00.0000000Z"))
    (root / "Microsoft-Windows-TaskScheduler%4Operational.evtx").write_bytes(
        sample_evtx.generate(entries, scheduler=True))


def _network_session():
    # Reuse the standalone 4624 fixture and the SID from Casey's ProfileList entry.
    (number, code, fields, logged), = sample_evtx.DEMO
    sid = ("TargetUserSid", sample_registry.SID)
    target = (sid, *((key, value) for key, value in fields if key.startswith("Target")))
    subject = tuple((key.replace("Target", "Subject"), value) for key, value in target)
    creator = (("SubjectUserSid", "S-1-5-18"), ("SubjectUserName", "SYSTEM"),
               ("SubjectDomainName", "NT AUTHORITY"), ("SubjectLogonId", "0x3e7"))
    image = (("NewProcessName", r"C:\Northwind\Inventory.exe"), ("NewProcessId", "0x7ac"))
    return (
        (number, code, (sid, *fields), logged),
        (41, 4672, (*subject, ("PrivilegeList", "SeBackupPrivilege\r\n\t\tSeRestorePrivilege")),
         "2026-03-12T08:00:15.0100000Z"),
        (42, 4688, (*creator, *image, *target), "2026-03-12T08:00:19.0000000Z"),
        (43, 4634, (*target, ("LogonType", "3")), "2026-03-12T08:06:00.0000000Z"),
    )


def _remote_session():
    # After the second startup, the station disconnects and reconnects.
    # A logoff is initiated but the sample has no matching session-end event.
    sid = sample_registry.SID.rsplit("-", 1)[0] + "-1002"
    target = (("TargetUserSid", sid), ("TargetUserName", "Morgan"),
              ("TargetDomainName", "NORTHWIND"), ("TargetLogonId", "0x72bc"))
    station = (("AccountName", "Morgan"), ("AccountDomain", "NORTHWIND"), ("LogonID", "0x72bc"),
               ("ClientName", "TRAINING-02"), ("ClientAddress", "192.0.2.42"))
    return (
        (53, 4624, (*target, ("LogonType", "10"), ("IpAddress", "192.0.2.42")),
         "2026-03-12T12:00:00.0000000Z"),
        (54, 4779, (*station, ("SessionName", "RDP-Tcp#5")), "2026-03-12T12:05:00.0000000Z"),
        (55, 4778, (*station, ("SessionName", "RDP-Tcp#6")), "2026-03-12T12:10:00.0000000Z"),
        (56, 4647, target, "2026-03-12T12:15:00.0000000Z"),
    )


def _system_and_security_logs(root, security):
    # The clock went back five minutes. Security record 52 follows record 51
    # in the log even though its recorded UTC time sorts before record 51.
    old = "2026-03-12T09:14:00.1234567Z"
    new = "2026-03-12T09:09:00.1234567Z"
    process = r"C:\Windows\System32\svchost.exe"
    audit = (52, 4616, (("SubjectUserSid", "S-1-5-18"), ("SubjectUserName", "SYSTEM"),
                        ("SubjectDomainName", "NT AUTHORITY"), ("SubjectLogonId", "0x3e7"),
                        ("PreviousTime", old), ("NewTime", new),
                        ("ProcessId", "0x4c8"), ("ProcessName", process)),
             "2026-03-12T09:09:00.1250000Z")
    entries = (*_network_session(), *security, audit, *_remote_session())
    (root / "Security.evtx").write_bytes(sample_evtx.generate(entries))
    # Classic EventLog stores both names as one unnamed string array.
    # The second clock adjustment appears in the System log alone.
    entries = ((209, 6011, ((None, ["DEMO-OLD", "DEMO"]),), "2026-03-12T08:50:00.0000000Z", "EventLog"),
               (210, 1, (("NewTime", new), ("OldTime", old), ("Reason", "1"),
                         ("ProcessName", process), ("ProcessID", "1224")),
                "2026-03-12T09:09:00.1240000Z"),
               (211, 1, (("NewTime", "2026-03-12T10:14:20.1250001Z"),
                         ("OldTime", "2026-03-12T10:14:20.0000001Z"), ("Reason", "1")),
                "2026-03-12T10:14:20.1260000Z"),
               # A shutdown begins after the first observed start. At the
               # next startup EventLog reports that the last stop was unclean.
               (212, 12, (("BootMode", sample_evtx.uint32(0)),
                          ("StartTime", sample_evtx.filetime("2026-03-12T10:32:00.1234567Z"))),
                "2026-03-12T10:32:00.2000000Z"),
               (213, 13, (("StopTime", sample_evtx.filetime("2026-03-12T11:30:00.7654321Z")),),
                "2026-03-12T11:30:00.8000000Z"),
               (214, 12, (("BootMode", sample_evtx.uint32(0)),
                          ("StartTime", sample_evtx.filetime("2026-03-12T11:50:00.1234567Z"))),
                "2026-03-12T11:50:00.2000000Z"),
               (215, 6005, (), "2026-03-12T11:50:05.0000000Z", "EventLog"),
               (216, 6008, ((None, ["11:30:03 AM", "3/12/2026", "", "", "3483", "", ""]),),
                "2026-03-12T11:50:06.0000000Z", "EventLog"))
    (root / "System.evtx").write_bytes(sample_evtx.generate(
        entries, provider="Microsoft-Windows-Kernel-General", channel="System"))


def _browser(profile):
    browser = profile / "AppData/Local/Microsoft/Edge/User Data/Default"
    browser.mkdir(parents=True)
    portal = "https://intranet.northwind.invalid/"
    policy = portal + "policies/travel"
    # Capture a real committed WAL before SQLite checkpoints on close.
    # Preserve an earlier download state and two visits in the main database.
    working = browser / "working"
    with closing(sqlite3.connect(working)) as db:
        db.executescript("""
            CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
            CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
                                from_visit INTEGER, transition INTEGER, visit_duration INTEGER);
            CREATE TABLE visit_source(id INTEGER PRIMARY KEY, source INTEGER);
            CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER,
                                   end_time INTEGER, state INTEGER, received_bytes INTEGER,
                                   total_bytes INTEGER, tab_url TEXT);
            CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT);
            INSERT INTO downloads_url_chains VALUES(1, 0, 'https://example.org/docs/Travel.pdf');
        """)
        db.executemany("INSERT INTO urls VALUES (?,?,?)", (
            (7, portal, "Northwind home"),
            (19, portal + "policies", "Employee policies"),
            (26, policy, "Travel policy"),
        ))
        # Only from_visit links these pages. Each visit starts and ends its
        # own redirect chain. The first transition is typed, the rest links.
        no_redirect = 0x10000000 | 0x20000000
        address_bar = 0x02000000 | 1
        db.executemany("INSERT INTO visits VALUES (?,?,?,?,?,?)", (
            (201, 7, stamp("07:58:00") // 10, 0, no_redirect | address_bar, 45_000_000),
            (205, 19, stamp("07:58:45") // 10, 201, no_redirect, 27_000_000),
        ))
        db.execute("INSERT INTO downloads VALUES (1,?,?,NULL,0,0,8712,?)",
                   (r"C:\Documents\Travel.pdf", stamp("07:59:30") // 10, policy))
        db.commit()
        db.execute("PRAGMA journal_mode=WAL").fetchone()
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("INSERT INTO visits VALUES (211,26,?,205,?,60000000)",
                   (stamp("07:59:12") // 10, no_redirect))
        db.execute("UPDATE downloads SET end_time=?, state=1, received_bytes=8712 WHERE id=1",
                   (stamp("07:59:34") // 10,))
        db.commit()
        (browser / "History").write_bytes(working.read_bytes())
        (browser / "History-wal").write_bytes((browser / "working-wal").read_bytes())
    working.unlink()


def transfer_log():
    """Client clock with two separate SDK node timestamps and a callback."""
    def received(second):
        when = 11644473600
        epoch = stamp(f"10:20:{second}") // 10_000_000 - when
        return (f'03/12-10:20:{second}.000 4 DBG  cs Received 9: [{{"f": [{{"ts": {epoch}}}]}}]'
                ' (at ds: 7) [io.cpp:87]\n')
    return (received(10) + received(11)
            + "03/12-10:20:12.003 5 INFO Transfer (UPLOAD) starting. File: Minutes.docx [megaapi_impl.cpp:77]\n"
            + "03/12-10:20:16.409 5 DBG  Upload complete: Minutes.docx 7 [transfer.cpp:63]\n"
            + "03/12-10:20:16.555 5 INFO Transfer (UPLOAD) finished. File: Minutes.docx [megaapi_impl.cpp:77]\n").encode()


def _transcription(profile):
    lines = ("**********************", "Windows PowerShell transcript start", "Start time: 20260312090200",
             r"Username: NORTHWIND\Robin", r"RunAs User: NORTHWIND\Robin", "Machine: demo.invalid",
             r"Host Application: C:\Northwind\report.exe", "Process ID: 3280", "PSVersion: 5.1.0",
             "PSEdition: Desktop", "**********************", "**********************",
             "Command start time: 20260312090201", "**********************", "Synthetic report text",
             "**********************", "Windows PowerShell transcript end", "End time: 20260312090202",
             "**********************")
    (profile / "PowerShell_transcript.demo.invalid.sample01.20260312090200.txt").write_bytes(
        ("\r\n".join(lines) + "\r\n").encode("utf-8-sig"))
    provider = "Microsoft-Windows-Windows Defender"
    values = (("Old Value", ""), ("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Northwind\Archive = 0x0"))
    (profile / (provider + "%4Operational.evtx")).write_bytes(sample_evtx.generate(
        ((301, 5007, values, "2026-03-12T09:33:25.0000000Z"),), provider=provider, channel=provider+"/Operational"))


def generate(root):
    root.mkdir()
    _tasks(root)
    names = wide(r"\Device\HarddiskVolume42\Demo\EXAMPLE.EXE" + "\0")
    pf = bytearray(296) + names
    pack_into("<I4sII", pf, 0, 30, b"SCCA", 0, len(pf))
    pf[16:38] = wide("EXAMPLE.EXE")
    pack_into("<I", pf, 76, 0x01020304)
    pack_into("<I", pf, 84, 296)
    pack_into("<II", pf, 100, 296, len(names))
    pack_into("<Q", pf, 128, stamp("09:10:00"))
    pack_into("<I", pf, 200, 1)
    (root / "EXAMPLE.EXE-01020304.pf").write_bytes(pf)
    (root / "PcaAppLaunchDic.txt").write_bytes(b"C:\\Tools\\example.exe|2026-03-12 09:10:00.000\r\n")
    old, new = "Budget draft.xlsx", "Budget Q1.xlsx"
    names = ["$MFT", "Suppliers.csv", "Travel.pdf", "Minutes.docx", "Forecast.xlsx",
             ".", "Receipts.zip", "Contacts.csv", new, "Finance"]
    mark = (b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.org/docs/Travel.pdf\r\n"
            b"ReferrerUrl=https://intranet.northwind.invalid/policies/travel\r\n")
    receipt = (b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://assets.northwind.invalid/receipts.zip\r\n"
               b"ReferrerUrl=https://intranet.northwind.invalid/policies/travel\r\n")
    table = [file_record(i, name, "08:04:15", seq=1 if i in (5, 9) else 3,
                         directory=i in (5, 9), parent=9 if i == 8 else 5,
                         zone=mark if i == 2 else None) for i, name in enumerate(names)]
    table[6], extension = _receipt(6, len(table), names[6], receipt)
    table.append(extension)
    (root / "$MFT").write_bytes(b"".join(table))
    journal = bytearray()
    journal.extend(usn("Planning", 9, 256, "08:01:00", len(journal), seq=1, directory=True))
    for i, name in enumerate(names[1:8], 1):
        if i != 5:
            journal.extend(usn(name, i, 256, f"08:0{1+i//4}:22", len(journal)))
    for name, mask, clock in [(old, 256, "08:04:15"), (old, 2, "08:05:33"),
                              (old, 4096, "09:12:41"), (new, 8192, "09:12:41"),
                              (new, 1, "09:38:20"), (new, 0x80000000, "09:38:21")]:
        if mask == 1:
            journal.extend(usn("Planning", 9, 4096, "09:20:00", len(journal), seq=1, directory=True))
            journal.extend(usn("Finance", 9, 8192, "09:20:00", len(journal), seq=1, directory=True))
        journal.extend(usn(name, 8, mask, clock, len(journal), parent=9))
    (root / "$J").write_bytes(journal)
    profile = root / "Users" / "Casey"
    recent = profile / "Recent"
    recent.mkdir(parents=True)
    target = "C:\\Finance\\" + new
    (recent / "Budget Q1.lnk").write_bytes(tracked_link(target, 1))
    (recent / "demo.customDestinations-ms").write_bytes(b"DEMO" + tracked_link(target, 1)
                                                       + tracked_link(r"C:\Documents\Minutes.docx", 2))
    (profile / "NTUSER.DAT").write_bytes(hive(new))
    config = root / "Windows" / "System32" / "config"
    config.mkdir(parents=True)
    system, log = sample_registry.pending_service(shutdown=True, dhcp=True)
    (config / "SYSTEM").write_bytes(system)
    (config / "SYSTEM.LOG1").write_bytes(log)
    (config / "SOFTWARE").write_bytes(sample_registry.software(tasks=True, version=True, profiles=True))
    inventory = root / "Windows" / "appcompat" / "Programs"
    inventory.mkdir(parents=True)
    (inventory / "Amcache.hve").write_bytes(sample_registry.amcache())
    created = (51, 4688, (("NewProcessName", sample_registry.EXAMPLE),
                          ("NewProcessId", "0x970"), ("SubjectUserName", "Casey"),
                          ("SubjectDomainName", "NORTHWIND")), "2026-03-12T09:10:00.2120000Z")
    report = (50, 4688, (("NewProcessName", r"C:\Northwind\report.exe"), ("NewProcessId", "0xcd0"),
                         ("SubjectUserName", "Robin"), ("SubjectDomainName", "NORTHWIND")),
              "2026-03-12T09:02:00.1040000Z")
    _system_and_security_logs(root, (report, created))
    (root / "demo-pslist.csv").write_bytes(memory.sample())
    (profile / "MEGAsync.log").write_bytes(transfer_log())
    _browser(profile)
    _transcription(profile)
    folder = root / "$Recycle.Bin" / sample_registry.SID
    folder.mkdir(parents=True)
    (folder / "$IABC123.pdf").write_bytes(bin_item(r"C:\Documents\Travel.pdf", "09:01:32"))
