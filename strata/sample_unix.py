"""Generate small Linux and macOS collections for offline self-tests."""
import gzip
import plistlib
import sqlite3
import struct
from contextlib import closing
from datetime import datetime


UNIFIED = (b'{"eventType":"logEvent","messageType":"Default","timestamp":"2026-04-20 10:00:00.123456789+0545",'
           b'"processID":42,"threadID":9007199254740993,"processImagePath":"/OMIT_TOKEN/Example Agent",'
           b'"bootUUID":"12345678-90AB-4def-8456-123456789abc","machTimestamp":18446744073709551615,'
           b'"subsystem":"org.example.render","category":"Display","eventMessage":"OMIT_TOKEN",'
           b'"formatString":"OMIT_TOKEN","backtrace":{"frames":["OMIT_TOKEN"]}}\r\n')


def wtmp(kind, seconds, micros=0):
    raw = bytearray(384)
    struct.pack_into("<h", raw, 0, kind)
    struct.pack_into("<ii", raw, 340, seconds, micros)
    # Unrelated slots in clock records should stay out of the index.
    raw[44:54] = b"OMIT_TOKEN"
    return bytes(raw)


CLOCK_PAIR = wtmp(4, 1735756204, 123456) + wtmp(3, 1735755904, 123455)


DPKG = (b"2025-10-26 02:15:00 startup archives unpack\r\n"
        b"2025-10-26 02:15:00 upgrade example-tool:amd64 1:2.0-1 1:2.1~rc1-2\r\n"
        b"2025-10-26 02:15:00 status installed example-tool:amd64 1:2.1~rc1-2\r\n"
        b"2025-10-26 02:15:00 conffile OMIT_TOKEN keep\r\n")
INSTALL = {"displayName": "Example Tools", "displayVersion": "2.1", "processName": "Installer",
           "date": datetime(2025, 10, 26, 1, 15, 0, 125000),
           "packageIdentifiers": ["org.example.tools", "org.example.helper"], "Other": "OMIT_TOKEN"}
HISTORY = plistlib.dumps([INSTALL], fmt=plistlib.FMT_BINARY)
RECEIPT = plistlib.dumps({"PackageIdentifier": "org.example.tools", "PackageVersion": "2.1.104",
                          "InstallDate": INSTALL["date"], "InstallPrefixPath": "OMIT_TOKEN"}, fmt=plistlib.FMT_BINARY)


JOURNAL = (b"__REALTIME_TIMESTAMP=1735689600123456\n__MONOTONIC_TIMESTAMP=123456\n"
           b"_SOURCE_REALTIME_TIMESTAMP=1735689600123450\n_BOOT_ID=00112233445566778899aabbccddeeff\n"
           b"_TRANSPORT=journal\n_SYSTEMD_UNIT=example.service\nMESSAGE=OMIT_TOKEN\n\n"
           b"_SYSTEMD_UNIT=example.service\n__MONOTONIC_TIMESTAMP=987654\n_CMDLINE=OMIT_TOKEN\n\n")


JOURNAL_BOOT = "0123456789abcdef0123456789abcdef"


def journal_reading(reception, monotonic, boot=JOURNAL_BOOT):
    fields = [("_BOOT_ID", boot), ("__REALTIME_TIMESTAMP", reception), ("__MONOTONIC_TIMESTAMP", monotonic)]
    return ("".join(f"{key}={value}\n" for key, value in fields if value is not None)
            + "MESSAGE=OMIT_TOKEN\n\n").encode("ascii")


JOURNAL_CLOCKS = (journal_reading(1735689600123456, 1_000_000)
                  + journal_reading(1735689604123457, 2_000_000)
                  + journal_reading(1735689603123456, 3_000_001)
                  + journal_reading(None, 4_000_000))


def put(root, name, data):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def lastlog2(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA page_size=512;
            CREATE TABLE Lastlog2(Name TEXT PRIMARY KEY, Time INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT);
            INSERT INTO Lastlog2(rowid, Name, Time, TTY, RemoteHost, Service) VALUES
                (23, 'Vale', 2147483648, 'pts/9', '2001:db8::27', 'sshd');
            CREATE TABLE unrelated(data TEXT);
            INSERT INTO unrelated VALUES('OMIT_TOKEN');
        """)


def tcc(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA page_size=512")
        db.execute("""CREATE TABLE access(service TEXT, client TEXT, client_type INTEGER,
                   auth_value INTEGER, auth_reason INTEGER, last_modified INTEGER,
                   csreq BLOB, indirect_object_identifier TEXT)""")
        db.executemany("INSERT INTO access VALUES (?,?,?,?,?,?,?,?)", [
            ("kTCCServiceCamera", "org.example.viewer", 0, 2, 2, 1735689600, b"OMIT_TOKEN", "OMIT_TOKEN"),
            ("kTCCServiceMicrophone", "/synthetic/OMIT_TOKEN", 1, 0, 4, 0, None, None)])


def lastlog2_wal(root):
    """Use a real SQLite REPLACE, then reuse the former rowid for a different spelling."""
    database = root / "accounts.sqlite"
    lastlog2(database)
    with closing(sqlite3.connect(database)) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.executescript("""
            BEGIN;
            INSERT OR REPLACE INTO Lastlog2 VALUES ('Vale',2147483650,'pts/4','192.0.2.62','sshd');
            INSERT INTO Lastlog2(rowid,Name,Time) VALUES (23,'vale',2147483651);
            COMMIT;
        """)
        return database.read_bytes(), database.with_suffix(".sqlite-wal").read_bytes()


def safari(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA page_size=512;
            CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT);
            CREATE TABLE history_visits(id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL,
                                        title TEXT, load_successful INTEGER, synthesized INTEGER);
            INSERT INTO history_items VALUES
                (6,'https://OMIT_TOKEN@Review.Example:8443/OMIT_TOKEN?q=192.0.2.17#OMIT_TOKEN'),
                (8,'http://[2001:db8::10]/OMIT_TOKEN');
            INSERT INTO history_visits VALUES
                (11,6,757382400.125,'OMIT_TOKEN',1,0),
                (12,8,0.123456789,'OMIT_TOKEN',0,1);
            """)


def quarantine_wal(root):
    """Capture a changed row, a new event and an unchanged row before checkpoint."""
    root.mkdir(parents=True, exist_ok=True)
    database = root / "launch.sqlite"
    with closing(sqlite3.connect(database)) as db:
        db.executescript("""
            PRAGMA page_size=512;
            CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp REAL, LSQuarantineEventIdentifier TEXT,
                LSQuarantineAgentBundleIdentifier TEXT, LSQuarantineOriginURLString TEXT,
                LSQuarantineDataURLString TEXT);
            INSERT INTO LSQuarantineEvent(rowid, LSQuarantineTimeStamp, LSQuarantineOriginURLString)
                VALUES(-4, -0.125, 'https://before.example/OMIT_TOKEN'), (8, 12, NULL);
            PRAGMA journal_mode=WAL;
            PRAGMA wal_autocheckpoint=0;
            BEGIN;
            UPDATE LSQuarantineEvent SET LSQuarantineOriginURLString='https://changed.example/OMIT_TOKEN'
                WHERE rowid=-4;
            INSERT INTO LSQuarantineEvent(rowid,LSQuarantineTimeStamp,LSQuarantineEventIdentifier,
                LSQuarantineAgentBundleIdentifier,LSQuarantineDataURLString) VALUES
                (9007199254740993, 757382400.125, 'ab000001-3333-4000-8000-000000000001',
                 'org.example.sample', 'https://OMIT_USER@wal.example/OMIT_TOKEN?OMIT_QUERY');
            COMMIT;
        """)
        return database.read_bytes(), database.with_suffix(".sqlite-wal").read_bytes()


def safari_wal(root):
    """Capture the main and committed WAL before the last connection checkpoints them."""
    database = root / "synthetic.sqlite"
    safari(database)
    with closing(sqlite3.connect(database)) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.executescript("""
            BEGIN;
            INSERT INTO history_items VALUES(9,'https://wal.example/OMIT_TOKEN');
            UPDATE history_visits SET history_item=9 WHERE id=11;
            INSERT INTO history_visits VALUES(13,9,757382401.5,'OMIT_TOKEN',1,0);
            COMMIT;
        """)
        return database.read_bytes(), database.with_suffix(".sqlite-wal").read_bytes()


AUDIT = (b'type=EXECVE msg=audit(1735689600.016:71): argc=1 a0="OMIT_TOKEN"\r\n'
         b'node=lab-a type=USER_AUTH msg=audit(1735689600.017:72): pid=31 uid=0 auid=4294967295 ses=4294967295 '
         b'msg=\'op=PAM:authentication acct="Brook" exe="/OMIT_TOKEN" addr=192.0.2.41 terminal=ssh res=failed\'\r\n'
         b'type=USER_LOGIN msg=audit(1735689601.820:73): pid=31 uid=0 auid=1002 ses=8 '
         b'msg=\'op=login id=1002 exe="/OMIT_TOKEN" hostname=? addr=2001:db8::41 res=success\'\x1dUID="OMIT_TOKEN"\n')


SAFARI_DOWNLOADS = plistlib.dumps({"DownloadHistory": [
    {"DownloadEntryURL": "https://files.example/OMIT_TOKEN?code=OMIT_TOKEN",
     "DownloadEntryPath": "/OMIT_TOKEN/Review.zip", "DownloadEntryBookmarkBlob": b"OMIT_TOKEN",
     "DownloadEntryDateAddedKey": datetime(2025, 1, 2, 11, 22, 30, 125000),
     "DownloadEntryDateFinishedKey": datetime(2025, 1, 2, 11, 22, 35),
     "DownloadEntryProgressBytesSoFar": 2048, "DownloadEntryProgressTotalToLoad": 2048},
    {"DownloadEntryURL": "https://[2001:db8::42]/OMIT_TOKEN", "DownloadEntryProgressTotalToLoad": -1}
]}, fmt=plistlib.FMT_BINARY)


IPS = (b'{"bug_type":"309","platform":1,"timestamp":"2025-04-21 11:02:05.00 +0545",'
       b'"incident_id":"01234567-89ab-cdef-0123-456789abcdef"}\r\n'
       b'  {"procName":"ExampleApp","pid":7251,"procLaunch":"2025-04-21 10:59:00.123456789 +0545",'
       b'"captureTime":"2025-04-21 11:01:30.005 +0545","procPath":"OMIT_TOKEN",'
       b'"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"}}\n')


def fixtures(root):
    linux, mac = root / "linux", root / "mac"
    from . import sample_journal
    put(linux, "var/log/journal/system.journal", sample_journal.build(compact=True)[0])
    put(linux, "journal.export", JOURNAL)
    put(linux, "etc/passwd", b"Brook:x:00511:30:OMIT_TOKEN::\n")
    account = plistlib.dumps({"name": ["Creek"], "uid": ["511"], "gid": ["20"]}, fmt=plistlib.FMT_BINARY)
    put(mac, "Library/Logs/DiagnosticReports/review.ips", IPS)
    put(mac, "unifiedlog.ndjson", UNIFIED)
    put(mac, "private/var/db/dslocal/nodes/Default/users/Creek.plist", account)
    put(linux, ".Trash-42/info/renamed.trashinfo",
        b"[Trash Info]\r\nPath=docs/a%20b.txt\nDeletionDate=2024-11-03T01:15:00\nExtra=OMIT_TOKEN\n")
    put(linux, "etc/timezone", b"Asia/Kathmandu\n")
    put(linux, "etc/hostname", b"# OMIT_TOKEN\r\nlab-node.example\r\n")
    put(mac, "Library/Preferences/SystemConfiguration/NetworkInterfaces.plist", plistlib.dumps({
        "Interfaces": [{"BSD Name": "en0", "IOMACAddress": bytes.fromhex("0200000012ab"),
                        "IOPathMatch": "OMIT_TOKEN"}]}, fmt=plistlib.FMT_BINARY))
    put(mac, "Library/Preferences/SystemConfiguration/preferences.plist", plistlib.dumps({
        "System": {"System": {"ComputerName": "Lab Desk", "HostName": "lab-node.example"},
                   "Network": {"HostNames": {"LocalHostName": "Lab-Desk"}}},
        "NetworkServices": {"Ignored": "OMIT_TOKEN"}}, fmt=plistlib.FMT_BINARY))
    tcc(mac / "Library/Application Support/com.apple.TCC/TCC.db")
    safari(mac / "Library/Safari/History.db")
    put(mac, "Library/Safari/Downloads.plist", SAFARI_DOWNLOADS)
    put(linux, "usr/lib/os-release", b'NAME="Example Linux"\r\nID=example\r\nVERSION_ID="12.1"\r\n')
    put(mac, "System/Library/CoreServices/SystemVersion.plist", plistlib.dumps(
        {"ProductName": "Example OS", "ProductVersion": "14.2", "ProductBuildVersion": "23X001"},
        fmt=plistlib.FMT_BINARY))
    put(linux, "var/log/dpkg.log.1", DPKG)
    put(linux, "var/log/audit/audit.log", AUDIT)
    put(mac, "Library/Receipts/InstallHistory.plist", HISTORY)
    put(mac, "private/var/db/receipts/org.example.tools.plist", RECEIPT)
    put(linux, "var/log/auth.log", (
        b"2025-01-02T00:15:01.1234567+05:45 lab sshd[11]: Accepted publickey for River from 192.0.2.9 port 2134 ssh2: OMIT_TOKEN\r\n"
        b"Feb  3 13:12:11 lab sshd[11]: pam_unix(sshd:session): session opened for user River(uid=1001) by (uid=0)\n"
        b"2025-01-01T18:30:02Z lab sshd-session[12]: Failed password for invalid user river from 2001:db8::2 port 52110 ssh2\n"
        b"2025-01-01T18:30:03Z lab sudo[99]: River : COMMAND=OMIT_TOKEN\n"))
    put(linux, "etc/systemd/system/watch.timer",
        b"[Unit]\r\nDescription=OMIT_TOKEN\r\n[Timer]\r\nOnBootSec=10min\r\nOnCalendar=\r\nOnCalendar=daily\r\n")
    put(linux, "etc/systemd/system/watch.service",
        b"[Service]\nUser=River\nType=simple\nExecStart=/opt/test OMIT_TOKEN\nEnvironment=OMIT_TOKEN\n")
    put(linux, "etc/cron.d/watch", b"SECRET=OMIT_TOKEN\r\n@reboot River OMIT_TOKEN\n")
    raw = bytearray(384)
    struct.pack_into("<h2xi", raw, 0, 7, 33)
    raw[44:49] = b"River"
    raw[76:86] = b"192.0.2.46"
    raw[348:364] = bytes.fromhex("20010db8000000000000000000000046")
    struct.pack_into("<ii", raw, 340, 1735756204, 456)
    put(linux, "var/log/wtmp", raw)
    put(linux, "var/log/lastlog", bytes(292*42) + struct.pack("<I32s256s", 1735756204, b"pts/1", b"192.0.2.25"))
    lastlog2(linux / "var/lib/lastlog/lastlog2.db")
    put(mac, "Library/LaunchAgents/org.example.demo.plist", plistlib.dumps(
        {"Label": "org.example.demo", "RunAtLoad": True, "UserName": "River",
         "ProgramArguments": ["/opt/demo", "OMIT_TOKEN"], "EnvironmentVariables": {"X": "OMIT_TOKEN"}},
        fmt=plistlib.FMT_BINARY))
    put(mac, "Library/LaunchDaemons/org.example.agent.plist", plistlib.dumps(
        {"Label": "org.example.agent", "KeepAlive": {"NetworkState": True}, "Program": "OMIT_TOKEN"}))
    path = mac / "com.apple.LaunchServices.QuarantineEventsV2"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE LSQuarantineEvent(LSQuarantineEventIdentifier,LSQuarantineTimeStamp,
                LSQuarantineAgentName, LSQuarantineAgentBundleIdentifier, LSQuarantineTypeNumber,
                LSQuarantineDataURLString,LSQuarantineOriginURLString);
            INSERT INTO LSQuarantineEvent VALUES('test-1',757382400.125,'Example','org.example.agent',3,
                'https://[2001:db8::42]/OMIT_TOKEN','https://OMIT_TOKEN@Archive.Example:8443/OMIT_TOKEN');
            INSERT INTO LSQuarantineEvent VALUES('test-2',NULL,'Other',NULL,1,'file:///OMIT_TOKEN',NULL);
            """)
    record = b"Shared/example.txt\0" + struct.pack("<QIQI", 2**53+1, 0x00800011, 42, 501)
    page = struct.pack("<4sII", b"3SLD", 0, 12+len(record)) + record
    put(mac, ".fseventsd/0020000000000002", gzip.compress(page, mtime=0))
    return linux, mac
