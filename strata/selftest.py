"""Offline check of the installed package using only temporary synthetic data."""
import csv
import io
import json
import sqlite3
import sys
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from . import (__version__, boots, capture_check, case, clock, hosts, indicator_report, indicators, investigation, lead_report, leads, log_coverage,
               navigation, observables, origins, pids, programs, relationship_report, relationships, sample, sessions,
               task_process, tasks, timeline, zone_groups)
from .manager import readonly
from .vmdk import open_vmdk  # ensure the optional-at-import-time reader was shipped
from .web import HOME, STATIC, VIEW


def check(ok, message):
    if not ok:
        raise RuntimeError("STRATA self-test failed: " + message)


def _download_review(root):
    profile = root / "download-profile"
    profile.mkdir()
    digest = sha256(b"partial").digest()
    with closing(sqlite3.connect(profile / "History")) as db, db:
        db.execute("CREATE TABLE downloads(id INTEGER PRIMARY KEY,full_path,start_time,hash,state,received_bytes,total_bytes)")
        db.execute("INSERT INTO downloads VALUES(1,'partial.zip',0,?,4,7,21)", (digest,))
    dest = root / "download-review.sqlite"
    case.build(profile, dest)
    row, = investigation.scan([dest], "download-hashes", digest.hex())["records"]
    check(row["time"] is None and row["details"]["Start time (raw)"] == "0"
          and row["details"]["Download state"] == "Interrupted"
          and row["details"]["Received versus total"] == "Below"
          and row["details"]["Size comparison"] == "No indexed match", "Chromium partial download hash")


def _monthly_task(root):
    folder = root / "monthly" / "Windows" / "System32" / "Tasks"
    folder.mkdir(parents=True)
    raw = (b"<Task><Triggers><CalendarTrigger><ScheduleByMonthDayOfWeek>"
           b"<Weeks><Week>Last</Week></Weeks><DaysOfWeek><Friday/></DaysOfWeek>"
           b"<Months><March/></Months></ScheduleByMonthDayOfWeek></CalendarTrigger></Triggers>"
           b"<Actions><Exec><Command>example.exe</Command></Exec></Actions></Task>")
    (folder / "Quarter").write_bytes(raw)
    output = root / "monthly.sqlite"
    case.build(root / "monthly", output)
    with closing(readonly(output)) as db:
        row, = json.loads(b"".join(tasks.export(db, {"q": "Week Last"}, "json")))["records"]
        trigger, = row["details"]["Trigger schedules"]
        check(trigger["months"] == ["March"] and trigger["weekdays"] == ["Friday"]
              and row["time"] is None and row["sha256"] == sha256(raw).hexdigest(), "Monthly task configuration")


def _bin_headers(root):
    from struct import pack

    folder = root/"damaged-bin"/"$Recycle.Bin"
    folder.mkdir(parents=True)
    raw = pack("<QQQI", 2, 17, 133500000000000001, 4)+b"a\0\0\0b\0\0\0"
    (folder/"$I000001.txt").write_bytes(raw)
    dest = root/"damaged-bin.sqlite"
    case.build(folder.parent, dest)
    with closing(readonly(dest)) as db:
        record, = timeline.page(db, {"activity": "bin-unresolved"})["records"]
        check(record["time"] == "2024-01-17T21:20:00.0000001Z" and record["path"] == ""
              and record["sha256"] == sha256(raw).hexdigest()
              and json.loads(record["details"])["Original path status"] == "Early path terminator",
              "Recycle Bin header with unresolved path")


def _error_reports(root):
    folder = root / "reports"
    folder.mkdir()
    data = b"\xff\xfe" + ("Version=1\r\nEventType=APPCRASH\r\nEventTime=133801632000000007\r\n"
                          "NsAppName=Editor.exe\r\nAppPath=OMIT_TOKEN\r\n").encode("utf-16-le")
    (folder / "Report.wer").write_bytes(data)
    dest = root / "reports.sqlite"
    case.build(folder, dest)
    row, = investigation.scan([dest], "wer", "editor.exe")["records"]
    check(row["time"] == "2025-01-01T00:00:00.0000007Z" and row["sha256"] == sha256(data).hexdigest()
          and row["locator"] == "EventTime · line 3 · byte offset 64" and "OMIT_TOKEN" not in str(row),
          "Windows error report FILETIME and byte offset")


def _library_clocks(root):
    from .library import browser_inventory

    folder = root / "preview"
    folder.mkdir()
    (folder / "auth.log").write_bytes(
        b"2025-01-01T00:00:00Z lab sshd[11]: Accepted publickey for River from 192.0.2.9 port 2134 ssh2\n"
        b"2025-01-01T00:00:00.000000001Z lab sshd[12]: Failed password for River from 192.0.2.9 port 2134 ssh2\n")
    path = root / "preview.sqlite"
    case.build(folder, path)
    card, = browser_inventory(root, [{"path": str(path), "title": "Synthetic"}])
    check(card["status"] == "ready" and card["records"] == 2 and card["kinds"][0].get("span") == [0, 100],
          "One-nanosecond library range")


def _transcript_zone(root):
    from . import bridge

    # Exercise the actual installed resources, including the frozen Mac engine.
    check("America/New_York" in case.transcripts.zone_names(), "offline transcript timezone list")
    source = root / "clock"
    source.mkdir()
    frame = "*" * 22
    lines = [frame, "PowerShell transcript start", "Start time: 20250309015959",
             "Machine: LAB", "Username: Synthetic", "Process ID: 7", "Host Application: pwsh", frame,
             frame, "Command start time: 20250309023000", frame,
             frame, "Command start time: 20251102013000", frame,
             frame, "PowerShell transcript end", "End time: 20251102020000", frame]
    (source / "PowerShell_transcript.LAB.txt").write_bytes("\r\n".join(lines).encode("ascii"))
    output = root / "clock.sqlite"
    case.build(source, output, transcript_zone="America/New_York")
    with closing(readonly(output)) as db:
        records = timeline.page(db, {"activity": "transcript"})["records"]
        markers = {json.loads(r["details"])["Recorded time"]: r for r in records}
        check(len(records) == 4 and markers["20250309015959"]["time"] == "2025-03-09T06:59:59.0000000Z"
              and markers["20251102020000"]["time"] == "2025-11-02T07:00:00.0000000Z"
              and markers["20250309023000"]["time"] is None
              and markers["20251102013000"]["time"] is None
              and len(json.loads(markers["20251102013000"]["details"])["UTC candidates"]) == 2,
              "offline transcript timezone rules")
        # The masked preview has no need for source fields or access to a model.
        preview = {"records": [{k: row[k] for k in ("id", "kind", "time")} for row in records]}
        clocks = bridge.preview_clocks(preview, 0)
        check(clocks["dated"] == clocks["unresolved"] == 2 and clocks["distinct_instants"] == 2
              and clocks["total_groups"] == 1, "preview clock coverage excludes unresolved candidates")
        nearby = bridge.preview_nearby(preview, 0, 60, 0)
        check(nearby["unresolved"] == 2 and nearby["total"] == 0 and nearby["included"] == 4,
              "preview keeps ambiguous and skipped clocks out of proximity results")
    from . import assistant, combined
    fixed = root / "fixed-transcript.sqlite"
    case.build(source, fixed, transcript_offset="-04:00")
    diff = combined.page([output, fixed], {"source_match": "clocks"}, None)
    check(diff["source_match"]["clocks"]["differing_markers"] == 4 and len(diff["records"]) == 8
          and sum(row["time"] is None for row in diff["records"]) == 2,
          "compare transcript clock interpretations without resolving skipped or repeated times")
    masked = assistant.combined_preview([output, fixed], None, {
        "peers": ["peer"], "filters": {"source_match": "clocks", "offset": 0, "reviewed": diff["fingerprint"]},
        "rows": [[row["case_index"], row["id"]] for row in diff["records"]], "compare_citations": True})
    groups = masked["combined"]["citation_review"]["groups"]
    check(len(groups) == 4 and all(g["cases"] == g["records"] == 2 for g in groups)
          and sum(g["undated"] for g in groups) == 2 and sum(g["utc_readings"] == 2 for g in groups) == 2
          and all("locator" not in r and "sha256" not in r for r in masked["records"]),
          "masked citations preserve alternate UTC readings and unresolved observations")


def _journal_v3(root):
    folder = root / "journal"
    folder.mkdir()
    file_id, parent = bytes(range(16)), bytes(range(16, 32))
    (folder / "$J").write_bytes(sample.usn3("change.txt", file_id, parent))
    dest = root / "journal.sqlite"
    case.build(folder, dest)
    with closing(readonly(dest)) as db:
        row, = timeline.page(db, {"usn_file_id": file_id.hex()})["records"]
        check(row["path_status"] == "unresolved" and row["path"] == "change.txt"
              and json.loads(row["details"])["Parent ID bytes"] == parent.hex(), "USN v3 byte order")


def _unix_folders(root):
    import gzip
    import plistlib
    from . import sample_unix, unix_artifacts
    paths = []
    for folder in sample_unix.fixtures(root):
        if folder.name == "linux":
            sample_unix.put(folder, "var/spool/cron/crontabs/Brook", b"15 4 * * MON OMIT_TOKEN\n")
            sample_unix.put(folder, "var/log/wtmp.1", sample_unix.CLOCK_PAIR)
            sample_unix.put(folder, "time.journal-export", sample_unix.JOURNAL_CLOCKS)
            sample_unix.put(folder, "crash.journal-export", (
                b"__REALTIME_TIMESTAMP=1735689601123456\nMESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1\n"
                b"COREDUMP_TIMESTAMP=1735689600123456\nCOREDUMP_PID=6382\nCOREDUMP_SIGNAL=11\n"
                b"COREDUMP_CMDLINE=OMIT_TOKEN\n\n"))
            failed = sample_unix.wtmp(6, 120).replace(b"OMIT_TOKEN", bytes(10))
            sample_unix.put(folder, "var/log/btmp.2.gz", gzip.compress(failed, mtime=0))
        if folder.name == "linux":
            sample_unix.put(folder, "etc/hosts", b"192.0.2.8 node alpha.example # OMIT_TOKEN\r\n")
        else:
            sample_unix.put(folder, "Library/LaunchAgents/schedule.plist", plistlib.dumps({
                "Label": "org.example.schedule", "StartInterval": 300,
                "StartCalendarInterval": [{"Hour": 0, "Minute": 0, "Weekday": 7}]}, fmt=plistlib.FMT_BINARY))
            sample_unix.put(folder, "private/etc/hosts", b"2001:db8::8 Alpha.example.\n")
        sample_unix.put(folder, "unrecognized/scan.tracev3", b"")
        output = root / (folder.name + ".sqlite")
        scan = case.build(folder, output)["folder_coverage"]
        check(scan["tracev3"] == 1 and scan["unrecognized"] >= 1, "Folder scan exclusions")
        paths.append(output)
    with closing(readonly(paths[0])) as db:
        entry, = timeline.page(db, {"activity": "linux-coredumps", "pid": "6382"})["records"]
        crash, = investigation.scan(paths, "linux-coredumps", "Signal 11")["records"]
        check(entry["time"] == "2025-01-01T00:00:01.1234560Z" and crash["time"] == entry["time"]
              and crash["details"]["Crash UTC"] == "2025-01-01T00:00:00.1234560Z"
              and "OMIT_TOKEN" not in str(crash), "Linux journal crash and reception clocks")
        source = clock.page(db, {"scope": "journal-source", "boot": "00112233445566778899aabbccddeeff"})
        check(source["counts"]["comparable"] == 1 and source["records"][0]["delta_seconds"] == "+0.000006",
              "Journal reception minus source time")
        from . import sample_journal
        native, = clock.page(db, {"scope": "journal", "boot": sample_journal.BOOT})["records"]
        check(native["delta_seconds"] == "-3.000001" and "index slot" in native["current_locator"],
              "Native journal entry order and monotonic clock")
        group, = boots.page(db, {"scope": "journal", "boot": sample_unix.JOURNAL_BOOT})["records"]
        readings = boots.page(db, {"scope": "journal-entries", "source_id": group["source_id"],
                                   "boot": group["boot_id"]})
        check(group["entries"] == 4 and group["undated"] == 1 and group["latest"]["number"] == 2
              and readings["records"][-1]["id"] == group["undated_example"]["id"], "Journal boot coverage")
        pairs = clock.page(db, {"scope": "journal", "boot": sample_unix.JOURNAL_BOOT})
        check([r["delta_seconds"] for r in pairs["records"]] == ["+3.000001", "-2.000002", None]
              and pairs["counts"]["paired"] == 3, "Adjacent journal clock differences")
        auth, = timeline.page(db, {"kind": unix_artifacts.AUDIT, "principal": "Brook", "ip": "192.0.2.41"})["records"]
        check(auth["time"] == "2025-01-01T00:00:00.0170000Z" and auth["action"] == "Audit authentication failed"
              and json.loads(auth["details"])["Audit serial"] == "72" and "OMIT_TOKEN" not in auth["details"],
              "Audit result, clock and excluded payloads")
        check(timeline.page(db, {"uid": "42", "kind": unix_artifacts.LASTLOG})["total"] == 1 and
              timeline.page(db, {"uid": "1001", "kind": unix_artifacts.AUTH, "pam_by": "UID 0"})["total"] == 1,
              "Linux lastlog and PAM user IDs")
        login, = timeline.page(db, {"activity": "linux-login-conflicts", "ip": "2001:db8::46"})["records"]
        check(json.loads(login["details"])["Address byte offset"] == 348 and login["sha256"],
              "Linux remote fields and binary address provenance")
        change, = clock.page(db, {"scope": "wtmp"})["records"]
        check(change["delta_seconds"] == "-300.000001" and change["current_id"] != change["previous_id"],
              "Linux wtmp clock readings")
        check(change["sha256"] and change["current_locator"] == "Record 2 · byte offset 384",
              "Linux wtmp provenance")
        entry, = timeline.page(db, {"kind": unix_artifacts.LASTLOG2, "principal": "Vale", "ip": "2001:db8::27"})["records"]
        check(entry["time"] == "2038-01-19T03:14:08.0000000Z" and entry["locator"] == "Lastlog2 · rowid 23"
              and json.loads(entry["details"])["PAM service"] == "sshd", "64-bit Linux lastlog2 entry")
        failure, = db.execute("SELECT locator FROM events WHERE action='Failed login recorded'")
        check(failure[0] == "Gzip · decoded log · Record 1 · byte offset 0", "Gzip login coordinates")
    for mode, kinds in unix_artifacts.PLATFORMS.items():
        if mode in ("ext4", "apfs", "releases", "hostnames", "timezones"):
            continue
        records = investigation.scan(paths, mode)["records"]
        check({row["kind"] for row in records} == set(kinds) and
              all(row["sha256"] and row["locator"] for row in records), mode + " artifact provenance")
        check(any(row["time"] for row in records) and any(not row["time"] for row in records),
              mode + " dated and undated records")
    row, = investigation.scan(paths, "macos-unified", "PID 42")["records"]
    check(row["time"] == "2026-04-20T04:15:00.123456789Z"
          and row["details"]["Mach timestamp"] == "18446744073709551615"
          and row["sha256"] == sha256(sample_unix.UNIFIED).hexdigest()
          and b"OMIT_TOKEN" not in paths[1].read_bytes(), "Unified Log metadata and message exclusion")
    launch, crash = investigation.scan(paths, "macos-crashes", "PID 7251")["records"]
    check(launch["time"] == "2025-04-21T05:14:00.123456789Z" and crash["time"] == "2025-04-21T05:16:30.0050000Z"
          and crash["locator"].endswith("/captureTime") and crash["details"]["Signal"] == "SIGSEGV"
          and "OMIT_TOKEN" not in str([launch, crash]), "macOS crash clocks and exception citation")
    from . import sample_tasks
    folder = root / "mac-starts"
    folder.mkdir()
    (folder / "mac.pslist.csv").write_bytes(sample_tasks.MAC.replace(b",73,", b",7251,").replace(
        b"2025-04-02 01:02:03.123456 ", b"2025-04-21 05:14:00.123456 UTC"))
    dest = folder.with_suffix(".sqlite")
    case.build(folder, dest)
    a, b = investigation.scan([paths[1], dest], "macos-process-starts", "7251")["records"]
    check(a["details"]["Comparison"] == b["details"]["Comparison"] == "Shared digits"
          and b["details"]["Label comparison"] == "Different label", "IPS launch and pslist start precision")
    interval, calendar = investigation.scan(paths, "launchd-schedules", "org.example.schedule")["records"]
    check(interval["details"]["Seconds"] == 300 and calendar["details"]["Hour"] == 0 and
          calendar["locator"].endswith("StartCalendarInterval[0]") and calendar["time"] is None,
          "macOS launchd interval and calendar citation")
    trash, = investigation.scan(paths, "linux-trash", "docs/a b.txt")["records"]
    check(trash["time"] is None and trash["details"]["DeletionDate"] == "2024-11-03T01:15:00"
          and "Path Line 2 · byte offset 14" in trash["locator"] and "OMIT_TOKEN" not in str(trash),
          "Linux Trash original path and local deletion clock")
    spool, = investigation.scan(paths, "linux-cron", "Per-user")["records"]
    check(spool["details"]["Spool filename"] == "Brook" and spool["time"] is None
          and "User" not in spool["details"] and "OMIT_TOKEN" not in str(spool), "Linux cron spool scope")
    timer, reset, daily = investigation.scan(paths, "systemd-timers", "watch.service")["records"]
    check(timer["details"]["Reset at"] == reset["locator"] and daily["details"]["Setting"] == "daily"
          and daily["details"]["Service SHA-256"] and daily["time"] is None, "Linux timer and service citation")
    mappings = investigation.scan(paths, "hosts-file", "alpha.example")["records"]
    check(len(mappings) == 2 and all(r["time"] is None and r["details"]["IPs for name in selection"] == 2
                                     and r["sha256"] and "OMIT_" not in str(r) for r in mappings),
          "Hosts file comparison across two cases")
    interface, = investigation.scan(paths, "network-interfaces", "02-00-00-00-12-AB")["records"]
    check(interface["locator"] == "Interfaces[0]" and interface["time"] is None
          and interface["details"]["BSD Name"] == "en0"
          and interface["details"]["MAC address"] == "02:00:00:00:12:ab", "macOS interface snapshot")
    change, = investigation.scan(paths, "macos", "9007199254740993")["records"]
    check(change["details"]["Node ID"] == "42" and change["time"] is None and
          change["locator"] == "Gzip · decoded log · Page 1 · byte offset 12", "FSEvents provenance")
    listings = investigation.scan(paths, "unix-uid", "511")["records"]
    check({r["path"] for r in listings} == {"Brook", "Creek"} and all(r["time"] is None for r in listings)
          and "OMIT_TOKEN" not in str(listings), "Unix UID listings remain separate and undated")
    journal = investigation.scan(paths, "linux", "00112233445566778899aabbccddeeff")["records"]
    check(len(journal) == 1 and journal[0]["time"] == "2025-01-01T00:00:00.1234560Z"
          and journal[0]["details"]["Monotonic microseconds"] == "123456"
          and journal[0]["locator"] == "Entry 1 · byte offset 0" and "OMIT_TOKEN" not in str(journal),
          "Linux journal reception time, boot scope and exclusions")
    zone, = investigation.scan(paths, "timezones", "Asia/Kathmandu")["records"]
    check(zone["time"] is None and zone["locator"] == "Line 1 · byte offset 0", "Linux timezone declaration")
    releases = investigation.scan(paths, "releases")["records"]
    settings = investigation.scan(paths, "hostnames", "lab-node.example")["records"]
    check({r["kind"] for r in settings} == set(unix_artifacts.HOSTNAMES)
          and all(not r["host"] and r["time"] is None and r["details"]["Source layout"] == "Collection root"
                  for r in settings), "Separate name declarations and source layouts")
    setting, = investigation.scan(paths, "macos", "org.example.viewer")["records"]
    check(setting["details"]["Stored decision"] == "Allowed" and setting["locator"] == "access · rowid 1"
          and setting["time"] == "2025-01-01T00:00:00.0000000Z" and "OMIT_TOKEN" not in json.dumps(setting),
          "TCC setting, row modification time and exclusions")
    origin, = investigation.scan(paths, "domain", "archive.example")["records"]
    check(origin["matches"] == {"Origin URL host": "Archive.Example"}
          and origin["details"]["Data URL host"] == "2001:db8::42"
          and "OMIT_TOKEN" not in json.dumps(origin), "Quarantine URL roles and omissions")
    downloads = investigation.scan(paths, "domain", "files.example")["records"]
    check([r["time"] for r in downloads] == ["2025-01-02T11:22:30.1250000Z", "2025-01-02T11:22:35.0000000Z"]
          and all(r["sha256"] and "DownloadHistory[0]" in r["locator"] for r in downloads)
          and "OMIT_TOKEN" not in json.dumps(downloads), "Safari download dates, citations and exclusions")
    visit, = investigation.scan(paths, "domain", "review.example")["records"]
    check(visit["kind"] == unix_artifacts.SAFARI and visit["time"] == "2025-01-01T00:00:00.1250000Z"
          and "OMIT_TOKEN" not in json.dumps(visit), "Safari host, timestamp and URL exclusions")
    check(len(releases) == 2 and all(r["time"] is None for r in releases), "OS version declarations")
    packages = investigation.scan(paths, "packages")["records"]
    check(len(packages) == 4 and all(r["time"] == "2025-10-26T01:15:00.1250000Z" for r in packages[:2])
          and all(r["time"] is None for r in packages[2:]), "Package history clocks")
    match, = (r for r in packages if r["kind"] == unix_artifacts.mac_receipts.KIND)
    check(match["details"]["History rows in results"] == 1 and "OMIT_TOKEN" not in json.dumps(packages)
          and match["sha256"] == sha256(sample_unix.RECEIPT).hexdigest(), "Package receipt and history citations")


def _gpt(root):
    from . import disk_compare, sample_ext4, sample_gpt
    from .images import open_image
    path = root / "gpt.raw"
    data = sample_gpt.disk(sample_ext4.image(), 4096)
    path.write_bytes(data)
    with open_image(path) as disk:
        check(disk.gpt["status"] == "Checks passed" and disk.select(1).offset == 24576, "GPT checks")
    clean = root / "gpt-clean.sqlite"
    case.build(path, clean, hash_disk_range=True)
    data[-4096-1] ^= 1
    path.write_bytes(data)
    with open_image(path) as disk:
        check(disk.gpt["checks"][3]["status"] == "Mismatch" and disk.gpt["entry_arrays"] == "Different"
              and any("Backup entry array" in w for w in disk.warnings), "GPT backup mismatch")
    path.write_bytes(sample_gpt.disk(sample_ext4.image(), 4096, overlap=True))
    with open_image(path) as disk:
        primary = disk.gpt["checks"][1]
        issue, = primary["layout"]["issues"]
        check(primary["status"] == "Matched" and disk.gpt["status"] == "Review required"
              and issue["reason"] == "Overlapping ranges" and issue["example"][1]["offset"] == "8448"
              and disk.select(1).offset == 24576, "GPT overlap with matching checksums")
    overlap = root / "gpt-overlap.sqlite"
    case.build(path, overlap, hash_disk_range=True)
    result = disk_compare.compare([clean, overlap])
    pair, = result["comparisons"]
    check(pair["range_hash"] == "Matched" and pair["left_gpt"] == "Checks passed"
          and pair["right_gpt"] == "Review required" and b"Overlapping ranges" in disk_compare.export(result, "csv"),
          "Matching selected ranges retain GPT partition warnings")


def _ext4(root):
    from . import disk_check, sample_ext4, unix_artifacts
    path = root / "ext4.raw"
    path.write_bytes(sample_ext4.clock_image())
    output = root / "ext4.sqlite"
    summary = case.build(path, output, hash_disk_range=True)
    check(summary["image"]["serial"] == sample_ext4.UUID_TEXT, "ext4 volume")
    names = investigation.scan([output], "linux-inodes", "11")["records"]
    check(len(names) == 2 and all(r["time"] is None and r["details"]["Time status"] == "Invalid nanoseconds"
                                  for r in names), "ext4 inode comparison preserves unresolved modification fields")
    inventory = investigation.scan([output], "disk-uids")
    check(inventory["cases"][0]["owner_inodes"] == 2 and inventory["cases"][0]["checked_clocks"] == 12,
          "ext4 UID inventory counts hard links and repeated clocks once per inode")
    verified = disk_check.verify(output, path, 1)
    check(verified["result"] == "Matched" and verified["observed_sha256"] == summary["image"]["parts"][0]["sha256"],
          "physical disk input SHA-256")
    check(disk_check.verify(output, path, "range")["result"] == "Matched", "ext4 range SHA-256")
    with closing(readonly(output)) as db:
        item, = timeline.page(db, {"kind": unix_artifacts.AUTH})["records"]
        check(item["source"] == "/auth.log" and json.loads(item["details"])["Inode"] == 11,
              "ext4 artifact provenance")
        rows = timeline.page(db, {"kind": unix_artifacts.EXT4, "q": "/auth.log"})["records"]
        creation, = [row for row in rows if row["action"] == "ext4 creation time"]
        clock = json.loads(creation["details"])
        check(creation["time"] == "2024-07-03T09:46:39.0000000Z" and clock["Precision"] == "seconds"
              and clock["Seconds offset in inode"] == 144 and "Extra word" not in clock,
              "ext4 creation seconds without an extra word")
        unresolved = timeline.page(db, {"kind": unix_artifacts.EXT4, "time_scope": "undated"})
        check(unresolved["total"] == 3, "ext4 invalid fraction on two links and unset root creation")
        check(timeline.page(db, {"ext4_owner": "UID 0", "q": "/linked.log"})["total"] == 4,
              "ext4 inode ownership by path")
    raw = root / "trash.raw"
    raw.write_bytes(sample_ext4.image(directory=b".Trash/7/info", name=b"a.1.trashinfo",
                                      payload=b"[Trash Info]\nPath=docs/a\nDeletionDate=20250201T01:00:00\n",
                                      trash_item=(b"a.1", b"OMIT_ITEM")))
    dest = raw.with_suffix(".sqlite")
    case.build(raw, dest)
    trash, = investigation.scan([dest], "linux-trash", "docs/a")["records"]
    check(trash["time"] is None and trash["details"]["Item path"] == "/.Trash/7/files/a.1"
          and trash["details"]["Item inode"] == "15" and "OMIT_ITEM" not in str(trash),
          "Trash metadata and separate ext4 item citation")
    raw = root / "ext4-link.raw"
    raw.write_bytes(sample_ext4.symlink())
    dest = raw.with_suffix(".sqlite")
    case.build(raw, dest)
    link, = investigation.scan([dest], "ext4-links")["records"]
    check(link["time"] is None and link["details"]["Stored target"] == "../example.service"
          and link["details"]["Target volume byte"] == "18984", "ext4 symbolic link snapshot")
    raw = root / "byte-name.raw"
    raw.write_bytes(sample_ext4.byte_name_image())
    dest = root / "byte-name.sqlite"
    case.build(raw, dest)
    rows = investigation.scan([dest], "ext4", "bytes /%FF.log")["records"]
    check(len(rows) == 4 and rows[0]["details"]["Name bytes (hex)"] == "ff2e6c6f67"
          and rows[0]["details"]["Name offset in directory"] == "32"
          and len(investigation.scan([dest], "ext4", "%FF.log")["records"]) == 4,
          "ext4 escaped and literal names remain distinct")

    raw = root / "duplicate.raw"
    raw.write_bytes(sample_ext4.duplicate_name_image())
    dest = raw.with_suffix(".sqlite")
    summary = case.build(raw, dest)
    rows = investigation.scan([dest], "ext4", "/auth.log")["records"]
    check(len(summary["sources"]) == 1 and len(rows) == 8
          and {r["details"]["Inode"] for r in rows} == {"11", "12"}
          and all(r["details"]["Directory status"] == "Duplicate name" for r in rows),
          "ext4 duplicate names keep both inode citations without selecting a log")


def _apfs(root):
    import gzip
    from . import sample_apfs, unix_artifacts
    from .images import open_image

    link_image = root / "apfs-link.raw"
    link_image.write_bytes(sample_apfs.symlink())
    link_case = link_image.with_suffix(".sqlite")
    case.build(link_image, link_case)
    link, = investigation.scan([link_case], "disk-links")["records"]
    check(link["time"] is None and link["details"]["Target terminator"] == "NUL"
          and link["details"]["Stored target"] == "../example.service"
          and link["details"]["Volume XID"] == "7", "APFS embedded symbolic link citation")
    mixed = root / "mixed.raw"
    mixed.write_bytes(sample_apfs.mixed_disk())
    with open_image(mixed) as disk:
        check([v.number for v in disk.volumes] == [1, 3] and disk.select(3).serial == sample_apfs.SECOND
              and "MBR partition 2 omitted" in disk.warnings[0], "APFS selectors reserve omitted partitions")

    path = root / "apfs.raw"
    from struct import pack
    event_id = "bb221100-ccdd-4012-9234-000000000007"
    value = b"0083;66851e00;OMIT_AGENT;" + event_id.encode()
    attribute = (17, b"com.apple.quarantine\0", pack("<HH", 2, len(value)) + value)
    import plistlib
    from . import where_froms
    urls = plistlib.dumps(["https://source.example/OMIT_QUERY", "https://other.example/"], fmt=plistlib.FMT_BINARY)
    origin = (17, where_froms.NAME, pack("<HH", 2, len(urls)) + urls)
    path.write_bytes(sample_apfs.image(second=True, attributes=[attribute, origin]))
    output = root / "apfs.sqlite"
    summary = case.build(path, output, volume=1, hash_disk_range=True)
    check(summary["image"]["serial"] == sample_apfs.UUID_TEXT, "APFS volume")
    with closing(readonly(output)) as db:
        item, = timeline.page(db, {"kind": unix_artifacts.LAUNCH})["records"]
        check(item["source"] == "/LaunchAgents/review.plist" and json.loads(item["details"])["Inode"] == "17",
              "APFS artifact provenance")
        check(timeline.page(db, {"inode_owner": "GID 0", "q": "/LaunchAgents/review.plist"})["total"] == 4,
              "APFS inode group and clock scope")
        entry, = timeline.page(db, {"activity": "apfs-entry", "q": item["source"]})["records"]
        fields = json.loads(entry["details"])
        check(fields["Parent inode"] == "16" and fields["Directory time (raw)"] == "1720000000000000000"
              and int(fields["Clock byte offset"]) == fields["Directory entry offset"]+8
              and entry["time"] == "2024-07-03T09:46:40.0000000Z", "APFS directory entry clock")
    exports = root / "mac-descriptors"
    exports.mkdir()
    (exports / "mac.lsof.csv").write_bytes(
        b"PID,File Descriptor,File Path\r\n73,0,/LaunchAgents/review.plist\r\n"
        b"74,3,/LaunchAgents/review.plist/config\r\n")
    capture = root / "mac-descriptors.sqlite"
    case.build(exports, capture)
    descriptor, entry = investigation.scan([output, capture], "macos-descriptors", "73")["records"]
    check(descriptor["time"] is None and descriptor["details"]["FD"] == 0
          and entry["details"]["Comparison"] == "Path only" and entry["details"]["Inode"] == "17",
          "macOS descriptor label and APFS path")
    prefix, child = investigation.scan([link_case, capture], "macos-descriptors", "74")["records"]
    check(prefix["details"]["Comparison"] == "Symlink prefix only" and child["time"] is None
          and child["details"]["APFS rows"] == 0 and child["details"]["Symlink prefix rows"] == 1,
          "macOS descriptor below an APFS symbolic link name")
    row, related = investigation.scan([output], "macos-quarantine", event_id.upper())["records"]
    check(related["time"] is None and related["action"] == where_froms.ACTION
          and related["details"]["Item 1 host"] == "source.example" and "OMIT_QUERY" not in str(related)
          and related["details"]["Quarantine record ID"] == str(row["id"]), "Undated APFS WhereFroms citation")
    check(row["time"] == "2024-07-03T09:46:40.0000000Z" and "OMIT_AGENT" not in str(row)
          and row["details"]["Event identifier"] == event_id, "APFS quarantine attribute and UUID lookup")
    from . import disk_compare
    other = root / "sibling.sqlite"
    case.build(path, other, volume=2, hash_disk_range=True)
    pair, = disk_compare.compare([output, other])["comparisons"]
    check(pair["disk"] == pair["range_hash"] == "Matched" and pair["selection"] == "Different APFS volumes",
          "matching disk hashes with different APFS selections")
    event = b".fseventsd\x00"+pack("<QIQ", 17, 0x01000001, 16)
    page = pack("<4sII", b"2SLD", 0, 12+len(event))+event
    volume = root / "nodes.raw"
    volume.write_bytes(sample_apfs.image(directory=".fseventsd", name="0000000000000008",
                                          payload=gzip.compress(page, mtime=0)))
    index = root / "nodes.sqlite"
    case.build(volume, index)
    entry, event = investigation.scan([index], "macos-nodes", "16")["records"]
    check(event["time"] is None and event["details"]["Log inode"] == "17"
          and entry["details"]["Comparison"] == "ID and path agree"
          and len(investigation.scan([index], "macos-nodes", "17")["records"]) == 1,
          "FSEvents separate the reported node, source inode and event ID")
    path = root / "unresolved.raw"
    path.write_bytes(sample_apfs.image(target=29, added=1, other_link=0))
    output = path.with_suffix(".sqlite")
    summary = case.build(path, output)
    with closing(readonly(output)) as db:
        first, second = timeline.page(db, {"activity": "apfs-entry", "detail": "Inode unavailable"})["records"]
        check(len(summary["sources"]) == 1 and first["entity"] != second["entity"]
              and first["time"] == "1970-01-01T00:00:00.000000001Z" and second["time"] is None
              and json.loads(first["details"])["Referenced file ID"] == "29",
              "APFS directory clocks without a resolved target")


def _network_settings(output):
    lease, = investigation.scan([output], "dhcp", "192.0.2.14")["records"]
    check(lease["time"] == "2026-03-12T08:00:00.0000000Z"
          and lease["details"]["Scheduled expiry (UTC)"] == "2026-03-12T09:00:00.0000000Z"
          and "OMIT_TOKEN" not in str(lease), "SYSTEM DHCP lease clocks")
    with closing(readonly(output)) as db:
        row, = timeline.page(db, {"activity": "network-profiles", "time_scope": "undated"})["records"]
        fields = json.loads(row["details"])
        check(row["time"] is None and fields["DateLastConnected"] == "2025-11-02T01:30:00.123"
              and "OMIT_TOKEN" not in row["details"], "NetworkList local profile clocks")


def _lastlog2_history(root):
    from .sample_unix import lastlog2_wal, put

    main, wal = lastlog2_wal(root / "account-scratch")
    folder = root / "account-history"
    put(folder, "var/lib/lastlog/lastlog2.db", main)
    put(folder, "var/lib/lastlog/lastlog2.db-wal", wal)
    path = root / "account-history.sqlite"
    source, = case.build(folder, path)["sources"]
    with closing(readonly(path)) as db:
        row, = timeline.page(db, dict(history_source=source["id"], history_change="changed", principal="Vale"))["records"]
    details = json.loads(row["details"])
    check(source["sha256"] == sha256(main).hexdigest() and details["History sidecar SHA-256"] == sha256(wal).hexdigest()
          and details["Main History locator"] == "Lastlog2 · rowid 23" and row["locator"] == "Lastlog2 · rowid 24"
          and details["Remote host"] == "192.0.2.62", "Lastlog2 WAL, account replacement and locator reuse")


def _quarantine_history(root):
    from . import quarantine
    from .sample_unix import quarantine_wal, put

    main, wal = quarantine_wal(root / "scratch-quarantine")
    folder = root / "quarantine-recovery"
    put(folder, quarantine.NAME, main)
    put(folder, quarantine.SIDECARS[0], wal)
    path = root / "quarantine-wal.sqlite"
    source, = case.build(folder, path)["sources"]
    added, = investigation.scan([path], "macos-quarantine")["records"]
    data = added["details"]
    check(source["sha256"] == sha256(main).hexdigest() and data["History sidecar SHA-256"] == sha256(wal).hexdigest()
          and data["History view SHA-256"] == source["history"]["view_sha256"] and data["History comparison"] == "View only"
          and data["Data URL host"] == "wal.example" and "OMIT_" not in json.dumps(added),
          "Launch Services WAL, host and UUID citation")


def _safari_history(root):
    from .sample_unix import safari_wal, put

    main, wal = safari_wal(root / "scratch-safari")
    folder = root / "safari-recovery"
    put(folder, "Library/Safari/History.db", main)
    put(folder, "Library/Safari/History.db-wal", wal)
    path = root / "recovered.sqlite"
    source, = case.build(folder, path)["sources"]
    with closing(readonly(path)) as db:
        visit, = timeline.page(db, {"history_source": source["id"], "history_change": "added"})["records"]
    check(source["sha256"] == sha256(main).hexdigest() and visit["path"] == "wal.example"
          and json.loads(visit["details"])["History sidecar SHA-256"] == sha256(wal).hexdigest()
          and "OMIT_TOKEN" not in json.dumps(visit), "Safari committed WAL, hashes and host exclusions")


def _journal_sequences(root):
    from . import sample_journal

    folder = root / "sequence-check"
    folder.mkdir()
    native = sample_journal.build()[0]
    identity = native[72:88].hex()
    (folder / "system.journal").write_bytes(native)
    (folder / "journal.export").write_bytes((
        f"__SEQNUM_ID={identity.upper()}\n__SEQNUM=001\n_BOOT_ID={sample_journal.BOOT}\n"
        "__REALTIME_TIMESTAMP=1735689600123456\n__MONOTONIC_TIMESTAMP=1000000\n\n").encode("ascii"))
    path = folder.with_suffix(".sqlite")
    case.build(folder, path)
    rows = investigation.scan([path], "journal-sequences", identity + ":1")["records"]
    check(len(rows) == 2 and {r["details"]["Sequence number"] for r in rows} == {"001", "1"}
          and all(r["details"]["Comparison"] == "Readings agree" for r in rows),
          "Journal sequence comparison across native and export sources")


def _audit_sessions(root):
    import gzip

    folder = root / "audit"
    folder.mkdir()
    path = root / "audit.sqlite"
    raw = (b"type=USER_START msg=audit(1735689600.001:11): ses=0 msg='op=PAM:session_open res=success'\r\n"
           b"type=USER_END msg=audit(1735689601.002:12): ses=0 msg='op=PAM:session_close res=failed'\r\n")
    packed = gzip.compress(raw, mtime=0)
    (folder / "audit.log.1.gz").write_bytes(packed)
    case.build(folder, path)
    review = investigation.scan([path], "audit-sessions", "0")
    first, last = review["records"]
    check(first["sha256"] == sha256(packed).hexdigest() and last["details"]["Decoded SHA-256"] == sha256(raw).hexdigest()
          and review["cases"][0]["audit_starts"] == 1 and review["cases"][0]["audit_ends"] == 0
          and last["action"] == "Audit session end failed", "Audit session reports in gzip rotation")


def _logon_guids(root):
    from . import sample_evtx

    folder = root / "logon-guids"
    folder.mkdir()
    path = root / "logon-guids.sqlite"
    guid = "01234567-89ab-cdef-0123-456789abcdef"
    when = "2026-03-12T08:00:15.1234567Z"
    (folder / "Security.evtx").write_bytes(sample_evtx.generate([
        (1, 4648, (("TargetLogonGuid", guid),), when),
        (2, 4624, (("LogonGuid", guid.upper()),), when),
        (3, 4624, (("LogonGuid", guid), ("LogonGuid", "0"*32)), when)]))
    case.build(folder, path)
    review = investigation.scan([path], "logon-guids", guid)
    check(review["cases"][0]["ambiguous"] == 1 and len(review["records"]) == 2
          and review["records"][0]["details"]["Event IDs with this GUID"] == "4624, 4648",
          "Security GUID roles and duplicate exclusion")


def _profile_events(root):
    from . import sample_evtx, sample_registry

    folder = root / "profile-events"
    folder.mkdir()
    (folder / "SOFTWARE").write_bytes(sample_registry.network_profiles())
    (folder / "profiles.evtx").write_bytes(sample_evtx.network_profile_events())
    path = root / "profiles.sqlite"
    case.build(folder, path)
    records = investigation.scan([path], "network-profiles")["records"]
    events = [r for r in records if r["kind"] == case.EVENTS]
    check(len(records) == 3 and len(events) == 2 and all(
        r["time"] and "Same GUID in this case" in r["details"]["Registry lead"] for r in events)
        and "OMIT_TOKEN" not in str(records), "NetworkProfile UTC events and same-case Registry leads")


def _dns_answers(root):
    from struct import pack

    folder = root / "dns"
    folder.mkdir()
    # The second answer ends midway through its owner pointer.
    question = b"\x07example\x07invalid\x00"+pack(">HH", 1, 1)
    body = (pack(">6H", 7, 0x8180, 1, 2, 0, 0)+question
            + pack(">HHHIHI", 0xc00c, 1, 1, 60, 4, 0xc0000203)+b"\xc0")
    udp = pack(">HHHH", 53, 40000, 8+len(body), 0)+body
    frame = pack(">BBHHHBBHII", 69, 0, 20+len(udp), 1, 0, 64, 17, 0, 0xc0000202, 0xc0000201)+udp
    head = pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)
    (folder/"example.pcap").write_bytes(head+pack("<4I", 1700000000, 0, len(frame), len(frame))+frame)
    path = folder.with_suffix(".sqlite")
    source, = case.build(folder, path)["sources"]
    row, = investigation.scan([path], "network", "192.0.2.3")["records"]
    record, = row["details"]["DNS address records"]
    check(source["packet_clock"]["dns_responses"] == {"Limited": 1} and record["DNS offset"] == 33
          and record["TTL (raw)"] == 60 and row["details"]["Answers inspected"] == "1",
          "Incomplete DNS answer retains earlier direct address and coverage")


def _packet_clocks(root):
    folder = root / "synthetic-packets"
    folder.mkdir()
    (folder / "sample.pcapng").write_bytes(sample.capture())
    path = root / "packets.sqlite"
    case.build(folder, path)
    records = investigation.scan([path], "network")["records"]
    check([r["time"] for r in records] == ["2023-11-14T22:13:20.0000001Z", "2023-11-14T22:13:20.000000101Z",
                                          "2023-11-14T22:13:20.000000102Z", None]
          and records[-1]["details"]["Capture block"] == "pcapng simple", "packet clock ordering")
    sockets = root / "socket-exports"
    sockets.mkdir()
    (sockets/"mac.netstat.csv").write_bytes(
        b"Offset,Proto,Local IP,Local Port,Remote IP,Remote Port,State,Process\r\n"
        b"0x1000,UDP,192.0.2.1,40000,192.0.2.2,40001,,worker/73\r\n")
    capture = sockets.with_suffix(".sqlite")
    case.build(sockets, capture)
    rows = investigation.scan([path, capture], "network", "192.0.2.2")["records"]
    socket = rows[-1]
    check(socket["time"] is None and socket["details"]["Packet rows"] == 4
          and socket["details"]["Capture flows"] == 3 and rows[0]["details"]["Socket rows"] == 1,
          "Packet and socket endpoints across isolated undated packets")
    linux = root / "namespace-exports"
    linux.mkdir()
    (linux/"linux.sockstat.csv").write_bytes(
        b"NetNS,Process Name,PID,TID,FD,Sock Offset,Family,Type,Proto,Source Addr,Source Port,"
        b"Destination Addr,Destination Port,State,Filter\r\n"
        b"17,a,7,8,4,0x101,AF_INET,DGRAM,UDP,192.0.2.1,40000,192.0.2.2,40001,,\r\n"
        b"18,b,9,9,5,0x102,AF_INET,DGRAM,UDP,192.0.2.1,40000,192.0.2.2,40001,,\r\n")
    dest = linux.with_suffix(".sqlite")
    case.build(linux, dest)
    packet = investigation.scan([path, dest], "network", "192.0.2.2")["records"][0]["details"]
    check(packet["First NetNS"] == "17" and packet["Second NetNS"] == "18"
          and packet["Second NetNS example"] == "B · R2", "Packet endpoints with competing Linux namespaces")
    from . import sample_evtx

    logs = root / "packet-events"
    logs.mkdir()
    fields = [("Protocol", "udp"), ("SourceIp", "192.0.2.1"), ("SourcePort", "40000"),
              ("DestinationIp", "192.0.2.2"), ("DestinationPort", "40001"),
              ("UtcTime", "2023-11-14 22:13:20.0000001")]
    (logs/"Sysmon.evtx").write_bytes(sample_evtx.generate(
        [(17, 3, fields, "2023-11-14T22:13:21.0000000Z")], provider="Microsoft-Windows-Sysmon",
        channel="Microsoft-Windows-Sysmon/Operational"))
    events = logs.with_suffix(".sqlite")
    case.build(logs, events)
    review = investigation.scan([events, path], "network")
    event, = [r["details"] for r in review["records"] if r["kind"] == case.EVENTS]
    check(event["Equal packet (rows)"] == 1 and event["Later packet delta (s)"] == "+0.000000001"
          and event["Packet clocks unresolved"] == 1, "Sysmon and pcapng clocks retain nanoseconds")


def _csv_boundaries(root):
    from . import sample_tasks

    folder = root / "csv-boundaries"
    folder.mkdir()
    raw = sample_tasks.large_csv()
    (folder / "pslist.csv").write_bytes(raw)
    dest = root / "csv-boundaries.sqlite"
    source, = case.build(folder, dest)["sources"]
    with closing(readonly(dest)) as db:
        rows = timeline.page(db, {"memory_source": str(source["id"])})["records"]
        check([row["name"] for row in rows] == ["first.exe", "after.exe"]
              and source["memory_csv"]["oversized"] == 1 and rows[-1]["locator"] == "CSV row 7"
              and source["memory_csv"]["unresolved"] == 1 and rows[-1]["time"] is None
              and timeline.page(db, {"memory_clock": "unresolved"})["records"] == [rows[-1]]
              and int(json.loads(rows[-1]["details"])["CSV byte offset"]) == raw.index(b"43,1,after"),
              "oversized Volatility CSV boundary")


def _descriptor_exports(root):
    from . import sample_ext4, sample_tasks

    folder = root / "descriptors"
    folder.mkdir()
    for filename, data in sample_tasks.DESCRIPTORS.items():
        if filename == "linux.lsof.Lsof.csv":
            data += (b"0,74,82,reader,3,/auth.log,8:1,11,REG,-rw-r-----,-,"
                     b"2024-07-03 09:46:42.123456701Z,-," + str(len(sample_ext4.AUTH)).encode("ascii") + b"\r\n")
        if filename == "windows.handles.csv":
            data += (b"0,reader.exe,0xffff800000000003,0x18,File,0x120089,73 \r\n"
                     b"42,viewer.exe,0xffff800000000004,0x24,File,0x80,\\Device\\HarddiskVolume7\\Review.txt\r\n"
                     b"43,viewer.exe,0xffff800000000005,0x28,File,0x80,C:\\Alias\\Review.txt\r\n")
        (folder / filename).write_bytes(data)
    dest = root / "descriptors.sqlite"
    case.build(folder, dest)
    ext = root / "descriptor-disk.raw"
    ext.write_bytes(sample_ext4.image())
    volume = ext.with_suffix(".sqlite")
    case.build(ext, volume)
    inode, fd = investigation.scan([volume, dest], "linux-inodes", "/auth.log")["records"]
    check(fd["time"] is None and fd["details"]["Comparison"] == "Size agrees"
          and inode["details"]["Modification comparison"] == "Different UTC"
          and fd["details"]["lsof minus ext4 (seconds)"] == "0.000000001", "Linux inode nanosecond comparison")
    descriptor, = investigation.scan([dest], "linux-inodes", str(2**64-1))["records"]
    check(descriptor["details"]["Device"] == "8:1" and descriptor["details"]["Comparison"] == "No ext4 names",
          "Linux descriptor comparison preserves large inodes")
    rows = investigation.scan([dest], "memory-file", "73")["records"]
    check(len(rows) == 4 and all(r["time"] is None for r in rows)
          and any(r["details"].get("Inode changed (UTC)") == "2025-04-01T19:17:03.123456789Z" for r in rows),
          "memory descriptors and Windows File handles")
    handle, = investigation.scan([dest], "memory-file-name", "73 ")["records"]
    check(handle["details"]["Name spacing"] == "1 trailing space" and handle["details"]["PID"] == "0"
          and not investigation.scan([dest], "memory-file-name", "73")["records"],
          "literal Windows File name and independent PID search")
    disk = root / "handle-disk"
    disk.mkdir()
    (disk / "$MFT").write_bytes(sample.file_record(0, "$MFT", "10:00:00") + bytes(4096)
                                + sample.file_record(5, ".", "10:00:00", seq=1, directory=True)
                                + sample.file_record(6, "Review.txt", "10:00:01")
                                + sample.reparse_record(7, r"..\Archive", "Display", reverse=True, relative=True, directory=True))
    path = root / "handle-disk.sqlite"
    case.build(disk, path)
    link, = investigation.scan([path], "ntfs-links", "7:3")["records"]
    check(link["details"]["Substitute name"] == r"..\Archive" and link["details"]["Print name"] == "Display"
          and link["details"]["Target form"] == "Relative", "NTFS reparse names")
    prefix, child = investigation.scan([path, dest], "windows-handles", "43")["records"]
    check(prefix["details"]["Comparison"] == "Directory prefix only" and child["details"]["MFT rows"] == 0
          and child["details"]["Reparse prefix rows"] == 1, "MFT link prefix stays outside exact handle matches")
    handle, entry = investigation.scan([path, dest], "windows-handles", "42")["records"]
    check(handle["details"]["Prefix removed"] == r"\Device\HarddiskVolume7"
          and entry["reference"] == "ntfs:6:3" and entry["details"]["Comparison"] == "Path only",
          "Windows handle and MFT comparison")


def _task_exports(root):
    from . import sample_tasks
    paths = []
    for folder in (*sample_tasks.folders(root), *sample_tasks.modules(root)):
        dest = folder.with_suffix(".sqlite")
        case.build(folder, dest)
        paths.append(dest)
    for path, uid in zip(paths, ("1001", "501")):
        with closing(readonly(path)) as db:
            check(timeline.page(db, {"uid": uid, "pid": "73"})["total"] == 1 and
                  not timeline.page(db, {"uid": "0"})["total"], "Unix process UID field roles")
    task, = investigation.scan(paths, "linux-task-ids", "EUID 0")["records"]
    check(task["details"]["User ID comparison"] == task["details"]["Group ID comparison"] == "Different"
          and task["details"]["TID"] == "81", "Linux pslist recorded and effective IDs")
    rows = investigation.scan(paths, "memory-process", "73")["records"]
    check(len(rows) == 2 and rows[0]["details"]["TID"] == "81" and rows[1]["time"] is None,
          "Linux and macOS memory task clocks")
    modules = investigation.scan(paths, "memory-kernel")["records"]
    check(len(modules) == 3 and all(m["time"] is None for m in modules)
          and {m["details"]["Platform"] for m in modules} == {"Windows", "Linux", "macOS"},
          "Kernel module lists from three platforms")
    pair = root / "process-exports"
    pair.mkdir()
    from . import sample_evtx
    (pair / "Security.evtx").write_bytes(sample_evtx.generate([
        (17, 4688, [("NewProcessId", "0x414"), ("NewProcessName", r"C:\Example\example.exe")],
         "2026-03-12T09:10:00.0000001Z")]))
    (pair / "windows.pslist.csv").write_bytes(case.memory.sample())
    (pair / "windows.psscan.csv").write_bytes(case.memory.sample().replace(b"1044", b"2055"))
    dest = pair.with_suffix(".sqlite")
    case.build(pair, dest)
    rows = investigation.scan([dest], "windows-processes", ":review")["records"]
    check([r["details"]["Comparison"] for r in rows] == ["List only", "Scan only"] and
          rows[0]["details"]["Other CSV SHA-256"] == rows[1]["sha256"], "Windows process list and scan")
    rows = investigation.scan([dest], "windows-process-clocks", "1044")["records"]
    check(len(rows) == 2 and all(r["details"]["Comparison"] == "+0.0000001" for r in rows),
          "Security 4688 logged time minus memory creation")
    pair = root / "module-exports"
    pair.mkdir()
    (pair / "windows.modules.csv").write_bytes(sample_tasks.MODULES["windows.modules.Modules.csv"])
    (pair / "windows.modscan.csv").write_bytes(sample_tasks.WINDOWS_SCAN)
    dest = pair.with_suffix(".sqlite")
    case.build(pair, dest)
    pool, = investigation.scan([dest], "windows-modules", ":review")["records"]
    check(pool["details"]["Comparison"] == "Scan only" and pool["locator"] == "CSV row 3"
          and pool["details"]["CSV method"] == "modscan", "Windows kernel module scan review")
    for name, data in sample_tasks.SOCKETS.items():
        folder = root / (name.split(".")[0] + "-sockets")
        folder.mkdir()
        (folder / name).write_bytes(data)
        dest = folder.with_suffix(".sqlite")
        case.build(folder, dest)
        socket, = investigation.scan([dest], "network")["records"]
        check(socket["time"] is None and socket["details"]["Direction"] == "Not recorded"
              and socket["details"]["PID"] == "73", "Volatility socket endpoints")
    for system in sample_tasks.BANNERS:
        source = root / (system + ".mem")
        source.write_bytes(sample_tasks.flat(system))
        dest = root / (system + "-ram.sqlite")
        case.build(source, dest, fmt="memory", memory_os=system)
        verified = capture_check.verify(dest, source)
        check(verified["result"] == "Matched" and verified["segment_check"] == "Not applicable"
              and verified["segments"] is None, "Flat RAM whole-file verification")
        banner, = investigation.scan([dest], "memory-banner")["records"]
        check(banner["details"]["File offset"] == "4093" and banner["time"] is None
              and banner["details"]["Capture SHA-256"] == banner["sha256"], "Flat RAM banner and hash")
        segmented = root / (system + "-segments.sqlite")
        if system == "linux":
            source.write_bytes(sample_tasks.lime())
            address = "0x20000000001003"
        else:
            source.write_bytes(sample_tasks.mach_commands())
            address = "0xffff800000000043"
        case.build(source, segmented, fmt="memory", memory_os=system)
        hit, = investigation.scan([segmented], "memory-banner")["records"]
        check(hit["details"]["Recorded address"] == address, "Segment mapping and isolation")
        if system == "linux":
            from . import lime_file
            with closing(readonly(segmented)) as db:
                headers = lime_file.review(db, {"scope": "headers"})
                byte = case.memory_layout.lookup(db, file_offset="41")
                check(headers["total_bytes"] == "64" and byte["lookup"]["address"] is None
                      and byte["file_region"]["segment"] == 2
                      and byte["header_field"]["name"] == "First physical address", "LiME file coverage")
        if system == "macos":
            with closing(readonly(segmented)) as db:
                from . import mach_file
                segment = case.memory_layout.lookup(db, address=address)["segment"]
                note, = mach_file.review(db, {"scope": "notes"})["intervals"]
                parts = case.memory_layout.lookup(db, file_offset="415", length="98")["parts"]
                check([p["region_kind"] for p in parts] == ["Note data", "Unclassified", "Segment data"]
                      and parts[0]["address_start"] is None and parts[-1]["address_start"] == "0xffff800000000040",
                      "Core file range boundaries")
                check(segment["command_index"] == parts[-1]["command_index"] == 3
                      and segment["declared_file_offset"] == "512" and segment["segment_flags"] == "0x00000001"
                      and parts[0]["command_index"] is None, "Mach-O address and command provenance")
                check(note["command_index"] == 1 and note["file_offset"] == "400"
                      and note["mapped_start"] is None and hit["details"]["Mach-O command index"] == "3",
                      "Mach-O note exclusions and command order")
            check(segment["initial_rwx"] == "rw-" and segment["maximum_rwx"] == "rwx"
                  and segment["initprot"] == hit["details"]["Mach-O initprot"] == "0x00000003"
                  and segment["maxprot"] == hit["details"]["Mach-O maxprot"] == "0x00000007",
                  "Mach-O initial and maximum protections")
    for arch, cpu, words in (("arm64", 0x0100000C, [68, 4]), ("x86_64", 0x01000007, [44, 133, 6])):
        source = root / f"mach-{arch}.core"
        source.write_bytes(sample_tasks.mach_states(cpu))
        dest = root / f"mach-{arch}.sqlite"
        case.build(source, dest, fmt="memory", memory_os="macos")
        command = capture_check.verify(dest, source, review_mach_threads=True)["mach_threads"]
        check(command["status"] == "Recorded" and [r["words"] for r in command["records"]] == words
              and command["records"][0]["state_offset"] == "120", "Mach-O command framing and offsets")
    source = root / "linux32.core"
    source.write_bytes(sample_tasks.elf32(40))
    dest = root / "elf32.sqlite"
    case.build(source, dest, fmt="memory", memory_os="linux")
    hit, = investigation.scan([dest], "memory-banner")["records"]
    with closing(readonly(dest)) as db:
        byte = case.memory_layout.lookup(db, file_offset="4099")
        end = case.memory_layout.lookup(db, address="0xffffffff")
        from . import elf_file
        inventory = elf_file.review(db, {"scope": "outside"})
        note = case.memory_layout.lookup(db, file_offset="256")
        check(note["file_region"]["kind"] == "PT_NOTE" and note["lookup"]["address"] is None
              and inventory["total_bytes"] == inventory["coverage"]["Outside segments (bytes)"]
              and "OMIT_NOTE" not in str(inventory), "ELF note exclusion and file coverage")
    check(hit["details"]["Recorded address"] == byte["lookup"]["address"] == "0xfffff003"
          and hit["details"]["ELF program header index"] == "2" and byte["segment"]["p_align"] == "4096"
          and end["segment"]["program_header_index"] == 2 and end["lookup"]["file_offset"] is None
          and byte["segment"]["p_paddr"] == "0x13570000" and end["lookup"]["status"] == "Unbacked",
          "ELF32 ARM address provenance and final virtual byte")
    mac, elf = investigation.scan([root / "mach-arm64.sqlite", dest], "memory-ranges",
                                  "virtual 0x1000 0x8000")["records"]
    mac_part = next(p for p in mac["parts"] if p["segment"] == 1)
    elf_part = next(p for p in elf["parts"] if p["segment"] == 1)
    check(mac_part["command_index"] == 0 and mac_part["declared_file_bytes"] == "0"
          and len(mac["command_index_sha256"]) == 64 and elf_part["program_header_index"] == 1
          and elf_part["file_offset"] is None and elf_part["p_offset"] == "4096",
          "Combined ranges retain Mach-O commands and ELF load citations without inferring backing")
    source = root / "linux.core"
    source.write_bytes(sample_tasks.elf(notes=sample_tasks.signal_note() + sample_tasks.thread_note()
                                        + sample_tasks.mapping_note() + sample_tasks.entry_note()
                                        + sample_tasks.process_note()))
    dest = root / "elf.sqlite"
    case.build(source, dest, fmt="memory", memory_os="linux")
    hit, = investigation.scan([dest], "memory-banner")["records"]
    with closing(readonly(dest)) as db:
        byte = case.memory_layout.lookup(db, address="0xffff800000001003")["lookup"]
    check(hit["details"]["File offset"] == byte["file_offset"] == "4099", "ELF64 virtual mapping")
    entry = capture_check.verify(dest, source, mapping="entry")
    check(entry["elf_entry"]["address"] == "0xffff800000001007" and "OMIT_" not in str(entry)
          and entry["elf_mapping"]["mapped_file_offset"] == "8199"
          and entry["elf_mapping"]["capture_offset"] == "4103", "Linux AT_ENTRY and independent offsets")
    verified = capture_check.verify(dest, source, review_signal=True, review_threads=True, mapping="fault",
                                    review_process=True)
    process = verified["elf_process"]
    check(process["pr_pid"] == 417 and process["pr_uid"] == 1000 and process["equal_tid_notes"] == 1
          and int(process["pr_pid_offset"]) == int(process["descriptor_offset"]) + 24 and "OMIT_" not in str(verified),
          "Linux process IDs and thread comparison without names or arguments")
    mapping = verified["elf_mapping"]
    check(mapping["mapped_file_offset"] == "8195" and mapping["capture_offset"] == "4099"
          and "OMIT_MAPPED_NAME" not in str(mapping), "Independent NT_FILE and capture offsets")
    thread, = verified["elf_threads"]["records"]
    check(thread["tid"] == 417 and thread["tid_offset"] == "456" and not thread["review"],
          "Opt-in Linux thread status and field location")
    signal = verified["elf_signal"]
    check(signal["code_name"] == "SEGV_ACCERR" and signal["header_offset"] == "64"
          and signal["file_offset"] == "4099" and signal["load_index"] == 2,
          "Opt-in Linux signal fields and fault address mapping")
    source = root / "region.dmp"
    source.write_bytes(sample_tasks.module_dump((0x4000, 8192), regions=[(0x4000, 4096, 0x1000, 0x1000000)],
                                                exception_address=0x4001))
    dest = root / "region.sqlite"
    case.build(source, dest, fmt="memory", memory_os="windows")
    review = capture_check.verify(dest, source, region="exception")
    region, module = review["minidump_region"], review["minidump_module"]
    check(module["image_relative_offset"] == "0x1" and module["omitted_bytes"] == "8186"
          and module["timestamp_raw"] == "4294967295" and "OMIT_" not in str(review),
          "Verified minidump module extent without nested data")
    check(region["state"] == "MEM_COMMIT" and region["capture_offset"] == "270"
          and region["captured_bytes"] == "6" and region["omitted_bytes"] == "4090",
          "Minidump region declaration and independently stored bytes")
    for wide in (False, True):
        source = root / "synthetic.dmp"
        threads = sample_tasks.dump_thread_list((1044, 0x4000, 6, 269 if wide else 208), extended=wide)
        source.write_bytes(sample_tasks.minidump(wide=wide, system_info=True, exception_address=0xffff80000000200c,
                                                threads=threads, extended=wide))
        dest = root / ("wide.sqlite" if wide else "list.sqlite")
        summary = case.build(source, dest, fmt="memory", memory_os="windows")
        verified = capture_check.verify(dest, source, {"address": "0x3fff", "length": "8", "whole_range": True})
        check(verified["range"]["range_sha256"] is None, "Incomplete memory range has no whole digest")
        complete = capture_check.verify(dest, source, {"address": "0x4000", "length": "6", "whole_range": True},
                                        review_minidump_threads=True)
        thread, = complete["minidump_threads"]["records"]
        check(thread["exception_tid_match"] and thread["stack_check"] == "Aligned"
              and thread["stack_descriptor_offset"] == "604", "Minidump thread and stack citation")
        check(complete["range"]["range_sha256"] == sha256(b"ABC\r\nZ").hexdigest(), "Whole memory range digest")
        hashes = [p["part_sha256"] for p in verified["range"]["parts"]]
        check(hashes == [None, sha256(b"ABC\r\nZ").hexdigest(), None], "Verified minidump range and gaps")
        check(verified["result"] == "Matched" and verified["segment_check"] == "Matched"
              and "synthetic.dmp" not in str(verified), "Explicit capture comparison")
        with closing(readonly(dest)) as db:
            from . import minidump_file
            directory = minidump_file.review(db, {"scope": "all"})
            comment = next(r for r in directory["intervals"] if r["kind"] == "Other stream")
            check(comment["directory_index"] == 0 and comment["file_offset"] == "160"
                  and comment["mapped_start"] is None and directory["total_bytes"] == directory["file_size"],
                  "Minidump directory and complete file coverage")
            byte = case.memory_layout.lookup(db, address="0x4001")["lookup"]
            gap, = case.memory_layout.gaps(db, {"scope": "all"})["intervals"]
            check(gap["address_start"] == "0x4006" and gap["previous_segment"] == 2
                  and gap["next_segment"] == 1, "minidump gap in address order")
            span = case.memory_layout.lookup(db, address="0x3fff", length="8")
            exception = span["coverage"]["ExceptionStream"]
            check(exception["address"] == "0xffff80000000200c" and exception["file_offset"] == "268"
                  and exception["status_name"] == "STATUS_ACCESS_VIOLATION" and exception["segment"] == 1,
                  "Minidump exception address and descriptor coverage")
            system_info = span["coverage"]["SystemInfoStream"]
            check(system_info["architecture"] == ("x64" if wide else "ARM64")
                  and system_info["build"] == 22631 and system_info["stream_offset"] == "288",
                  "Minidump reported system and stream citation")
            check(span["coverage"]["Map check"] == "Checksum matched"
                  and span["coverage"]["Map SHA-256"] == summary["sources"][0]["memory_run"]["Map SHA-256"],
                  "Saved memory map checksum and coverage")
            check(span["continuity"]["mapping"] == "Partial"
                  and span["continuity"]["outside_declared_bytes"] == "2"
                  and span["continuity"]["longest_run_bytes"] == "6", "Minidump range continuity")
            check(span["selection"]["file_backed_bytes"] == "6"
                  and [part["bytes"] for part in span["parts"]] == ["1", "6", "1"],
                  "Minidump range coverage with two gaps")
        check(byte["file_offset"] == ("270" if wide else "209") and summary["sources"][0]["n"] == 0,
              "Windows minidump address mapping without payload observations")
    second = root / "reimport.sqlite"
    case.build(source, second, fmt="memory", memory_os="windows")
    compared = investigation.scan([root / "list.sqlite", dest, second], "memory-captures", "shared")
    check([r["case_index"] for r in compared["records"]] == [1, 2]
          and compared["records"][0]["same_map_indexes"] == [2], "Capture comparison without timeline rows")
    span = investigation.scan([root / "list.sqlite", dest], "memory-ranges", "virtual 0x3fff 8")
    check(span["common_bytes"] == "6" and [r["parts"][1]["file_offset"] for r in span["records"]] == ["208", "269"]
          and "OMIT_" not in json.dumps(span), "Cross-case address coverage and separate file offsets")
    check([s["bytes"] for s in span["spans"]] == ["1", "6", "1"]
          and [r["first_part"] for r in span["spans"][1]["backing"]] == [2, 2],
          "Shared address spans retain both minidump interval references and edge gaps")
    from . import memory
    process_dump, process_db = root / "process.dmp", root / "process-dump.sqlite"
    process_dump.write_bytes(sample_tasks.process_dump())
    case.build(process_dump, process_db, fmt="memory")
    folder = root / "process-rows"
    folder.mkdir()
    (folder / "pslist.csv").write_bytes(memory.sample())
    rows_db = root / "process-rows.sqlite"
    case.build(folder, rows_db)
    dump, process = investigation.scan([process_db, rows_db], "windows-dump-process", "1044")["records"]
    check(dump["comparison"] == "Same second" and process["details"]["Same second"] == "A S1"
          and dump["details"]["Creation offset"] == "396", "Minidump and CSV process start citations")
    source = root / "complete.dmp"
    from struct import pack_into
    from . import sample_evtx
    raw = bytearray(sample_tasks.complete_dump())
    stamp = "2026-03-12T10:59:57.7654321Z"
    pack_into("<I", raw, 56, 159)
    pack_into("<Q", raw, 4008, sample_evtx._ticks(stamp))
    source.write_bytes(raw)
    dest = root / "complete.sqlite"
    summary = case.build(source, dest, fmt="memory")
    with closing(readonly(dest)) as db:
        from . import dump_file
        descriptors = dump_file.review(db, {"scope": "index"})
        check(descriptors["total_bytes"] == "32" and descriptors["intervals"][1]["file_offset"] == "168",
              "Windows dump run descriptor coverage")
        span = case.memory_layout.lookup(db, address="0x1fff", length="8194")
        check([r["file_offset"] for r in span["parts"]] == ["12287", None, "12288"]
              and span["coverage"]["Address role"] == "Physical address"
              and summary["sources"][0]["n"] == 0, "Windows complete dump physical gap")
    logs = root / "power"
    logs.mkdir()
    (logs / "System.evtx").write_bytes(sample_evtx.generate([
        (87, 41, [("BugcheckCode", "159")], "2026-03-12T11:04:00.1000001Z")],
        provider="Microsoft-Windows-Kernel-Power", channel="System"))
    power = root / "power.sqlite"
    case.build(logs, power)
    dump, event = investigation.scan([dest, power], "windows-stop-codes", "0x9f")["records"]
    check(dump["utc"] == stamp and dump["counterpart_cases"] == [1] and event["counterpart_cases"] == [0]
          and event["utc"] != stamp, "Windows stop codes preserve separate clocks")
    source = root / "bitmap.dmp"
    source.write_bytes(sample_tasks.bitmap_dump(kind=6))
    dest = root / "bitmap.sqlite"
    case.build(source, dest, fmt="memory")
    with closing(readonly(dest)) as db:
        bits = case.memory_layout.lookup(db, file_offset="8248")["bitmap_pages"]
        check(len(bits) == 8 and bits[0]["file_offset"] is None and bits[7]["file_offset"] == "20480",
              "Windows bitmap byte to stored and omitted pages")
        span = case.memory_layout.lookup(db, address="0x2fff", length="16386")
        check([r["file_offset"] for r in span["parts"]] == ["20479", None, "20480"]
              and span["parts"][-1]["bitmap_bit"] == "7"
              and span["coverage"]["Omitted pages"] == "11", "Windows bitmap clear pages and file offsets")
    complete, bitmap = investigation.scan([root / "complete.sqlite", dest], "memory-ranges",
                                          "physical 0x1000 4096")["records"]
    check(complete["parts"][0]["base_page"] == "1" and bitmap["parts"][0]["bitmap_bit"] == "1"
          and bitmap["parts"][0]["page_count"] == "2", "Combined ranges retain Windows run citations")


def _report_clocks(root):
    from . import report, sample_unix, window_coverage

    folder = root / "clocks"
    for name, fraction in (("one", ""), ("two", ".000000001")):
        line = f"2025-01-01T12:00:00{fraction}Z lab sshd[11]: Accepted publickey for River from 192.0.2.9 port 2134 ssh2\n"
        sample_unix.put(folder, name + "/auth.log", line.encode("ascii"))
    info = case.build(folder, root / "clocks.sqlite")
    with closing(readonly(root / "clocks.sqlite")) as db:
        window = dict(start="2025-01-01T12:00", end="2025-01-01T12:00")
        data = window_coverage.review(db, window)
        check(data["total"] == data["matching_sources"] == 2, "indexed UTC window counts")
        args = dict(window, reviewed=data["fingerprint"])
        check(json.loads(window_coverage.export(db, args, "json")) == data, "reviewed UTC window export")
    span = info["coverage_ranges"]["Linux authentication"]
    first, last = span["first"], span["last"]
    page = report._coverage(info)
    check(first["time"].endswith(".0000000Z") and last["time"].endswith(".000000001Z")
          and first["source_id"] != last["source_id"] and page.index(first["time"]) < page.index(last["time"]),
          "mixed precision in findings coverage")


def run():
    check(callable(open_vmdk), "VMDK reader")
    for filename, _ in [*HOME.values(), *VIEW.values()]:
        check((STATIC / filename).stat().st_size, "missing " + filename)
    with TemporaryDirectory() as temporary:
        root = Path(temporary)
        _bin_headers(root)
        _error_reports(root)
        _monthly_task(root)
        _report_clocks(root)
        _transcript_zone(root)
        _library_clocks(root)
        _journal_v3(root)
        _unix_folders(root)
        _gpt(root)
        _ext4(root)
        _apfs(root)
        from . import combined, combined_counts, disk_compare
        paths = [root / "ext4.sqlite", root / "apfs.sqlite"]
        page = combined.page(paths, {}, None)
        counts = combined_counts.review(paths, {"reviewed": page["fingerprint"]}, None)
        check(counts["total"] == len(page["records"]) and all(c["dated"] for c in counts["cases"]),
              "combined Linux and macOS counts")
        pair, = disk_compare.compare(paths)["comparisons"]
        check(pair["disk"] == "Different" and pair["shared_inputs"] == 0, "disk inventory comparison")
        _packet_clocks(root)
        _dns_answers(root)
        _csv_boundaries(root)
        _descriptor_exports(root)
        _task_exports(root)
        sample.generate(root / "input")
        out = root / "selftest.sqlite"
        info = case.build(root / "input", out, demo=True)
        with closing(readonly(out)) as db:
            shortcut, = timeline.page(db, {"kind": "Shortcuts"})["records"]
            target = json.loads(shortcut["details"])
            check(shortcut["time"] is None and target["Target creation FILETIME"] == str(sample.stamp("08:04:15"))
                  and target["Target access FILETIME"] == "0" and not target.get("Target access")
                  and target["Target modification FILETIME"] == str(sample.stamp("09:38:20")),
                  "Shell Link target FILETIMEs remain separate from timeline dates")
            pf, = programs.page(db, {"program": "EXAMPLE.EXE", "source": "Prefetch"})["records"]
            check(pf["event"]["FILETIME"] == str(sample.stamp("09:10:00"))
                  and pf["event"]["Decoded slot offset"] == 128 and pf["event"]["Decoded run count offset"] == 200,
                  "Prefetch run slot clock and offsets")
            check(pf["event"]["Decoded path offset"] == 296 and pf["event"]["Matching entries"] == 1
                  and "Candidate executable path" not in pf["event"] and pf["location_type"] == "Name only",
                  "Prefetch accessed path citation")
        _network_settings(out)
        _profile_events(root)
        _lastlog2_history(root)
        _safari_history(root)
        _quarantine_history(root)
        _journal_sequences(root)
        _audit_sessions(root)
        _logon_guids(root)
        from .assistant import Assistant
        review = Assistant()
        page = review.action("demo", out, None, "preview", {"scope": "timeline", "coverage": True})
        kept = review.action("demo", out, None, "subset", {"ticket": page["ticket"], "indexes": [1]})
        check(kept["snapshot"]["records"] == page["snapshot"]["records"][1:2]
              and not kept["snapshot"]["coverage"] and page["ticket"] not in review.selections,
              "offline preview selection")
        link = review.action("demo", out, None, "attach", {"ticket": kept["ticket"], "client": "mcp",
                             "acknowledged": True, "seconds": 60, "call_limit": 1})
        check(review.access(link["token"], called=True) == kept["snapshot"]
              and not review.action("demo", out, None, "status", {})["active"]
              and kept["ticket"] not in review.selections, "single-request offline review link")
        versions = investigation.scan([out], "releases", "26100")["records"]
        check(len(versions) == 1 and versions[0]["time"] is None and versions[0]["details"]["UBR"] == 1234
              and versions[0]["locator"] == case.registry_version.KEY, "Windows SOFTWARE version declaration")
        zone, = investigation.scan([out], "timezones", "Eastern Standard Time")["records"]
        check(zone["time"] is None and zone["details"]["DaylightBias (minutes)"] == -60
              and zone["details"]["Registry view"] == "Replayed", "Windows timezone setting")
        recovery = next(s["registry"] for s in info["sources"] if s["kind"] == case.SERVICES)
        check(recovery["state"] == "replayed" and recovery["applied"] == 1
              and recovery["comparison"]["changed"] == 1, "offline Registry replay and comparison")
        with closing(readonly(out)) as db:
            name, = hosts.page(db, {"scope": "configured"})["records"]
            shutdown, = timeline.page(db, {"kind": case.registry_shutdown.KIND})["records"]
            check(shutdown["time"] == "2026-03-12T11:30:02.2345678Z"
                  and json.loads(shutdown["details"])["Key last write (UTC)"] == "2026-03-12T11:30:03.0000000Z",
                  "SYSTEM ShutdownTime and key last write")
            settings = timeline.page(db, {"host_label": "demo."})["records"]
            markers = timeline.page(db, {"host_label": "DEMO.invalid", "activity": "transcript"})["total"]
            check(len(settings) == 1 and settings[0]["kind"] == case.configured_names.WINDOWS and markers == 3,
                  "Host label keeps short names and fully qualified names separate")
        check(name["system_hive"]["Registry view"] == "Replayed" and name["name"] == "DEMO"
              and name["system_hive"]["Control set"] == "ControlSet001", "Selected SYSTEM computer name")
        required = set(case.READERS) - {case.SRUM, case.firewall.KIND, *case.EXTRA}
        check({s["kind"] for s in info["sources"] if s["n"]} == required
              and all(not s["issues"] and (s["n"] or s["kind"] in case.EXTRA) for s in info["sources"]),
              "artifact parser coverage")
        history = {s["kind"]: s["history"] for s in info["sources"] if s["kind"] in (case.BROWSER, case.VISITS)}
        check(history[case.BROWSER]["state"] == "wal" and history[case.BROWSER]["comparison"]["changed"] == 1
              and history[case.VISITS]["comparison"]["added"] == 1
              and history[case.VISITS]["comparison"]["unchanged"] == 2, "committed History WAL comparison")
        _download_review(root)
        capture = root / "fixture.vmem"
        capture.write_bytes(b"\x00\n2026-03-12 15:27:04 ALLOW TCP 192.0.2.7 198.51.100.5 52134 443 "
                            b"0 - 0 0 0 - - - SEND 614\r\n")
        fragment = root / "fragment.sqlite"
        case.build(capture, fragment, fmt="memory", firewall_offset="+02:00")
        check(capture_check.verify(fragment, capture)["parser_platform"] == "Windows",
              "Windows firewall input verification")
        with closing(readonly(fragment)) as db:
            row, = timeline.page(db, {"activity": "firewall", "ip": "198.51.100.5"})["records"]
            check(row["time"] == "2026-03-12T13:27:04.0000000Z"
                  and json.loads(row["details"])["PID"] == 614, "memory firewall evidence")
        from . import combined
        alternate = root / "alternate.sqlite"
        case.build(capture, alternate, fmt="memory", firewall_offset="+01:00")
        overlap = combined.page([fragment, alternate], {"source_match": "shared"}, None)
        first, second = overlap["records"]
        check(first["time"] != second["time"] and first["sha256"] == second["sha256"]
              and first["source_hash_peer_indexes"] == [1] and second["source_hash_peer_indexes"] == [0],
              "shared source hash with independent clock interpretations")
        merged = combined.page([out, fragment], {"activity": "uploaded"}, None)
        check(len(merged["records"]) == 1 and merged["records"][0]["case_index"] == 0,
              "combined timeline transfer filter")
        readings = combined.page([root / "clock.sqlite", fragment], {}, None)["clocks"]
        check(len(readings) == 5 and sum(r["unix_ns"] is not None for r in readings) == 3
              and any(r["unix_ns"] is None and "UTC candidate 2" in r["fields"] for r in readings),
              "combined timeline keeps unresolved clocks separate")
        with closing(readonly(out)) as db:
            check(db.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "database integrity")
            item, = case.search(db, r"Planning\Budget")
            events = case.history(db, item["id"])
            check(events[0]["historical_path"] == r"\Planning\Budget draft.xlsx", "historical name")
            check(events[4]["historical_path"] == r"\Finance\Budget Q1.xlsx", "directory rename")
            recent, = timeline.page(db, {"kind": "RecentDocs", "activity": "references"})["records"]
            order = json.loads(recent["details"])
            check(recent["time"] is None and order["MRU position"] == 1 and order["MRUListEx byte offset"] == 0,
                  "RecentDocs relative order and undated reference")
            filters = {"activity": "rename"}
            check(timeline.page(db, filters)["total"] == 4, "timeline")
            services = timeline.page(db, {"kind": case.SERVICES, "registry_filter": "Automatic",
                                          "registry_q": "ExampleService", "registry_sort": "modified"})
            service, = services["records"]
            check(service["time"] is None and json.loads(service["details"])["Image path"] == r"C:\Tools\example.exe",
                  "service snapshot")
            name = {"program": "example.exe"}
            rows = programs.page(db, name)["records"]
            by_source = {r["source"]: r for r in rows}
            check(len(rows) == len(by_source) == 9
                  and by_source["Security"]["identity"] == r"NORTHWIND\Casey"
                  and by_source["BAM"]["program"].startswith("\\Device\\")
                  and by_source["Amcache"]["time"] is None and by_source["Services"]["time"] is None,
                  "program observations and source context")
            cited = json.loads(b"".join(programs.export(db, name, "json")))["records"]
            check(len(cited) == 9 and all(r["artifact_path"] and r["locator"] and r["sha256"] for r in cited),
                  "program export citations")
            computers = hosts.page(db, {})
            check(computers["name_count"] == 1 and computers["names_total"] == 4
                  and computers["changes_total"] == 1, "recorded computer coverage")
            change, = json.loads(b"".join(hosts.export(db, {"scope": "changes"}, "json")))["records"]
            check((change["previous"], change["current"], change["computer"]) == ("DEMO-OLD", "DEMO", "demo.invalid")
                  and timeline.page(db, {"computer": "DEMO.INVALID", "family": "Host"})["total"] == 1
                  and timeline.page(db, {"computer": "DEMO"})["total"] == 0, "literal computer and name change")
            markers = timeline.page(db, {"pid": "0xcd0", "activity": "transcript"})["records"]
            check(len(markers) == 3 and all(not m["time"] for m in markers)
                  and timeline.page(db, {"pid": "3280"})["total"] == 5, "transcript wall clocks and typed PIDs")
            setting, = timeline.page(db, {"event_id": "5007"})["records"]
            check(json.loads(setting["details"])["New exclusion"] == r"C:\Northwind\Archive",
                  "recorded Defender exclusion")
            child, task = pids.page(db, {"computer": "demo.invalid", "pid": "0xcd0"})["records"]
            audit = json.loads(b"".join(pids.export(db, {"anchor": task["id"]}, "json")))
            check(child["field"] == "NewProcessId" and child["pid_raw"] == "0xcd0"
                  and task["field"] == "ProcessID" and task["pid_raw"] == "3280"
                  and audit["records"][0]["delta_seconds"] == "-0.0210000"
                  and audit["records"][1]["selected"], "PID field roles and signed time difference")
            remote, = sessions.page(db, {"logon_type": "10"})["records"]
            check(remote["state"] == "no_end" and remote["reconnects"] == remote["disconnects"] == 1
                  and remote["end"] is None, "logoff request without end evidence")
            network, = sessions.page(db, {"scope": "ended"})["records"]
            review = json.loads(b"".join(sessions.export(db, {"group": network["id"]}, "json")))
            target, = [r for r in review["records"] if r["record_id"] == "42"]
            check(network["observations"] == 4 and network["privileges"] == 1 and target["role"] == "Target"
                  and sessions.page(db, {"anchor": target["id"]})["total"] == 2, "process creator and target")
            startup = boots.page(db, {"scope": "start"})
            check(startup["total"] == 2 and startup["records"][0]["reported_time"].endswith(".1234567Z"),
                  "Windows start markers with distinct reported and logged timestamps")
            shutdown, = boots.page(db, {"scope": "stop"})["records"]
            selected = json.loads(b"".join(boots.export(db, {"anchor": shutdown["id"]}, "json")))
            check(selected["total"] == 5 and selected["anchor"]["before"]["record_id"] == "212"
                  and selected["anchor"]["after"]["record_id"] == "214"
                  and timeline.page(db, {"family": "Boot"})["total"] == 5, "boot context and exports")
            changes = clock.page(db, {"direction": "backward"})
            check(changes["total"] == changes["counts"]["paired"] == 2
                  and all(r["delta_seconds"] == "-300.0000000" for r in changes["records"]),
                  "corroborated clock values across two providers")
            forward = json.loads(b"".join(clock.export(db, {"direction": "forward"}, "json")))["records"]
            check(len(forward) == 1 and forward[0]["delta_seconds"] == "+0.1250000",
                  "signed clock change and filtered export")
            daily = tasks.page(db, {"task": r"\Northwind\Daily report"})
            check(daily["total"] == 9 and daily["group"]["starts"] == 1 and not daily["group"]["unpaired"]
                  and tasks.page(db, {"scope": "xml_only"})["total"] == 1,
                  "task definitions, TaskCache pairs and recorded starts")
            activity = {r["source"]: r for r in programs.page(db, {"program": "report.exe"})["records"]}
            check(set(activity) == {"Task XML", "Scheduler 129", "Security"} and activity["Task XML"]["time"] is None,
                  "scheduled executable configuration and starts")
            created, = (r for r in daily["records"] if r["pid"])
            candidate, = task_process.page(db, {"id": created["id"]})["candidates"]
            check(candidate["path_status"] == "match" and candidate["delta_ticks"] == -210000,
                  "process comparison at original timestamp precision")
            log, = (s for s in info["sources"] if "TaskScheduler" in s["path"])
            data = log_coverage.page(db, {"log_source": log["id"], "scope": "omitted"})
            check(data["total"] == 1 and data["records"][0]["event_id"] == 411 and log["n"] == 6,
                  "decoded event types outside the timeline")
            check(timeline.page(db, {"kind": case.STARTUP, "registry_filter": "User"})["total"] == 1
                  and timeline.page(db, {"kind": case.PROFILES, "registry_q": "Casey"})["total"] == 1,
                  "Registry startup and profile mappings")
            download, = timeline.page(db, {"activity": "download"})["records"]
            check(download["time"] == "2026-03-12T07:59:30.0000000Z", "browser download time")
            source_filter = {"source_id": download["source_id"]}
            selected = timeline.page(db, source_filter)
            chart = timeline.histogram(db, source_filter)
            check(selected["total"] == chart["dated"] + chart["undated"]
                  and [row["id"] for row in selected["records"]] == [download["id"]],
                  "exact source selection across profile and timeline")
            mark, = timeline.page(db, {"zone_id": "3", "q": "Travel.pdf"})["records"]
            groups = zone_groups.page(db, {"record": mark["id"]})
            check({g["key"]: g["count"] for g in groups["groups"]} ==
                  {"host": 1, "referrer": 2, "digest": 1}, "same-field stream counts")
            grouped = timeline.page(db, {"zone_anchor": mark["id"], "zone_key": "referrer"})["records"]
            receipt, = (r for r in grouped if r["name"] == "Receipts.zip")
            listed = json.loads(receipt["details"])
            check(len(grouped) == 2 and receipt["entity"] == "ntfs:6:3"
                  and listed["Stream FILE reference"] == "10:2"
                  and listed["Attribute list FILEs"] == ["6:3", "10:2"]
                  and listed["Attribute list entries"] == 3
                  and len(listed["Attribute list SHA-256"]) == 64,
                  "attribute-list stream ownership and citations")
            same, = origins.page(db, {"record": str(download["id"])})["records"]
            check(mark["time"] is None and mark["entity"] == "ntfs:2:3" and same["id"] == mark["id"]
                  and same["sha256"] == mark["sha256"] and same["differences"] and not same["weak"],
                  "Zone.Identifier comparison and hash scope")
            match, = navigation.page(db, {"record": str(download["id"])})["records"]
            check(match["roles"] == ["Tab URL"] and match["time"] == "2026-03-12T07:59:12.0000000Z",
                  "browser download tab and visit comparison")
            trail = navigation.page(db, {"record": str(match["id"])})
            check([v["visit_id"] for v in trail["records"]] == ["211", "205", "201"]
                  and trail["sha256"] == download["sha256"], "source-local browser visit trail")
            report = json.loads(b"".join(timeline.export(db, filters, "json")))
            check(len(report["records"]) == 4, "JSON export")
            exported = b"".join(timeline.export(db, filters, "csv")).decode("utf-8-sig")
            check(len(list(csv.DictReader(io.StringIO(exported)))) == 4, "CSV export")
        from . import finding_export, notebook
        book = notebook.Notebook(root / "review")
        book.save(out, mark["id"], "Excluded synthetic note")
        checked = finding_export.reviewed(book.save(out, download["id"], "Selected synthetic note"))
        position = next(i for i, f in enumerate(checked["findings"]) if f["record"]["id"] == download["id"])
        for fmt in ("html", "json", "csv"):
            body = finding_export.export(book, out, {"action": "export", "reviewed": checked["revision"],
                                                     "format": fmt, "selection": [position]})
            check(b"Selected synthetic note" in body and b"Excluded synthetic note" not in body
                  and download["sha256"].encode() in body, "Selected findings and citation in " + fmt)
        review = leads.scan(out)
        check(review["indexed"] == __version__ and any(
            t["provider"] == "Security" and t["code"] == 4624 and t["count"] == 2
            for t in review["telemetry"]), "review coverage")
        check("Investigation leads" in lead_report.render(review), "lead report")
        matches = indicators.scan([out], observables.parse("Travel.pdf\ndomain,example.org"))
        check([row["count"] for row in matches["cases"][0]["results"]] == [5, 2],
              "exact filename and domain matches")
        check("Travel.pdf" in indicator_report.render(matches), "indicator report")
        explorer = relationships.Explorer()
        first = explorer.action("check", out, dict(action="open", id=events[0]["id"]))
        field = next(i for i, key in enumerate(first["keys"]) if key["kind"] == "ntfs")
        end = explorer.action("check", out, dict(action="follow", reviewed=first["reviewed"],
                                               field=field, target=0, id=events[4]["id"]))
        trail = explorer.report("check", end["reviewed"])
        check(trail["links"][0]["kind"] == "ntfs" and "Budget Q1.xlsx" in relationship_report.render(trail),
              "record relationships")
    if sys.stdout is not None:
        print(f"STRATA {__version__} self-test passed")
