"""Verify the extracted Windows application with a temporary synthetic case."""
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.request import build_opener, ProxyHandler

import strata
from strata.manager import Manager
from strata.web import server


def browser():
    for relative in ("Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe"):
        for key in ("ProgramFiles(x86)", "ProgramFiles"):
            if key in os.environ and (exe := Path(os.environ[key]) / relative).is_file():
                return exe
    raise RuntimeError("Install Microsoft Edge or Google Chrome to run the browser check.")


def render(exe, profile, target, markers):
    process = subprocess.run([exe, "--headless", "--no-first-run", "--no-default-browser-check",
                              "--disable-background-networking", "--disable-extensions", "--disable-sync",
                              "--user-data-dir=" + str(profile), "--virtual-time-budget=10000",
                              "--dump-dom", target], capture_output=True, timeout=75)
    missing = [marker for marker in markers if marker not in process.stdout]
    if process.returncode or missing:
        raise RuntimeError(f"{exe.name} did not render {profile.name} (exit {process.returncode}). "
                           f"Missing expected demo markers: {missing!r}")


def check_links(client, base):
    with client.open(base + "timeline.json?activity=shortcut&kind=Shortcuts", timeout=15) as response:
        link, = json.load(response)["records"]
    anchor = link["id"]
    if (link["name"] != "Budget Q1.xlsx" or link["time"] is not None
            or link["details"].get("Tracker machine") != "LAB-DESK"):
        raise RuntimeError("Incorrect shortcut target, timestamp or tracker metadata.")
    with client.open(base + f"link-groups?record={anchor}", timeout=15) as response:
        groups = json.load(response)
    if groups["record"] != anchor or {g["key"]: g["count"] for g in groups["groups"]} != {
            "tracker": 2, "birth": 2, "machine": 3, "serial": 3}:
        raise RuntimeError("Incorrect Shell Link comparison counts.")
    expected = [("Jump Lists", "Budget Q1.xlsx"), ("Shortcuts", "Budget Q1.xlsx")]
    for role, rows in (("tracker", expected), ("machine", expected + [("Jump Lists", "Minutes.docx")])):
        with client.open(base + f"timeline.json?link_anchor={anchor}&link_key={role}", timeout=15) as response:
            selection = json.load(response)
        if (selection["filters"] != {"link_anchor": anchor, "link_key": role}
                or sorted((r["kind"], r["name"]) for r in selection["records"]) != sorted(rows)):
            raise RuntimeError(f"Incorrect {role} comparison export.")
    return anchor


def check_transcripts(client, base, child, task):
    def read(route):
        with client.open(base + route, timeout=15) as response:
            data = response.read()
        if b"Synthetic report text" in data:
            raise RuntimeError("Transcript body appeared in the demo response.")
        return json.loads(data)

    page = read("timeline?activity=transcript")
    rows = page["records"]
    markers = {"Transcript started": "20260312090200", "Command time recorded": "20260312090201",
               "Transcript ended": "20260312090202"}
    if page["total"] != 3 or len(rows) != 3 or {r["action"] for r in rows} != set(markers):
        raise RuntimeError("Incorrect transcript marker selection.")
    for row in rows:
        fields = json.loads(row["details"])
        if (row["kind"] != "PowerShell transcripts" or row["time"] is not None
                or fields["Recorded time"] != markers[row["action"]] or fields["PID"] != 3280
                or fields["Machine"] != "demo.invalid"):
            raise RuntimeError("Incorrect transcript wall time, machine or PID.")
    chart = read("histogram?activity=transcript")
    if chart["dated"] != 0 or chart["undated"] != 3:
        raise RuntimeError("Transcript markers require a UTC offset before dating.")

    expected = {child["id"], task["id"], *(r["id"] for r in rows)}
    hits = read("timeline?pid=3280")
    export = read("timeline.json?pid=3280")
    if (len(expected) != 5 or child["event_id"] != 4688 or task["event_id"] != 129
            or hits["total"] != 5 or {r["id"] for r in hits["records"]} != expected
            or export["filters"] != {"pid": "3280"} or len(export["records"]) != 5
            or {r["id"] for r in export["records"]} != expected
            or read("timeline?activity=transcript&pid=3281")["total"] != 0):
        raise RuntimeError("PID scope differs across the timeline, transcript filter or export.")

    change, = read("timeline?event_id=5007")["records"]
    fields = json.loads(change["details"])
    if (change["action"] != "Defender configuration changed" or fields["Category"] != "Defender"
            or fields["Event ID"] != 5007 or fields["Record ID"] != 301
            or fields["Old field"] != "Empty" or fields["New exclusion type"] != "Paths"
            or fields["New exclusion"] != r"C:\Northwind\Archive" or fields["New value"] != "0x0"):
        raise RuntimeError("Incorrect Defender configuration change projection.")


def check(exe, root, manager, url):
    # No existing browser profile, recent cases or remote test service.
    base = url + manager.demo()
    client = build_opener(ProxyHandler({}))
    with client.open(base + "sessions?logon_type=10", timeout=15) as response:
        group, = json.load(response)["records"]
        if group["state"] != "no_end" or group["observations"] != 4:
            raise RuntimeError("Unexpected session overview.")
    with client.open(base + "sessions.json?group=" + str(group["id"]), timeout=15) as response:
        if [r["event_id"] for r in json.load(response)["records"]] != [4624, 4779, 4778, 4647]:
            raise RuntimeError("Session export did not match the demo.")
    with client.open(base + "pids.json?computer=demo.invalid&pid=0xcd0", timeout=15) as response:
        child, task = json.load(response)["records"]
        if child["field"] != "NewProcessId" or task["field"] != "ProcessID":
            raise RuntimeError("Unexpected PID field roles.")
    with client.open(base + "pids?anchor=" + str(task["id"]), timeout=15) as response:
        if json.load(response)["records"][0]["delta_seconds"] != "-0.0210000":
            raise RuntimeError("Incorrect PID comparison interval.")
    check_transcripts(client, base, child, task)
    with client.open(base + "timeline.json?activity=os-version", timeout=15) as response:
        version, = json.load(response)["records"]
        if (version["time"] is not None or version["details"]["CurrentBuild"] != "26100"
                or version["details"]["UBR"] != 1234 or version["name"] != "Example Windows"):
            raise RuntimeError("Incorrect SOFTWARE version export.")
    with client.open(base + "hosts.json?scope=configured", timeout=15) as response:
        setting, = json.load(response)["records"]
        hive = setting["system_hive"]
        log, = hive["Applied Registry logs"]
        digests = {setting["sha256"], hive["Recovered hive SHA-256"], log["sha256"]}
        if (setting["name"] != "DEMO" or hive["Control set"] != "ControlSet001"
                or hive["Registry view"] != "Replayed" or log["name"] != "SYSTEM.LOG1"
                or len(digests) != 3 or any(not digest or len(digest) != 64 for digest in digests)):
            raise RuntimeError("Incorrect SYSTEM name or Registry replay references.")
    with client.open(base + "timeline?activity=download", timeout=15) as response:
        download, = json.load(response)["records"]
    with client.open(base + "navigation?record=" + str(download["id"]), timeout=15) as response:
        match, = json.load(response)["records"]
        if match["delta_seconds"] != "-18.0000000" or match["roles"] != ["Tab URL"]:
            raise RuntimeError("Unexpected download comparison.")
    with client.open(base + "navigation?record=" + str(match["id"]), timeout=15) as response:
        trail = json.load(response)
        if [r["visit_id"] for r in trail["records"]] != ["211", "205", "201"]:
            raise RuntimeError("Unexpected visit trail.")
    with client.open(base + "timeline.json?history_source=" + str(trail["source_id"]), timeout=15) as response:
        if len(json.load(response)["records"]) != 4:
            raise RuntimeError("Incorrect History export.")
    profile = base + "timeline.json?history_source=" + str(trail["source_id"])
    for change, expected in (("added", "visits.id=211"), ("changed", "downloads.id=1")):
        with client.open(profile + "&history_change=" + change, timeout=15) as response:
            record, = json.load(response)["records"]
            data = record["details"]
            if (record["locator"] != expected or data.get("History view") != "Committed WAL"
                    or not data.get("History sidecar SHA-256") or not data.get("History view SHA-256")):
                raise RuntimeError("Incorrect browser WAL comparison or provenance.")
    with client.open(base + "timeline.json?zone_id=3&q=Travel.pdf", timeout=15) as response:
        mark, = json.load(response)["records"]
        if mark["time"] is not None or mark["details"]["Stream storage"] != "Resident":
            raise RuntimeError("Incorrect Zone.Identifier export.")
    with client.open(base + "origins?record=" + str(mark["id"]), timeout=15) as response:
        linked, = json.load(response)["records"]
        if linked["weak"] or linked["id"] != download["id"] or not linked["differences"]:
            raise RuntimeError("Incorrect comparison with browser downloads.")
    with client.open(base + "zone-groups?record=" + str(mark["id"]), timeout=15) as response:
        if {g["key"]: g["count"] for g in json.load(response)["groups"]} != {
                "host": 1, "referrer": 2, "digest": 1}:
            raise RuntimeError("Incorrect related stream counts.")
    group = f"timeline.json?zone_anchor={mark['id']}&zone_key=referrer"
    with client.open(base + group, timeout=15) as response:
        rows = json.load(response)["records"]
        listed, = (r for r in rows if r["name"] == "Receipts.zip")
        if len(rows) != 2 or listed["details"]["Attribute list FILEs"] != ["6:3", "10:2"]:
            raise RuntimeError("Incorrect extension FILE provenance or scoped export.")
    with client.open(base + "timeline.json?activity=network-profiles&time_scope=undated", timeout=15) as response:
        network, = json.load(response)["records"]
        if network["time"] is not None or network["details"]["DateLastConnected"] != "2025-11-02T01:30:00.123":
            raise RuntimeError("Incorrect NetworkList profile clock.")
    with client.open(base + "timeline.json?kind=Windows%20shutdown%20clock", timeout=15) as response:
        shutdown, = json.load(response)["records"]
        if (shutdown["time"] != "2026-03-12T11:30:02.2345678Z"
                or shutdown["details"]["Key last write (UTC)"] != "2026-03-12T11:30:03.0000000Z"):
            raise RuntimeError("Incorrect ShutdownTime value or SYSTEM key last write.")
    expected_records = 88
    anchor = check_links(client, base)
    target = base + "#record="
    render(exe, root / "process-inspector", target + str(child["id"]),
           (b'id="sessionQuery"', b'id="pidForm"', f"{expected_records} records".encode(), b'<strong dir="auto">Northwind</strong>',
            b'<input name="pid"', b'data-search="Find activity"',
            b'<option value="transcript"', b'>PowerShell transcript markers</option>',
            b'<dialog id="record" open', b'<button id="pidPivot">', b'NewProcessId', b'0xcd0'))
    render(exe, root / "shortcut-inspector", target + str(anchor),
           (b'<dialog id="record" open', b'Budget Q1.xlsx', b'data-link-compare',
            b'Find related links', b'Shell Link tracker', b'LAB-DESK', b'Tracker file ID'))
    print(f"{exe.name} rendered the {expected_records}-record demo. Session, PID, transcript, SYSTEM name and shutdown, Defender, browser history, "
          "stream and shortcut checks passed.")


def main():
    runtime = Path(sys.executable).resolve().parent
    if sys.platform != "win32" or not Path(strata.__file__).resolve().is_relative_to(runtime):
        raise RuntimeError("Run this check with the extracted Windows runtime.")
    exe = browser()
    with TemporaryDirectory(ignore_cleanup_errors=True) as tmp, closing(Manager(Path(tmp) / "cases", recent_limit=0)) as manager:
        http, url = server(manager=manager)
        worker = Thread(target=http.serve_forever, daemon=True)
        worker.start()
        try:
            check(exe, Path(tmp), manager, url)
        finally:
            http.shutdown()
            worker.join()
            http.server_close()


if __name__ == "__main__":
    main()
