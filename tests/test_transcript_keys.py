"""Explicit, narrowly scoped pivots from session headers and Defender settings."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import case, defender, evtx, indicators, observables, relationship_keys, relationships, sample_evtx


EXE = r"C:\Program Files\Shell\Host.exe"
ROOT = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions"
STAMP = "2026-03-12T03:04:05.0000000Z"
OLD = ROOT + r"\TemporaryPaths\C:\Test Folder = 0"
NEW = ROOT + "\\Processes\\" + EXE + " = 0x0"
UPDATED = defender.ACTIONS[5007]
FIELDS = {"Host executable": EXE, "User": r"LAB\Casey", "RunAs user": r"LAB\Analyst",
          "Machine": "Lab-12", "PID": 856}


def keys(meta, source=case.TRANSCRIPTS, action="Transcript started"):
    row = dict(kind=source, action=action, details=meta, name="ignored.exe", path=r"C:\ignored.exe")
    return {(k.kind, k.key): k for k in relationship_keys.extract(row)}


def configuration(old=OLD, new=NEW):
    return evtx.compact(dict(provider=defender.PROVIDER, event_id=5007, channel=defender.CHANNEL,
                             record_id=1, computer="Lab-12", time=STAMP,
                             data={"Old Value": old, "New Value": new}))["meta"]


class TranscriptKeys(unittest.TestCase):
    def test_match_header_once_and_never_use_command_output_or_display_text(self):
        meta = {**FIELDS, "Host Application": r"C:\ignored.exe",
                "CommandLine": "https://ignore.invalid", "Output": "192.0.2.5", "UserID": "S-1-5-18"}
        selected = keys(meta)
        self.assertEqual(set(selected), {("account", r"lab\casey"), ("account", r"lab\analyst"),
                                         ("domain", "lab-12"), ("filename", "host.exe"), ("path", EXE.lower())})
        self.assertEqual(selected["account", r"lab\analyst"].fields, ("RunAs user",))
        self.assertEqual(selected["account", r"lab\casey"].fields, ("User",))
        host = selected["path", EXE.lower()]
        self.assertEqual(host.fields, ("Host executable (transcript header)",))
        self.assertIn("execution independently", host.caution)
        for action in ("Transcript ended", "Command time recorded", "Command entered", None):
            self.assertEqual(keys(meta, action=action), {})

    def test_ambiguous_and_malformed_header_fields(self):
        for value in (None, 3, [], {}, "", "user:info", "user\nname", "192.0.2.3:8080",
                      "unknown", EXE + " /switch", r'"C:\Host.exe" test', "https://ignored.invalid"):
            with self.subTest(value=value):
                self.assertFalse(keys({k: value for k in FIELDS}))
        roles = keys({**FIELDS, "RunAs user": r"lab\CASEY"})
        self.assertEqual(roles["account", r"lab\casey"].fields, ("RunAs user", "User"))

    def test_exclusion_types_keep_sides_and_do_not_assume_a_filename(self):
        selected = keys(configuration(), case.EVENTS, UPDATED)
        self.assertEqual(selected["path", r"c:\test folder"].fields, ("Old exclusion (TemporaryPaths)",))
        self.assertEqual(selected["path", EXE.lower()].fields, ("New exclusion (Processes)",))
        self.assertEqual(selected["filename", "host.exe"].fields, ("New exclusion (Processes)",))
        self.assertNotIn(("filename", "test folder"), selected)
        self.assertIn("recorded Defender exclusion", selected["path", EXE.lower()].caution)
        same = ROOT + "\\Paths\\" + EXE + " = 0"
        roles = keys(configuration(same, same), case.EVENTS, UPDATED)
        self.assertEqual(roles["path", EXE.lower()].fields, ("New exclusion (Paths)", "Old exclusion (Paths)"))
        self.assertNotIn(("filename", "host.exe"), roles)
        no_path = configuration(ROOT + r"\Extensions\.exe = 0", ROOT + r"\Processes\Host.exe = 0")
        self.assertFalse(any(kind in ("path", "filename") for kind, _ in keys(no_path, case.EVENTS, UPDATED)))

    def test_revalidate_provider_channel_code_and_each_side(self):
        meta = configuration()
        for key, value in (("Provider", "Other"), ("Channel", "System"), ("Event ID", 5013),
                           ("Event ID", "5007"), ("Category", "Process"), ("New field", "Withheld"),
                           ("New exclusion", EXE + " -option"), ("New exclusion type", "Extensions"),
                           ("New value", "text"), ("New setting", "ignored")):
            with self.subTest(field=key):
                self.assertNotIn(("path", EXE.lower()), keys({**meta, key: value}, case.EVENTS, UPDATED))
        self.assertNotIn(("path", EXE.lower()), keys(meta, case.EVENTS, "Other"))
        self.assertNotIn(("path", EXE.lower()), keys(meta))

    def test_indexed_sweep_and_bidirectional_relationships(self):
        parent = Path(self.enterContext(TemporaryDirectory()))
        folder = parent / "input"
        folder.mkdir()
        path = parent / "case.sqlite"
        frame = "*" * 22
        text = "\r\n".join([frame, "PowerShell transcript start", "Start time: 20260312030405",
                            r"Username: LAB\Casey", r"RunAs User: LAB\Analyst", "Machine: Lab-12",
                            "Process ID: 856", f'Host Application: "{EXE}" private-token',
                            frame, frame, "Command start time: 20260312030406", frame,
                            "private-token ignore.invalid", frame, "PowerShell transcript end",
                            "End time: 20260312030407", frame])
        # Preserve the existing CRLF delimiters even on Windows.
        (folder / "PowerShell_transcript.example.txt").write_bytes(text.encode("utf-8"))
        (folder / "defender.evtx").write_bytes(sample_evtx.generate(
            [(2, 5007, [("Old Value", OLD), ("New Value", NEW)], STAMP)],
            provider=defender.PROVIDER, channel=defender.CHANNEL))
        (folder / "Security.evtx").write_bytes(sample_evtx.generate(
            [(3, 4624, [("TargetUserName", "Casey"), ("TargetDomainName", "LAB")], STAMP)]))
        case.build(folder, path)
        with closing(sqlite3.connect(path)) as db:
            rows = {act: eid for eid, act in db.execute("SELECT id,action FROM events")}
        self.assertEqual(len(rows), 5)
        sweep = indicators.scan([path], observables.parse("\n".join((
            "path," + EXE, r"account,LAB\Analyst", "domain,ignore.invalid"))))
        results = sweep["cases"][0]["results"]
        self.assertEqual(results[0]["by_field"], {"New exclusion (Processes)": 1,
                                                  "Host executable (transcript header)": 1})
        self.assertEqual([r["count"] for r in results], [2, 1, 0])
        self.assertNotIn("private-token", json.dumps(sweep))
        explorer = relationships.Explorer()
        start = rows["Transcript started"]
        for first, last, kind, key in ((start, rows[UPDATED], "path", EXE.lower()),
                                       (rows[UPDATED], start, "path", EXE.lower()),
                                       (rows["Logon succeeded"], start, "account", r"lab\casey")):
            shown = explorer.action("demo", path, {"action": "open", "id": first})
            index, = [n for n, item in enumerate(shown["keys"]) if item["kind"] == kind and item["key"] == key]
            review = explorer._get("demo", shown["reviewed"])
            result = relationships._scan(review, review.read()[1][index], 0, progress=lambda *a: None,
                                         stopped=lambda: False)
            self.assertEqual([r[1] for r in result[1]], [last])
            visited = explorer.action("demo", path, {"action": "follow", "reviewed": shown["reviewed"],
                                                     "field": index, "id": last, "target": 0})
            report = explorer.report("demo", visited["reviewed"])
            link, = report["links"]
            self.assertIn("transcript header", link["caution"])
            if kind == "path":
                self.assertIn("recorded Defender exclusion", link["caution"])
            self.assertNotIn("private-token", json.dumps(report))
