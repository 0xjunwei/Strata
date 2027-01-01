"""Creation event and process export comparisons on synthetic fixtures."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, investigation, jobs, manager, notebook, process_clocks, timeline
from strata import sample_evtx
from tests.test_process_review import build, A, LIST, B, SCAN, ROW

SYSMON = "Microsoft-Windows-Sysmon"
GUID = "{AC18938A-09CF-4F7B-B49F-4C2BD3998EC1}"
STAMP = "2025-01-01T00:05:00.0000002Z"
PAYLOAD = "2025-01-01 00:05:00.0000000"
IMAGE = r"C:\Example\example.exe"
SEC = sample_evtx.generate([
    (11, 4688, [("NewProcessId", "0x000000000000002a"), ("ProcessId", "0x1"),
                ("NewProcessName", IMAGE), ("CommandLine", "OMIT_COMMAND")], STAMP),
    (12, 4688, [("NewProcessId", "0x20"), ("ProcessId", "0x2a"), ("NewProcessName", IMAGE)], STAMP)],
    computer="one.invalid")


def sysmon(payload=PAYLOAD, computer="two.invalid", logged=STAMP):
    fields = [("ProcessId", "42"), ("ParentProcessId", "73"), ("ProcessGuid", GUID),
              ("Image", IMAGE), ("CommandLine", "OMIT_ARGS")]
    if payload is not None:
        fields.append(("UtcTime", payload))
    return sample_evtx.generate([(23, 1, fields, logged)], provider=SYSMON,
                                channel=SYSMON+"/Operational", computer=computer)


def pair(root, sys=None, exports=None):
    logs = root / "Events"
    logs.mkdir(parents=True)
    (logs / "Security.evtx").write_bytes(SEC)
    (logs / "Sysmon.evtx").write_bytes(sys or sysmon())
    dest = logs.with_suffix(".sqlite")
    case.build(logs, dest, title="Events", command_lines=True)
    return [dest, build(root, exports, "Memory")]


def scan(paths, pid="42", **opts):
    return investigation.scan(paths, process_clocks.MODE, pid, **opts)


class ProcessClocks(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_compare_source_roles_at_one_tick_and_keep_each_case_reference(self):
        paths = pair(self.root)
        report = scan(paths, "0x2a")
        self.assertEqual(report["records"], scan(paths)["records"])
        self.assertEqual(report["cases"][0]["hosts"], {"one.invalid": 1, "two.invalid": 1})
        self.assertEqual([(c["start_events"], c["memory_rows"]) for c in report["cases"]], [(2, 0), (0, 2)])
        sec, sys, ps, pool = report["records"]
        self.assertEqual(sec["host"], "one.invalid")
        self.assertEqual(sys["host"], "two.invalid")
        self.assertIsNone(ps["host"])
        self.assertEqual(ps["details"]["Distinct event computer labels"], 2)
        self.assertEqual(sec["time"], sys["time"])
        self.assertEqual(sec["details"]["NewProcessId"], "0x000000000000002a")
        self.assertEqual(sys["details"]["Process GUID"], GUID[1:-1].lower())
        self.assertEqual(sys["details"]["UtcTime"], PAYLOAD)
        self.assertEqual(sys["details"]["Logged UTC"], STAMP)
        self.assertEqual(sys["details"]["Logged minus UtcTime (s)"], "+0.0000002")
        self.assertEqual(sec["details"]["Comparison"], "+0.0000001")
        self.assertEqual(sys["details"]["Comparison"], "-0.0000001")
        for row in (ps, pool):
            self.assertEqual(row["details"]["Comparison"], "Mixed readings")
            self.assertEqual(row["details"]["A R1 · Security 4688 · event minus creation (s)"], "+0.0000001")
            self.assertEqual(row["details"]["A R3 · Sysmon 1 · event minus creation (s)"], "-0.0000001")
            self.assertEqual(row["locator"], "CSV row 2")
        self.assertEqual(ps["details"]["Offset (V)"], "0xffffabcd12345678")
        self.assertEqual(pool["details"]["Offset (P)"], "0x1234")
        self.assertNotIn("OMIT_", str(report))
        self.assertEqual(scan(paths, "73")["records"], [])
        self.assertEqual(scan(paths[:1])["records"][0]["details"]["Comparison"], "No memory row")
        self.assertEqual(scan(paths[1:])["records"][0]["details"]["Comparison"], "No event row")

    def test_tree_reuse_and_unusable_lifetimes(self):
        tree = LIST + ROW.replace(b"02:05", b"03:05") + ROW.replace(b" +0200", b"")
        tree += ROW.replace(b",-,", b",2024-12-31 00:05:01 UTC,") + ROW.replace(b"+0200", b"-0000")
        paths = pair(self.root, exports={A: LIST, B: SCAN, "windows.pstree.PsTree.csv": tree})
        rows = scan(paths)["records"]
        self.assertEqual(len(rows), 9)
        self.assertEqual(rows[0]["details"]["Compared rows"], 7)
        self.assertEqual(rows[0]["details"]["Comparison"], "Mixed readings")
        self.assertIn("-3599.9999999", rows[0]["details"].values())
        self.assertEqual([r["details"]["Clock issue"] for r in rows[-3:]],
                         ["Zone unspecified", "Exit precedes creation in UTC", "Negative zero offset"])
        for r in rows[-3:]:
            self.assertNotIn("Comparison UTC", r["details"])
            self.assertEqual(r["details"]["Comparison"], "Unresolved")
        comparison = investigation.scan(paths, "windows-processes", "42")
        self.assertEqual(len(comparison["records"]), 2)
        self.assertEqual(comparison["cases"][1]["process_pair"], "Paired exports")

    def test_no_substitution_for_missing_or_invalid_payload_or_header(self):
        for index, payload in enumerate((None, "2025-02-30 00:00:00.000", "2025-01-01 00:05:00.000000001")):
            result = scan(pair(self.root / str(index), sysmon(payload)))
            self.assertEqual(result["cases"][0]["unresolved_clocks"], 1)
            sys = result["records"][1]
            self.assertEqual(sys["time"], STAMP)
            self.assertEqual(sys["details"]["Comparison"], "Unresolved")
            self.assertNotIn("Comparison UTC", sys["details"])
        paths = pair(self.root)
        with closing(sqlite3.connect(paths[0])) as db:
            db.execute("UPDATE events SET time=NULL")
            db.commit()
        sec, sys = scan(paths)["records"][:2]
        self.assertEqual(sec["details"]["Comparison"], "Unresolved")
        self.assertIsNone(sys["time"])
        self.assertEqual(sys["details"]["Comparison"], "-0.0000001")
        self.assertNotIn("Logged minus UtcTime (s)", sys["details"])

    def test_duplicate_keys_mismatched_clocks_locators_and_coverage(self):
        paths = pair(self.root)
        for i, edits in enumerate((
                [{"Channel": "System"}, {"Record ID": 2}, {"NewProcessId_1": "0x2a"},
                 {"Event creation SystemTime": "2024-01-01T00:00:00Z"}],
                [{"CSV byte offset": str(len(LIST))}, {"CSV first line": 3}, {"CSV method": "psscan"},
                 {"Recorded creation": "2025-01-01 01:05:00 UTC"}, {"Capture SHA-256": "f"*64}])):
            with closing(sqlite3.connect(paths[i])) as db:
                raw, = db.execute("SELECT details FROM events WHERE id=1").fetchone()
                fields = json.loads(raw)
                for edit in edits + [None]:
                    bad = json.dumps({**fields, **edit}) if edit else raw[:-1]+',"PID":42,"PID":5}'
                    db.execute("UPDATE events SET details=? WHERE id=1", (bad,))
                    db.commit()
                    result = scan(paths)
                    self.assertEqual(result["cases"][i]["ambiguous"], 1)
                    self.assertEqual(len(result["records"]), 3)
                db.execute("UPDATE events SET details=? WHERE id=1", (raw,))
                db.commit()
        self.assertEqual(scan(paths)["cases"][1]["incomplete_exports"], 0)

    def test_timeline_filters_findings_masks_and_exports(self):
        paths = pair(self.root)
        before = [sha256(p.read_bytes()).digest() for p in paths]
        notes = notebook.Notebook(self.root / "notes")
        query = dict(pid="0x2a")
        with closing(manager.readonly(paths[0])) as db:
            self.assertEqual(timeline.page(db, query)["total"], 2)
            self.assertEqual(timeline.histogram(db, query)["dated"], 2)
        result = scan(paths)
        records = combined.page(paths, query, lambda _: notes)["records"]
        self.assertEqual({(r["case_index"], r["id"]) for r in records},
                         {(r["case_index"], r["id"]) for r in result["records"]})
        for r in records:
            notes.save(paths[r["case_index"]], r["id"], "Check host and capture")
        notes.save(paths[0], 2, "EXCLUDED_NOTE")
        findings = dict(query, scope="findings")
        page = combined.page(paths, findings, lambda _: notes)
        for fmt in ("csv", "json"):
            body = b"".join(combined.export(paths, findings, lambda _: notes, fmt, page["fingerprint"]))
            self.assertEqual(body.count(b"Check host and capture"), 4)
            for value in (PAYLOAD, "EVTX record 11", "CSV row 2", sha256(SEC).hexdigest(), sha256(LIST).hexdigest()):
                self.assertIn(value.encode(), body)
            self.assertNotIn(b"EXCLUDED_NOTE", body)
        download = investigation.export_csv(result)
        self.assertNotIn(b"OMIT_", download)
        saved = list(csv.DictReader(io.StringIO(download.decode("utf-8-sig"))))
        for row, item in zip(saved, result["records"], strict=True):
            self.assertEqual(json.loads(row["details"]), item["details"])
            self.assertEqual(row["sha256"], item["sha256"])
        for path in paths:
            preview = assistant.preview(path, notes, {"scope": "timeline", "filters": query})
            self.assertNotIn("OMIT_", str(preview))
        self.assertEqual(before, [sha256(p.read_bytes()).digest() for p in paths])

    def test_bounds_limits_and_cancellation(self):
        paths = pair(self.root)
        for pid in ("0", "", "0x100000000", "４２", "42 OR 1", "-42"):
            with self.assertRaises(ValueError):
                scan(paths, pid)
        with self.assertRaisesRegex(ValueError, "Clear UTC"):
            scan(paths, end="2025-01-01T00:05:00")
        with patch.object(process_clocks, "MAX_RECORDS", 3), self.assertRaisesRegex(ValueError, "Too many"):
            scan(paths)
        with self.assertRaises(jobs.Cancelled):
            scan(paths, stopped=lambda: True)
