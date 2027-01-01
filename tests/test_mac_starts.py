"""Synthetic IPS, APFS and mac.pslist clock comparisons."""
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

from strata import assistant, case, combined, investigation, jobs, mac_starts, manager, notebook, sample_apfs
from strata import sample_tasks, sample_unix, timeline

IPS = sample_unix.IPS
LAUNCH = b'"procLaunch":"2025-04-21 10:59:00.123456789 +0545",'
HEADER, ROW = sample_tasks.MAC.split(b"\r\n", 1)
HEADER += b"\r\n"
CLOCK = b"2025-04-21 05:14:00.123456 UTC"
ROW = ROW.replace(b",73,", b",7251,").replace(b"2025-04-02 01:02:03.123456 ", CLOCK)
CSV = HEADER + ROW


def build(root, **sources):
    root.mkdir(parents=True)
    for name, data in sources.items():
        (root / name).write_bytes(data)
    path = root.with_suffix(".sqlite")
    case.build(root, path, title=root.name)
    return path


def pair(root, ips=IPS, tasks=CSV):
    return [build(root / "reports", **{"report.ips": ips}),
            build(root / "tasks", **{"mac.pslist.csv": tasks})]


def scan(paths, pid="7251", **kw):
    return investigation.scan(paths, mac_starts.MODE, pid, **kw)


class MacStarts(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_cross_case_citations_and_independent_labels(self):
        paths = pair(self.root)
        result = scan(paths)
        self.assertNotIn("OMIT_", str(result))
        self.assertIn("identity", result["limits"])
        self.assertEqual([(c["ips_rows"], c["task_rows"], c["direct"], c["unresolved_starts"])
                          for c in result["cases"]], [(1, 0, 1, 0), (0, 1, 1, 0)])
        launch, task = result["records"]
        self.assertEqual(launch["sha256"], sha256(IPS).hexdigest())
        self.assertEqual(task["sha256"], sha256(CSV).hexdigest())
        self.assertIn("131 · /procLaunch", launch["locator"])
        self.assertEqual(task["locator"], "CSV row 2")
        a, b = launch["details"], task["details"]
        self.assertEqual(a["Crash record"], 2)
        self.assertIn("131 · /captureTime", a["Crash locator"])
        self.assertEqual(a["Start UTC"], "2025-04-21T05:14:00.123456789Z")
        self.assertEqual(a["Recorded offset"], "+0545")
        self.assertEqual(b["Start UTC"], "2025-04-21T05:14:00.1234560Z")
        self.assertEqual(b["CSV byte offset"], str(len(HEADER)))
        self.assertEqual(b["CSV row bytes"], len(ROW))
        self.assertEqual(a["Shared digits · case records"], "B R1 · Different label")
        self.assertEqual(b["Shared digits · case records"], "A R1 · Different label")
        self.assertEqual(scan(paths[:1])["records"][0]["details"]["Comparison"], "No pslist row")
        self.assertEqual(scan(paths[1:])["records"][0]["details"]["Comparison"], "No IPS row")
        self.assertEqual(scan(paths, "73")["records"], [])

    def test_reused_pid_all_readings_survive_at_source_precision(self):
        exact = ROW.replace(CLOCK, b"2025-04-21 01:14:00.123456789 -0400").replace(b"Example Worker", b"ExampleApp")
        tasks = HEADER + exact + exact.replace(b"6789", b"6788") + ROW + ROW.replace(CLOCK, CLOCK[:-4])
        tasks += ROW.replace(CLOCK, b"2025-04-21 05:14:00 UTC") + ROW.replace(CLOCK, b"2025-04-21 05:14:01 UTC")
        db = build(self.root / "both", **{"app.ips": IPS, "mac.pslist.csv": tasks,
                                          "linux.pslist.csv": sample_tasks.LINUX.replace(b",73,", b",7251,")})
        fields = [r["details"] for r in scan([db])["records"]]
        self.assertEqual([d["Comparison"] for d in fields], [
            "Mixed readings", "Same UTC", "Different UTC", "Shared digits", "Unresolved", "Shared digits", "Different UTC"])
        self.assertEqual(fields[0]["Label comparison"], "Mixed labels")
        self.assertEqual(fields[0]["Other rows at PID"], 6)
        self.assertEqual(fields[1]["Label comparison"], "Same label")
        self.assertEqual(fields[4]["Start issue"], "Zone unspecified")
        self.assertEqual(fields[5]["Start fraction digits"], 0)

    def test_trailing_zeroes_and_missing_or_ambiguous_starts(self):
        for i, (ips, raw, issue) in enumerate((
                (IPS.replace(LAUNCH, b""), CLOCK, "No procLaunch"),
                (IPS.replace(b"10:59:", b"11:03:"), CLOCK, "Crash precedes launch"),
                (IPS.replace(b"789 +0545", b"789 -0000"), CLOCK, "No known offset"),
                (IPS, CLOCK.replace(b"UTC", b"-00:00"), "Negative zero offset"),
                (IPS, CLOCK[:-4], "Zone unspecified"),
                (IPS, b"OMIT_OTHER", "Invalid clock (value omitted)"))):
            with self.subTest(issue=issue):
                result = scan(pair(self.root / str(i), ips, CSV.replace(CLOCK, raw)))
                self.assertNotIn("OMIT_", str(result))
                a, b = result["records"]
                row = a if raw == CLOCK else b
                self.assertEqual(row["details"]["Start issue"], issue)
                self.assertNotIn("Start UTC", row["details"])
                self.assertEqual(sum(c["unresolved_starts"] for c in result["cases"]), 1)
                for r in (a, b):
                    self.assertEqual(r["details"]["Comparison"], "Unresolved")
                if i == 0:
                    self.assertEqual(a["time"], a["details"]["Crash UTC"])
        result = scan(pair(self.root, IPS.replace(b"123456789", b"123456000")))
        self.assertEqual(result["records"][0]["details"]["Comparison"], "Shared digits")

    def test_apfs_object_and_checkpoint_and_missing_pid(self):
        disk = self.root / "disk.raw"
        disk.write_bytes(sample_apfs.image(directory="DiagnosticReports", name="review.ips", payload=IPS))
        db = disk.with_suffix(".sqlite")
        case.build(disk, db)
        other = build(self.root / "other", **{"nopid.ips": IPS.replace(b'"pid":7251,', b""), "mac.pslist.csv": CSV})
        result = scan([db, other])
        self.assertEqual(result["cases"][1]["no_pid"], 1)
        r, task = result["records"]
        self.assertEqual(r["sha256"], sha256(IPS).hexdigest())
        self.assertEqual(r["details"]["Inode"], "17")
        self.assertEqual(r["details"]["Checkpoint XID"], "7")
        self.assertEqual(task["details"]["Comparison"], "Shared digits")

    def test_recheck_clocks_locators_and_projection(self):
        paths = pair(self.root)
        for i, edits in enumerate((
                [{"Report byte offset": 132}, {"Recorded offset": "Z"}, {"Fraction digits": 8}, {"Inode": False}],
                [{"CSV first line": 4}, {"CSV byte offset": str(len(CSV))}, {"Platform": "Linux"},
                 {"Recorded creation": "2020-01-01 00:00:00 UTC"}, {"Plugin": "linux.pslist.PsList"}])):
            with closing(sqlite3.connect(paths[i])) as db:
                raw, = db.execute("SELECT details FROM events WHERE id=1").fetchone()
                data = json.loads(raw)
                for edit in edits + [None]:
                    bad = json.dumps({**data, **edit}) if edit else raw[:-1]+',"PID":7251}'
                    db.execute("UPDATE events SET details=? WHERE id=1", (bad,))
                    db.commit()
                    out = scan(paths)
                    self.assertEqual(out["cases"][i]["ambiguous"], 1)
                    self.assertEqual(len(out["records"]), 1)
                if i:
                    data.update({"Capture SHA-256": "b"*64, "Mode": "Offline", "Plugin": "mac.pslist.PsList",
                                 "Plugin version": "1.0", "Volatility version": "2.3"})
                data.update({"Args": "OMIT_ARGS", "Comparison": "Forged"})
                db.execute("UPDATE events SET details=? WHERE id=1", (json.dumps(data),))
                db.commit()
        result = scan(paths)
        self.assertEqual(result["records"][1]["details"]["Capture SHA-256"], "b"*64)
        self.assertNotIn("OMIT_", str(result))
        self.assertNotIn("Forged", str(result))

    def test_pid_filters_coverage_findings_masks_and_exports(self):
        paths = pair(self.root, tasks=CSV + ROW.replace(b",7251,", b",99,"))
        before = [sha256(p.read_bytes()).digest() for p in paths]
        notes = notebook.Notebook(self.root / "notes")
        query = dict(pid="7251")
        with closing(manager.readonly(paths[0])) as db:
            self.assertEqual(timeline.page(db, query)["total"], 2)
            self.assertEqual(timeline.histogram(db, query)["dated"], 2)
        self.assertEqual(len(combined.page(paths, query, lambda _: notes)["records"]), 3)
        result = scan(paths)
        rows = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        for r, saved in zip(result["records"], rows, strict=True):
            notes.save(paths[r["case_index"]], r["id"], "Check this launch")
            self.assertEqual(json.loads(saved["details"]), r["details"])
            self.assertEqual(saved["sha256"], r["sha256"])
        notes.save(paths[1], 2, "EXCLUDED_NOTE")
        findings = dict(query, scope="findings")
        page = combined.page(paths, findings, lambda _: notes)
        for fmt in ("csv", "json"):
            body = b"".join(combined.export(paths, findings, lambda _: notes, fmt, page["fingerprint"]))
            self.assertEqual(body.count(b"Check this launch"), 2)
            for raw in (CLOCK, b"CSV row 2", b"123456789 +0545", b"/procLaunch",
                        sha256(IPS).hexdigest().encode(), sha256(CSV + ROW.replace(b",7251,", b",99,")).hexdigest().encode()):
                self.assertIn(raw, body)
            self.assertNotIn(b"OMIT_", body)
            self.assertNotIn(b"EXCLUDED_NOTE", body)
        for p in paths:
            preview = assistant.preview(p, notes, {"scope": "timeline", "filters": query})
            self.assertNotIn("ExampleApp", str(preview))
            self.assertNotIn("Example Worker", str(preview))
        self.assertEqual(before, [sha256(p.read_bytes()).digest() for p in paths])

    def test_require_explicit_pid_and_all_clocks_and_bound_results(self):
        paths = pair(self.root)
        for pid in ("", "0", "001", "2147483648", "7251 OR 1", "７２５１", "-1"):
            with self.assertRaises(ValueError):
                scan(paths, pid)
        with self.assertRaisesRegex(ValueError, "Clear UTC"):
            scan(paths, start="2025-04-21T05:15:00")
        with patch.object(mac_starts, "MAX_RECORDS", 1), self.assertRaisesRegex(ValueError, "Too many"):
            scan(paths)
        with self.assertRaises(jobs.Cancelled):
            scan(paths, stopped=lambda: True)
