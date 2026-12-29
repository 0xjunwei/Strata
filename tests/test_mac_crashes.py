"""Synthetic IPS reports only. Exact CRLF, BOM, offsets and fractional digits."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, investigation, mac_crashes as ips, notebook, sample_apfs, timeline
from strata.manager import readonly
from strata.sample_unix import IPS, put

FILTER = {"activity": ips.MODE, "pid": "7251"}
PEER = (b'\xef\xbb\xbf{"bug_type":"309","platform":6}\n'
        b'{\n"procName":"Inventory Helper","pid":7251,"procLaunch":"2025-04-21T07:17:00+02:00",'
        b'"captureTime":"2025-04-21 07:20:00 -0000","exception":{"type":"EXC_CRASH","signal":"SIGABRT"},'
        b'"threads":[{"frames":["OMIT_TOKEN"]}],"userID":"OMIT_TOKEN","arguments":["OMIT_TOKEN"]}\n')


def fixtures(root):
    paths = []
    for title, filename, payload in (("Primary", "Library/Logs/DiagnosticReports/Retired/review.ips", IPS),
                                     ("Peer", "peer.ips", PEER)):
        folder = root / title
        put(folder, filename, payload)
        put(folder, "unrelated/ignore.ips", IPS)
        path = root / (title + ".sqlite")
        case.build(folder, path, title=title)
        paths.append(path)
    return paths


def parse(raw):
    rows, warnings = [], []
    ips.read(BytesIO(raw), lambda *args, time=None: rows.append((*args, time)), warnings.append, check=lambda: None)
    for process, action, locator, data, when in rows:
        assert ips.verified(action, when, locator, process, data)
    return rows, warnings


class CrashTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_independent_clocks_tracking_and_provenance(self):
        (launch, crash), warnings = parse(IPS)
        self.assertFalse(warnings)
        self.assertEqual(launch[4], "2025-04-21T05:14:00.123456789Z")
        self.assertEqual(crash[4], "2025-04-21T05:16:30.0050000Z")
        self.assertEqual(launch[3]["Fraction digits"], 9)
        self.assertEqual(crash[3]["Recorded offset"], "+0545")
        self.assertEqual(crash[3]["Tracking timestamp"], "2025-04-21 11:02:05.00 +0545")
        self.assertNotIn("Exception", launch[3])
        self.assertEqual(crash[3]["Exception"], "EXC_BAD_ACCESS")
        start = IPS.index(b'{"procName"')
        self.assertEqual(launch[2], f"Report at byte offset {start} · /procLaunch")
        self.assertEqual(crash[2], f"Report at byte offset {start} · /captureTime")
        (launch, crash), warnings = parse(PEER)
        self.assertEqual(launch[3]["Report byte offset"], PEER.index(b'{\n'))
        self.assertEqual(launch[4], "2025-04-21T05:17:00.0000000Z")
        self.assertIsNone(crash[4])
        self.assertEqual(crash[3]["Recorded offset"], "-0000")
        self.assertIn("No known offset", warnings[0])

    def test_missing_reversed_and_malformed_clocks(self):
        header = IPS.split(b"\n")[0] + b"\n"
        (crash,), warnings = parse(header + b'{"procName":"Test"}')
        self.assertTrue(warnings)
        self.assertTrue(crash[2].endswith("/procName"))
        self.assertIsNone(crash[4])
        for stamp in ("2025-04-21 16:30:00", "2025-02-29T00:00:00Z", "2025-02-28T00:00:00+14:01",
                      "9999-12-31T23:59:59-0130", "OMIT_TOKEN", None, {}):
            (row,), warnings = parse(header + json.dumps({"procName": "Test", "captureTime": stamp}).encode())
            self.assertTrue(warnings)
            self.assertIsNone(row[4])
            self.assertNotIn("OMIT_TOKEN", str((row, warnings)))
        rows, warnings = parse(header + b'{"procName":"Test","procLaunch":"2024-10-27T02:00:00.000000001+0100",'
                               b'"captureTime":"2024-10-26T21:00:00-04:00"}')
        self.assertEqual(warnings, [ips.ORDER_WARNING])
        self.assertTrue(all(r[3]["Clock review"] == ips.ORDER_WARNING for r in rows))

    def test_unsupported_framing_types_and_conflicts(self):
        for bad in (IPS.replace(b"309", b"210"), IPS.replace(b'"platform":1', b'"platform":true'),
                    IPS.replace(b'"platform":1', b'"platform":2'), IPS.replace(b'"platform":1,', b''),
                    IPS.replace(b'"pid":', b'"platform":6,"pid":'), IPS.replace(b'"pid":', b'"pid":0,"pid":'),
                    IPS.replace(b'"pid":', b'"incident":"11111111-1111-1111-1111-111111111111","pid":'),
                    IPS.replace(b"ExampleApp", b"dir/app"), IPS.replace(b"ExampleApp", b"\xff"),
                    IPS + b"{}", IPS + b" " * ips.MAX_FILE, b" " * ips.MAX_HEADER + IPS,
                    IPS.replace(b"7251", b"NaN"), IPS.replace(b"7251", b"[" * 1100 + b"]" * 1100)):
            with self.assertRaises(ValueError):
                parse(bad)
        rows, warnings = parse(IPS.replace(b"7251", b"true").replace(b"SIGSEGV", b"OMIT_TOKEN"))
        self.assertEqual(len(warnings), 2)
        self.assertFalse(any("PID" in r[3] or "Signal" in r[3] for r in rows))
        self.assertNotIn("OMIT_TOKEN", str((rows, warnings)))

    def test_apfs_citations_and_invalid_case_fields(self):
        disk, path = self.root / "disk.raw", self.root / "case.sqlite"
        raw = sample_apfs.image(directory="DiagnosticReports", name="review.ips", payload=IPS)
        disk.write_bytes(raw)
        case.build(disk, path)
        launch, crash = investigation.scan([path], ips.MODE)["records"]
        self.assertEqual(disk.read_bytes(), raw)
        self.assertEqual(crash["source"], "/DiagnosticReports/review.ips")
        self.assertEqual(crash["sha256"], sha256(IPS).hexdigest())
        self.assertEqual(crash["details"]["Inode"], "17")
        self.assertEqual(crash["details"]["Checkpoint XID"], "7")
        with closing(sqlite3.connect(path)) as db:
            for key, bad in (("Clock field", []), ("Fraction digits", 2), ("PID", True), ("Platform", False),
                             ("Recorded offset", "-0500"), ("Report byte offset", 1), ("Signal", "<script>")):
                db.execute("UPDATE events SET details=? WHERE id=?",
                           (json.dumps({**crash["details"], key: bad}), crash["id"]))
                db.commit()
                for mode in (ips.MODE, "macos"):
                    scan = investigation.scan([path], mode)
                    self.assertEqual(scan["cases"][0]["ambiguous"], 1)
                    self.assertEqual([r["id"] for r in scan["records"]], [launch["id"]])

    def test_pid_label_cannot_be_spoofed_by_a_process_name(self):
        self.assertFalse(ips.match({"Process": "PID 7251", "PID": 42}, "PID 7251"))
        self.assertEqual(ips.match({"Process": "PID 7251", "PID": 42}, "PID 42"), {"PID": "PID 42"})

    def test_exact_filters_and_cli(self):
        paths = fixtures(self.root)
        report = investigation.scan(paths, ips.MODE)
        self.assertEqual([c["undated"] for c in report["cases"]], [0, 1])
        self.assertEqual(report["cases"][1]["warnings"], 1)
        self.assertTrue(all(not r["host"] and not r["stages"] for r in report["records"]))
        self.assertIsNone(report["records"][-1]["time"])
        incident = report["records"][0]["details"]["Incident"]
        for mode in (ips.MODE, "macos"):
            for value, count in (("SIGABRT", 1), ("EXC_BAD_ACCESS", 1), ("PID 7251", 4), ("7251", 0),
                                 ("ExampleApp", 2), ("EXAMPLEAPP", 0), (incident.upper(), 2)):
                self.assertEqual(len(investigation.scan(paths, mode, value)["records"]), count)
            self.assertEqual(len(investigation.scan(paths, mode, start="2025-04-21T05:16")["records"]), 2)
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "trace", *paths, "--mode", ips.MODE,
                                            "--value", "PID 7251", "--format", fmt],
                                           stderr=subprocess.DEVNULL, timeout=60)
            rows = list(csv.DictReader(StringIO(data.decode("utf-8-sig")))) if fmt == "csv" else json.loads(data)["records"]
            self.assertEqual(len(rows), 4)
            for payload in (IPS, PEER):
                self.assertIn(sha256(payload).hexdigest().encode(), data)
            self.assertIn(b"07:20:00 -0000", data)
            self.assertNotIn(b"OMIT_TOKEN", data)

    def test_timelines_findings_exports_and_redaction(self):
        paths = fixtures(self.root)
        before = [path.read_bytes() for path in paths]
        book = notebook.Notebook(self.root / "library")
        for path, undated in zip(paths, (0, 1)):
            self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
            with closing(readonly(path)) as db:
                rows = timeline.page(db, FILTER)["records"]
                self.assertEqual(len({r["entity"] for r in rows}), 2)
                self.assertEqual(timeline.histogram(db, FILTER)["undated"], undated)
                for query in ({"activity": "launch"}, dict(FILTER, pid="7252")):
                    self.assertFalse(timeline.page(db, query)["records"])
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, FILTER, fmt))
                    self.assertIn(b"Recorded timestamp", data)
                    self.assertIn(b"/captureTime", data)
                book.save(path, next(r["id"] for r in rows if r["action"] == ips.CRASH), "Check incident")
            for scope in ("timeline", "findings"):
                options = dict(scope=scope, paths=True, details=True, citations=True)
                if scope == "timeline":
                    options["filters"] = FILTER
                preview = json.dumps(assistant.preview(path, book, options))
                for omitted in ("ExampleApp", "Inventory Helper", "SIGSEGV", "Check incident", ".ips", "01234567-"):
                    self.assertNotIn(omitted, preview)
        for scope in ("findings", "events"):
            query = dict(FILTER, scope=scope)
            page = combined.page(paths, query, lambda _: book)
            self.assertEqual(len(page["records"]), 2 if scope == "findings" else 4)
            self.assertEqual(len(combined.page(paths, dict(query, time_scope="undated"), lambda _: book)["records"]), 1)
            for fmt in ("csv", "json"):
                data = b"".join(combined.export(paths, query, lambda _: book, fmt, page["fingerprint"]))
                self.assertIn(b"SIGSEGV", data)
                self.assertIn(b"07:20:00 -0000", data)
                self.assertEqual(b"Check incident" in data, scope == "findings")
                self.assertNotIn(b"OMIT_TOKEN", data)
        self.assertEqual([path.read_bytes() for path in paths], before)
