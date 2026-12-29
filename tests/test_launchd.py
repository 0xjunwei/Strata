"""Synthetic launchd plists. No interaction with a running service manager."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import plistlib
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, investigation, launchd, notebook, sample_apfs, timeline, unix_artifacts
from strata.manager import readonly
from strata.sample_unix import put

LABEL = "org.example.collect"
FILTER = {"activity": launchd.MODE}
AGENT = plistlib.dumps({"Label": LABEL, "StartInterval": 300, "Disabled": True,
                         "StartCalendarInterval": [{"Hour": 0, "Minute": 0, "Weekday": 7},
                                                   {"Hour": True, "Minute": 45},
                                                   {"Day": 1, "Month": 12, "Hour": 9, "Minute": 30}],
                         "ProgramArguments": ["OMIT_TOKEN"], "EnvironmentVariables": {"A": "OMIT_TOKEN"}},
                        fmt=plistlib.FMT_BINARY)
DAEMON = plistlib.dumps({"Label": LABEL, "Program": "OMIT_TOKEN", "StartCalendarInterval": {"Weekday": 0}},
                         fmt=plistlib.FMT_XML)


def fixtures(root):
    paths = []
    for title, directory, data in (("Primary", "LaunchAgents", AGENT), ("Peer", "LaunchDaemons", DAEMON)):
        folder = root / title
        put(folder, "Library/" + directory + "/collect.plist", data)
        put(folder, "Library/other.plist", AGENT)
        path = root / (title + ".sqlite")
        case.build(folder, path, title=title)
        paths.append(path)
    return paths


def parse(raw):
    rows, warnings = [], []
    unix_artifacts.launch(BytesIO(raw), lambda *args, time=None: rows.append((*args, time)), warnings.append,
                          filename="collect.plist", check=lambda: None)
    return rows, warnings


class LaunchdTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_mixed_triggers_zero_indexes_and_omitted_fields(self):
        rows, errors = parse(AGENT)
        self.assertEqual(len(errors), 1)
        self.assertIn("StartCalendarInterval[1]", errors[0])
        job, interval, midnight, omitted, last = rows
        self.assertTrue(job[3]["Disabled"] and job[3]["StartInterval present"] and job[3]["StartCalendarInterval present"])
        self.assertEqual(interval[3]["Seconds"], 300)
        self.assertIs(interval[3]["Disabled"], True)
        self.assertEqual(midnight[2], "Root dictionary · StartCalendarInterval[0]")
        self.assertEqual(midnight[3]["Omitted fields"], "Month, Day")
        self.assertEqual([midnight[3][key] for key in ("Hour", "Minute", "Weekday")], [0, 0, 7])
        self.assertEqual(omitted[3]["Review"], launchd.INVALID)
        self.assertNotIn("Minute", omitted[3])
        self.assertNotIn("Omitted fields", omitted[3])
        self.assertEqual(last[3]["Array index"], 2)
        self.assertEqual(last[3]["Array length"], 3)
        self.assertNotIn("OMIT_TOKEN", str(rows))
        for filename, action, loc, data, time in rows[1:]:
            self.assertTrue(launchd.verified(action, time, loc, filename, data))
            self.assertIsNone(time)

    def test_calendar_bounds_types_and_array_limit(self):
        def record(value, key="StartCalendarInterval"):
            (_, row), warnings = parse(plistlib.dumps({"Label": LABEL, key: value}))
            self.assertTrue(launchd.verified(row[1], row[4], row[2], row[0], row[3]))
            self.assertEqual(bool(warnings), "Review" in row[3])
            self.assertNotIn("OMIT_TOKEN", str((row, warnings)))
            return row[3]
        for key, (low, high) in launchd.RANGES.items():
            for number in (low, high):
                self.assertEqual(record({key: number})[key], number)
            for bad in (low - 1, high + 1, False, 1.0, "OMIT_TOKEN"):
                self.assertEqual(record({key: bad})["Review"], launchd.INVALID)
        self.assertEqual(record({})["Omitted fields"], "Month, Day, Weekday, Hour, Minute")
        for bad in (True, 0, -1, 1.5, 2**31, "OMIT_TOKEN", {}):
            self.assertEqual(record(bad, "StartInterval")["Review"], launchd.INVALID)
        self.assertEqual(record([])["Review"], launchd.EMPTY)
        self.assertEqual(record([{}] * 65)["Review"], launchd.EXCESS)
        self.assertEqual(record({"Hour": 3, "OMIT_TOKEN": 0})["Review"], launchd.INVALID)
        rows, errors = parse(plistlib.dumps({"Label": LABEL, "StartCalendarInterval": [{}] * 64}))
        self.assertFalse(errors)
        self.assertEqual(rows[-1][3]["Array index"], 63)

    def test_bad_xml_cannot_shift_calendar_citations(self):
        raw = plistlib.dumps({"Label": LABEL, "StartCalendarInterval": [{"Hour": 1}]})
        for broken in (raw.replace(b"<array>", b"<array><unknown/>"),
                       raw.replace(b"<key>Hour", b"<key>Hour</key><integer>0</integer><key>Hour"),
                       raw.replace(b"<integer>1", b"<integer><string/>1"),
                       raw.replace(b"<array>", b"<array>bad"),
                       raw[:60], b"bplist00", b"x" * (2**20 + 1)):
            with self.assertRaises(ValueError):
                parse(broken)

    def test_apfs_and_conflicting_metadata(self):
        disk = self.root / "sample.raw"
        original = sample_apfs.image(payload=AGENT)
        disk.write_bytes(original)
        path = self.root / "case.sqlite"
        case.build(disk, path)
        row = investigation.scan([path], launchd.MODE)["records"][1]
        self.assertEqual(row["source"], "/LaunchAgents/review.plist")
        self.assertEqual(row["details"]["Inode"], "17")
        self.assertEqual(row["details"]["Checkpoint XID"], "7")
        self.assertEqual(disk.read_bytes(), original)
        with closing(sqlite3.connect(path)) as db:
            for key, bad in (("Minute", True), ("Array index", 1), ("Array length", 0), ("Omitted fields", ""),
                             ("Trigger", "StartInterval"), ("Seconds", 99), ("Weekday", 8), ("Disabled", 1)):
                fields = {**row["details"], key: bad}
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(fields), row["id"]))
                db.commit()
                scan = investigation.scan([path], launchd.MODE)
                self.assertEqual(scan["cases"][0]["ambiguous"], 1)
                self.assertNotIn(row["id"], [r["id"] for r in scan["records"]])

    def test_case_scope_filters_and_cli(self):
        paths = fixtures(self.root)
        report = investigation.scan(paths, launchd.MODE, LABEL)
        self.assertEqual([c["undated"] for c in report["cases"]], [4, 1])
        self.assertEqual(report["cases"][0]["warnings"], 1)
        self.assertEqual(report["records"][-1]["details"]["Weekday"], 0)
        self.assertEqual(report["records"][-1]["locator"], "Root dictionary · StartCalendarInterval")
        self.assertTrue(all(not (r["time"] or r["stages"] or r["host"]) for r in report["records"]))
        for mode in (launchd.MODE, "macos"):
            for value, count in (("StartInterval", 1), ("LaunchAgents", 4), ("LaunchDaemons", 1),
                                 ("StartCalendarInterval", 4), (LABEL.upper(), 0)):
                self.assertEqual(len(investigation.scan(paths, mode, value)["records"]), count)
        with self.assertRaises(ValueError):
            investigation.scan(paths, launchd.MODE, start="2025-01-01T01:00")
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "trace", *paths, "--mode", launchd.MODE,
                                            "--value", "StartCalendarInterval", "--format", fmt],
                                           stderr=subprocess.DEVNULL, timeout=60)
            for payload in (AGENT, DAEMON):
                self.assertIn(sha256(payload).hexdigest().encode(), data)
            self.assertNotIn(b"OMIT_TOKEN", data)
            self.assertIn(b"StartCalendarInterval[0]", data)
            rows = list(csv.DictReader(StringIO(data.decode("utf-8-sig")))) if fmt == "csv" else json.loads(data)["records"]
            self.assertEqual(len(rows), 4)

    def test_timelines_findings_exports_and_masking(self):
        paths = fixtures(self.root)
        before = [path.read_bytes() for path in paths]
        book = notebook.Notebook(self.root / "library")
        for path, count in zip(paths, (4, 1)):
            self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
            with closing(readonly(path)) as db:
                rows = timeline.page(db, FILTER)["records"]
                self.assertEqual(len(rows), count)
                self.assertEqual(timeline.histogram(db, FILTER)["undated"], count)
                for query in ({"activity": "launch"}, {"activity": "tasks"}, dict(FILTER, time_scope="dated"),
                              dict(FILTER, start="2024-04-01T01:00")):
                    self.assertFalse(timeline.page(db, query)["records"])
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, FILTER, fmt))
                    self.assertIn(b"Omitted fields", data)
                    self.assertIn(b"StartCalendarInterval", data)
                book.save(path, next(r["id"] for r in rows if "Weekday" in json.loads(r["details"])),
                          "Check schedule")
            for scope in ("timeline", "findings"):
                options = dict(scope=scope, paths=True, details=True, citations=True)
                if scope == "timeline":
                    options["filters"] = FILTER
                preview = json.dumps(assistant.preview(path, book, options))
                for omitted in (LABEL, "collect.plist", "Weekday", "Check schedule"):
                    self.assertNotIn(omitted, preview)
        for scope in ("findings", "events"):
            query = dict(FILTER, scope=scope)
            page = combined.page(paths, query, lambda _: book)
            self.assertEqual(len(page["records"]), 2 if scope == "findings" else 5)
            for fmt in ("csv", "json"):
                data = b"".join(combined.export(paths, query, lambda _: book, fmt, page["fingerprint"]))
                self.assertIn(b"Weekday", data)
                self.assertIn(b"StartCalendarInterval", data)
                self.assertEqual(b"Check schedule" in data, scope == "findings")
                self.assertNotIn(b"OMIT_TOKEN", data)
        self.assertEqual([path.read_bytes() for path in paths], before)
