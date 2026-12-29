"""Generated unit files. Never invoke a system manager or interpret clock expressions."""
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
from unittest.mock import patch

from strata import assistant, case, combined, investigation, notebook, sample_ext4, systemd_timers as timers, timeline
from strata.manager import readonly
from strata.sample_unix import put
from tests.test_images import gpt


ROOT = "etc/systemd/system/"
USER = "etc/systemd/user/"
TIMER = (b"[Unit]\r\nDescription=OMIT_TOKEN\r\n[Timer]\r\nOnBootSec=10min\r\n"
         b"OnCalendar=daily\r\nPersistent=yes\r\n[Timer]\r\nOnUnitActiveSec=\r\n"
         b"OnCalendar=Mon..Fri *-*-* 09:15:00 UTC\r\nUnit=collect.service\r\n"
         b"[Service]\r\nExecStart=/OMIT_TOKEN\r\nOnCalendar=hourly\r\n")
SERVICE = b"[Service]\nExecStart=/OMIT_TOKEN\n"
FILTER = {"activity": timers.MODE}


def fixtures(root):
    paths = []
    for title in ("Primary", "Peer"):
        folder = root / title
        put(folder, ROOT + "weekly.timer", TIMER)
        put(folder, USER + "collect.service", SERVICE)
        if title == "Primary":
            put(folder, ROOT + "collect.service", SERVICE)
        put(folder, "loose.timer", TIMER)
        put(folder, ROOT + "weekly.timer.d/extra.conf", b"[Timer]\nOnCalendar=weekly\n")
        path = root / (title + ".sqlite")
        case.build(folder, path, title=title)
        paths.append(path)
    return paths


def parse(raw, name="daily.timer"):
    rows, warnings = [], []
    timers.read(BytesIO(raw), lambda *args, time: rows.append((*args, time)), warnings.append,
                filename=name, check=lambda: None)
    return rows, warnings


class TimerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_resets_clear_both_lists_and_preserve_byte_citations(self):
        rows, warnings = parse(TIMER)
        self.assertEqual(warnings, [])
        self.assertEqual(len(rows), 6)
        for filename, action, locator, data, time in rows:
            self.assertIsNone(time)
            self.assertTrue(timers.verified(action, time, locator, filename, data))
            self.assertTrue(TIMER[data["Byte offset"]:].startswith(data["Directive"].encode()))
            self.assertEqual(data["Target locator"], rows[-1][2])
            self.assertEqual(data["Target unit"], "collect.service")
            self.assertEqual(data["Target basis"], "Explicit Unit")
        self.assertEqual(rows[0][2], f"Line 4 · byte offset {TIMER.index(b'OnBootSec')}")
        self.assertEqual(rows[3][1], timers.RESET)
        self.assertEqual(rows[3][3]["Setting"], "")
        self.assertEqual([r[3].get("Reset at") for r in rows], [rows[3][2]] * 2 + [None] * 4)
        self.assertEqual(rows[4][3]["Setting"], "Mon..Fri *-*-* 09:15:00 UTC")
        self.assertNotIn("OMIT_TOKEN", str(rows))

    def test_default_clock_triggers_and_ambiguous_targets(self):
        raw = (b"\xef\xbb\xbf[Timer]\nOnActiveSec=1h 30min\nOnCalendar = \nOnClockChange=yes\n"
               b"OnTimezoneChange=true\nOnStartupSec=1.25s\nAccuracySec=5ms\nRandomizedDelaySec=45")
        rows, errors = parse(raw, "scan@one.timer")
        self.assertFalse(errors)
        self.assertEqual(len(rows), 7)
        self.assertEqual(rows[0][3]["Reset at"], rows[1][2])
        self.assertEqual(rows[-1][3]["Target unit"], "scan@one.service")
        self.assertEqual(rows[-1][3]["Target basis"], "Filename default")
        for assignment in (b"Unit=one.service\nUnit=two.service", b"Unit=%i.service", b"Unit=foo.timer",
                           b"Unit=", b"Unit=/OMIT_TOKEN", b"Unit=\xff"):
            rows, errors = parse(raw + b"\n" + assignment)
            self.assertTrue(errors)
            self.assertTrue(all(r[3]["Target basis"] == "Unresolved" and "Target unit" not in r[3] for r in rows))
            self.assertNotIn("OMIT_TOKEN", str((rows, errors)))

    def test_reject_unsafe_or_partial_settings(self):
        header = b"[Timer]\nOnCalendar=daily\n"
        for suffix in (b"OnBootSec=\\\n# comment\nOnCalendar=\n", b"\x00", b"[bad\n",
                       b"#"*8193, b"\n"*timers.MAX_LINES, b"OnCalendar=weekly\n"*256, b"x"*timers.MAX_FILE):
            rows, errors = parse(header + suffix)
            self.assertFalse(rows)
            self.assertTrue(errors)
        for name in ("bad@.timer", "bad/name.timer", "x.service", "x"*250+".timer"):
            self.assertFalse(parse(header, name)[0])
        rows, errors = parse(header + b"OnCalendar=OMIT_TOKEN\nOnActiveSec=10;OMIT_TOKEN\n"
                             b"Persistent=yes # OMIT_TOKEN\nEnvironment=OMIT_TOKEN\n[Install]\nOnCalendar=\n")
        self.assertEqual((len(rows), len(errors)), (1, 3))
        self.assertNotIn("OMIT_TOKEN", str((rows, errors)))
        self.assertNotIn("Reset at", rows[0][3])

    def test_same_directory_service_leads_and_exact_filters(self):
        paths = fixtures(self.root)
        result = investigation.scan(paths, timers.MODE, "collect.service")
        first, peer = result["records"][:6], result["records"][6:]
        self.assertEqual(len(first), 6)
        self.assertEqual(len(peer), 6)
        for row in first:
            d = row["details"]
            self.assertEqual(d["Service SHA-256"], sha256(SERVICE).hexdigest())
            self.assertEqual(d["Service source"], ROOT + "collect.service")
            self.assertEqual(d["Service locator"], "Line 1 · byte offset 0")
            self.assertEqual(row["sha256"], sha256(TIMER).hexdigest())
            self.assertFalse(row["stages"] or row["host"] or row["time"])
        self.assertFalse(any("Service record" in r["details"] for r in peer))
        for mode in (timers.MODE, "linux"):
            for value, count in (("OnCalendar", 4), ("weekly.timer", 12), ("Weekly.timer", 0)):
                self.assertEqual(len(investigation.scan(paths, mode, value)["records"]), count)
        self.assertFalse(investigation.scan(paths, "filename", "weekly.timer")["records"])
        with self.assertRaises(ValueError):
            investigation.scan(paths, timers.MODE, "weekly")
        with self.assertRaises(ValueError):
            investigation.scan(paths, timers.MODE, start="2024-03-01T00:00")
        with patch.object(timers, "MAX_SERVICES", 1):
            limited = investigation.scan(paths[:1], timers.MODE)["records"]
            self.assertTrue(all("Service review" in r["details"] and "Service record" not in r["details"] for r in limited))
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "trace", *paths, "--mode", timers.MODE,
                                            "--value", "OnCalendar", "--format", fmt], stderr=subprocess.DEVNULL, timeout=60)
            self.assertNotIn(b"OMIT_TOKEN", data)
            self.assertIn(sha256(SERVICE).hexdigest().encode(), data)
            if fmt == "csv":
                self.assertEqual(len(list(csv.DictReader(StringIO(data.decode("utf-8-sig"))))), 4)
            else:
                self.assertEqual(len(json.loads(data)["records"]), 4)

    def test_timeline_findings_exports_and_ai_mask(self):
        paths = fixtures(self.root)
        original = [p.read_bytes() for p in paths]
        book = notebook.Notebook(self.root / "library")
        for path in paths:
            self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
            with closing(readonly(path)) as db:
                rows = timeline.page(db, FILTER)["records"]
                self.assertEqual(len(rows), 6)
                self.assertEqual(timeline.histogram(db, FILTER)["undated"], 6)
                for query in ({"activity": "launch"}, {"activity": "tasks"}, dict(FILTER, time_scope="dated"),
                              dict(FILTER, start="2025-01-01T00:00")):
                    self.assertFalse(timeline.page(db, query)["records"])
                for fmt in ("csv", "json"):
                    payload = b"".join(timeline.export(db, FILTER, fmt))
                    self.assertIn(b"Reset at", payload)
                    self.assertIn(sha256(TIMER).hexdigest().encode(), payload)
                book.save(path, next(r["id"] for r in rows if r["action"] == timers.RESET), "Check reset")
            self.assertIn(timers.CONTEXT, str(book.report(path)))
            for scope in ("timeline", "findings"):
                options = dict(scope=scope, paths=True, details=True, citations=True)
                if scope == "timeline":
                    options["filters"] = FILTER
                preview = json.dumps(assistant.preview(path, book, options))
                for omitted in ("weekly.timer", "collect.service", "OnCalendar", "Check reset"):
                    self.assertNotIn(omitted, preview)
        for scope in ("findings", "events"):
            query = dict(FILTER, scope=scope)
            data = combined.page(paths, query, lambda _: book)
            self.assertEqual(len(data["records"]), 2 if scope == "findings" else 12)
            for fmt in ("csv", "json"):
                payload = b"".join(combined.export(paths, query, lambda _: book, fmt, data["fingerprint"]))
                self.assertIn(b"Line 8", payload)
                self.assertIn(b"collect.service", payload)
                self.assertEqual(b"Check reset" in payload, scope == "findings")
        self.assertEqual([p.read_bytes() for p in paths], original)

    def test_ext4_and_conflicting_case_metadata(self):
        disk = self.root / "volume.raw"
        raw = gpt(sample_ext4.image(directory=b"etc/systemd/user", name=b"weekly.timer", payload=TIMER))
        disk.write_bytes(raw)
        path = self.root / "volume.sqlite"
        case.build(disk, path)
        self.assertEqual(disk.read_bytes(), raw)
        row, = investigation.scan([path], timers.MODE, "OnBootSec")["records"]
        self.assertEqual(row["source"], "/" + USER + "weekly.timer")
        self.assertEqual(row["details"]["Inode"], "11")
        with closing(sqlite3.connect(path)) as db:
            for field, bad in (("Line", True), ("Byte offset", 0), ("Timer", "other.timer"),
                               ("Target locator", "bad"), ("Reset at", row["locator"]), ("Setting", "bad")):
                details = {**row["details"], field: bad}
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(details), row["id"]))
                db.commit()
                result = investigation.scan([path], timers.MODE, "OnBootSec")
                self.assertFalse(result["records"])
                self.assertEqual(result["cases"][0]["ambiguous"], 1)
