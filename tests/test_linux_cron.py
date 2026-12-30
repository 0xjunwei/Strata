"""Offline synthetic crontabs in extracted folders and an allocated ext4 tree."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import (assistant, case, combined, investigation, linux_cron as cron, notebook,
                    report, sample_ext4, timeline, unix_artifacts)
from strata.manager import readonly
from strata.sample_unix import put


PREFIX = b"# OMIT_COMMENT\r\nCRON_TZ = OMIT_ZONE\n"
SPOOL = PREFIX + b"15\t4 * * MON-FRI OMIT_EXEC OMIT_ARGS%OMIT_INPUT\r\n@reboot OMIT_ONE\n"
SYSTEM = b"@daily Brook OMIT_SYSTEM\n"


def fixtures(root):
    first, second = root / "first.sqlite", root / "second.sqlite"
    put(root / "folder", "etc/cron.d/backup", SYSTEM)
    put(root / "folder", "var/spool/cron/crontabs/Brook", SPOOL)
    case.build(root / "folder", first)
    image = root / "sample.raw"
    image.write_bytes(sample_ext4.image(directory=b"var/spool/cron", name=b"Brook", payload=SPOOL))
    case.build(image, second)
    return first, second


class CronTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_spool_and_system_inventory(self):
        paths = fixtures(self.root)
        digest = sha256(SPOOL).hexdigest()
        before = [p.read_bytes() for p in paths]
        self.assertEqual((self.root / "folder/var/spool/cron/crontabs/Brook").read_bytes(), SPOOL)
        self.assertNotIn(b"OMIT_", before[0])
        self.assertNotIn(b"OMIT_", before[1])
        for i, path in enumerate(paths):
            with closing(readonly(path)) as db:
                def rows(**filters):
                    return timeline.page(db, {"kind": cron.KIND, **filters})["records"]
                self.assertEqual(len(rows(time_scope="undated")), 3-i)
                self.assertFalse(rows(time_scope="dated"))
                self.assertFalse(rows(activity="launch"))
                self.assertEqual(len(rows(principal="Brook")), 1-i)
                self.assertFalse(rows(principal="OMIT_EXEC"))
                self.assertFalse(rows(principal="brook"))
                self.assertFalse(rows(ip="192.0.2.11"))
                for fmt in ("csv", "json"):
                    payload = b"".join(timeline.export(db, {"kind": cron.KIND}, fmt))
                    self.assertIn(digest.encode(), payload)
                    self.assertIn(b"Spool filename", payload)
                    self.assertNotIn(b"OMIT_", payload)
        for mode in (cron.MODE, "linux"):
            data = investigation.scan(paths, mode, "15 4 * * MON-FRI")
            first, second = data["records"]
            self.assertEqual(second["details"]["Inode"], "11")
            self.assertEqual(second["source"], "/var/spool/cron/Brook")
            for hit in (first, second):
                self.assertEqual(hit["locator"], f"Line 3 · byte offset {len(PREFIX)}")
                self.assertEqual(hit["sha256"], digest)
                self.assertEqual(hit["details"]["Spool filename"], "Brook")
                self.assertNotIn("User", hit["details"])
                self.assertIsNone(hit["time"])
            self.assertEqual(len(investigation.scan(paths, mode, "Brook")["records"]), 5)
            self.assertFalse(investigation.scan(paths, mode, "brook")["records"])
            self.assertNotIn("OMIT_", json.dumps(data))
            exported = investigation.export_csv(data).decode("utf-8-sig")
            self.assertEqual(len(list(csv.DictReader(io.StringIO(exported)))), 2)
            self.assertIn(digest, exported)
            self.assertNotIn("@reboot", exported)
        explicit, = investigation.scan(paths, cron.MODE, "System")["records"]
        self.assertEqual(explicit["details"]["User"], "Brook")
        self.assertNotIn("Spool filename", explicit["details"])
        self.assertEqual(len(investigation.scan(paths, cron.MODE, "Per-user")["records"]), 4)
        self.assertFalse(investigation.scan(paths, "linux", start="2025-01-01T00:00")["records"])
        with self.assertRaises(ValueError):
            investigation.scan(paths, cron.MODE, end="2025-01-01T00:00")
        self.assertEqual(before, [p.read_bytes() for p in paths])

    def test_notes_combined_filters_and_masking(self):
        paths = fixtures(self.root)
        notes = notebook.Notebook(self.root / "library")
        filters = {"kind": cron.KIND, "time_scope": "undated"}
        page = combined.page(paths, filters, lambda _: notes)
        self.assertEqual(len(page["records"]), 5)
        for hit in page["records"]:
            if hit["action"] == cron.SPOOL:
                notes.save(paths[hit["case_index"]], hit["id"], "Compare configuration")
        for path in paths:
            for extra in (False, True):
                preview = assistant.preview(path, notes, {"scope": "timeline", "filters": filters,
                                                         "details": extra, "paths": extra})
                self.assertTrue(preview["records"])
                for token in ("Brook", "MON-FRI", "OMIT_"):
                    self.assertNotIn(token, json.dumps(preview))
            html = report.render(notes.report(path))
            self.assertIn(b"Compare configuration", html)
            self.assertIn(b"spool filename", html)
            self.assertNotIn(b"OMIT_", html)
        args = dict(filters, scope="findings")
        page = combined.page(paths, args, lambda _: notes)
        self.assertEqual(len(page["records"]), 4)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            for token in (b"Compare configuration", b"Brook", b"Line 3", sha256(SPOOL).hexdigest().encode()):
                self.assertIn(token, data)
            self.assertNotIn(b"OMIT_", data)
            self.assertNotIn(b"@daily", data)

    def test_scope_and_malformed_input(self):
        for name in ("cron/Brook", "var/spool/cron/.hidden", "spool/cron/Brook", "var/spool/cron/tmp.42",
                     "var/spool/cron/Brook.bak", "var/spool/cron/crontabs/.tmp", "etc/cron.daily/Brook",
                     "var/spool/cron/crontabs/Brook~", "var/spool/cron/other/Brook"):
            self.assertIsNone(unix_artifacts.identify(name.split("/")), name)
        data = (b"@reboot\n@unknown OMIT_TOKEN\n60 * * * * OMIT_TOKEN\n*/0 * * * * OMIT_TOKEN\n"
                b"0 2 * * 1-9 OMIT_TOKEN\n@weekly \xff\n@daily OMIT_\0\n" + b"x"*65537 +
                b"\n*/15 8-18/2 1,3 JAN,MAR 1-5 OMIT_TOKEN\n")
        put(self.root / "collection", "var/spool/cron/Brook", data)
        put(self.root / "collection", "etc/crontab", b"@reboot OMIT_TOKEN\n")
        path = self.root / "sample.sqlite"
        case.build(self.root / "collection", path)
        with closing(readonly(path)) as db:
            self.assertEqual(db.execute("SELECT sum(issues) FROM sources").fetchone()[0], 9)
        row, = investigation.scan([path], cron.MODE)["records"]
        self.assertEqual(row["locator"], f"Line 9 · byte offset {data.index(b'*/15')}")
        self.assertNotIn(b"OMIT_", path.read_bytes())

    def test_legacy_and_inconsistent_citations(self):
        path, _ = fixtures(self.root)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET details=json_remove(details,'$.Crontab') WHERE action=?", (cron.SYSTEM,))
            db.execute("UPDATE events SET details=json_set(details,'$.User','Brook') WHERE action=?", (cron.SPOOL,))
        before = path.read_bytes()
        for mode in ("linux", cron.MODE):
            result = investigation.scan([path], mode)
            row, = result["records"]
            self.assertEqual(row["details"]["Crontab"], "System")
            self.assertEqual(result["cases"][0]["ambiguous"], 2)
        with closing(readonly(path)) as db:
            self.assertEqual(timeline.page(db, {"principal": "Brook"})["total"], 1)
        self.assertEqual(path.read_bytes(), before)
