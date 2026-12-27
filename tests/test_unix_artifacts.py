"""End-to-end, generated fixtures only. No log lines contain live credentials."""
import csv
import hashlib
import io
import json
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import assistant, case, combined, investigation, notebook, timeline, unix_artifacts as ua
from strata.manager import Manager, readonly
from strata.sample_unix import fixtures, put


class UnixTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folders = fixtures(self.root)
        self.paths = [self.root / f"{folder.name}.sqlite" for folder in self.folders]
        self.notes = notebook.Notebook(self.root / "library")
        for folder, path in zip(self.folders, self.paths):
            case.build(folder, path)

    def test_folder_provenance_and_privacy(self):
        with closing(Manager(self.root / "library", recent_limit=0)) as manager:
            for folder, path, kinds in zip(self.folders, self.paths, (ua.LINUX, ua.MACOS)):
                self.assertEqual(manager.inspect(str(folder), "folder")["count"], len(case.collect(folder)))
                with closing(readonly(path)) as db:
                    sources = db.execute("SELECT kind,path,sha256 FROM sources").fetchall()
                    self.assertEqual({r[0] for r in sources}, set(kinds))
                    for kind, name, digest in sources:
                        self.assertEqual(digest, hashlib.sha256((folder / name).read_bytes()).hexdigest())
                    self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
                    self.assertEqual(timeline.page(db, {"activity": "launch"})["total"], 0)
                    self.assertEqual(timeline.page(db, {"pid": "11"})["total"], 0)

    def test_linux_clocks_and_typed_filters(self):
        with closing(readonly(self.paths[0])) as db:
            def rows(**filters):
                return timeline.page(db, filters)["records"]
            hit, = rows(principal="River", ip="192.0.2.9")
            self.assertEqual(hit["time"], "2025-01-01T18:30:01.1234567Z")
            self.assertEqual(hit["locator"], "Line 1 · byte offset 0")
            self.assertEqual(json.loads(hit["details"])["UTC offset"], "+05:45")
            self.assertFalse(rows(principal="river", ip="192.0.2.9"))
            fail, = rows(principal="river", ip="2001:db8::2")
            self.assertTrue(json.loads(fail["details"])["Invalid user reported"])
            pam, = rows(kind=ua.AUTH, time_scope="undated")
            self.assertEqual(pam["action"], "PAM session opened")
            self.assertEqual(json.loads(pam["details"])["Recorded timestamp"], "Feb  3 13:12:11")
            accounting, = rows(kind=ua.SESSIONS)
            self.assertTrue(accounting["time"].endswith(".0004560Z"))
            chart = timeline.histogram(db, {"kind": ua.AUTH})
            self.assertEqual((chart["dated"], chart["undated"]), (2, 1))
            self.assertEqual(len(rows(principal="River", time_scope="undated")), 3)

    def test_mac_events_and_configuration(self):
        with closing(readonly(self.paths[1])) as db:
            rows = timeline.page(db, {"kind": ua.QUARANTINE})["records"]
            self.assertEqual([r["time"] for r in rows], ["2025-01-01T00:00:00.1250000Z", None])
            self.assertEqual(json.loads(rows[0]["details"])["Recorded timestamp"], "757382400.125")
            self.assertIn("rowid 1", rows[0]["locator"])
            self.assertEqual(timeline.page(db, {"kind": ua.LAUNCH, "time_scope": "dated"})["total"], 0)
        report = investigation.scan(self.paths, "macos", "org.example.demo")
        match, = report["records"]
        self.assertEqual(match["case_index"], 1)
        self.assertEqual(match["details"]["Encoding"], "Binary plist")
        self.assertEqual(match["details"]["RunAtLoad"], "True")
        self.assertNotIn("OMIT_TOKEN", json.dumps(report))
        self.assertFalse(investigation.scan(self.paths, "artifacts")["records"])

    def test_lastlog_slots_are_not_user_or_session_attribution(self):
        row, = investigation.scan(self.paths, "linux", "UID 42")["records"]
        self.assertEqual(row["kind"], ua.LASTLOG)
        self.assertEqual(row["locator"], "Slot 42 · byte offset 12264")
        self.assertEqual(row["details"]["UID"], "42")
        self.assertNotIn("User", row["details"])
        self.assertNotIn("PID", row["details"])
        self.assertEqual(row["details"]["Remote host"], "192.0.2.25")
        self.assertEqual(row["time"], "2025-01-01T18:30:04.0000000Z")
        self.assertIsNone(ua.identify(("other", "lastlog")))
        for n, raw in enumerate((bytes(292), bytes(291), bytes(4)+b"pts/0"+bytes(283))):
            rows, warnings = [], []
            ua.lastlog(io.BytesIO(raw), lambda *a, **kw: rows.append((a, kw)), warnings.append, check=lambda: None)
            self.assertEqual(len(rows), int(n == 2))
            self.assertEqual(bool(warnings), n > 0)
            if rows:
                self.assertIsNone(rows[0][1]["time"])

    def test_combined_notes_and_exports(self):
        before = [p.read_bytes() for p in self.paths]
        report = investigation.scan(self.paths, "linux", "River")
        self.assertEqual(len(report["records"]), 5)
        self.assertEqual(len(investigation.scan(self.paths, "linux", "River", start="2025-01-01T00:00")["records"]), 2)
        self.assertEqual(len(list(csv.DictReader(io.StringIO(investigation.export_csv(report).decode("utf-8-sig"))))), 5)
        filters = {"principal": "River"}
        result = combined.page(self.paths, filters, lambda _: self.notes)
        self.assertEqual(len(result["records"]), 6)
        for row in result["records"]:
            self.notes.save(self.paths[row["case_index"]], row["id"], "Validate source")
        for scope in ("events", "findings"):
            query = dict(filters, scope=scope)
            page = combined.page(self.paths, query, lambda _: self.notes)
            self.assertEqual(len(page["records"]), 6)
            for fmt in ("csv", "json"):
                raw = b"".join(combined.export(self.paths, query, lambda _: self.notes, fmt, page["fingerprint"]))
                self.assertEqual(b"Validate source" in raw, scope == "findings")
                self.assertNotIn(b"OMIT_TOKEN", raw)
                self.assertIn(b"Line 1", raw)
                self.assertIn(b"org.example.demo", raw)
                self.assertIn(result["records"][0]["sha256"].encode(), raw)
        self.assertEqual([p.read_bytes() for p in self.paths], before)

    def test_ai_scope_keeps_identity_out_of_default_preview(self):
        for path, kind, identity in zip(self.paths, (ua.AUTH, ua.LAUNCH), ("River", "org.example.demo")):
            args = {"scope": "timeline", "filters": {"kind": kind}, "paths": True}
            result = assistant.preview(path, self.notes, args)
            self.assertNotIn(identity, json.dumps(result))
            expanded = assistant.preview(path, self.notes, dict(args, details=True))
            self.assertIn(identity, json.dumps(expanded))
            self.assertNotIn("OMIT_TOKEN", json.dumps(expanded))
            for record in expanded["records"]:
                self.assertEqual(record["kind"], kind)
                self.assertIn("locator", record)
                self.assertEqual(len(record["sha256"]), 64)

    def test_bounds_and_wrong_locations(self):
        root = self.root / "broken"
        put(root, "test.service", b"[Service]")
        put(root, "tmp/other.plist", b"IGNORE")
        put(root, "etc/cron.d/example", b"invalid OMIT_TOKEN\n")
        put(root, "var/log/wtmp.1", b"invalid")
        put(root, "Library/LaunchAgents/x.plist", b'<?xml version="1.0"?><plist><dict>'
            b'<key>Label</key><string>first</string><key>Label</key><string>other</string></dict></plist>')
        put(root, "auth.log.1", b"x"*70000 + b"\n"
            b"2025-01-01T00:00:01.123456789Z test login: pam_unix(login:session): session closed for user demo\n"
            b"2025-01-01T00:00:02Z test sshd: Accepted password for demo from 192.0.2.3 port 22 ssh2\n")
        path = self.root / "warnings.sqlite"
        case.build(root, path)
        with closing(readonly(path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM sources WHERE issues>0").fetchone()[0], 4)
            rows = timeline.page(db, {})["records"]
            self.assertEqual([r["time"] for r in rows], ["2025-01-01T00:00:01.123456789Z",
                                                        "2025-01-01T00:00:02.0000000Z"])
            self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
