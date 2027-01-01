"""Synthetic pam_unix account roles, rotations and downstream review."""
from contextlib import closing
import csv
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, investigation, manager, notebook, timeline, unix_artifacts

HEADER = b"2025-03-04T13:30:01.123456789+05:45 edge-a su[42]: pam_unix(su-l:session): session "
OPEN = HEADER + b"opened for user root(uid=0) by Vale(uid=00042)\r\n"
CLOSE = HEADER.replace(b"01.", b"02.") + b"closed for user root(uid=0)\r\n"
BAD = HEADER + b"opened for user Reed(uid=42) by Vale(uid=42) COMMAND=OMIT_TOKEN\n"
PLAIN = OPEN + CLOSE + BAD + b"Feb  3 13:12:11 edge-a sudo: Vale : COMMAND=OMIT_TOKEN\n"
ROTATION = (b"Feb  3 13:12:11 edge-b sshd-session[42]: pam_unix(sshd:session): session opened for user 42 by (uid=42)\n"
            b"Feb  3 13:12:12 edge-b sudo: pam_unix(sudo:session): session opened for user Lake(uid=42) by 42(uid=0)\n"
            b"Feb  3 13:12:13 edge-b login: pam_unix(login:session): session opened for user Vale\n")


def pair(root):
    paths = []
    for host, name, data in (("east", "auth.log", PLAIN), ("west", "secure.2.gz", gzip.compress(ROTATION, mtime=0))):
        directory = root / host
        directory.mkdir()
        (directory / name).write_bytes(data)
        path = directory.with_suffix(".sqlite")
        case.build(directory, path, title=host)
        paths.append(path)
    return paths


class PamTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = pair(self.root)
        self.notes = notebook.Notebook(self.root / "library")
        self.db = self.enterContext(closing(manager.readonly(self.paths[0])))

    def book(self, _):
        return self.notes

    def test_roles_clock_and_citations(self):
        report = investigation.scan(self.paths, "linux-pam")
        self.assertEqual(len(report["records"]), 6)
        self.assertIn("different origins", report["limits"])
        self.assertEqual(report["cases"][0]["warnings"], 1)
        self.assertNotIn("OMIT_TOKEN", str(report))
        first, = investigation.scan(self.paths, "linux-pam", "by Vale")["records"]
        self.assertEqual(first["matches"], {"PAM by name": "Vale"})
        self.assertEqual(first["host"], "edge-a")
        self.assertEqual(first["time"], "2025-03-04T07:45:01.123456789Z")
        self.assertEqual(first["sha256"], sha256(PLAIN).hexdigest())
        d = first["details"]
        self.assertEqual([d[k] for k in ("PAM service", "Program", "User", "UID", "PAM by UID", "Log PID",
                                         "Recorded timestamp", "UTC offset")],
                         ["su-l", "su", "root", "0", "00042", "42", HEADER.split()[0].decode(), "+05:45"])
        self.assertEqual(first["locator"], "Line 1 · byte offset 0")
        target, close = investigation.scan(self.paths, "linux-pam", "user UID 0")["records"]
        self.assertEqual(close["locator"], f"Line 2 · byte offset {len(OPEN)}")
        self.assertEqual(close["details"]["PAM by status"], "Not applicable")
        self.assertNotIn("PAM by UID", close["details"])
        unresolved, = investigation.scan(self.paths, "linux-pam", "user Reed")["records"]
        self.assertEqual(unresolved["details"]["PAM by status"], "Unresolved")
        self.assertNotIn("Vale", str(unresolved))
        west, = investigation.scan(self.paths, "linux-pam", "user 42")["records"]
        self.assertIsNone(west["time"])
        self.assertEqual(west["details"]["PAM by status"], "UID only")
        self.assertNotIn("PAM by name", west["details"])
        self.assertEqual(west["details"]["Decoded SHA-256"], sha256(ROTATION).hexdigest())
        self.assertEqual(west["sha256"], sha256((self.root / "west/secure.2.gz").read_bytes()).hexdigest())
        self.assertIn("decoded log", west["locator"])
        self.assertEqual(len(investigation.scan(self.paths, "linux-pam", "by UID 42",
                                                start="2025-03-04T07:45:01")["records"]), 1)

    def test_scopes_and_filters(self):
        for value, expected in (("UID 42", 2), ("uid 00042", 2), ("42", 1), ("Vale", 1), ("vale", 0), ("UID 0", 1)):
            filters = dict(pam_by=value, activity="linux-pam")
            trace = investigation.scan(self.paths, "linux-pam", "by " + value)
            merged = combined.page(self.paths, filters, self.book)
            self.assertEqual(len(trace["records"]), expected)
            self.assertEqual([(r["case_index"], r["id"]) for r in trace["records"]],
                             [(r["case_index"], r["id"]) for r in merged["records"]])
            self.assertIn("different origins", merged["limits"])
            self.assertEqual(timeline.page(self.db, filters)["total"],
                             sum(r["case_index"] == 0 for r in trace["records"]))
        query = dict(pam_by="UID 42", principal="root", uid="0")
        self.assertEqual(timeline.page(self.db, query)["total"], 1)
        for k, v in (("principal", "Vale"), ("uid", "42"), ("time_scope", "undated")):
            self.assertEqual(timeline.page(self.db, {**query, k: v})["total"], 0)
        self.assertEqual(timeline.histogram(self.db, query)["dated"], 1)
        self.assertEqual(len(combined.page(self.paths, dict(activity="linux-pam"), self.book)["records"]), 6)
        for value in ("UID -1", "UID 4294967295", "UID ٤٢", "UID 42 extra", "a/b", "X"*256):
            with self.assertRaises(ValueError):
                timeline.page(self.db, dict(pam_by=value))
            with self.assertRaises(ValueError):
                investigation.scan(self.paths, "linux-pam", "by " + value)
        with self.assertRaises(ValueError):
            investigation.scan(self.paths, "linux-pam", "Vale")

    def test_malformed_and_contradictory_tails(self):
        for raw in (OPEN.replace(b"00042", b"4294967295"), OPEN.replace(b"00042", b"-1"),
                    OPEN.replace(b"Vale", b"<Vale>"), OPEN.replace(b"00042)", b"42) by Lake(uid=0)"),
                    OPEN.replace(b"00042)", b"42"), OPEN.replace(b"opened", b"closed"), BAD):
            rows, warnings = [], []
            unix_artifacts.auth(io.BytesIO(raw), lambda *a, **kw: rows.append(a[3]), warnings.append, check=lambda: None)
            self.assertEqual(rows[0]["PAM by status"], "Unresolved")
            self.assertEqual(len(warnings), 1)
            for token in ("Vale", "OMIT_TOKEN", "PAM by UID", "PAM by name"):
                self.assertNotIn(token, str((warnings, rows)))

    def test_findings_exports_and_preview(self):
        before = [sha256(p.read_bytes()).digest() for p in self.paths]
        filters = dict(pam_by="UID 42")
        data = combined.page(self.paths, filters, self.book)
        for item in data["records"]:
            self.notes.save(self.paths[item["case_index"]], item["id"], "Verify role")
        self.notes.save(self.paths[0], 2, "EXCLUDED_NOTE")
        findings = dict(filters, scope="findings")
        page = combined.page(self.paths, findings, self.book)
        for fmt in ("csv", "json"):
            body = b"".join(combined.export(self.paths, findings, self.book, fmt, page["fingerprint"]))
            self.assertEqual(body.count(b"Verify role"), 2)
            self.assertNotIn(b"EXCLUDED_NOTE", body)
            for blob in (body, b"".join(timeline.export(self.db, filters, fmt))):
                for field in (b"Vale", b"00042", b"Line 1", sha256(PLAIN).hexdigest().encode()):
                    self.assertIn(field, blob)
                self.assertNotIn(b"OMIT_TOKEN", blob)
        trace = investigation.scan(self.paths, "linux-pam", "by UID 42")
        table = list(csv.DictReader(io.StringIO(investigation.export_csv(trace).decode("utf-8-sig"))))
        self.assertEqual([json.loads(r["matches"]) for r in table], [{"PAM by UID": "00042"}, {"PAM by UID": "42"}])
        preview = assistant.preview(self.paths[0], self.notes, {"scope": "timeline", "filters": {"pam_by": "Vale"}})
        self.assertEqual(preview["matched"], 1)
        self.assertNotIn("Vale", str(preview))
        self.assertNotIn("pam_by", assistant.PLAN_FIELDS)
        self.assertEqual(before, [sha256(p.read_bytes()).digest() for p in self.paths])

    def test_old_cases_and_inconsistent_fields(self):
        path = self.paths[0]
        with closing(sqlite3.connect(path)) as db:
            raw, = db.execute("SELECT details FROM events WHERE id=1").fetchone()
            fields = json.loads(raw)
            for bad in (raw[:-1] + ',"PAM by UID":"42"}', json.dumps({**fields, "PAM service": "login"}),
                        json.dumps({**fields, "PAM by status": "UID only"}), json.dumps({**fields, "UTC offset": "Z"}),
                        json.dumps({**fields, "PAM by UID": 42}), json.dumps({**fields, "extra": "x"*262144})):
                db.execute("UPDATE events SET details=? WHERE id=1", (bad,))
                db.commit()
                self.assertEqual(timeline.page(self.db, {"pam_by": "Vale"})["total"], 0)
                result = investigation.scan([path], "linux-pam")
                self.assertEqual(result["cases"][0]["ambiguous"], 1)
                self.assertEqual(len(result["records"]), 2)
            old = {k: v for k, v in fields.items() if not k.startswith("PAM ")}
            db.execute("UPDATE events SET details=? WHERE id=1", (json.dumps(old),))
            db.commit()
        before = path.read_bytes()
        row, = investigation.scan([path], "linux-pam", "user root", end="2025-03-04T07:45:01")["records"]
        self.assertEqual(row["details"]["PAM by status"], "Not indexed")
        self.assertEqual(timeline.page(self.db, {"pam_by": "UID 42"})["total"], 0)
        self.assertEqual(before, path.read_bytes())
