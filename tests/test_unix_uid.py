"""Synthetic UID field roles across authentication, slot and memory evidence."""
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, manager, notebook, sample_tasks, timeline, unix_artifacts


def fixtures():
    # Deliberately reuse the same number across sources. They need not share an identity.
    return ({"auth.log": (
        b"Feb  3 13:12:11 example sshd[42]: pam_unix(sshd:session): session opened for user River(uid=00042) by (uid=0)\r\n"
        b"2025-02-03T12:30:00+05:45 example login: pam_unix(login:session): session closed for user Lake(uid=42)\r\n"
        b"Feb  3 13:12:12 example sudo: pam_unix(sudo:session): session opened for user 42(uid=0) by (uid=42)\n"
        b"Feb  3 13:12:13 example su: pam_unix(su:session): session opened for user Lake by (uid=42)\n"
        b"Feb  3 13:12:14 example su: pam_unix(su:session): session opened for user Delta(uid=4294967294)\n"),
        "var/log/lastlog": bytes(292*42) + struct.pack("<I32s256s", 0, b"pts/5", b"192.0.2.8"),
        "linux.pslist.csv": sample_tasks.LINUX.replace(b",1001,", b",42,")},
        {"mac.pslist.csv": sample_tasks.MAC.replace(b",501,", b",42,")})


def build(root):
    paths = []
    for label, sources in zip(("first", "second"), fixtures()):
        folder = root / label
        for name, raw in sources.items():
            path = folder / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(raw)
        dest = folder.with_suffix(".sqlite")
        case.build(folder, dest, title=label)
        paths.append(dest)
    return paths


class UnixUidTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = build(root)
        self.notes = notebook.Notebook(root / "library")
        self.db = self.enterContext(closing(manager.readonly(self.paths[0])))

    def test_only_reported_uid_and_matching_source_role(self):
        def count(uid="42", **other):
            return timeline.page(self.db, dict(other, uid=uid))["total"]

        self.assertEqual(count("00042"), 4)
        self.assertEqual(count(principal="River"), 1)
        self.assertEqual(count(principal="river"), 0)
        self.assertEqual(count(principal="42"), 0)
        self.assertEqual(count("0", principal="42"), 1)
        self.assertEqual(count("0"), 1)  # Exclude caller UID 0 and EUID 0.
        self.assertEqual(count("4294967294"), 1)
        self.assertEqual(count("1002"), 0)  # GID
        self.assertEqual(count("73"), 0)  # PID
        self.assertEqual(count(pid="73"), 1)
        self.assertEqual(count(time_scope="undated"), 2)
        self.assertEqual(count(start="2025-02-03T06:45:01"), 1)
        self.assertEqual(count(kind=unix_artifacts.LASTLOG, time_scope="dated"), 0)
        hist = timeline.histogram(self.db, {"uid": "42"})
        self.assertEqual((hist["dated"], hist["undated"]), (2, 2))

    def test_validation_does_not_broaden_or_coerce(self):
        for value in (None, 0, True, 42.0, [], {}, "", " ", "42 ", "４２", "0x2a", "-1",
                      "1e2", "4294967295", "4294967296", "00000000042"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                timeline.page(self.db, {"uid": value})
        for raw in ('{"UID":"42","UID":"41"}', '{"UID":42}', '{"UID":true}', '{"UID":["42"]}', '{'):
            self.assertFalse(timeline._uid_match(unix_artifacts.AUTH, "PAM session opened", raw, 42))
        for raw in ('{"UID":"42"}', '{"UID":true}', '{"UID":42.0}', '{"UID":42,"UID":42}'):
            self.assertFalse(timeline._uid_match(unix_artifacts.LASTLOG, "Last login slot recorded", raw, 42))
        self.assertFalse(timeline._uid_match(case.MEMORY, "Linux memory task observed",
                                             '{"Platform":"macOS","UID":42}', 42))
        self.assertFalse(timeline._uid_match(unix_artifacts.AUTH, "SSH authentication accepted", '{"UID":"42"}', 42))

    def test_malformed_case_metadata_does_not_hide_intact_siblings(self):
        import sqlite3

        with closing(sqlite3.connect(":memory:")) as db:
            db.row_factory = sqlite3.Row
            self.db.backup(db)
            for bad in (b'{"UID":"42","UID":"7"}', b'{"UID":"42","x":"\xff"}',
                        b'{"UID":"42","x":"' + b'Z' * (256 * 1024) + b'"}'):
                db.execute("UPDATE events SET details=CAST(? AS TEXT) WHERE action='PAM session closed'", (bad,))
                self.assertEqual(timeline.page(db, {"uid": "42"})["total"], 3)
                self.assertEqual(timeline.histogram(db, {"uid": "42"})["dated"], 1)

    def test_citations_export_and_local_preview(self):
        filters = {"uid": "00042", "offset": 3}
        original = sha256(self.paths[0].read_bytes()).digest()
        data = json.loads(b"".join(timeline.export(self.db, filters, "json")))
        self.assertEqual(data["filters"], {"uid": "42"})
        rows = data["records"]
        self.assertEqual(len(rows), 4)
        self.assertEqual(len(timeline.page(self.db, filters)["records"]), 1)
        slot, = [r for r in rows if r["kind"] == unix_artifacts.LASTLOG]
        self.assertEqual(slot["locator"], "Slot 42 · byte offset 12264")
        self.assertIsNone(slot["time"])
        pam, = [r for r in rows if r["action"] == "PAM session opened"]
        self.assertEqual(pam["details"]["UID"], "00042")
        self.assertEqual(pam["sha256"], sha256(fixtures()[0]["auth.log"]).hexdigest())
        self.assertEqual(pam["locator"], "Line 1 · byte offset 0")
        table = b"".join(timeline.export(self.db, filters, "csv"))
        records = list(csv.DictReader(StringIO(table.decode("utf-8-sig"))))
        self.assertEqual([(r["locator"], r["sha256"]) for r in records],
                         [(r["locator"], r["sha256"]) for r in rows])
        snapshot = assistant.preview(self.paths[0], self.notes, {"scope": "timeline", "filters": filters})
        self.assertEqual((snapshot["matched"], len(snapshot["records"])), (4, 1))
        self.assertNotIn("OMIT_", json.dumps(snapshot))
        self.assertNotIn("River", json.dumps(snapshot))
        undated = assistant.preview(self.paths[0], self.notes, {
            "scope": "timeline", "filters": {"uid": "42", "time_scope": "undated"}})
        self.assertEqual(undated["matched"], 2)
        self.assertTrue(all(not r["time"] for r in undated["records"]))
        self.assertNotIn("uid", assistant.PLAN_FIELDS)
        self.assertEqual(sha256(self.paths[0].read_bytes()).digest(), original)

    def test_combined_findings_preserve_roles_and_scope(self):
        def book(_):
            return self.notes

        query = {"uid": "42"}
        page = combined.page(self.paths, query, book)
        self.assertEqual(len(page["records"]), 5)
        self.assertIn("UID reuse", page["limits"])
        for row in page["records"]:
            self.notes.save(self.paths[row["case_index"]], row["id"], "Check source")
        other, = timeline.page(self.db, {"uid": "0"})["records"]
        self.notes.save(self.paths[0], other["id"], "EXCLUDED_NOTE")
        query.update(scope="findings")
        page = combined.page(self.paths, query, book)
        for fmt in ("csv", "json"):
            body = b"".join(combined.export(self.paths, query, book, fmt, page["fingerprint"]))
            self.assertEqual(body.count(b"Check source"), 5)
            self.assertNotIn(b"EXCLUDED_NOTE", body)
            self.assertNotIn(b"OMIT_", body)
        records = json.loads(body)["records"]
        mac, = [r for r in records if r["case_index"] == 1]
        self.assertEqual((mac["details"]["Platform"], mac["details"]["UID"]), ("macOS", 42))
        self.assertIsNone(mac["time"])
        with self.assertRaises(ValueError):
            combined.export(self.paths, dict(query, uid="0"), book, "json", page["fingerprint"])
