"""Exact numeric ownership from synthetic ext4 inode words, independent of login names."""
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
from struct import pack_into
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, ext4, investigation, manager, notebook, sample_ext4, timeline

UID = 0x8001002a
GID = 0x1002a
OFFSET = 4096 * 4 + 10 * 256


def image(uid=UID, gid=GID, *, creator=0):
    log = b"Feb  3 13:12:11 lab sshd[5]: pam_unix(sshd:session): session opened for user Demo(uid=42) by (uid=0)\r\n"
    data = sample_ext4.image(payload=log)
    pack_into("<I", data, 1024+72, creator)
    pack_into("<H", data, OFFSET+2, uid & 65535)
    pack_into("<H", data, OFFSET+24, gid & 65535)
    pack_into("<HH", data, OFFSET+120, uid >> 16, gid >> 16)
    return bytes(data)


def build(root, name, data):
    source, out = root / (name+".raw"), root / (name+".sqlite")
    source.write_bytes(data)
    result = case.build(source, out, title=name)
    assert source.read_bytes() == data
    return out, result


class Ownership(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path, _ = build(self.root, "first", image())
        self.db = self.enterContext(closing(manager.readonly(self.path)))
        self.query = {"ext4_owner": f"UID {UID}"}

    def test_high_words_aliases_zero_and_role_separation(self):
        def count(value):
            return timeline.page(self.db, {"ext4_owner": value})["total"]

        self.assertEqual(count("UID 0"), 4)  # root directory only
        self.assertEqual(count("GID 0000000000"), 4)
        for value in ("UID 42", "GID 42", f"GID {UID}", f"UID {GID}"):
            self.assertEqual(count(value), 0)
        self.assertEqual(count(f"gid  {GID}"), 8)
        rows = timeline.page(self.db, self.query)["records"]
        self.assertEqual(len(rows), 8)
        self.assertEqual({r["path"] for r in rows}, {"/linked.log", "/auth.log"})
        self.assertEqual({r["sha256"] for r in rows}, {sha256(image()).hexdigest()})
        for row in rows:
            self.assertTrue(row["locator"].startswith("Inode 11 · volume byte 18944 · field +"))
            fields = json.loads(row["details"])
            self.assertEqual(fields["Owner UID"], UID)
            self.assertEqual(fields["Group GID"], GID)
            self.assertEqual(fields["UID low (+2)"], 42)
            self.assertEqual(fields["UID high (+120)"], 32769)
            self.assertEqual(fields["GID low (+24)"], 42)
            self.assertEqual(fields["GID high (+122)"], 1)
            self.assertIn("snapshot", fields["Ownership basis"])
        self.assertEqual({json.loads(r["details"])["Directory entry offset"] for r in rows}, {24, 40})
        pam, = timeline.page(self.db, {"principal": "Demo"})["records"]
        self.assertEqual(json.loads(pam["details"])["UID"], "42")
        self.assertNotIn("Owner UID", pam["details"])
        self.assertFalse(timeline.page(self.db, dict(self.query, principal="Demo"))["total"])

    def test_uninterpreted_and_reserved_ids_preserve_clocks(self):
        for data, warning in ((image(creator=1), "creator OS"), (image(0xffffffff), "reserved UID")):
            path, summary = build(self.root, warning.split()[0], data)
            self.assertIn(warning, str(summary["sources"]))
            with closing(manager.readonly(path)) as db:
                rows = timeline.page(db, {"q": "/auth.log"})["records"]
                self.assertEqual(len(rows), 4)
                self.assertTrue(all(r["time"] and "Owner UID" not in r["details"] for r in rows))
                self.assertFalse(timeline.page(db, self.query)["total"])
                if warning.startswith("reserved"):
                    self.assertEqual(timeline.page(db, {"ext4_owner": f"GID {GID}"})["total"], 8)
                    self.assertEqual(json.loads(rows[0]["details"])["UID high (+120)"], 65535)
                else:
                    self.assertNotIn("Group GID", rows[0]["details"])

    def test_case_and_trace_citations_and_masking(self):
        before = sha256(self.path.read_bytes()).digest()
        filters = dict(ext4_owner=f"gid  {GID}", q="/linked.log", time_scope="dated")
        self.assertEqual(timeline.histogram(self.db, filters)["dated"], 4)
        exported = json.loads(b"".join(timeline.export(self.db, filters, "json")))
        self.assertEqual(exported["filters"]["ext4_owner"], f"GID {GID}")
        self.assertEqual(len(exported["records"]), 4)
        result = investigation.scan([self.path], "ext4-owner", f"GID {GID}")
        self.assertIn("Hard links", result["limits"])
        self.assertEqual(result["cases"][0]["direct"], 8)
        csv_rows = list(csv.DictReader(StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual(len(csv_rows), 8)
        self.assertEqual(json.loads(csv_rows[0]["details"])["Owner UID"], str(UID))
        self.assertEqual(json.loads(csv_rows[0]["matches"]), {"Stored inode GID": str(GID)})
        self.assertEqual(csv_rows[0]["sha256"], sha256(image()).hexdigest())
        preview = assistant.preview(self.path, None, {"scope": "timeline", "filters": filters})
        self.assertEqual(preview["matched"], 4)
        self.assertNotIn("linked.log", json.dumps(preview))
        self.assertNotIn(str(UID), json.dumps(preview))
        self.assertEqual(sha256(self.path.read_bytes()).digest(), before)

    def test_combined_and_bookmarks_do_not_join_by_number(self):
        other, _ = build(self.root, "other", image(GID, UID))
        paths = [self.path, other]
        notes = notebook.Notebook(self.root / "library")

        def book(_):
            return notes

        rows = combined.page(paths, self.query, book)["records"]
        self.assertEqual(len(rows), 8)
        self.assertEqual({r["case_index"] for r in rows}, {0})
        notes.save(self.path, rows[0]["id"], "Check generation")
        notes.save(other, rows[0]["id"], "EXCLUDED_NOTE")
        query = dict(self.query, scope="findings")
        page = combined.page(paths, query, book)
        self.assertEqual(len(page["records"]), 1)
        for fmt in ("json", "csv"):
            raw = b"".join(combined.export(paths, query, book, fmt, page["fingerprint"]))
            self.assertNotIn(b"EXCLUDED_NOTE", raw)
            for token in (b"Check generation", b"Owner UID", b"Inode 11", sha256(image()).hexdigest().encode()):
                self.assertIn(token, raw)
        with self.assertRaises(ValueError):
            combined.export(paths, dict(query, ext4_owner=f"GID {UID}"), book, "json", page["fingerprint"])

    def test_invalid_query_or_inconsistent_old_metadata(self):
        for value in (False, None, [], 42, "", "42", "USER 0", "UID -1", "GID ０", "UID 4294967295",
                      "GID 4294967296", "uid 00000000001", "UID 42 GID 42"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                timeline.page(self.db, {"ext4_owner": value})
            with self.assertRaises(ValueError):
                investigation.scan([self.path], "ext4-owner", value)
        with closing(sqlite3.connect(":memory:")) as db:
            self.db.backup(db)
            db.row_factory = sqlite3.Row
            raw = timeline.page(db, self.query)["records"][0]["details"]
            fields = json.loads(raw)
            for change in ({"Creator OS code": False}, {"Inode": 12}, {"UID high (+120)": 0},
                           {"Owner UID": str(UID)}, {"UID low (+2)": 42.0}):
                db.execute("UPDATE events SET details=?", (json.dumps({**fields, **change}),))
                self.assertFalse(timeline.page(db, self.query)["total"])
            for bad in ("{}", raw[:-1]+',"Owner UID":42}', raw+" " * (256*1024), b'{"x":"\xff"}'):
                db.execute("UPDATE events SET details=CAST(? AS TEXT)", (bad,))
                self.assertFalse(timeline.page(db, self.query)["total"])
