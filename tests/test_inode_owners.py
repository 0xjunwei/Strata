"""Synthetic APFS identifiers and case-local comparisons with ext4."""
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
from tempfile import TemporaryDirectory
import unittest

from strata import apfs, assistant, case, combined, investigation, manager, notebook, sample_apfs, timeline
from tests.test_ext4_ownership import GID, UID, image as ext4_image


def image(uid=UID, gid=GID, *, hashed=True):
    raw = sample_apfs.image(second=True, hashed=hashed)
    # Find synthetic inode 17 via its leaf table. Offsets are measured from
    # the start of the key area and the end of the value area respectively.
    start = 7 * apfs.BLOCK
    for n in range(unpack_from("<I", raw, start+36)[0]):
        key, _, value, _ = unpack_from("<4H", raw, start+56+8*n)
        if unpack_from("<Q", raw, start+312+key)[0] == (3 << 60) | 17:
            pos = start + apfs.BLOCK - 40 - value
            pack_into("<II", raw, pos+72, uid, gid)
            sample_apfs.seal(raw, 7)
            return bytes(raw), pos
    raise AssertionError("Missing test inode")


def build(root):
    raw, pos = image()
    container, disk = root/"container.raw", root/"linux.raw"
    container.write_bytes(raw)
    disk.write_bytes(ext4_image())
    paths = [root / f"{label}.sqlite" for label in ("mac", "sibling", "linux")]
    for n, dest in enumerate(paths[:2], 1):
        case.build(container, dest, volume=n, title=dest.stem)
    case.build(disk, paths[2], title="linux")
    assert raw == container.read_bytes() and disk.read_bytes() == ext4_image()
    return paths, pos


class InodeOwners(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths, self.pos = build(self.root)
        self.db = self.enterContext(closing(manager.readonly(self.paths[0])))
        self.query = {"inode_owner": f"UID {UID}"}
        self.notes = notebook.Notebook(self.root / "library")

    def test_unaligned_unsigned_words_and_source_boundaries(self):
        data = timeline.page(self.db, self.query)
        self.assertEqual(data["total"], 4)
        raw, pos = image()
        self.assertEqual(pos, self.pos)
        for row in data["records"]:
            self.assertEqual(row["kind"], apfs.KIND)
            self.assertEqual(row["sha256"], sha256(raw).hexdigest())
            fields = json.loads(row["details"])
            self.assertEqual(fields["Inode"], "17")
            self.assertEqual(fields["Inode byte offset"], pos)
            self.assertEqual(fields["Owner UID"], UID)
            self.assertEqual(fields["Group GID"], GID)
            self.assertEqual(fields["UID bytes (+72)"], "2a000180")
            self.assertEqual(fields["GID bytes (+76)"], "2a000100")
            self.assertEqual(fields["Filesystem UUID"], sample_apfs.UUID_TEXT)
            self.assertEqual((fields["Checkpoint XID"], fields["Volume XID"]), ("7", "7"))
            self.assertIn(f"Inode 17 · container byte {pos} · field +", row["locator"])
        for key in ("UID 42", "GID 42", f"GID {UID}", f"UID {GID}"):
            self.assertEqual(timeline.page(self.db, {"inode_owner": key})["total"], 0)
        for key in ("UID 0", "GID 0000000000"):
            self.assertEqual(timeline.page(self.db, {"inode_owner": key})["total"], 8)
        self.assertEqual(timeline.histogram(self.db, {"inode_owner": f"gid   {GID}"})["dated"], 4)
        self.assertEqual(timeline.page(self.db, {"ext4_owner": f"UID {UID}"})["total"], 0)
        self.assertEqual(timeline.page(self.db, dict(self.query, end="2024-07-03T09:46:39"))["total"], 0)
        self.assertEqual(timeline.page(self.db, dict(self.query, time_scope="undated"))["total"], 0)
        for row in timeline.page(self.db, {})["records"]:
            if row["kind"] != apfs.KIND or row["action"] == "APFS directory entry added":
                self.assertNotIn("Owner UID", row["details"])

    def test_cross_filesystem_match_counts_and_exports(self):
        original = [sha256(p.read_bytes()).digest() for p in self.paths]
        trace = investigation.scan(self.paths, "inode-owner", f"UID {UID}")
        self.assertEqual([(c["direct"], c["inode_count"], c["path_count"]) for c in trace["cases"]],
                         [(4, 1, 1), (0, 0, 0), (8, 1, 2)])
        self.assertEqual(len(investigation.scan(self.paths, "apfs-owner", f"GID {GID}")["records"]), 4)
        self.assertEqual(len(investigation.scan(self.paths, "ext4-owner", f"GID {GID}")["records"]), 8)
        rows = list(csv.DictReader(StringIO(investigation.export_csv(trace).decode("utf-8-sig"))))
        self.assertEqual(len(rows), 12)
        self.assertEqual({r["case_title"] for r in rows}, {"mac", "linux"})
        for r in rows:
            d = json.loads(r["details"])
            self.assertEqual(d["Owner UID"], str(UID))
            self.assertEqual("UID bytes (+72)" in d, r["case_title"] == "mac")
        query = {"inode_owner": f"gid {GID}"}
        data = json.loads(b"".join(timeline.export(self.db, query, "json")))
        self.assertEqual(data["filters"], {"inode_owner": f"GID {GID}"})
        self.assertEqual(len(data["records"]), 4)
        preview = assistant.preview(self.paths[0], self.notes, {"scope": "timeline", "filters": query})
        self.assertEqual(preview["matched"], 4)
        for token in ("review.plist", str(UID), "2a000180", "OMIT_TOKEN"):
            self.assertNotIn(token, json.dumps(preview))
        self.assertEqual(original, [sha256(p.read_bytes()).digest() for p in self.paths])

    def test_combined_findings_and_shared_container(self):
        def book(_):
            return self.notes

        result = combined.page(self.paths, self.query, book)
        self.assertEqual(len(result["records"]), 12)
        self.assertIn("volume UUID", result["limits"])
        for i, path in enumerate(self.paths):
            row = timeline.page(self.db, self.query)["records"][0]
            if i:
                with closing(manager.readonly(path)) as db:
                    row = timeline.page(db, {} if i == 1 else self.query)["records"][0]
            self.notes.save(path, row["id"], "EXCLUDE_NOTE" if i == 1 else "Verify volume")
        args = dict(self.query, scope="findings")
        page = combined.page(self.paths, args, book)
        self.assertEqual({r["case_index"] for r in page["records"]}, {0, 2})
        for fmt in ("json", "csv"):
            raw = b"".join(combined.export(self.paths, args, book, fmt, page["fingerprint"]))
            self.assertEqual(raw.count(b"Verify volume"), 2)
            self.assertNotIn(b"EXCLUDE_NOTE", raw)
            self.assertNotIn(sample_apfs.SECOND.encode(), raw)
            self.assertIn(b"2a000180", raw)
            self.assertIn(b"UID high (+120)", raw)
        with self.assertRaises(ValueError):
            combined.export(self.paths, dict(args, inode_owner=f"GID {GID}"), book, "json", page["fingerprint"])

    def test_unassigned_id_missing_old_fields_and_invalid_details(self):
        src, dest = self.root/"special.raw", self.root/"special.sqlite"
        src.write_bytes(image(0xffffffff, 0xfffffffe, hashed=False)[0])
        result = case.build(src, dest, volume=1)
        self.assertIn("UID +72 all ones", str(result["sources"]))
        with closing(manager.readonly(dest)) as db:
            rows = timeline.page(db, {"inode_owner": "GID 4294967294"})["records"]
            self.assertEqual(len(rows), 4)
            for row in rows:
                self.assertNotIn("Owner UID", row["details"])
                self.assertEqual(json.loads(row["details"])["UID bytes (+72)"], "ffffffff")
        for query in ({"inode_owner": "UID 4294967295"}, {"inode_owner": "501"},
                      dict(self.query, ext4_owner="UID 501")):
            with self.assertRaises(ValueError):
                timeline.page(self.db, query)
        with closing(sqlite3.connect(":memory:")) as db:
            self.db.backup(db)
            db.row_factory = sqlite3.Row
            row = timeline.page(db, self.query)["records"][0]
            fields = json.loads(row["details"])
            for change in ({"UID bytes (+72)": "8001002a"}, {"Inode": 17}, {"Owner UID": str(UID)},
                           {"Inode byte offset": self.pos+1}, {"Inode": "017"}, {"Time basis": None},
                           {"Filesystem UUID": ""}, {"Volume XID": "8"}, {"Checkpoint XID": 7}):
                db.execute("UPDATE events SET details=?", (json.dumps({**fields, **change}),))
                self.assertEqual(timeline.page(db, self.query)["total"], 0)
            for bad in ("{}", row["details"][:-1]+',"Owner UID":42}', b'{"bad":"\xff"}'):
                db.execute("UPDATE events SET details=CAST(? AS TEXT)", (bad,))
                self.assertEqual(timeline.page(db, self.query)["total"], 0)
