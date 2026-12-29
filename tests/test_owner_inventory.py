"""Synthetic UID inventories with local account file citations."""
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
from unittest.mock import patch

from strata import apfs, case, combined, investigation, jobs, manager, notebook, owner_inventory, sample_apfs
from strata import sample_ext4, timeline, unix_accounts
from tests.test_unix_accounts import MAC, PASSWD, plist
from tests.test_inode_owners import build as sibling_cases
from tests.test_ext4_ownership import UID


def build(root):
    root.mkdir(parents=True, exist_ok=True)
    linux = sample_ext4.image(directory=b"etc", name=b"passwd", payload=PASSWD)
    pack_into("<H", linux, 16640 + 2, 42)  # Root inode, not the account file.
    mac = sample_apfs.image(directory=MAC.rsplit("/", 1)[0], name="fixture.plist", payload=plist(uid=["0"]))
    paths = []
    for name, raw in (("linux", linux), ("mac", mac)):
        source = root / (name + ".raw")
        source.write_bytes(raw)
        dest = source.with_suffix(".sqlite")
        case.build(source, dest, title=name)
        assert source.read_bytes() == raw
        paths.append(dest)
    return paths


class OwnerInventory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = build(self.root)

    def scan(self, value="", **kwargs):
        return investigation.scan(self.paths, "disk-uids", value, **kwargs)

    def test_cited_groups_and_filters_are_case_local(self):
        original = [p.read_bytes() for p in self.paths]
        report = self.scan()
        linux, mac = report["cases"]
        self.assertEqual((linux["owner_inodes"], linux["owner_groups"], linux["checked_clocks"]), (3, 2, 12))
        self.assertEqual((mac["owner_inodes"], mac["owner_groups"], mac["checked_clocks"]), (9, 1, 36))
        self.assertEqual((mac["skipped_clocks"], mac["unverified_listings"]), (0, 0))
        self.assertEqual(len(report["records"]), 7)
        self.assertTrue(all(r["time"] is None for r in report["records"]))
        self.assertNotIn("OMIT_", json.dumps(report))
        macrow = report["records"][-1]
        self.assertEqual(macrow["path"], "Creek")
        self.assertEqual(macrow["details"]["Checkpoint XID"], "7")
        self.assertEqual(macrow["sha256"], sha256(plist(uid=["0"])).hexdigest())
        summary, river, brook = self.scan("00042")["records"]
        d = summary["details"]
        self.assertEqual((d["Distinct inodes"], d["Inode clocks"], d["Distinct listed names"]), (1, 4, 2))
        self.assertEqual(d["Compared UID"], "42")
        self.assertEqual((river["path"], brook["path"]), ("River", "Brook"))
        self.assertEqual(river["details"]["Recorded UID"], "00042")
        self.assertEqual(river["locator"], "Line 2 · byte offset 13")
        self.assertEqual(river["sha256"], sha256(PASSWD).hexdigest())
        self.assertNotEqual(river["details"]["Inode"], d["Inode"])
        with closing(manager.readonly(self.paths[0])) as db:
            rows = timeline.page(db, {"inode_owner": "UID 42"})["records"]
            self.assertEqual(len(rows), d["Inode clocks"])
            first, = [r for r in rows if r["id"] == summary["id"]]
            self.assertEqual((first["time"], first["action"]), (d["Example UTC"], d["Example action"]))
            for k in ("sha256", "source", "locator", "path"):
                self.assertEqual(first[k], summary[k])
        table = investigation.export_csv(report)
        self.assertNotIn(b"OMIT_", table)
        rows = list(csv.DictReader(StringIO(table.decode("utf-8-sig"))))
        self.assertEqual([(r["sha256"], r["locator"]) for r in rows],
                         [(r["sha256"], r["locator"]) for r in report["records"]])
        self.assertEqual(json.loads(rows[2]["details"])["Distinct listed names"], 2)
        notes = notebook.Notebook(self.root / "library")
        notes.save(self.paths[0], summary["id"], "Check example")
        notes.save(self.paths[0], river["id"], "Check declaration")
        page = combined.page(self.paths, {"inode_owner": "UID 42", "scope": "findings"}, lambda _: notes)
        row, = page["records"]
        self.assertEqual(row["locator"], summary["locator"])
        self.assertEqual(original, [p.read_bytes() for p in self.paths])

    def test_hard_links_and_shared_container_keep_separate_counts(self):
        folder = self.root / "siblings"
        folder.mkdir()
        self.paths, _ = sibling_cases(folder)
        report = self.scan(str(UID))
        mac, other, linux = report["cases"]
        self.assertEqual([c["owner_inodes"] for c in (mac, other, linux)], [1, 0, 1])
        self.assertEqual([c["without_listing"] for c in report["cases"]], [1, 0, 1])
        self.assertEqual([r["details"]["Inode clocks"] for r in report["records"]], [4, 8])
        self.assertEqual(report["records"][0]["kind"], apfs.KIND)
        self.assertEqual(len(investigation.scan(self.paths, "inode-owner", f"UID {UID}")["records"]), 12)

    def test_provenance_mismatch_never_supplies_names(self):
        for index, changes in ((0, {"Inode generation": 0}), (1, {"Volume XID": "6"}),
                               (1, {"Container UUID": sample_apfs.UUID_TEXT}), (0, {"Inode byte offset": 0})):
            with self.subTest(changes=changes), closing(sqlite3.connect(self.paths[index])) as db:
                row, = db.execute("SELECT id,details FROM events WHERE path IN ('River','Creek')")
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(dict(json.loads(row[1]), **changes)), row[0]))
                db.commit()
                report = self.scan()
                self.assertGreater(report["cases"][index]["unverified_listings"], 0)
                self.assertNotIn(("River", "Creek")[index], [r["path"] for r in report["records"]])
                db.execute("UPDATE events SET details=? WHERE id=?", (row[1], row[0]))
                db.commit()
        with closing(sqlite3.connect(self.paths[0])) as db:
            db.execute("UPDATE sources SET path='/other/etc/passwd' WHERE kind=?", (unix_accounts.PASSWD,))
            db.commit()
        report = self.scan("42")
        self.assertEqual(len(report["records"]), 1)
        self.assertEqual(report["cases"][0]["unverified_listings"], 2)

    def test_nested_account_copy_is_reviewable_but_cannot_supply_context(self):
        with closing(sqlite3.connect(self.paths[0])) as db:
            db.execute("UPDATE sources SET path='/backup/etc/passwd' WHERE kind=?", (unix_accounts.PASSWD,))
            db.execute("UPDATE events SET path='/backup/etc/passwd' WHERE path='/etc/passwd'")
            db.commit()
        self.assertEqual(self.scan("42")["cases"][0]["unverified_listings"], 2)
        rows = investigation.scan(self.paths, "unix-uid", "42")["records"]
        self.assertEqual({r["path"] for r in rows}, {"River", "Brook"})
        summary, = self.scan("42")["records"]
        self.assertEqual(summary["details"]["Account listings"], 0)

    def test_inconsistent_or_invalid_clocks_and_cancellation(self):
        with closing(sqlite3.connect(self.paths[0])) as db:
            eid, raw = db.execute("SELECT id,details FROM events WHERE path='/' LIMIT 1").fetchone()
            db.execute("UPDATE events SET details=? WHERE id=?", ('{"Owner UID":42,"Owner UID":42}', eid))
            db.commit()
            report = self.scan("42")
            self.assertEqual(report["cases"][0]["skipped_clocks"], 1)
            self.assertEqual(report["records"][0]["details"]["Inode clocks"], 3)
            data = {**json.loads(raw), "Owner UID": 43, "UID low (+2)": 43}
            db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(data), eid))
            db.commit()
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            self.scan("42")
        with self.assertRaises(jobs.Cancelled):
            self.scan(stopped=lambda: True)
        with self.assertRaisesRegex(ValueError, "undated"):
            self.scan(start="2025-01-01T00:00:00")
        for value in ("-1", "UID 0", "4294967295", "٤٢"):
            with self.assertRaises(ValueError):
                self.scan(value)

    def test_large_inventory_exact_totals_and_bounded_failures(self):
        with closing(sqlite3.connect(self.paths[0])) as db:
            original = db.execute("SELECT source_id,action,time,locator,details FROM events WHERE path='/'").fetchall()
            for inode in range(100, 601):
                for sid, action, time, locator, raw in original:
                    pos = 65536 + inode * 256
                    fields = {**json.loads(raw), "Inode": inode, "Inode byte offset": pos}
                    loc = locator.replace("Inode 2 · volume byte 16640", f"Inode {inode} · volume byte {pos}")
                    db.execute("""INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details)
                                  VALUES (?,?,?,?,?,?,?,?,?)""",
                               (sid, str(inode), "test", "test", f"/item-{inode}", action, time, loc, json.dumps(fields)))
            db.commit()
        with self.assertRaisesRegex(ValueError, "2,000"):
            investigation.scan(self.paths, "inode-owner", "UID 42")
        summary, _, _ = self.scan("42")["records"]
        self.assertEqual((summary["details"]["Distinct inodes"], summary["details"]["Inode clocks"]), (502, 2008))
        for target, name in ((owner_inventory, "MAX_ROWS"), (owner_inventory, "MAX_INODES"),
                             (investigation, "LIMIT"), (investigation, "MAX_BYTES")):
            with patch.object(target, name, 1), self.assertRaises(ValueError):
                self.scan()
