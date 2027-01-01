"""Compare synthetic APFS directory entries and volume-local FSEvents."""
from contextlib import closing
import csv
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import case, combined, fsevents, investigation, jobs, notebook, report, sample_apfs, timeline
from strata.manager import readonly

NAME = "0000000000000008"
DIRECTORY = "/.fseventsd"


def page(path=b".fseventsd", node=16, event=17, flags=0x01000001, extra=None):
    magic = b"1SLD" if node is None else b"2SLD" if extra is None else b"3SLD"
    entry = path + b"\x00" + pack("<QI", event, flags)
    if node is not None:
        entry += pack("<Q", node)
    if extra is not None:
        entry += pack("<I", extra)
    return pack("<4sII", magic, 0x55aa33cc, 12+len(entry)) + entry


FIRST = page()
SECOND = page(b"Earlier", event=18, flags=0x00800008, extra=0xffffffff)
LOG = FIRST + SECOND + page(node=18, event=19) + page(node=None, event=16)


def pair(root, decoded=LOG, **options):
    raw = gzip.compress(decoded, mtime=0)
    disk = root/"volume.raw"
    disk.write_bytes(sample_apfs.image(directory=".fseventsd", name=NAME, payload=raw, **options))
    folder = root/"extracted"
    (folder/".fseventsd").mkdir(parents=True)
    (folder/".fseventsd"/NAME).write_bytes(raw)
    paths = [root/"disk.sqlite", root/"logs.sqlite"]
    case.build(disk, paths[0])
    case.build(folder, paths[1])
    return paths


class MacNodes(unittest.TestCase):
    def build(self, *args, **kwargs):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = pair(self.root, *args, **kwargs)
        self.disk, self.logs = self.paths

    def scan(self, value="16", **kwargs):
        return investigation.scan(self.paths, "macos-nodes", value, **kwargs)

    def test_reported_node_is_not_log_inode_or_event_id(self):
        self.build()
        before = [p.read_bytes() for p in self.paths]
        disk = self.root/"volume.raw"
        compressed = (self.root/"extracted"/".fseventsd"/NAME).read_bytes()
        container = sha256(disk.read_bytes()).hexdigest()
        disk.rename(self.root/"offline.raw")
        (self.root/"extracted").rename(self.root/"offline")
        result = self.scan()
        entry, same, other, loose, copy = result["records"]
        self.assertEqual(entry["sha256"], container)
        self.assertEqual(entry["details"]["Directory time (raw)"], "1720000000000000000")
        self.assertEqual(entry["details"]["Comparison"], "Mixed results")
        self.assertEqual(entry["details"]["Rows compared"], 2)
        self.assertEqual(entry["details"]["Same ID with conflicting type (rows)"], 1)
        self.assertEqual(same["details"]["Comparison"], "ID and path agree")
        self.assertEqual(same["details"]["Log inode"], "17")
        self.assertEqual(same["details"]["Container SHA-256"], container)
        self.assertNotIn("Inode", same["details"])
        self.assertEqual(same["details"]["FSEvent ID"], "17")
        self.assertEqual(same["matches"], {"Node ID": "16"})
        self.assertEqual(other["details"]["Comparison"], "Path differs")
        self.assertEqual(other["details"]["Same ID with conflicting type (rows)"], 1)
        self.assertEqual(other["details"]["3SLD extra word"], "0xffffffff")
        self.assertEqual(other["locator"], f"Gzip · decoded log · Page 2 · byte offset {len(FIRST)+12}")
        for row in (same, other, loose, copy):
            self.assertIsNone(row["time"])
            self.assertEqual(row["sha256"], sha256(compressed).hexdigest())
            self.assertEqual(row["details"]["Decoded SHA-256"], sha256(LOG).hexdigest())
        self.assertEqual(loose["details"]["Comparison"], "Volume unverified")
        self.assertEqual(result["cases"][1]["unresolved"], 2)
        log, = self.scan("17")["records"]
        self.assertEqual(log["path"], DIRECTORY+"/"+NAME)
        self.assertEqual(same["details"]["Log directory locator"], log["locator"])
        self.assertEqual(same["details"]["Log directory case record"], str(log["id"]))
        self.assertEqual(log["details"]["Comparison"], "No scoped events")
        self.assertEqual([p.read_bytes() for p in self.paths], before)

    def test_path_search_preserves_unresolved_and_never_normalizes(self):
        self.build()
        entry, same, changed, legacy, *_ = self.scan(DIRECTORY)["records"]
        self.assertEqual(same["path"], DIRECTORY[1:])
        self.assertEqual(same["details"]["Volume path"], DIRECTORY)
        self.assertEqual(entry["details"]["Rows compared"], 2)
        self.assertEqual(changed["details"]["Comparison"], "ID differs")
        self.assertEqual(legacy["details"]["Comparison"], "No usable node")
        self.assertNotIn("Node ID", legacy["details"])
        self.assertFalse(self.scan("/.FSEVENTSD")["records"])
        self.assertFalse(self.scan("/Earlier ")["records"])
        self.assertEqual(self.scan("/Earlier")["records"][0]["details"]["Comparison"], "No resolved entries")

    def test_unknown_paths_and_full_width_ids(self):
        data = (page(b"\xff", 16)+page(b"", 16)+page(b"x", 0)+page(b"x", 2**64-1, 2**64-1)
                +page(b"x", 16, flags=0x80000000))
        self.build(data)
        self.paths = [self.disk]
        _, invalid, empty, event = self.scan()["records"]
        for row in (invalid, empty):
            self.assertEqual(row["details"]["Comparison"], "Path unavailable")
            self.assertNotIn("Volume path", row["details"])
        self.assertFalse(self.scan("/[Empty path]")["records"])
        self.assertEqual(event["details"]["Uninterpreted flags"], "0x80000000")
        self.assertNotIn("Same ID with conflicting type (rows)", event["details"])
        first, second, _ = self.scan("/x")["records"]
        self.assertEqual(first["details"]["Comparison"], "No usable node")
        self.assertEqual(second["details"]["Comparison"], "Outside APFS range")
        self.assertEqual(self.scan(str(2**64-1))["records"][0]["details"]["Node ID"], str(2**64-1))

    def test_unavailable_references_keep_independent_clocks(self):
        self.build(target=29, added=1, other_link=0)
        first, second = self.scan("29")["records"]
        self.assertEqual(first["time"], "1970-01-01T00:00:00.000000001Z")
        self.assertIsNone(second["time"])
        for row in (first, second):
            self.assertNotIn("Inode", row["details"])
            self.assertEqual(row["matches"], {"Referenced file ID": "29"})
            self.assertEqual(row["details"]["Comparison"], "Inode unavailable")

    def test_separate_copies_cannot_supply_missing_peers(self):
        self.build()
        other = self.root/"second.sqlite"
        other.write_bytes(self.disk.read_bytes())
        self.paths = [self.disk, other]
        with closing(sqlite3.connect(self.disk)) as db, db:
            db.execute("DELETE FROM events WHERE action LIKE 'FSEvents flags%'")
        with closing(sqlite3.connect(other)) as db, db:
            db.execute("DELETE FROM events WHERE path=? AND action=?", (DIRECTORY, case.apfs.ENTRY))
        entry, first, second = self.scan()["records"]
        self.assertEqual(entry["details"]["Comparison"], "No scoped events")
        for row in (first, second):
            self.assertEqual(row["details"]["Comparison"], "No resolved entries")

    def test_inconsistent_checkpoint_and_log_inode_withhold_comparison(self):
        self.build()
        self.paths = [self.disk]
        with closing(sqlite3.connect(self.disk)) as db, db:
            rows = db.execute("SELECT id,details FROM events WHERE action LIKE 'FSEvents flags%' ORDER BY id").fetchall()
            for (eid, raw), update in zip(rows, [{"Checkpoint XID": "8"}, {"Inode": "16"}]):
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps({**json.loads(raw), **update}), eid))
        entry, first, second = self.scan()["records"]
        self.assertEqual(entry["details"]["Rows compared"], 0)
        for row in (first, second):
            self.assertEqual(row["details"]["Comparison"], "Volume unverified")

    def test_log_entry_is_required_even_with_matching_volume_and_ids(self):
        self.build()
        self.paths = [self.disk]
        with closing(sqlite3.connect(self.disk)) as db, db:
            db.execute("DELETE FROM events WHERE path=? AND action=?", (DIRECTORY+"/"+NAME, case.apfs.ENTRY))
        entry, first, second = self.scan()["records"]
        self.assertEqual(entry["details"]["Rows compared"], 0)
        for event in (first, second):
            self.assertEqual(event["details"]["Comparison"], "Volume unverified")
            self.assertNotIn("Log directory locator", event["details"])

    def test_invalid_page_flags_clock_and_ambiguous_metadata_excluded(self):
        self.build()
        with closing(sqlite3.connect(self.disk)) as db, db:
            db.execute("UPDATE events SET time=NULL WHERE path=? AND action=?", (DIRECTORY, case.apfs.ENTRY))
            db.execute("UPDATE events SET locator='Gzip · decoded log · Page 1 · byte offset 2' WHERE path=?",
                       (DIRECTORY[1:],))
            db.execute("UPDATE events SET details=replace(details, '0x00800008','0x00800001') WHERE path='Earlier'")
        with closing(sqlite3.connect(self.logs)) as db, db:
            db.execute("""UPDATE events SET details='{"Node ID":"16",'||substr(details,2)""")
        result = self.scan()
        self.assertFalse(result["records"])
        self.assertEqual([c["ambiguous"] for c in result["cases"]], [3, 4])

    def test_limits_and_filters(self):
        self.build()
        for query in ("", "0", "016", "16 ", "16\n", "１２", str(2**64), "path", "//a", "/", "/a/../b", "/a/"):
            with self.subTest(query=query), self.assertRaises(ValueError):
                self.scan(query)
        with self.assertRaisesRegex(ValueError, "UTC"):
            self.scan(end="2025-03-05T12:00")
        with patch.object(investigation, "MAX_BYTES", 50), self.assertRaises(ValueError):
            self.scan()
        with patch.object(investigation, "LIMIT", 1), self.assertRaises(ValueError):
            self.scan()
        with self.assertRaises(jobs.Cancelled):
            self.scan(stopped=lambda: True)

    def test_original_timelines_findings_and_cli_exports(self):
        self.build()
        before = [p.read_bytes() for p in self.paths]
        rows = self.scan()["records"]
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-B", "-m", "strata", "trace", *self.paths,
                                           "--mode", "macos-nodes", "--value", "16", "--format", fmt])
            if fmt == "json":
                self.assertEqual(json.loads(data)["records"], rows)
            else:
                table = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
                self.assertEqual([json.loads(r["details"]) for r in table], [r["details"] for r in rows])
        with closing(readonly(self.disk)) as db:
            self.assertEqual(timeline.page(db, {"kind": fsevents.KIND, "time_scope": "dated"})["total"], 0)
            self.assertEqual(timeline.page(db, {"activity": "apfs-entry"})["total"], 2)
        book = notebook.Notebook(self.root/"notes")
        book.save(self.disk, rows[0]["id"], "Check APFS directory clock")
        book.save(self.disk, rows[2]["id"], "Check node and flags")
        self.assertIn(b"Page 2", report.render(book.report(self.disk)))
        query = {"scope": "findings", "time_scope": "undated"}
        result = combined.page(self.paths, query, lambda _: book)
        self.assertEqual(len(result["records"]), 1)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(self.paths, query, lambda _: book, fmt, result["fingerprint"]))
            for token in ("Check node and flags", "Page 2", rows[2]["sha256"], sha256(LOG).hexdigest()):
                self.assertIn(token.encode(), data)
            self.assertNotIn(b"Check APFS directory clock", data)
        self.assertEqual([p.read_bytes() for p in self.paths], before)
