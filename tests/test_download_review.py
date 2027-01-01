"""Read-only comparison using synthetic NTFS and Chromium inputs."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import case, combined, investigation, jobs, notebook, report, sample, timeline
from tests.test_images import ntfs, mbr

PAYLOAD = sample.link(r"C:\notes.txt")
HASH = sha256(PAYLOAD).hexdigest()


def pair(root):
    image = bytearray(ntfs())
    image[10240:11264] = sample.file_record(6, "Users", "12:00", seq=1, directory=True)
    off = image.index(sample.wide("notes.lnk"), 11264)
    image[off:off+18] = sample.wide("setup.EXE")
    struct.pack_into("<Q", image, off-66, 6 | 1 << 48)
    disk, history = root/"volume.raw", root/"profile"/"History"
    history.parent.mkdir()
    disk.write_bytes(mbr(image))
    with closing(sqlite3.connect(history)) as db, db:
        db.execute("CREATE TABLE downloads(id INTEGER PRIMARY KEY,target_path,state,received_bytes,total_bytes,"
                   "hash,url,start_time,end_time)")
        for i, state, size, digest in ((1, 1, len(PAYLOAD), HASH), (2, 4, 7, HASH), (3, 1, 10, "a"*64)):
            db.execute("INSERT INTO downloads VALUES(?,?,?,?,?,?,?,?,?)",
                       (i, "original.exe", state, size, 106 if i == 2 else size, bytes.fromhex(digest), "https://example.org/OMIT_SECRET",
                        13300000000000000+i, 13300000000000100))
    paths = [root/"disk.sqlite", root/"browser.sqlite"]
    case.build(disk, paths[0])
    case.build(history.parent, paths[1])
    return paths


class DownloadReview(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.paths = pair(self.root)
        self.disk, self.browser = self.paths

    def scan(self, value="", **kwargs):
        return investigation.scan(self.paths, "download-hashes", value, **kwargs)

    def change(self, path, locator, changes):
        with closing(sqlite3.connect(path)) as db, db:
            raw, = db.execute("SELECT details FROM events WHERE locator=?", (locator,)).fetchone()
            data = json.loads(raw)
            for key, value in changes.items():
                if value is None:
                    data.pop(key, None)
                else:
                    data[key] = value
            db.execute("UPDATE events SET details=? WHERE locator=?", (json.dumps(data), locator))

    def test_cross_case_content_and_scope_with_sources_offline(self):
        before = [p.read_bytes() for p in self.paths]
        history = self.root/"profile"/"History"
        database_hash = sha256(history.read_bytes()).hexdigest()
        history.rename(self.root/"offline")
        (self.root/"volume.raw").rename(self.root/"offline.raw")
        result = self.scan()
        complete, partial, other, stream = result["records"]
        self.assertEqual(complete["sha256"], database_hash)
        self.assertNotIn(HASH, (complete["sha256"], stream["sha256"]))
        self.assertEqual(complete["details"]["Start time (raw)"], "13300000000000001")
        self.assertEqual(complete["details"]["Size comparison"], "Received size agrees")
        self.assertEqual(partial["details"]["Download state"], "Interrupted")
        self.assertEqual(partial["details"]["Size comparison"], "Received size differs")
        self.assertEqual(partial["details"]["Received versus total"], "Below")
        self.assertEqual(other["details"]["Size comparison"], "No indexed match")
        self.assertEqual(stream["reference"], "ntfs:7:1")
        self.assertEqual(stream["historical_path"], r"\Users\setup.EXE")
        self.assertIsNone(stream["time"])
        self.assertEqual(stream["details"]["Rows with size conflicts"], 1)
        self.assertEqual(result["cases"][0]["snapshot_hashes"], 1)
        self.assertEqual(result["cases"][1]["download_hashes"], 3)
        self.assertFalse(self.scan(database_hash)["records"])
        self.assertFalse(investigation.scan([self.disk], "download-hashes")["records"])
        self.assertNotIn("OMIT_SECRET", json.dumps(result))
        self.assertEqual([p.read_bytes() for p in self.paths], before)

    def test_filter_uses_start_only_and_recounts_snapshots(self):
        self.change(self.browser, "downloads.id=2", {"Start time (raw)": "0", "Start time (UTC)": None})
        with closing(sqlite3.connect(self.browser)) as db, db:
            db.execute("UPDATE events SET time=NULL WHERE locator='downloads.id=2'")
        self.assertEqual(len(self.scan(HASH)["records"]), 3)
        second = "2022-06-18T04:26:40"
        row, stream = self.scan(HASH.upper(), start=second, end=second)["records"]
        self.assertEqual(row["time"], second+".0000010Z")
        self.assertIsNone(stream["time"])
        self.assertEqual(stream["details"]["Download rows"], 1)
        self.assertEqual(stream["details"]["Rows with size conflicts"], 0)
        self.assertFalse(self.scan(start="2022-06-18T04:26:41")["records"])
        self.assertEqual(len(self.scan("a"*64)["records"]), 1)
        for key in (HASH[:12], HASH+" ", "g"*64, HASH+"\n"):
            with self.assertRaises(ValueError):
                self.scan(key)

    def test_repeated_snapshots_and_conflicting_sizes_are_not_collapsed(self):
        copy = self.root/"second.sqlite"
        copy.write_bytes(self.disk.read_bytes())
        self.paths = [self.browser, copy, self.disk]
        rows = self.scan(HASH)["records"]
        self.assertEqual([r["case_index"] for r in rows], [0, 0, 1, 2])
        self.assertEqual(rows[0]["details"]["NTFS snapshot rows"], 2)
        self.change(copy, "FILE 7 · offset 7168", {"File size": 1})
        rows = self.scan(HASH)["records"]
        self.assertEqual(rows[0]["details"]["Size comparison"], "Conflicting NTFS sizes")
        self.assertNotIn("NTFS stream bytes", rows[1]["details"])
        self.assertEqual(rows[-1]["details"]["Rows with size conflicts"], 2)

    def test_unknown_sizes_states_and_missing_hash(self):
        self.change(self.browser, "downloads.id=1", {"Received bytes": -1, "Total bytes": 0,
                                                    "State code": None, "Download state": None})
        self.change(self.browser, "downloads.id=2", {"Received bytes": 2**63-1})
        self.change(self.browser, "downloads.id=3", {"Browser SHA-256": None})
        result = self.scan()
        first, second, _ = result["records"]
        self.assertEqual(first["details"]["Received versus total"], "Unknown")
        self.assertEqual(first["details"]["Size comparison"], "Received size unknown")
        self.assertEqual(second["details"]["Received versus total"], "Above")
        self.assertEqual(second["details"]["Received bytes"], str(2**63-1))
        self.assertEqual(result["cases"][1]["download_rows"], 3)
        self.assertEqual(result["cases"][1]["download_hashes"], 2)

    def test_reject_inconsistent_metadata_and_unusable_citations(self):
        self.change(self.browser, "downloads.id=1", {"Start time (raw)": "3"})
        self.change(self.browser, "downloads.id=2", {"State code": True})
        with closing(sqlite3.connect(self.browser)) as db, db:
            db.execute("""UPDATE events SET details='{"Received bytes":7,'||substr(details,2)
                          WHERE locator='downloads.id=3'""")
        with closing(sqlite3.connect(self.disk)) as db, db:
            db.execute("UPDATE events SET locator='FILE 7 · offset 0' WHERE entity='ntfs:7:1'")
        result = self.scan()
        self.assertFalse(result["records"])
        self.assertEqual([c["ambiguous"] for c in result["cases"]], [1, 3])

    def test_recovered_history_citations_and_reversed_time(self):
        self.change(self.browser, "downloads.id=1", {"History view": "Committed WAL",
                    "History sidecar": "History-wal", "History sidecar SHA-256": "b"*64,
                    "History view SHA-256": "c"*64, "WAL commit frame": 2,
                    "End time (raw)": "13300000000000000", "End time (UTC)": "2022-06-18T04:26:40.0000000Z"})
        self.change(self.browser, "downloads.id=2", {"History view": "Rollback candidate"})
        row, _ = self.scan(HASH)["records"]
        self.assertEqual(row["details"]["History view SHA-256"], "c"*64)
        self.assertEqual(row["details"]["History sidecar SHA-256"], "b"*64)
        self.assertEqual(row["details"]["WAL commit frame"], 2)
        self.assertIn("Download time status", row["details"])

    def test_limits_cancel_and_source_changes(self):
        with self.assertRaises(jobs.Cancelled):
            self.scan(stopped=lambda: True)
        for field in ("LIMIT", "MAX_BYTES"):
            with patch.object(investigation, field, 1), self.assertRaises(ValueError):
                self.scan()
        with patch.object(combined, "_stamps", side_effect=[1, 2]), self.assertRaisesRegex(ValueError, "changed"):
            self.scan()

    def test_cli_formats_agree_and_generic_hash_retains_counters(self):
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-B", "-m", "strata", "trace", *self.paths,
                                           "--mode", "download-hashes", "--value", HASH.upper(), "--format", fmt])
            self.assertNotIn(b"OMIT_SECRET", data)
            if fmt == "json":
                records = json.loads(data)["records"]
            else:
                records = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
                for row in records:
                    row["details"] = json.loads(row["details"])
            first, partial, stream = records
            self.assertEqual(first["details"]["Browser SHA-256"], HASH)
            self.assertEqual(partial["details"]["Received bytes"], "7")
            self.assertEqual(stream["details"]["File SHA-256"], HASH)
            self.assertEqual(stream["locator"], "FILE 7 · offset 7168")
        first, partial, stream = investigation.scan(self.paths, "sha256", HASH)["records"]
        self.assertEqual(partial["details"]["Download state"], "Interrupted")
        self.assertEqual(stream["details"]["File size"], str(len(PAYLOAD)))

    def test_original_timeline_and_findings_keep_citations(self):
        before = [p.read_bytes() for p in self.paths]
        book = notebook.Notebook(self.root/"notes")
        with closing(sqlite3.connect(self.browser)) as db:
            self.assertEqual(timeline.page(db, {"activity": "download"})["total"], 3)
        first, partial, stream = self.scan(HASH)["records"]
        book.save(self.browser, partial["id"], "Compare interrupted bytes")
        book.save(self.disk, stream["id"], "Check stream coverage")
        self.assertIn(b"downloads.id=2", report.render(book.report(self.browser)))
        query = {"scope": "findings", "activity": "download"}
        page = combined.page(self.paths, query, lambda _: book)
        self.assertEqual(len(page["records"]), 1)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(self.paths, query, lambda _: book, fmt, page["fingerprint"]))
            for term in ("Compare interrupted bytes", "downloads.id=2", partial["sha256"], "13300000000000002"):
                self.assertIn(term.encode(), data)
            self.assertNotIn(b"Check stream coverage", data)
        self.assertEqual([p.read_bytes() for p in self.paths], before)
