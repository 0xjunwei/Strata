"""Synthetic Linux memory descriptor and disk name comparisons."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import case, combined, investigation, jobs, notebook, report, sample_ext4 as sample, timeline
from strata.manager import readonly

HEADER = b"PID,TID,Process,FD,Path,Device,Inode,Type,Mode,Changed,Modified,Accessed,Size\r\n"
SIZE = str(len(sample.AUTH)).encode("ascii")
FIRST = (b"3,3,test,4,/auth.log,8:1,11,REG,-rw-r-----,2025-04-02 01:02:03.123456789+05:45,"
         b"2025-04-02 01:02:03,-,"+SIZE+b"\r\n")
SECOND = b"3,3,test,5,/auth.log,8:2,12,REG,-rw-r-----,-,-,-,1\r\n"
SOCKET = b"3,3,test,6,socket:[11],8:1,11,SOCK,-,-,-,-,0\r\n"


def pair(root, rows=FIRST+SECOND+SOCKET, image=sample.image):
    volume, folder = root/"ext4.raw", root/"memory"
    folder.mkdir()
    volume.write_bytes(image())
    (folder/"linux.lsof.csv").write_bytes(HEADER+rows)
    cases = [root/"disk.sqlite", root/"profile.sqlite"]
    case.build(volume, cases[0])
    case.build(folder, cases[1])
    return cases


class LinuxInodes(unittest.TestCase):
    def build(self, *args, **kwargs):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.paths = pair(self.root, *args, **kwargs)
        self.disk, self.memory = self.paths

    def scan(self, value="11", **kwargs):
        return investigation.scan(self.paths, "linux-inodes", value, **kwargs)

    def test_high_mode_bits_cannot_masquerade_as_regular_files(self):
        from strata import inode_owners, owner_inventory

        self.assertEqual(inode_owners.inode_mode("0o177777"), 65535)
        self.assertIsNone(inode_owners.inode_mode("0o200000"))
        self.build(FIRST)
        with closing(sqlite3.connect(self.disk)) as db, db:
            db.execute("UPDATE events SET details=json_set(details, '$.Mode', '0o300600') WHERE path='/auth.log'")
        descriptor, = self.scan("/auth.log")["records"]
        self.assertEqual(descriptor["details"]["Comparison"], "No ext4 names")
        self.assertIsNone(owner_inventory._account_file("/etc/passwd", {"Directory": False, "Mode": "0o300600"}))

    def test_exact_path_keeps_conflicting_descriptors_and_original_clocks(self):
        self.build()
        before = [p.read_bytes() for p in self.paths]
        (self.root/"ext4.raw").rename(self.root/"offline.raw")
        (self.root/"memory").rename(self.root/"offline")
        data = self.scan("/auth.log")
        disk, first, second = data["records"]
        self.assertEqual(data["cases"][0]["disk_names"], 1)
        self.assertEqual(data["cases"][1]["descriptors"], 2)
        self.assertEqual(data["cases"][1]["undated"], 2)
        self.assertEqual(disk["sha256"], sha256(sample.image()).hexdigest())
        self.assertEqual(disk["details"]["Comparison"], "Mixed results")
        self.assertEqual(disk["details"]["Inode differs (rows)"], 1)
        self.assertEqual(disk["details"]["Recorded timestamp"], "2024-07-03T09:46:42.123456700Z")
        self.assertEqual(disk["details"]["Inode generation"], "101")
        self.assertEqual(first["sha256"], sha256(HEADER+FIRST+SECOND+SOCKET).hexdigest())
        self.assertEqual(first["locator"], "CSV row 2")
        self.assertEqual(first["details"]["CSV byte offset"], str(len(HEADER)))
        self.assertEqual(first["details"]["CSV row bytes"], str(len(FIRST)))
        self.assertEqual(first["details"]["Inode changed (UTC)"], "2025-04-01T19:17:03.123456789Z")
        self.assertEqual(first["details"]["Inode modified time status"], "Zone unspecified")
        self.assertEqual(first["details"]["Comparison"], "Size agrees")
        self.assertEqual(second["details"]["Comparison"], "Inode differs")
        self.assertEqual(second["details"]["Device"], "8:2")
        self.assertIsNone(first["time"])
        self.assertIsNone(second["time"])
        for path in ("/AUTH.log", "/auth.log ", "//auth.log", "/./auth.log", "/auth.log (deleted)"):
            self.assertFalse(self.scan(path)["records"])
        self.assertEqual([p.read_bytes() for p in self.paths], before)

    def test_inode_finds_hard_links_without_repeating_clocks_or_counting_sockets(self):
        self.build()
        self.paths.reverse()
        disk, link, fd = self.scan("0011")["records"]
        self.assertEqual([r["path"] for r in (disk, link, fd)], ["/auth.log", "/linked.log", "/auth.log"])
        self.assertEqual([r["case_index"] for r in (disk, link, fd)], [1, 1, 0])
        self.assertEqual(link["details"]["Comparison"], "Path differs")
        self.assertEqual(fd["details"]["Rows compared"], 2)
        self.assertEqual(fd["details"]["Size agrees (rows)"], 1)
        self.assertEqual(fd["details"]["Path differs (rows)"], 1)
        self.assertEqual(fd["matches"], {"Inode": "11"})
        self.assertFalse(self.scan("3")["records"])  # PID is not an inode.

    def test_size_unknown_or_different_and_same_inode_on_distinct_devices(self):
        rows = FIRST+FIRST.replace(b"8:1", b"8:2").replace(b","+SIZE+b"\r\n", b",-\r\n")
        rows += FIRST.replace(b",4,", b",7,").replace(b","+SIZE+b"\r\n", b",9007199254740993\r\n")
        self.build(rows)
        disk, one, two, three = self.scan("/auth.log")["records"]
        for label in ("Size agrees", "Size unknown", "Size differs"):
            self.assertEqual(disk["details"][label+" (rows)"], 1)
        for fd in (one, two, three):
            self.assertEqual(fd["details"]["Devices for inode in selected export rows"], 2)
        self.assertEqual(three["details"]["Size (bytes)"], "9007199254740993")
        self.assertEqual(two["details"]["Comparison"], "Size unknown")
        self.assertEqual(three["details"]["Comparison"], "Size differs")

    def test_device_count_is_scoped_to_one_case_and_export(self):
        self.build(FIRST)
        second = self.root/"additional"
        second.mkdir()
        (second/"linux.lsof.csv").write_bytes((HEADER+FIRST).replace(b"8:1", b"8:2"))
        self.paths.append(self.root/"additional.sqlite")
        case.build(second, self.paths[-1])
        disk, first, other = self.scan("/auth.log")["records"]
        self.assertEqual(disk["details"]["Rows compared"], 2)
        self.assertEqual(first["details"]["Devices for inode in selected export rows"], 1)
        self.assertEqual(other["details"]["Devices for inode in selected export rows"], 1)

    def test_escaped_name_is_distinct_from_literal_csv_label(self):
        self.build(FIRST.replace(b"/auth.log", b"bytes /%FF.log"), sample.byte_name_image)
        rows = self.scan()["records"]
        self.assertEqual(len(rows), 3)
        escaped, = [r for r in rows if "Path display" in r["details"]]
        self.assertEqual(escaped["details"]["Name bytes (hex)"], b"\xff.log".hex())
        self.assertTrue(all(r["details"]["Comparison"] == "Path differs" for r in rows))
        literal, = self.scan("/%FF.log")["records"]
        self.assertEqual(literal["details"]["Comparison"], "No descriptors")

    def test_unresolved_modification_time_and_full_width_inode(self):
        self.build(FIRST.replace(b",11,", b",18446744073709551615,"), sample.clock_image)
        disk, link = self.scan()["records"]
        self.assertIsNone(disk["time"])
        self.assertEqual(link["details"]["Time status"], "Invalid nanoseconds")
        fd, = self.scan(str(2**64-1))["records"]
        self.assertEqual(fd["details"]["Inode"], str(2**64-1))
        self.assertEqual(fd["details"]["Comparison"], "No ext4 names")
        self.assertFalse(self.scan("4294967295")["records"])

    def test_ambiguous_names_and_invalid_citations_stay_out(self):
        self.build(image=sample.duplicate_name_image)
        with closing(sqlite3.connect(self.memory)) as db, db:
            db.execute("UPDATE events SET locator='CSV row 9' WHERE id=1")
            db.execute("""UPDATE events SET details='{"PID":3,'||substr(details,2) WHERE id=2""")
        result = self.scan("/auth.log")
        self.assertFalse(result["records"])
        self.assertEqual([c["ambiguous"] for c in result["cases"]], [2, 2])

    def test_clock_hash_and_offset_validation(self):
        self.build()
        with closing(sqlite3.connect(self.disk)) as db, db:
            db.execute("UPDATE events SET time=NULL WHERE path='/auth.log'")
            db.execute("UPDATE events SET locator='wrong offset' WHERE path='/linked.log'")
        with closing(sqlite3.connect(self.memory)) as db, db:
            db.execute("UPDATE events SET details=replace(details, '19:17:03', '19:17:04') WHERE id=1")
        result = self.scan()
        self.assertFalse(result["records"])
        self.assertEqual([c["ambiguous"] for c in result["cases"]], [2, 1])
        with closing(sqlite3.connect(self.memory)) as db, db:
            db.execute("UPDATE sources SET sha256='invalid'")
        self.assertFalse(self.scan("12")["records"])

    def test_input_limits_and_cancel(self):
        self.build()
        for key in ("", "0", "-1", " 11", "11 ", "１１", "11\n", str(2**64), "/", "auth.log", "/a\nb"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.scan(key)
        with self.assertRaisesRegex(ValueError, "UTC"):
            self.scan(start="2025-01-01T10:10")
        with self.assertRaises(jobs.Cancelled):
            self.scan(stopped=lambda: True)
        for field in ("LIMIT", "MAX_BYTES"):
            with patch.object(investigation, field, 1), self.assertRaises(ValueError):
                self.scan()

    def test_mixed_case_search_keeps_unix_paths_and_windows_separator_alias(self):
        from strata import sample_tasks, sample as windows

        folder = Path(self.enterContext(TemporaryDirectory()))
        src, mixed = folder/"inputs", folder/"mixed.sqlite"
        src.mkdir()
        for filename, data in sample_tasks.DESCRIPTORS.items():
            (src/filename).write_bytes(data)
        (src/"Target.lnk").write_bytes(windows.link(r"C:\ProgramData\Target.txt"))
        case.build(src, mixed)
        volume, disk = folder/"disk.raw", folder/"disk.sqlite"
        volume.write_bytes(sample.image())
        case.build(volume, disk)
        book = notebook.Notebook(folder/"notes")
        with closing(readonly(mixed)) as db:
            for path in ("/srv/Team", "/Volumes/Example/Report", "ProgramData/Target"):
                self.assertEqual(len(case.search(db, path)), 1)
                self.assertEqual(timeline.page(db, {"q": path})["total"], 1)
                page = combined.page([mixed, disk], {"q": path}, lambda _: book)
                self.assertEqual(len(page["records"]), 1)
        for path in ("/Volumes/Example/Report", "73"):
            self.assertFalse(investigation.scan([mixed], "linux-inodes", path)["records"])

    def test_cli_export_and_original_findings(self):
        self.build()
        before = [p.read_bytes() for p in self.paths]
        expected = self.scan()["records"]
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-B", "-m", "strata", "trace", *self.paths,
                                           "--mode", "linux-inodes", "--value", "11", "--format", fmt])
            self.assertNotIn(b"socket:[11]", data)
            if fmt == "json":
                self.assertEqual(json.loads(data)["records"], expected)
            else:
                rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
                self.assertEqual([json.loads(r["details"]) for r in rows], [r["details"] for r in expected])
        with closing(readonly(self.memory)) as db:
            opts = {"pid": "3", "q": "/auth.log"}
            self.assertEqual(timeline.page(db, opts)["total"], 2)
            self.assertEqual(timeline.histogram(db, opts)["undated"], 2)
        book = notebook.Notebook(self.root/"notes")
        book.save(self.disk, expected[0]["id"], "Check selected inode")
        book.save(self.memory, expected[2]["id"], "Check descriptor source")
        self.assertIn(b"CSV row 2", report.render(book.report(self.memory)))
        opts = {"scope": "findings", "time_scope": "undated"}
        page = combined.page(self.paths, opts, lambda _: book)
        self.assertEqual(len(page["records"]), 1)
        for fmt in ("csv", "json"):
            out = b"".join(combined.export(self.paths, opts, lambda _: book, fmt, page["fingerprint"]))
            for text in ("Check descriptor source", "CSV row 2", expected[2]["sha256"], "2025-04-02 01:02:03"):
                self.assertIn(text.encode(), out)
            self.assertNotIn(b"Check selected inode", out)
        self.assertEqual([p.read_bytes() for p in self.paths], before)
