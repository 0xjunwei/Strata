"""Recheck synthetic disk inputs without resolving saved filenames."""
import csv
import io
import json
import os
import sqlite3
import unittest
import zipfile
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import sleep
from unittest.mock import patch
from urllib.parse import urlsplit

from strata import case, disk_check, jobs, manager, sample_apfs, sample_ext4, web
from tests.test_images import ewf_part, mbr, ntfs
from tests.test_vmdk import descriptor


class DiskCheck(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.disk = self.root / "source.raw"
        self.raw = mbr(ntfs())
        self.disk.write_bytes(self.raw)
        self.db = self.root / "saved.sqlite"
        self.sha = sha256(self.raw).hexdigest()
        case.build(self.disk, self.db)

    def test_explicit_copy_hashes_and_path_free_exports(self):
        before = self.db.read_bytes()
        copy = self.root / "relocated.dd"
        self.disk.rename(copy)
        for data, status in ((self.raw, "Matched"), (self.raw[:-1], "Size differs"),
                             (b"X"+self.raw[1:], "SHA-256 differs")):
            copy.write_bytes(data)
            seen = []
            with patch.object(disk_check, "CHUNK", 1024):
                result = disk_check.verify(self.db, copy, 1, progress=lambda *r: seen.append(r[2]))
            self.assertEqual(result["result"], status)
            self.assertEqual(result["expected_sha256"], self.sha)
            self.assertEqual(result["observed_bytes"], str(len(data)))
            if len(data) == len(self.raw):
                self.assertEqual(result["observed_sha256"], sha256(data).hexdigest())
                self.assertEqual((seen[0], seen[-1]), (0, 100))
                self.assertEqual(sorted(set(seen)), seen)
            else:
                self.assertIsNone(result["observed_sha256"])
                self.assertEqual(seen, [])
            self.assertEqual(json.loads(disk_check.export(result, "json")), result)
            table = disk_check.export(result, "csv").decode("utf-8-sig")
            row, = csv.DictReader(io.StringIO(table))
            self.assertEqual(row["result"], status)
            self.assertEqual(row["observed_sha256"], result["observed_sha256"] or "")
            for name in (self.root.name, self.disk.name, copy.name, self.db.name):
                self.assertNotIn(name, table+str(result))
            self.assertEqual(copy.read_bytes(), data)
        self.assertEqual(self.db.read_bytes(), before)

    def test_raw_ext4_and_apfs_compare_the_whole_input(self):
        for name, data in [("linux", sample_ext4.image()), ("mac", sample_apfs.image())]:
            src = self.root / (name+".raw")
            src.write_bytes(data)
            db = src.with_suffix(".sqlite")
            case.build(src, db)
            result = disk_check.verify(db, src, 1)
            self.assertEqual(result["result"], "Matched")
            self.assertEqual(result["expected_bytes"], str(len(data)))

    def test_ewf_and_vmdk_physical_parts(self):
        raw = self.raw
        for name, first, second, other in (
            ("disk.E01", ewf_part(1, raw[:32768], len(raw), False),
             ewf_part(2, raw[32768:], len(raw), True), "disk.E02"),
            ("vm.vmdk", descriptor(f'RW {len(raw)//512} FLAT "vm-flat.vmdk" 0'), raw, "vm-flat.vmdk")):
            src, part = self.root / name, self.root / other
            src.write_bytes(first)
            part.write_bytes(second)
            db = self.root / (name+".sqlite")
            case.build(src, db)
            src.rename(self.root / ("moved-"+name))
            result = disk_check.verify(db, part, 2)
            self.assertEqual((result["physical_inputs"], result["input_number"]), (2, 2))
            self.assertEqual(result["expected_sha256"], sha256(second).hexdigest())
            self.assertEqual(result["result"], "Matched")
            self.assertNotEqual(disk_check.verify(db, part, 1)["result"], "Matched")

    def test_member_and_container_are_separate(self):
        archive = self.root / "archive.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("nested/disk.raw", self.raw)
        db = self.root / "zip.sqlite"
        case.build(archive, db)
        physical = disk_check.verify(db, archive, 1)
        member = disk_check.verify(db, self.disk, "member")
        self.assertEqual(physical["result"], "Matched")
        self.assertEqual(member["result"], "Matched")
        self.assertIsNone(member["input_number"])
        self.assertEqual(member["scope"], "Extracted ZIP member")
        self.assertNotEqual(physical["expected_sha256"], member["expected_sha256"])
        self.assertNotEqual(disk_check.verify(db, self.disk, 1)["result"], "Matched")
        self.assertNotEqual(disk_check.verify(db, archive, "member")["result"], "Matched")

    def test_manifest_validation_before_any_input_access(self):
        with patch.object(disk_check, "_local", side_effect=AssertionError):
            for which in (True, False, 0, 2, "1", 1.0, -1, None, "member", {}):
                with self.assertRaises(ValueError):
                    disk_check.verify(self.db, self.disk, which)
            with self.assertRaisesRegex(ValueError, "displayed"):
                disk_check.verify(self.db, self.disk, 1, "0"*64)
            with closing(sqlite3.connect(self.db)) as db:
                for text in ("{", '{"parts":[]}', '{"parts":[{}],"parts":[]}', '{"parts":[null]}',
                             *[json.dumps({"parts":[{"sha256":h, "bytes":size}]})
                               for h, size in [(self.sha, True), ("z"*64, 50), (self.sha, 2**63), (self.sha, 0)]]):
                    db.execute("UPDATE provenance SET image=?", (text,))
                    db.commit()
                    with self.assertRaises(ValueError):
                        disk_check.verify(self.db, self.disk, 1)

    def test_untrusted_inventory_paths_are_never_used(self):
        with closing(sqlite3.connect(self.db)) as db:
            saved = json.loads(db.execute("SELECT image FROM provenance").fetchone()[0])
            saved["parts"][0]["name"] = "//invalid.example/OMIT"
            db.execute("UPDATE provenance SET image=?", (json.dumps(saved),))
            db.commit()
        result = disk_check.verify(self.db, self.disk, 1)
        self.assertEqual(result["result"], "Matched")
        self.assertNotIn("OMIT", str(result))
        for raw in ("", "//invalid.example/share", r"\\invalid.example\share", "https://invalid.example/x",
                    "../x", "bad\0path"):
            with patch.object(case, "_link", side_effect=AssertionError), self.assertRaises(ValueError):
                disk_check.verify(self.db, raw, 1)
        with self.assertRaises(ValueError):
            disk_check.verify(self.db, self.root, 1)

    def test_symlink_and_special_inputs(self):
        if hasattr(os, "mkfifo"):
            fifo = self.root / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                disk_check.verify(self.db, fifo, 1)
        link = self.root / "link"
        try:
            link.symlink_to(self.disk)
        except OSError:
            self.skipTest("Symlinks unavailable")
        with self.assertRaises(ValueError):
            disk_check.verify(self.db, link, 1)
        folder = self.root / "linked"
        folder.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            disk_check.verify(self.db, folder / self.disk.name, 1)

    def test_cancel_or_identity_change_prevents_publication(self):
        seen = []
        with self.assertRaises(jobs.Cancelled):
            disk_check.verify(self.db, self.disk, 1, stopped=lambda: bool(seen), progress=lambda *a: seen.append(a))
        with patch.object(jobs, "identity", side_effect=[(1,), (2,)]), self.assertRaisesRegex(ValueError, "case changed"):
            disk_check.verify(self.db, self.disk, 1)
        stamp = case._memory_stamp(self.disk.stat())
        with patch.object(case, "_memory_stamp", side_effect=[stamp, stamp, stamp, stamp, (0,)]):
            with self.assertRaisesRegex(ValueError, "unchanged") as err:
                disk_check.verify(self.db, self.disk, 1)
            self.assertNotIn(self.disk.name, str(err.exception))

    def test_view_scoping_clear_and_viewer_only_mode(self):
        app = manager.Manager(self.root / "library", recent_limit=0)
        self.addCleanup(app.close)

        def server(**options):
            try:
                http, base = web.server(**options)
            except PermissionError:
                self.skipTest("Loopback unavailable")
            self.addCleanup(http.server_close)
            worker = Thread(target=http.serve_forever, args=(0.02,))
            worker.start()
            self.addCleanup(worker.join)
            self.addCleanup(http.shutdown)

            def send(route, data=None, status=200):
                with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as client:
                    client.request("POST" if data else "GET", urlsplit(base).path+route,
                                   json.dumps(data) if data else None,
                                   {"X-STRATA": "1", "Content-Type": "application/json"})
                    reply = client.getresponse()
                    body = reply.read(3072)
                    self.assertEqual(reply.status, status, body[:100])
                    self.assertNotIn(b"source.raw", body)
                    return body
            return send

        send = server(manager=app)
        view, other = app.register(self.db, remember=False), app.demo()
        post = view+"disk-check"
        start = dict(action="start", file=str(self.disk), part=1, expected=self.sha)
        send(post, dict(start, file="relative"), 400)
        send(post, dict(start, extra=1), 400)
        job = json.loads(send(post, start))["job"]
        state = {"action": "status", "job": job}
        send(other+"disk-check", state, 400)
        for _ in range(100):
            result = json.loads(send(post, state))
            if result["status"] == "complete":
                break
            sleep(0.02)
        self.assertEqual(result["status"], "complete")
        url = "disk-check.json?job="+job
        send(other+url, status=409)
        self.assertEqual(json.loads(send(view+url)), result["result"])
        self.assertIn(b"Matched", send(view+"disk-check.csv?job="+job))
        send(post, dict(state, action="clear"))
        send(view+url, status=409)
        server(path=self.db)("disk-check", start, 403)
