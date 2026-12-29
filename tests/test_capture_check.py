"""Explicit read-only capture comparison, independent of case-stored paths."""
import csv
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from threading import Thread
from time import sleep
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from strata import capture_check as verify, case, jobs, manager, memory_layout, sample_tasks, web
from tests.test_map_validation import change, legacy


class CaptureCheck(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.raw = sample_tasks.minidump()
        self.capture, self.db = self.build("selection", "windows", self.raw)

    def build(self, label, system, raw):
        source = self.root / (label+".bin")
        path = source.with_suffix(".sqlite")
        source.write_bytes(raw)
        case.build(source, path, fmt="memory", memory_os=system)
        return source, path

    def test_formats_without_original_path_or_payload_scan(self):
        for label, system, raw in (("lime", "linux", sample_tasks.lime()), ("mac", "macos", sample_tasks.core()),
                                   ("elf", "linux", sample_tasks.elf()), ("list", "windows", sample_tasks.minidump(wide=False)),
                                   ("wide", "windows", self.raw)):
            original, path = self.build(label+"-OMIT_NAME", system, raw)
            selected = original.rename(original.with_suffix(".OMIT_SELECTION"))
            before = path.read_bytes()
            progress = []
            with self.subTest(format=label), patch.object(case.raw_memory, "read", side_effect=AssertionError), \
                    patch.object(verify, "CHUNK", 37):
                report = verify.verify(path, selected, progress=lambda *args: progress.append(args))
                self.assertEqual(report["result"], "Matched")
                self.assertEqual(report["case_sha256"], sha256(raw).hexdigest())
                self.assertEqual(report["case_bytes"], str(len(raw)))
                self.assertEqual(report["map_check"], "Checksum matched")
                self.assertEqual(report["segment_check"], "Matched")
                self.assertEqual([x[2] for x in progress], sorted(x[2] for x in progress))
                self.assertEqual(progress[-1][2], 100)
                self.assertNotIn("OMIT_", str(progress))
                for fmt in ("csv", "json"):
                    data = verify.export(report, fmt)
                    self.assertNotIn(b"OMIT_", data)
                    self.assertNotIn(str(self.root).encode(), data)
                saved, = csv.DictReader(StringIO(verify.export(report, "csv").decode("utf-8-sig")))
                self.assertEqual(saved["case_sha256"], report["case_sha256"])
                self.assertEqual(json.loads(verify.export(report, "json")), report)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(selected.read_bytes(), raw)

    def test_mismatches_do_not_expose_another_hash_or_decode_unrelated_files(self):
        with patch.object(memory_layout, "inspect", side_effect=AssertionError):
            for data, outcome in ((b"x", "Size differs"), (self.raw[:-1]+b"!", "SHA-256 differs")):
                other = self.root / "OMIT_OTHER"
                other.write_bytes(data)
                result = verify.verify(self.db, other)
                self.assertEqual(result["result"], outcome)
                self.assertEqual(result["segment_check"], "Not checked")
                self.assertNotIn(sha256(data).hexdigest(), str(result))
                self.assertNotIn("OMIT_", str(result))
        with patch.object(memory_layout, "inspect", side_effect=ValueError("OMIT_DECODER")):
            self.assertEqual(verify.verify(self.db, self.capture)["result"], "Layout unreadable")

    def test_compares_saved_descriptors_even_when_hash_matches(self):
        source, path = self.build("mach", "macos", sample_tasks.core())
        with closing(sqlite3.connect(path)) as db, db:
            legacy(db)
        result = verify.verify(path, source)
        self.assertEqual(result["map_check"], "Structure only")
        self.assertEqual(result["result"], "Matched")
        with closing(sqlite3.connect(path)) as db, db:
            change(db, 3, file_offset="456")
        result = verify.verify(path, source)
        self.assertEqual(result["result"], "Map differs")
        self.assertEqual(result["capture_sha256_check"], "Matched")
        self.assertEqual(result["segment_check"], "Different")

    def test_invalid_map_blocks_any_capture_access(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            change(db, 2, file_offset="220")
        with patch.object(verify, "_capture_path", side_effect=AssertionError), self.assertRaises(ValueError):
            verify.verify(self.db, self.capture)

    def test_cancellation_and_changes_return_no_result(self):
        stop = []
        with patch.object(verify, "CHUNK", 17), patch.object(memory_layout, "inspect", side_effect=AssertionError):
            with self.assertRaises(jobs.Cancelled):
                verify.verify(self.db, self.capture, progress=lambda *args: stop.append(args),
                              stopped=lambda: len(stop) >= 2)
        self.assertLess(stop[-1][2], 100)

        def replace_case(*args):
            if args[2] == 100:
                stat = self.db.stat()
                os.utime(self.db, ns=(stat.st_atime_ns, stat.st_mtime_ns + 10**10))

        with self.assertRaisesRegex(ValueError, "case changed"):
            verify.verify(self.db, self.capture, progress=replace_case)

        def grow_capture(*args):
            if args[2] == 100:
                with self.capture.open("ab") as stream:
                    stream.write(b"x")

        with self.assertRaises(ValueError):
            verify.verify(self.db, self.capture, progress=grow_capture)

    def test_refuses_links_nonfiles_and_nonlocal_syntax_without_path_echo(self):
        for value in (None, self.root, self.root/"OMIT_MISSING", "", "//OMIT_HOST/share",
                      r"\\OMIT_HOST\share", "https://OMIT_HOST/remote", "\0"):
            with self.subTest(value=value), self.assertRaises(ValueError) as caught:
                verify.verify(self.db, value)
            self.assertNotIn("OMIT_", str(caught.exception))
        if hasattr(os, "mkfifo"):
            fifo = self.root / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                verify.verify(self.db, fifo)
        link = self.root / "link"
        try:
            link.symlink_to(self.capture)
        except OSError:
            return
        with self.assertRaises(ValueError):
            verify.verify(self.db, link)

    def test_cli_reports_and_exit_status(self):
        for fmt, expected in (("csv", 0), ("json", 1)):
            if expected:
                self.capture.write_bytes(self.raw[:-1]+b"!")
            with TemporaryFile() as out, TemporaryFile() as err:
                run = subprocess.run([sys.executable, "-m", "strata", "verify-memory", self.db, self.capture,
                                      "--format", fmt], stdout=out, stderr=err, timeout=60)
                out.seek(0)
                err.seek(0)
                self.assertEqual(run.returncode, expected, err.read(250))
                self.assertLess(out.seek(0, 2), 2048)
                out.seek(0)
                data = out.read(2048).decode("utf-8-sig")
                self.assertNotIn("selection.bin", data)
                result = json.loads(data) if expected else next(csv.DictReader(StringIO(data)))
                self.assertEqual(result["result"], "SHA-256 differs" if expected else "Matched")

    def test_view_scoping_clear_and_viewer_only_mode(self):
        app = manager.Manager(self.root / "library", recent_limit=0)
        self.addCleanup(app.close)

        def server(**options):
            try:
                http, url = web.server(**options)
            except PermissionError:
                self.skipTest("Loopback unavailable")
            self.addCleanup(http.server_close)
            worker = Thread(target=http.serve_forever, args=(0.02,))
            worker.start()
            self.addCleanup(worker.join)
            self.addCleanup(http.shutdown)

            def request(route, data=None, status=200):
                with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as client:
                    client.request("POST" if data else "GET", urlsplit(url).path+route,
                                   json.dumps(data) if data else None,
                                   {"X-STRATA": "1", "Content-Type": "application/json"})
                    reply = client.getresponse()
                    body = reply.read(3072)
                    self.assertEqual(reply.status, status, body[:140])
                    self.assertNotIn(b"selection.bin", body)
                    return body
            return request

        request = server(manager=app)
        view, other = app.register(self.db, remember=False), app.demo()
        post = view+"capture-check"
        start = dict(action="start", capture=str(self.capture))
        request(post, dict(action="start"), 400)
        request(post, dict(start, capture="selection.bin"), 400)
        request(post, dict(start, extra=True), 400)
        job = json.loads(request(post, start))["job"]
        state = {"action": "status", "job": job}
        request(other+"capture-check", state, 400)
        for _ in range(150):
            result = json.loads(request(post, state))
            if result["status"] == "complete":
                break
            sleep(0.02)
        self.assertEqual(result["status"], "complete")
        url = "capture-check.json?job="+job
        request(other+url, status=409)
        self.assertEqual(json.loads(request(view+url)), result["result"])
        request(post, dict(state, action="clear"))
        request(view+url, status=409)
        viewer = server(path=self.db)
        viewer("capture-check", start, 403)
        viewer(url, status=404)
