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
        for invalid in (1, "true", None, {}):
            request(post, dict(start, elf_signal=invalid), 400)
            request(post, dict(start, elf_threads=invalid), 400)
            request(post, dict(start, elf_process=invalid), 400)
            request(post, dict(start, minidump_threads=invalid), 400)
            request(post, dict(start, mach_threads=invalid), 400)
            request(post, dict(start, elf_mapping=invalid), 400)
            request(post, dict(start, minidump_region=invalid), 400)
        for invalid in ("fault", "18446744073709551616", "-1", "0x", "", True):
            request(post, dict(start, minidump_region=invalid), 400)
            request(post, dict(start, elf_mapping=invalid), 400)
        for invalid in (None, {}, {"address": "0", "length": 1}, {"file_offset": "0", "length": "0"},
                        {"address": "0", "length": "5", "path": "bad"},
                        {"whole_range": True}, {"file_offset": "0", "length": "2", "whole_range": 1},
                        {"address": "0", "length": "5", "whole_range": "true"}):
            request(post, dict(start, selection=invalid), 400)
        start["selection"] = {"address": "0x4000", "length": "6"}
        # Only refuse the review worker, leaving the loopback request threads intact.
        with patch.object(jobs, "threading") as threads, patch.object(verify, "verify") as check:
            threads.Thread.return_value.start.side_effect = RuntimeError("OMIT_DETAIL")
            failure = json.loads(request(post, start, 503))
            self.assertEqual(failure["code"], "worker_unavailable")
            self.assertIn("try again", failure["error"])
            self.assertNotIn("OMIT_", str(failure))
            self.assertNotIn("job", failure)
            check.assert_not_called()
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

    def test_digest_in_address_order_from_single_whole_file_pass(self):
        # The second descriptor precedes the first in virtual memory. File bytes are adjacent.
        raw = bytearray(self.raw)
        raw[112:120] = (0x4006).to_bytes(8, "little")
        source, path = self.build("reverse-OMIT_PATH", "windows", raw)
        original = path.read_bytes()
        selection = {"address": "0x4001", "length": "0x8"}
        for chunk in (1, 7, 270, 1024):
            with self.subTest(chunk=chunk), patch.object(verify, "CHUNK", chunk):
                report = verify.verify(path, source, selection)
                span = report["range"]
                self.assertEqual(span["coverage"], "Complete")
                self.assertEqual(span["offset_kind"], "Descriptor offset")
                self.assertEqual(span["file_backed_bytes"], "8")
                self.assertEqual([p["segment"] for p in span["parts"]], [2, 1])
                self.assertEqual([p["file_offset"] for p in span["parts"]], ["270", "256"])
                self.assertEqual([p["part_sha256"] for p in span["parts"]],
                                 [sha256(b"BC\r\nZ").hexdigest(), sha256(raw[256:259]).hexdigest()])
                self.assertNotIn(sha256(b"BC\r\nZ"+raw[256:259]).hexdigest(), str(report))
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(source.read_bytes(), raw)

    def test_whole_range_follows_requested_axis_even_for_reversed_descriptors(self):
        raw = bytearray(self.raw)
        raw[112:120] = (0x4006).to_bytes(8, "little")
        source, path = self.build("reverse-OMIT", "windows", raw)
        original = path.read_bytes()
        virtual = {"address": "0x4001", "length": "8", "whole_range": True}
        stored = {"file_offset": "267", "length": "8", "whole_range": True}
        for options, payload, order, method, segments in (
                (virtual, b"BC\r\nZ"+raw[256:259], "Increasing virtual address", "Verified reread", [2, 1]),
                (stored, raw[267:275], "Increasing file offset", "Capture pass", [1, 2])):
            expected = sha256(payload).hexdigest()
            for chunk in (1, 7, 270, 1024):
                with self.subTest(order=order, chunk=chunk), patch.object(verify, "CHUNK", chunk):
                    report = verify.verify(path, source, options)
                    span = report["range"]
                    self.assertEqual((span["range_order"], span["range_read"]), (order, method))
                    self.assertEqual(span["range_sha256"], expected)
                    self.assertEqual([p["segment"] for p in span["parts"]], segments)
                    self.assertEqual(json.loads(verify.export(report, "json")), report)
                    csv_data = verify.export(report, "csv").decode("utf-8-sig")
                    self.assertNotIn("OMIT", csv_data)
                    rows = list(csv.DictReader(StringIO(csv_data)))
                    self.assertEqual(len(rows), 2)
                    for row in rows:
                        self.assertEqual((row["range_order"], row["range_read"], row["range_sha256"]),
                                         (order, method, expected))
                        self.assertNotEqual(row["part_sha256"], expected)
        self.assertEqual(source.read_bytes(), raw)
        self.assertEqual(path.read_bytes(), original)

    def test_whole_range_ignores_segmentation_but_never_fills_gaps(self):
        start = 0x20000000000001
        data = b"\x00abc\r\n\xffZ"
        query = {"address": hex(start), "length": "8", "whole_range": True}
        for split in (1, 4, 8):
            pieces = [(start+i, data[i:i+split]) for i in range(0, len(data), split)]
            source, path = self.build(f"split-{split}", "linux", sample_tasks.lime(pieces))
            result = verify.verify(path, source, query)["range"]
            self.assertEqual(len(result["parts"]), len(pieces))
            self.assertEqual(result["range_sha256"], sha256(data).hexdigest())
            self.assertEqual(result["range_order"], "Increasing physical address")
            self.assertEqual(result["range_read"], "Capture pass")
        source, path = self.build("hole", "linux", sample_tasks.lime([(start, data[:3]), (start+4, data[4:])]))
        for address, length in ((start, 8), (start+3, 1)):
            report = verify.verify(path, source, dict(query, address=hex(address), length=str(length)))
            span = report["range"]
            self.assertIsNone(span["range_sha256"])
            self.assertEqual(span["range_read"], "Not computed")
            csv_data = verify.export(report, "csv").decode("utf-8-sig")
            self.assertTrue(all(r["range_sha256"] == "" for r in csv.DictReader(StringIO(csv_data))))
            self.assertNotIn(sha256(data[:3]+data[4:]).hexdigest(), str(report))

    def test_core_file_hashes_exclude_commands_notes_and_unclassified_bytes(self):
        for system, raw, file, kind in (("macos", sample_tasks.mach_commands(), 512, "Note data"),
                                        ("linux", sample_tasks.elf(), 4096, "PT_NOTE")):
            src, path = self.build(system, system, raw)
            query = dict(file_offset="0", length=str(file+3), whole_range=True)
            report = verify.verify(path, src, query)
            self.assertEqual(report["result"], "Matched")
            span = report["range"]
            self.assertEqual(span["file_backed_bytes"], "3")
            self.assertIsNone(span["range_sha256"])
            self.assertIn(kind, [p["region_kind"] for p in span["parts"]])
            self.assertEqual(span["parts"][-1]["part_sha256"], sha256(b"abc").hexdigest())
            self.assertTrue(all(p["part_sha256"] is None for p in span["parts"][:-1]))
            rows = list(csv.DictReader(StringIO(verify.export(report, "csv").decode("utf-8-sig"))))
            self.assertEqual([r["region_kind"] for r in rows], [p["region_kind"] for p in span["parts"]])
            self.assertNotIn(b"OMIT_", verify.export(report, "json"))
            whole = verify.verify(path, src, dict(query, file_offset=str(file+1), length="2"))["range"]
            self.assertEqual(whole["range_sha256"], sha256(b"bc").hexdigest())
            self.assertEqual(whole["parts"][0]["region_offset"], str(file))

    def test_elf_and_mach_whole_range_requires_file_backing(self):
        for system, raw, start in (("macos", sample_tasks.core(), 0xffff800000000040),
                                   ("linux", sample_tasks.elf(), 0xffff800000001000)):
            source, path = self.build(system, system, raw)
            query = dict(address=hex(start), length="3", whole_range=True)
            complete = verify.verify(path, source, query)["range"]
            self.assertEqual(complete["range_sha256"], sha256(b"abc").hexdigest())
            self.assertEqual(complete["range_sha256"], complete["parts"][0]["part_sha256"])
            self.assertNotIn("range_sha256", verify.verify(path, source, dict(query, whole_range=False))["range"])
            partial = verify.verify(path, source, dict(query, address=hex(start-1)))["range"]
            self.assertIsNone(partial["range_sha256"])
            self.assertEqual(partial["parts"][1]["part_sha256"], sha256(b"ab").hexdigest())

    def test_reordered_reread_rejects_changes_short_reads_and_cancellation(self):
        from io import BytesIO

        raw = bytearray(self.raw)
        raw[112:120] = (0x4006).to_bytes(8, "little")
        source, path = self.build("recheck", "windows", raw)
        query = dict(address="0x4000", length="12", whole_range=True)
        finish = verify._RangeHashes.finish
        for altered in (raw[:-1], raw[:256]+b"!"+raw[257:]):
            def reread(ranges, stream, progress, check):
                return finish(ranges, BytesIO(altered), progress, check)

            with patch.object(verify._RangeHashes, "finish", reread), self.assertRaisesRegex(ValueError, "Cannot verify"):
                verify.verify(path, source, query)
        phases = []
        with self.assertRaises(jobs.Cancelled):
            verify.verify(path, source, query, progress=lambda _, phase, pct: phases.append(phase),
                          stopped=lambda: "Checking range in address order" in phases)
        with patch.object(verify._RangeHashes, "finish", side_effect=AssertionError("Unexpected range reread")):
            with patch.object(verify, "_same_map", return_value=False):
                self.assertIsNone(verify.verify(path, source, query)["range"])
            source.write_bytes(raw[:-1]+b"!")
            self.assertIsNone(verify.verify(path, source, query)["range"])

    def test_whole_range_cli(self):
        for args, code in ((["--address", "0x4000", "--length", "6"], 0),
                           (["--file-offset", "0", "--length", "1"], 2), ([], 1)):
            with TemporaryFile() as out:
                run = subprocess.run([sys.executable, "-X", "utf8", "-m", "strata", "verify-memory",
                                      self.db, self.capture, "--whole-range", *args], stdout=out, stderr=out, timeout=60)
                out.seek(0)
                data = out.read(8192)
                self.assertEqual(run.returncode, code, data[:100])
                if not args:
                    self.assertNotIn(b"range_sha256", data)
                    continue
                span = json.loads(data)["range"]
                self.assertEqual(span["range_sha256"], sha256(b"ABC\r\nZ").hexdigest() if code == 0 else None)

    def test_digest_export_boundaries_and_omissions(self):
        raw = sample_tasks.minidump(wide=False)
        source, path = self.build("list-OMIT_PATH", "windows", raw)
        result = verify.verify(path, source, {"file_offset": "207", "length": "63"})
        span = result["range"]
        self.assertEqual(span["coverage"], "Partial")
        self.assertEqual(span["file_backed_bytes"], "19")
        self.assertEqual([p["status"] for p in span["parts"]], [
            "Outside file-backed segments", "File-backed", "Outside file-backed segments",
            "File-backed", "Outside capture"])
        self.assertEqual([p["part_sha256"] for p in span["parts"]],
                         [None, sha256(raw[208:214]).hexdigest(), None, sha256(raw[256:269]).hexdigest(), None])
        for fmt in ("json", "csv"):
            data = verify.export(result, fmt)
            for marker in (str(self.root).encode(), b"OMIT_", b"ABC", b"list-"):
                self.assertNotIn(marker, data)
        self.assertEqual(json.loads(verify.export(result, "json")), result)
        rows = list(csv.DictReader(StringIO(verify.export(result, "csv").decode("utf-8-sig"))))
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[3]["address_start"], "0xffff800000002000")
        self.assertEqual(rows[3]["header_offset"], "100")
        self.assertEqual(rows[2]["part_sha256"], "")
        self.assertEqual(rows[1]["part_sha256"], span["parts"][1]["part_sha256"])
        for row in rows:
            self.assertEqual(row["case_sha256"], sha256(raw).hexdigest())
            self.assertEqual(row["map_sha256"], result["map_sha256"])

    def test_linux_and_mac_coordinates_and_gaps(self):
        for label, system, raw, start, offset in (
                ("linux", "linux", sample_tasks.elf(), 0xffff800000001000, 4096),
                ("high", "macos", sample_tasks.core(), 0xffff800000000040, 512),
                ("physical", "linux", sample_tasks.lime(), 0x20000000001000, 65)):
            source, path = self.build(label, system, raw)
            with self.subTest(label=label):
                span = verify.verify(path, source, {"address": hex(start-1), "length": "4"})["range"]
                gap, match = span["parts"]
                self.assertEqual(span["coverage"], "Partial")
                self.assertIsNone(gap["part_sha256"])
                self.assertEqual(gap["status"], "Unbacked" if label == "high" else "Outside declared ranges")
                self.assertEqual(match["file_offset"], str(offset))
                self.assertEqual(match["address_start"], hex(start))
                self.assertEqual(match["part_sha256"], sha256(b"abc").hexdigest())
                self.assertEqual(match["high_vm"], label == "high")
                absent = verify.verify(path, source, {"file_offset": "0", "length": "16"})["range"]
                self.assertEqual(absent["coverage"], "No mapped bytes")
                self.assertIsNone(absent["parts"][0]["part_sha256"])
        omitted = verify.verify(self.db, self.capture, {"address": hex(2**64-1), "length": "1"})
        self.assertEqual(omitted["range"]["end"], "0xffffffffffffffff")
        self.assertIsNone(omitted["range"]["parts"][0]["part_sha256"])

    def test_ranges_withheld_on_failure_or_cancellation(self):
        selection = {"address": "0x4000", "length": "6"}
        self.assertNotIn("range", verify.verify(self.db, self.capture))
        with patch.object(verify, "_same_map", return_value=False):
            report = verify.verify(self.db, self.capture, selection)
            self.assertEqual(report["result"], "Map differs")
            self.assertIsNone(report["range"])
        stop = []
        with self.assertRaises(jobs.Cancelled):
            verify.verify(self.db, self.capture, selection, progress=lambda *args: stop.append(args[2]),
                          stopped=lambda: 100 in stop)
        for data in (self.raw[:-1], b"X"+self.raw[1:]):
            self.capture.write_bytes(data)
            report = verify.verify(self.db, self.capture, selection)
            self.assertIsNone(report["range"])
            for fmt in ("csv", "json"):
                self.assertNotIn(sha256(b"ABC\r\nZ").hexdigest().encode(), verify.export(report, fmt))

    def test_selection_limits_before_access(self):
        source, path = self.build("many", "linux", sample_tasks.lime([(2*i, b"x") for i in range(130)]))
        with patch.object(verify, "_capture_path", side_effect=AssertionError):
            for invalid in ({}, [], {"length": "3"}, {"address": "0", "file_offset": "0", "length": "3"},
                            {"address": "0", "length": True}, {"address": "0", "length": "0"},
                            {"address": "0", "length": "259"}, {"address": hex(2**64-1), "length": "2"},
                            {"file_offset": "1", "length": str(verify.MAX_RANGE+1)}):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    verify.verify(path, source, invalid)
        result = verify.verify(path, source, {"address": "0", "length": "256"})
        self.assertEqual(len(result["range"]["parts"]), 256)

    def test_range_cli_reports_incomplete_coverage(self):
        for options, status in ((["--address", "0x4000", "--length", "6"], 0),
                                (["--file-offset", "0", "--length", "0x10"], 2),
                                (["--address", "0x3fff", "--length", "2"], 2)):
            with TemporaryFile() as out:
                run = subprocess.run([sys.executable, "-X", "utf8", "-m", "strata", "verify-memory",
                                      self.db, self.capture, *options], stdout=out, stderr=out, timeout=60)
                out.seek(0)
                data = out.read(8192)
                self.assertEqual(run.returncode, status, data[:100])
                report = json.loads(data)
                self.assertEqual(report["range"]["coverage"] == "Complete", status == 0)
                self.assertNotIn(b"selection.bin", data)
