"""Synthetic Volatility 3 socket exports only. No raw captures or live sockets."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, investigation, memory, notebook, sample_tasks, timeline
from strata.manager import readonly

LINUX, MAC = sample_tasks.SOCKETS.values()


class SocketExports(unittest.TestCase):
    def parse(self, raw, filename="linux.sockstat.csv"):
        events, errors = [], []
        memory.read(BytesIO(raw), lambda *row, time: events.append((*row, time)), errors.append, filename=filename)
        self.assertNotIn("OMIT_", str((events, errors)))
        return events, errors

    def test_names_columns_and_masks(self):
        for name in ("lab-linux.sockstat.Sockstat.csv", "Linux.SockStat.CSV", "host.mac.netstat.Netstat.csv"):
            self.assertTrue(memory.supported(name))
        self.assertFalse(memory.supported("sockstat.csv"))
        for name, raw in (("netstat.csv", MAC), ("linux.sockstat.csv", MAC), ("mac.netstat.csv", LINUX),
                          ("linux.sockstat.csv", LINUX.replace(b"Filter", b"PID")),
                          ("mac.netstat.csv", MAC.replace(b"Local IP", b"Local IP,Arguments")),
                          ("mac.netstat.csv", MAC.replace(b"State", b"Unknown"))):
            events, errors = self.parse(raw, name)
            self.assertFalse(events)
            self.assertEqual(len(errors), 1)
        events, errors = self.parse(b"\xef\xbb\xbf"+LINUX)
        self.assertFalse(errors)
        (label, action, locator, meta, time), = events
        self.assertIn("[2001:db8::2]:443", label)
        self.assertEqual((action, locator, time), (memory.NETWORK, "CSV row 2", None))
        self.assertEqual(meta, memory.citation(meta))
        self.assertEqual(meta["Task name"], "worker/2")
        self.assertEqual(meta["Family"], "AF_INET6")
        self.assertEqual(meta["Socket type"], "STREAM")
        self.assertEqual(meta["Offset"], "0xffff800000000007")
        self.assertEqual((meta["NetNS"], meta["PID"], meta["TID"], meta["FD"]), (4026531993, 73, 81, 5))
        events, errors = self.parse(MAC.replace(b"Example Worker", b"job/worker"), "mac.netstat.csv")
        self.assertEqual(len(errors), 1)
        self.assertIn("Skipped 1", errors[0])
        self.assertEqual(events[0][3]["Task name"], "job/worker")
        self.assertEqual(events[0][3]["PID"], 73)
        self.assertNotIn("Owner", events[0][3])

    def test_validation_and_limits(self):
        for old, new in ((b"STREAM", b"DGRAM"), (b"2001:db8::1", b"hostname"), (b"::2", b"::2%1"),
                         (b"2001:db8::2", b"192.0.2.2"), (b"443", b"65536"), (b"AF_INET6", b"AF_INET"),
                         (b"AF_INET6", b"AF_UNIX"), (b"73,81", b"73,-1"), (b"TCP", b"RAW"),
                         (b"0xffff", b"0xgggg"), (b"OMIT_FILTER", b"x"*65536), (b"worker", b"bad\x00")):
            with self.subTest(old=old):
                events, errors = self.parse(LINUX.replace(old, new))
                self.assertFalse(events)
                self.assertTrue(errors)
        for pid in (b"", b"73/abc", b"-2", b"4294967296", b"73 --arg"):
            self.assertFalse(self.parse(MAC.replace(b"/73", b"/"+pid), "mac.netstat.csv")[0])
        with patch.object(memory, "_UNIX_BYTES", len(LINUX)-1):
            self.assertFalse(self.parse(LINUX)[0])
        with patch.object(memory, "_UNIX_ROWS", 1):
            events, errors = self.parse(LINUX+LINUX.splitlines(keepends=True)[1])
            self.assertEqual(len(events), 1)
            self.assertIn("row limit", errors[0])

    def test_windows_endpoint_keeps_clock_and_masks_preview(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        folder = root/"windows"
        folder.mkdir()
        (folder/"windows.netstat.NetStat.csv").write_bytes(
            b"Offset,Proto,LocalAddr,LocalPort,ForeignAddr,ForeignPort,State,PID,Owner,Created\r\n"
            b"0x2000,TCPv4,192.0.2.1,80,0.0.0.0,0,LISTENING,73,example.exe,2025-01-02 03:04:05 UTC\r\n")
        path = root/"windows.sqlite"
        case.build(folder, path)
        row, = investigation.scan([path], "network", "192.0.2.1")["records"]
        self.assertEqual(row["time"], "2025-01-02T03:04:05.0000000Z")
        self.assertEqual(row["details"]["Owner"], "example.exe")
        self.assertEqual(row["details"]["Foreign port"], "0")
        book = notebook.Notebook(root/"library")
        args = {"scope": "timeline"}
        preview = json.dumps(assistant.preview(path, book, args))
        self.assertNotIn("192.0.2.1", preview)
        self.assertNotIn("example.exe", preview)
        expanded = json.dumps(assistant.preview(path, book, dict(args, details=True)))
        self.assertIn("example.exe", expanded)
        self.assertIn("netstat", expanded)
        self.assertIn("Endpoint creation", expanded)
        self.assertNotIn("Recorded creation", expanded)

    def test_cases_filters_notes_and_exports(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        book = notebook.Notebook(root/"library")
        paths = []
        for name, raw in sample_tasks.SOCKETS.items():
            folder = root/name.split(".")[0]
            folder.mkdir()
            src = folder/name
            src.write_bytes(raw)
            self.assertEqual(list(case.inspect_memory(folder)), [name])
            path = folder.with_suffix(".sqlite")
            paths.append(path)
            info = case.build(folder, path)
            self.assertEqual(info["sources"][0]["issues"], int(raw == MAC))
            self.assertEqual(src.read_bytes(), raw)
            self.assertNotIn(b"OMIT_", path.read_bytes())
            ip = "2001:db8::2" if raw == LINUX else "192.0.2.45"
            with closing(readonly(path)) as db:
                query = {"time_scope": "undated", "pid": "73", "ip": ip}
                row, = timeline.page(db, query)["records"]
                self.assertEqual(row["sha256"], sha256(raw).hexdigest())
                self.assertEqual(row["locator"], "CSV row 2")
                self.assertEqual(timeline.histogram(db, query)["undated"], 1)
                self.assertFalse(timeline.page(db, {"pid": "81"})["records"])
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, query, fmt))
                    self.assertIn(row["sha256"].encode(), data)
                    self.assertNotIn(b"OMIT_", data)
            book.save(path, row["id"], "Verify endpoints")
            args = {"scope": "findings", "paths": True}
            preview = json.dumps(assistant.preview(path, book, args))
            self.assertNotIn(ip, preview)
            self.assertIn("[memory endpoint]", preview)
            self.assertIn(ip, json.dumps(assistant.preview(path, book, dict(args, details=True))))
        rows = investigation.scan(paths, "network")["records"]
        self.assertEqual([r["details"]["Platform"] for r in rows], ["Linux", "macOS"])
        self.assertTrue(all(r["time"] is None and r["details"]["Direction"] == "Not recorded" for r in rows))
        self.assertEqual(len(investigation.scan(paths, "memory", "73")["records"]), 2)
        self.assertFalse(investigation.scan(paths, "memory-process", "73")["records"])
        self.assertFalse(investigation.scan(paths, "memory", "81")["records"])
        self.assertFalse(investigation.scan(paths, "network", start="2026-02-01T00:00")["records"])
        self.assertEqual(len(investigation.scan(paths, "tcp", "[2001:db8::2]:443")["records"]), 1)
        self.assertFalse(investigation.scan(paths, "tcp", "192.0.2.45:53")["records"])
        self.assertEqual(len(investigation.scan(paths, "network", "192.0.2.45")["records"]), 1)
        query = {"scope": "findings", "time_scope": "undated", "pid": "73"}
        page = combined.page(paths, query, lambda _: book)
        self.assertEqual(len(page["records"]), 2)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, query, lambda _: book, fmt, page["fingerprint"]))
            for key in (b"4026531993", b"2001:db8::2", b"192.0.2.45", b"Verify endpoints", b"CSV row 2"):
                self.assertIn(key, data)
            self.assertNotIn(b"OMIT_", data)
