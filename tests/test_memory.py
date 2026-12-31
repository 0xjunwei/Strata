"""Synthetic Volatility CSV inputs. No dependency on a memory image or Volatility."""
import io
import json
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import case, memory, sample, sample_evtx, timeline
from strata.manager import readonly
from tests.test_images import ntfs


SESSION = b"TreeDepth,Session ID,Session Type,Process ID,Process,User Name,Create Time\r\n"
NETWORK = b"TreeDepth,Offset,Proto,LocalAddr,LocalPort,ForeignAddr,ForeignPort,State,PID,Owner,Created\n"


class MemoryTests(unittest.TestCase):
    def parse(self, blob, **options):
        self.events, self.errors = [], []

        def emit(path, action, locator, meta, *, time):
            self.events.append((path, action, locator, meta, time))

        stream = io.BytesIO(blob)
        memory.read(stream, emit, self.errors.append, **options)
        self.assertFalse(stream.closed)
        self.assertEqual(stream.getvalue(), blob)

    def test_naming(self):
        for name in ("ws-pslist.csv", "dc-sessions.csv", "windows.pslist.PsList.csv",
                     "netscan.csv", "WS_NetStat.CSV", "windows.sessions.Sessions.csv"):
            self.assertTrue(memory.supported(name), name)
        for name in ("ws-cmdline-metadata.csv", "dump.vmem", "ws-info.csv", "fakepslist.csv",
                     "windows.pslist.csv.bak", "registry.userassist.csv"):
            self.assertFalse(memory.supported(name), name)

    def test_sample_and_bom(self):
        self.parse(b"\xef\xbb\xbf" + memory.sample().replace(b"TreeDepth", b'"TreeDepth"'))
        self.assertFalse(self.errors)
        (path, action, locator, meta, time), = self.events
        self.assertEqual((path, action, locator), ("example.exe", "Memory process observed", "CSV row 2"))
        self.assertEqual(time, "2026-03-12T09:10:00.0000000Z")
        self.assertEqual(meta["PID"], 1044)
        self.assertEqual(meta["PPID"], 840)
        self.assertEqual(meta["Time basis"], "Process creation")
        self.assertEqual(meta["Offset (V)"], "0x10104000")
        self.assertNotIn("Exited (UTC)", meta)

    def test_memory_review_citations_preserve_offsets_without_unrelated_columns(self):
        from strata import report

        self.parse(memory.sample())
        (_, _, _, details, _), = self.events
        citation = report.source_citations(case.MEMORY, dict(details, CommandLine="excluded"))
        fields = citation["memory"]
        for key in ("Time basis", "Recorded creation", "Created (UTC)", "Offset (V)", "Process", "PID", "PPID"):
            self.assertEqual(fields[key], details[key])
        self.assertNotIn("excluded", json.dumps(citation))
        printed = dict(report.citation_fields(dict(kind=case.MEMORY, **citation)))
        self.assertIn("PID reuse", printed.pop("Interpretation"))
        self.assertEqual(printed, fields)

    def test_invalid_memory_roles_do_not_leak_into_a_citation(self):
        bad = {"PID": True, "PPID": -1, "Session ID": 2**32, "Local port": 65536, "Foreign port": False,
               "State": "x" * 33, "Direction": "SEND", "Protocol": "invalid", "Local address": "invalid",
               "Foreign address": "fe80::1%1", "Owner": "app.exe --excluded", "Process": "x" * 257,
               "Offset (P)": "0x" + "1" * 17, "Recorded exit": "x" * 81, "Time basis": "a\nb",
               "Computer": "unverified", "CommandLine": "excluded"}
        self.assertEqual(memory.citation(bad), {})
        self.assertEqual(memory.citation({"PID": 0, "Foreign port": "*"}), {"PID": 0, "Foreign port": "*"})

    def test_basename_time_precision_and_excluded_columns(self):
        self.parse(b"PID,PPID,ImageFileName,CreateTime,ExitTime,File output,CommandLine,Password\n"
                   b'0,0,"C:\\private\\one,two.exe",2026-01-01T07:01:02.7654321+08:00,'
                   b'2026-01-02T00:00:00Z,sensitive.bin,"sensitive\ncommand",sensitive\n'
                   b"4,0,System,N/A,-,,,\n")
        self.assertFalse(self.errors)
        event, system = self.events
        self.assertEqual(event[0], "one,two.exe")
        self.assertEqual(event[-1], "2025-12-31T23:01:02.7654321Z")
        self.assertEqual(event[3]["Exited (UTC)"], "2026-01-02T00:00:00.0000000Z")
        self.assertNotIn("sensitive", json.dumps(self.events))
        self.assertNotIn("private", json.dumps(self.events))
        self.assertEqual(system[2], "CSV row 4")
        self.assertIsNone(system[-1])

    def test_sessions_do_not_inherit_authentication_or_user(self):
        self.parse(SESSION + b'0,2,Console,111,app.exe,"LAB\\\\Doe, Jamie",2026-02-03 12:34:56 UTC\r\n'
                   b"0,3,-,111,other.exe,-,N/A\r\n")
        self.assertFalse(self.errors)
        first, second = self.events
        self.assertEqual(first[1], "Memory session context")
        self.assertEqual(first[3]["User name"], r"LAB\Doe, Jamie")
        self.assertEqual(first[3]["Time basis"], "Process creation")
        self.assertEqual(first[4], "2026-02-03T12:34:56.0000000Z")
        self.assertIsNone(second[4])
        self.assertNotIn("User name", second[3])
        self.assertNotIn("Time basis", second[3])
        self.parse(SESSION.replace(b",Create Time", b"") + b"0,1,Console,1234,viewer.exe,Casey\r\n")
        self.assertIsNone(self.events[0][4])

    def test_netstat_and_netscan_layout(self):
        self.parse(NETWORK +
                   b"0,0xc1011,TCPv4,192.0.2.24,1234,198.51.100.6,443,ESTABLISHED,804,client.exe,2026-01-01 00:00:00.5 UTC\n"
                   b"0,0x51001,UDPv6,::,123,*,0,,N/A,-,-\n")
        self.assertFalse(self.errors)
        a, b = self.events
        self.assertEqual(a[0], "TCPv4 · Local 192.0.2.24:1234 · Foreign 198.51.100.6:443")
        self.assertEqual(a[3]["Direction"], "Not recorded")
        self.assertEqual(a[1], "Memory network endpoint")
        self.assertEqual(a[3]["Owner"], "client.exe")
        self.assertEqual(a[3]["Foreign port"], 443)
        self.assertEqual(a[4], "2026-01-01T00:00:00.5000000Z")
        self.assertEqual(b[0], "UDPv6 · Local [::]:123 · Foreign *:0")
        self.assertEqual(b[3]["Direction"], "Not recorded")
        self.assertNotIn("PID", b[3])
        self.assertNotIn("Owner", b[3])
        self.assertIsNone(b[4])

    def test_rejects_ambiguous_headers_and_bad_input(self):
        for blob in (b"", b"PID,ImageFileName,Cmdline\n", b"PID,PID,PPID,ImageFileName\n",
                     b"PID,PPID,ImageFileName,CreateTime,Create Time\n", b"\x80\xff\n",
                     SESSION + b'0,1,Console,123,"broken', SESSION + b"x" * 70000):
            self.parse(blob)
            self.assertFalse(self.events)
            self.assertTrue(self.errors)

    def test_warns_without_echoing_bad_records_and_continues(self):
        self.parse(b"PID,PPID,ImageFileName,CreateTime\n"
                   b"bad,0,sensitive.exe,-\n"
                   b"7,1,sensitive.exe,2026-02-30 08:09:10 UTC\n"
                   b"8,1,sensitive.exe,-,surplus\n"
                   b"9,1,app.exe --sensitive,-\n"
                   b"10,1,app.exe /sensitive,-\n"
                   b"11,1,app.exe,2026-01-01T12:00:00+00:99\n"
                   b"10,1,ok.exe,-\n")
        self.assertEqual([event[0] for event in self.events], ["sensitive.exe", "app.exe", "ok.exe"])
        self.assertEqual([event[3].get("Creation time status") for event in self.events],
                         ["Invalid clock", "Invalid clock", None])
        self.assertTrue(all(event[-1] is None for event in self.events))
        self.assertEqual(len(self.errors), 6)
        self.assertNotIn("sensitive", json.dumps(self.errors))
        self.parse(NETWORK + b"0,0,TCPv4,127.0.0.1,70000,*,0,LISTENING,4,System,-\n")
        self.assertFalse(self.events)
        self.assertTrue(self.errors)

    def test_cancellation_propagates(self):
        def check():
            raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.parse(memory.sample(), check=check)


class MemoryImportTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        self.output = folder / "case.sqlite"
        self.root = folder / "inputs"
        self.root.mkdir()

    def test_folder_import_keeps_observations_separate(self):
        first = self.root / "ws-pslist.csv"
        first.write_bytes(memory.sample() + memory.sample().splitlines(keepends=True)[1])
        (self.root / "dc-pslist.csv").write_bytes(memory.sample())
        (self.root / "notes.csv").write_bytes(memory.sample())
        (self.root / "ws-cmdline.csv").write_bytes(memory.sample())
        (self.root / "bad-sessions.csv").write_bytes(b"Invalid header\n")
        info = case.build(self.root, self.output)
        self.assertEqual({s["path"]: (s["n"], s["issues"]) for s in info["sources"]},
                         {"ws-pslist.csv": (2, 0), "dc-pslist.csv": (1, 0), "bad-sessions.csv": (0, 1)})
        with closing(readonly(self.output)) as db:
            rows = timeline.page(db, {"kind": case.MEMORY})["records"]
            self.assertEqual(len(rows), 3)
            self.assertTrue(all(row["entity"].startswith("memory:") for row in rows))
            self.assertEqual(len({row["entity"] for row in rows}), 3)
            self.assertEqual(len(case.search(db, "example.exe")), 3)
            self.assertEqual([s["locator"] for s in rows if s["source"] == first.name],
                             ["CSV row 2", "CSV row 3"])

    def test_memory_address_and_account_filters(self):
        (self.root / "ws-sessions.csv").write_bytes(SESSION + b"0,1,Console,20,desk.exe,NORTHWIND/Casey,-\n")
        (self.root / "ws-netscan.csv").write_bytes(
            NETWORK + b"0,0x99,TCPv6,2001:db8::1,80,::ffff:192.0.2.18,5555,ESTABLISHED,20,desk.exe,-\n")
        (self.root / "Security.evtx").write_bytes(sample_evtx.generate())
        case.build(self.root, self.output)
        with closing(readonly(self.output)) as db:
            def actions(**args):
                return [e["action"] for e in timeline.page(db, {"kind": case.MEMORY, **args})["records"]]
            self.assertEqual(actions(principal="CASEY"), ["Memory session context"])
            self.assertEqual(actions(principal=r"northwind\casey"), ["Memory session context"])
            self.assertEqual(actions(principal="Northwind/Casey"), ["Memory session context"])
            self.assertEqual(actions(principal=r"wrong\casey"), [])
            self.assertEqual(actions(ip="192.0.2.18"), ["Memory network endpoint"])
            self.assertEqual(actions(ip="2001:db8:0::1"), ["Memory network endpoint"])
            self.assertEqual(actions(principal="Casey", ip="192.0.2.18"), [])
            self.assertEqual(actions(event_id="4624"), [])
            self.assertEqual(timeline.page(db, {"ip": "192.0.2.18"})["total"], 2)
            self.assertEqual(timeline.page(db, {"principal": "casey"})["total"], 2)

    def test_disk_auto_discovery_ignores_memory_named_csv(self):
        disk = bytearray(ntfs())
        start = 4096 + 6 * 1024
        # The $I prefix also matches the candidate query for Recycle Bin records.
        disk[start:start+1024] = sample.file_record(6, "$IABCDEF-pslist.csv", "12:00", seq=1)
        path = self.root / "disk.raw"
        path.write_bytes(disk)
        info = case.build(path, self.output)
        self.assertNotIn(case.MEMORY, {s["kind"] for s in info["sources"]})
        with closing(readonly(self.output)) as db:
            entry, = case.search(db, "pslist.csv")
            self.assertEqual(entry["entity"], "ntfs:6:1")

    def test_check_reaches_reader_and_stops_import(self):
        (self.root / "dc-pslist.csv").write_bytes(memory.sample())

        def interrupt(stream, emit, warn, *, check, **options):
            check()
            raise case.ImportCancelled()

        with patch.dict(case.READERS, {case.MEMORY: interrupt}), self.assertRaises(case.ImportCancelled):
            case.build(self.root, self.output)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
