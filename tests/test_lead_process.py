"""Synthetic process activity, isolated from any case on disk."""
import json
import sqlite3
import unittest
from unittest.mock import patch
from uuid import UUID

from strata import case, evtx, lead_process
from strata.leads import CoverageLimit


A, B, C = [str(UUID(int=n)) for n in (11, 12, 13)]
IMG = r"D:\Users\Rita\Desktop\bluejay.exe"
SHELL = r"C:\Windows\System32\cmd.exe"
CHILD = dict(ProcessGuid=B, ProcessId=99, Image=SHELL, ParentImage=IMG.upper(),
             ParentProcessGuid=A, ParentProcessId="0x1b")
WRITE = dict(ProcessGuid=C, ProcessId=123, Image=r"C:\Windows\explorer.exe",
             TargetFilename=IMG.upper().replace("\\", "/"))


class ProcessLeadsTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO sources(id,kind) VALUES (1,?)", (case.EVENTS,))

    def event(self, code, second, **fields):
        details = {"Computer": "BOARD-3", "Provider": "Microsoft-Windows-Sysmon",
                   "Event ID": code, "ProcessGuid": A, "ProcessId": 27,
                   "Image": IMG, "CommandLine": "never reproduce this"}
        if code == 3:
            details.update(Protocol="Tcp", Initiated=True, DestinationIp="192.0.2.93",
                           DestinationPort="6124")
        details.update(fields)
        stamp = f"2026-05-02T15:02:{second:02d}Z" if isinstance(second, int) else second
        return self.db.execute("INSERT INTO events(source_id,time,details) VALUES (1,?,?)",
                               (stamp, json.dumps(details))).lastrowid

    def results(self):
        self.db.execute("PRAGMA query_only=ON")
        rows = []
        lead_process.detect(self.db, lambda *args: rows.append(args), lambda: None)
        self.assertNotIn("never reproduce this", repr(rows))
        for row in rows:
            self.assertEqual(len(set(row[-1])), len(row[-1]))
            self.assertLessEqual(len(row[-1]), 12)
        return rows

    def test_shuffled_rows_and_renamed_parent(self):
        child = self.event(1, 3, **CHILD)
        net = self.event(3, 2, Image=IMG.lower(), ProcessGuid="{" + A.upper() + "}",
                         Computer="board-3", DestinationIp="2001:db8::5", Initiated="1")
        start = self.event(1, 1, OriginalFileName="other.exe")
        rows = {r[0]: r for r in self.results()}
        self.assertEqual(rows["process-shell"][-1], [start, child])
        self.assertIn("cmd.exe", rows["process-shell"][2])
        self.assertEqual(rows["process-tcp"][-1], [start, net])
        self.assertIn("[2001:db8::5]:6124", rows["process-tcp"][2])

    def test_unverified_shell(self):
        self.event(1, 2)
        self.event(1, 3, **dict(CHILD, ParentProcessId=98))
        self.event(1, 4, **dict(CHILD, ProcessGuid=C, ParentImage=SHELL))
        self.event(1, 5, **CHILD, Computer="other")
        self.assertEqual(self.results(), [])

    def test_ambiguous_or_incompatible_processes(self):
        for i, diff in enumerate([dict(ProcessId=9), dict(Image=SHELL), dict(Computer="other"),
                                  dict(ProcessGuid=str(UUID(int=0))), dict(Provider="other")]):
            self.event(1, 3, Computer=f"host-{i}")
            self.event(3, 4, **dict({"Computer": f"host-{i}"}, **diff))
        self.event(1, 1)
        self.event(1, 2)
        self.event(3, 4)
        self.assertEqual(self.results(), [])

    def test_competing_pid_boundary_at_creation_blocks_the_process_link(self):
        for code in (1, 5):
            for at_start in (False, True):
                host = f"host-{code}-{int(at_start)}"
                self.event(1, 2, Computer=host, UtcTime="2026-05-02 15:02:02")
                self.event(code, 2 if at_start else 1, Computer=host, ProcessGuid=B,
                           UtcTime="2026-05-02 15:02:01" if at_start else "2026-05-02 15:02:02")
                self.event(3, 4, Computer=host, UtcTime="2026-05-02 15:02:04")
        self.assertEqual(self.results(), [])

    def test_malformed_hosts_cannot_supply_process_identity(self):
        for host in ("unknown", "bad..host", "bad:host"):
            self.event(1, 1, Computer=host)
            self.event(3, 2, Computer=host)
        first = self.event(1, 1, Computer="Δomain.example")
        second = self.event(3, 2, Computer="ΔOMAIN.example")
        (row,) = self.results()
        self.assertEqual(row[-1], [first, second])

    def test_bad_timestamp_direction_and_lifetime(self):
        self.event(1, 10)
        self.event(3, 9)
        self.event(3, 10)
        self.event(3, 11, Initiated=False)
        self.event(3, 12, DestinationIp="::ffff:127.0.0.1")
        self.event(3, 13, Protocol="udp")
        self.event(3, 14, DestinationPort=65536)
        self.event(3, "invalid")
        self.event(5, 15)
        self.event(3, 16)
        self.event(1, 17, **CHILD)
        self.assertEqual(self.results(), [])

    def test_repeated_tcp_needs_distinct_times_and_stable_identity(self):
        ids = [self.event(3, x) for x in (1, 2, 3)]
        self.event(3, 3)
        self.event(3, 4, DestinationPort=989)
        for x in (1, 2, 2):
            self.event(3, x, Computer="OTHER")
        for x in (1, 2, 3):
            self.event(3, x, Computer="THIRD", ProcessId=x)
        (row,) = self.results()
        self.assertEqual(row[0], "recurrent-tcp")
        self.assertEqual(row[-1], ids)
        self.assertIn("lacks", row[3])
        self.assertIn("distinct logged times", row[3])
        self.assertIn("Sysmon UtcTime", row[3])
        self.assertIn("cannot establish completion", row[3])

    def test_repeated_tcp_uses_distinct_clock_pairs_in_either_import_order(self):
        def add(host, logged, recorded):
            value = f"2026-05-02 15:02:{recorded:02d}" if recorded else None
            return self.event(3, logged, Computer=host, UtcTime=value)

        expected = []
        for reverse in (False, True):
            host = f"host-{int(reverse)}"
            rows = [(1, 1), (1, 2), (2, 1), (3, 3)]
            ids = {pair: add(host, *pair) for pair in (reversed(rows) if reverse else rows)}
            expected.append([ids[1, 2], ids[2, 1], ids[3, 3]])
            # A copy missing its payload clock must not evade deduplication.
            for t, recorded in ((1, None), (1, 1), (2, 1), (3, 3)):
                add(host + "-copy", t, recorded)
            # Three values on each clock, but no three independent pairs.
            for t, recorded in ((1, 1), (1, 2), (2, 3), (3, 3)):
                add(host + "-overlap", t, recorded)
        self.assertCountEqual([row[-1] for row in self.results()], expected)

    def test_clockless_copies_cannot_bridge_pid_reuse_or_double_the_count(self):
        def clock(second):
            return f"2026-05-02 15:02:{second:02d}"

        for boundary in (1, 3):
            host = f"host-{boundary}"
            self.event(5, 0, Computer=host, ProcessGuid=B, UtcTime=clock(boundary))
            ids = []
            for when in (2, 3, 4):
                self.event(3, when, Computer=host)
                ids.append(self.event(3, when, Computer=host, UtcTime=clock(when)))
            if boundary == 1:
                expected = ids
        (lead,) = self.results()
        self.assertEqual(lead[-1], expected)
        self.assertIn("3 repeated", lead[2])

    def test_write_before_start_uses_latest_and_seventh_digit(self):
        self.event(11, 1, **WRITE)
        start = self.event(1, "2026-05-02T15:02:02.1234562Z")
        latest = self.event(11, "2026-05-02T15:02:02.1234561Z", **WRITE)
        (row,) = self.results()
        self.assertEqual(row[0], "write-then-run")
        self.assertEqual(row[-1], [start, latest])

    def test_deletion_blocks_an_old_write_even_without_a_writer(self):
        for code in (23, 26):
            for second in (1, 2, 3):
                host = f"{code}-{second}"
                self.event(1, 3, Computer=host)
                self.event(11, 1, Computer=host, **WRITE)
                self.event(code, second, Computer=host, ProcessGuid=None, ProcessId=None,
                           TargetFilename=IMG)
        self.assertEqual(self.results(), [])

    def test_replacement_after_deletion_can_support_a_new_lead(self):
        self.event(11, 1, **WRITE)
        self.event(26, 2, **WRITE)
        latest = self.event(11, 3, **WRITE)
        launch = self.event(1, 4)
        (lead,) = self.results()
        self.assertEqual(lead[-1], [launch, latest])
        data, = self.db.execute("SELECT details FROM events WHERE id=?", (latest,)).fetchone()
        self.assertEqual(evtx.process_citation(json.loads(data)), WRITE)

    def test_competing_file_changes_on_the_sysmon_clock(self):
        def utc(second):
            return f"2026-05-02 15:02:{second:02d}"
        for code in (11, 23, 26):
            for logged in (1, 5):
                for recorded in (2, 3, 4):
                    host = f"{code}-{logged}-{recorded}"
                    self.event(11, 2, Computer=host, UtcTime=utc(2), **WRITE)
                    self.event(1, 4, Computer=host, UtcTime=utc(4))
                    self.event(code, logged, Computer=host, UtcTime=utc(recorded), **WRITE)
        self.assertEqual(self.results(), [])

    def test_unicode_expansion_cannot_supply_an_exact_path(self):
        self.event(11, 1, **dict(WRITE, TargetFilename=IMG[:-4] + "ß.exe"))
        self.event(1, 2, Image=IMG[:-4] + "SS.exe")
        self.assertEqual(self.results(), [])

    def test_no_ambiguous_or_distant_write(self):
        self.event(11, 1, **WRITE)
        self.event(11, 1, **WRITE)
        self.event(1, 2)
        self.event(11, 3, **WRITE)
        self.event(1, 5, ProcessGuid=B, Computer="OTHER")
        self.event(1, "2026-05-02T18:00:00Z", ProcessGuid=B)
        self.assertEqual(self.results(), [])

    def test_unidentified_or_concurrent_overwrite_invalidates_earlier_write(self):
        self.event(11, 1, **WRITE)
        self.event(11, 2, **dict(WRITE, ProcessGuid=str(UUID(int=0))))
        self.event(1, 3)
        self.event(11, 4, **WRITE)
        self.event(1, 5, ProcessGuid=B)
        self.event(11, 5, **WRITE)
        self.assertEqual(self.results(), [])

    def test_installer_directory_grouping_cannot_join_different_paths(self):
        def path(folder):
            return rf"C:\Temp\{folder}\plain.exe"
        self.event(11, 1, **dict(WRITE, TargetFilename=path(A)))
        a = self.event(1, 2, Image=path(A), Company="Example")
        self.event(1, 3, Image=path(B), ProcessGuid=B)
        self.event(11, 4, **dict(WRITE, TargetFilename=path(B)))
        b = self.event(1, 5, Image=path(B), ProcessGuid=str(UUID(int=14)))
        (row,) = self.results()
        self.assertEqual(row[-1], [a, 1, b, 4])
        self.assertIn("2 starts", row[2])

    def test_many_connections_grouped_with_real_primary_evidence(self):
        start = self.event(1, 0, Image=SHELL)
        for i in range(1, 31):
            self.event(3, i, Image=SHELL)
        (row,) = self.results()
        self.assertEqual(row[-1][0], start)
        self.assertIn("30 outbound", row[2])

    def test_limits_and_cancellation(self):
        self.event(1, 0)
        self.event(3, 1)
        with patch.object(lead_process, "MAX_EVENTS", 1), self.assertRaises(CoverageLimit):
            self.results()
        with patch.object(lead_process, "MAX_BYTES", 1), self.assertRaises(CoverageLimit):
            self.results()

        def stop():
            raise InterruptedError()
        with self.assertRaises(InterruptedError):
            lead_process.detect(self.db, self.fail, stop)

    def test_no_uncited_destination_in_summary_after_sample_limit(self):
        self.event(1, 0, Image=SHELL)
        for i in range(1, 12):
            self.event(3, i, Image=SHELL)
        last = self.event(3, 12, Image=SHELL, DestinationIp="198.51.100.84")
        row, = self.results()
        self.assertIn("12 outbound", row[2])
        self.assertNotIn(last, row[-1])
        self.assertNotIn("198.51.100.84", row[2])
