"""Synthetic Sysmon process and connection records. No capture files required."""
import json
import sqlite3
import unittest
from unittest.mock import patch
from uuid import UUID

from strata import case, evtx, lineage, notebook


def guid(n):
    return str(UUID(int=n))


class ProcessTreeTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO sources(id,kind,path) VALUES(1,?,?)",
                        (case.EVENTS, "renamed.evtx"))

    def add(self, number, *, code=1, pid=42, host="WS", parent=None, image="agent.exe", **meta):
        details = {"Provider": "Microsoft-Windows-Sysmon", "Event ID": code, "Computer": host,
                   "ProcessGuid": guid(number) if number is not None else None,
                   "ProcessId": pid, "Image": "C:\\Tools\\" + image,
                   "User": r"Lab\Casey", "Record ID": number, "CommandLine": "OMIT_ME"}
        if parent is not None:
            details.update(ParentProcessGuid="{" + guid(parent).upper() + "}", ParentImage="launcher.exe")
        details.update(meta)
        return self.db.execute("""INSERT INTO events(source_id, time, action, details)
            VALUES(1, '2026-02-01T01:00:00.0000000Z', ?, ?)""",
            (evtx.SYSMON[code][1], json.dumps(details))).lastrowid

    def page(self, **args):
        return lineage.page(self.db, args)

    def test_scoped_chain_and_network_source_pivot(self):
        top = self.add(50, pid=1, image="launcher.exe", parent=900)
        parent = self.add(51, pid=2, host="ws", parent=50, ParentProcessId="1")
        proc = self.add(52, pid=0, parent=51, ParentProcessId="0x2")
        child = self.add(53, parent=52)
        net = self.add(52, pid="0", code=3, Protocol="tcp", DestinationIp="192.0.2.99",
                       DestinationPort=443, DestinationHostname="demo.invalid")
        result = self.page(id=str(proc))
        self.assertEqual([r["id"] for r in result["ancestors"]], [top, parent])
        self.assertIn("no creation event", result["gap"])
        self.assertEqual([r["id"] for r in result["children"]], [child])
        self.assertEqual([r["id"] for r in result["network"]], [net])
        self.assertEqual(result["network"][0]["destination_port"], "443")
        self.assertEqual(result["selected"]["pid"], "0")
        self.assertNotIn("OMIT_ME", json.dumps(result))
        original, = notebook.records(self.db, [net])
        self.assertEqual(original["details"]["Event ID"], 3)
        self.assertEqual(original["source"], "renamed.evtx")
        for q in ("0", "C:/tools/AGENT", r"lab\CASEY", "{"+guid(52).upper()+"}", "192.0.2.99", "demo.invalid"):
            with self.subTest(q=q):
                filtered = self.page(q=q, connected="1")
                self.assertEqual([r["id"] for r in filtered["matches"]], [proc])
        # A user must be able to follow a child outside the active search.
        result = self.page(connected="1", id=child)
        self.assertEqual(result["selected"]["id"], child)
        self.assertFalse(result["network"])

    def test_host_isolation_missing_guid_and_pid_reuse(self):
        self.add(8, host="DC")
        self.add(8, code=3, host="dc")
        self.add(9, pid=42)
        proc = self.add(10, parent=8, ParentProcessId=42, pid=42)
        self.add(8, code=3)
        self.add(None, code=3)
        self.add(0, code=3)
        self.add(11, code=3, ProcessGuid="bad")
        self.add(9, code=3)
        result = self.page(id=proc)
        self.assertEqual(result["hosts"], ["DC", "WS"])
        self.assertEqual(result["host"], "WS")
        self.assertEqual(result["ancestors"], [])
        self.assertFalse(result["network"])
        self.assertEqual(result["unlinked_count"], 4)
        self.assertEqual(self.page(host="dc")["selected"]["network_count"], 1)
        with self.assertRaises(ValueError):
            self.page(host="dc", id=proc)

    def test_duplicate_conflicting_and_cyclic_links(self):
        self.add(1)
        self.add(1)
        child = self.add(2, parent=1)
        self.add(1, code=3)
        self.add(2, code=3, pid=77)
        self.assertIn("multiple", self.page(id=child)["gap"])
        self.assertEqual(self.page()["unlinked_count"], 2)
        conflict = self.add(3, parent=2, ParentProcessId=12)
        self.assertIn("conflicting", self.page(id=conflict)["gap"])
        loop = self.add(5, parent=6)
        self.add(6, parent=5)
        self.assertIn("cycle", self.page(id=loop)["gap"])
        self.assertFalse(self.page(id=loop)["children"])
        root = self.add(7, parent=7)
        self.assertFalse(self.page(id=root)["ancestors"])

    def test_unusable_and_non_sysmon_records(self):
        self.add(30, Provider="Microsoft-Windows-Security-Auditing")
        self.add(31, host="")
        self.add(32, code=5)
        self.db.execute("INSERT INTO events(source_id, action, details) VALUES(1, 'Process created','{')")
        result = self.page()
        self.assertEqual(result["process_count"], 0)
        self.assertEqual(len(result["warnings"]), 2)
        self.assertIsNone(result["selected"])
        self.add(100, code=3)
        result = self.page()
        self.assertEqual(result["unlinked_count"], 1)
        self.assertIsNone(result["selected"])

    def test_limits_and_read_only_pagination(self):
        proc = self.add(1)
        for n in range(2, lineage.PAGE + 4):
            self.add(n, parent=1)
            self.add(1, code=3)
        leaf = self.add(1500, parent=2)
        self.db.execute("PRAGMA query_only=ON")
        data = self.page(id=proc, offset=lineage.PAGE, child_offset=lineage.PAGE, network_offset=lineage.PAGE)
        self.assertEqual(len(data["matches"]), 4)
        self.assertEqual(len(data["children"]), 2)
        self.assertEqual(len(data["network"]), 2)
        with patch.object(lineage, "DEPTH", 1):
            self.assertIn("limit", self.page(id=leaf)["gap"])
        with patch.object(lineage, "MAX_SCAN", 5):
            self.assertTrue(self.page()["warnings"])
        with patch.object(lineage, "MAX_RECORDS", 3):
            self.assertTrue(self.page()["warnings"])
        with self.assertRaises(ValueError):
            self.page(id=99999999)
        with self.assertRaises(ValueError):
            self.page(q="x"*513)
        self.assertEqual(self.page(q="x' OR 1=1 --")["total"], 0)

    def test_large_security_source_does_not_hide_named_sysmon_log(self):
        self.add(1, Provider="Microsoft-Windows-Security-Auditing")
        self.add(2, Provider="Microsoft-Windows-Security-Auditing")
        self.db.execute("INSERT INTO sources(id,kind,path) VALUES(2,?,?)",
                        (case.EVENTS, "Microsoft-Windows-Sysmon%4Operational.evtx"))
        wanted = self.add(3)
        self.db.execute("UPDATE events SET source_id=2 WHERE id=?", (wanted,))
        with patch.object(lineage, "MAX_SCAN", 1):
            result = self.page()
        self.assertEqual(result["selected"]["id"], wanted)
        self.assertIn("Partial", result["warnings"][0])
