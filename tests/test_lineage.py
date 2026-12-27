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

    def test_reported_image_disagreement_stays_visible_on_guid_links(self):
        created = self.add(1)
        path = self.page()["selected"]["image"]
        changed = path.replace("Tools", "Tools  2")
        self.add(1, code=3, Image=changed)
        self.add(1, code=3, Image=path.upper())
        self.add(1, code=3, Image=None)
        self.add(2, parent=1, pid=43, ParentImage=path + " ")
        tree = self.page(id=created)
        link, same, missing = tree["network"]
        self.assertEqual(link["image"], changed)
        self.assertIn("differ", link["image_warning"])
        self.assertNotIn("image_warning", same)
        self.assertIn("missing", missing["image_warning"])
        child, = tree["children"]
        self.assertEqual(child["parent_image"], path + " ")
        self.assertIn("differ", child["parent_image_warning"])

    def test_network_flags_preserve_whitespace_and_reject_conflicts(self):
        self.add(1)
        self.add(1, code=3, Initiated=" true ")
        self.add(1, code=3, Initiated=False)
        self.add(1, code=3, Initiated="True", Initiated_1="False")
        self.add(1, code=3, Initiated=1, **{"Network fields omitted": "Initiated"})
        rows = self.page()["network"]
        self.assertEqual([row["initiated"] for row in rows], [" true ", "False", "", ""])
        self.assertEqual([row["omitted"] for row in rows], ["", "", "Initiated", "Initiated"])

    def test_host_isolation_missing_guid_and_pid_reuse(self):
        self.add(8, host="DC")
        self.add(8, code=3, host="dc")
        self.add(9, pid=42)
        proc = self.add(10, parent=8, ParentProcessId=42, pid=42)
        self.add(8, code=3)
        self.add(None, code=3)
        self.add(0, code=3)
        self.add(11, code=3, ProcessGuid="bad")
        tied = self.add(9, code=3)
        result = self.page(id=proc)
        self.assertEqual(result["hosts"], ["DC", "WS"])
        self.assertEqual(result["host"], "WS")
        self.assertEqual(result["ancestors"], [])
        self.assertFalse(result["network"])
        self.assertEqual(result["unlinked_count"], 5)
        blocked = next(r for r in result["unlinked"] if r["id"] == tied)
        self.assertEqual(blocked["conflict_id"], proc)
        self.assertIn("same time", blocked["reason"])
        self.assertEqual(self.page(host="dc")["selected"]["network_count"], 1)
        with self.assertRaises(ValueError):
            self.page(host="dc", id=proc)

    def test_placeholder_computers_cannot_supply_parent_or_network_links(self):
        for host in ("Unknown", "node..test", "host?"):
            with self.subTest(host=host):
                parent = self.add(10, host=host, pid=1)
                child = self.add(11, host=host.upper(), parent=10, ParentProcessId=1)
                network = self.add(11, host=host.lower(), code=3)
                page = self.page(id=child)
                self.assertFalse(page["host_usable"])
                self.assertEqual(page["selected"]["computer"], host.upper())
                self.assertEqual(page["process_count"], 2)
                self.assertFalse(page["ancestors"] or page["network"] or self.page(id=parent)["children"])
                self.assertEqual(self.page(host=host, connected="1")["total"], 0)
                event, = page["unlinked"]
                self.assertEqual((event["id"], event["computer"]), (network, host.lower()))
                self.assertIn("computer name", event["reason"])
                self.assertIn("computer name", page["gap"])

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

    def test_lifetime_ties_on_either_clock_keep_the_competing_source(self):
        for code in (1, 5):
            for payload in (False, True):
                for first in (False, True):
                    with self.subTest(code=code, payload=payload, first=first):
                        self.db.execute("DELETE FROM events")
                        start = "2026-02-01 01:00:00.000"
                        later = "2026-02-01 01:00:01.000"
                        if first:
                            other = self.add(None, code=code, UtcTime=start)
                        owner = self.add(1, UtcTime=start)
                        if not first:
                            other = self.add(2, code=code, UtcTime=start)
                        child = self.add(3, pid=43, parent=1, ParentProcessId=42, UtcTime=later)
                        network = self.add(1, code=3, UtcTime=later)
                        if payload:
                            self.db.execute("UPDATE events SET time=? WHERE id=?",
                                            ("2026-02-01T01:00:02Z", other))
                        self.db.execute("UPDATE events SET time=? WHERE id IN (?,?)",
                                        ("2026-02-01T01:00:01Z", child, network))
                        result = self.page(id=owner)
                        self.assertFalse(result["children"] or result["network"])
                        row, = result["unlinked"]
                        self.assertEqual((row["id"], row["conflict_id"]), (network, other))
                        basis = "Sysmon UtcTime" if payload else "Logged UTC"
                        self.assertTrue(row["reason"].startswith(basis))
                        self.assertEqual(self.page(id=child)["selected"]["parent_conflict_id"], other)

    def test_limits_and_read_only_pagination(self):
        proc = self.add(1)
        for n in range(2, lineage.PAGE + 4):
            self.add(n, pid=100 + n, parent=1)
            self.add(1, code=3)
        leaf = self.add(1500, pid=1600, parent=2)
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
