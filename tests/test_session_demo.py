"""Check logon roles and session evidence in the synthetic Windows logs."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import boots, case, evtx, sample, sample_registry, timeline
from strata.manager import readonly


class SessionDemoTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        sample.generate(root / "input")
        self.log = root / "input" / "Security.evtx"
        self.database = root / "demo.sqlite"

    def test_network_logon_subject_and_process_target_are_distinct_roles(self):
        with self.log.open("rb") as stream:
            logon, rights, process, end = [e for e in evtx.events(stream, self.fail) if e["record_id"] < 50]
        self.assertEqual([e["event_id"] for e in (logon, rights, process, end)], [4624, 4672, 4688, 4634])
        self.assertEqual(logon["data"]["IpAddress"], "192.0.2.18")
        self.assertEqual(logon["data"]["LogonType"], "3")
        self.assertEqual(end["data"]["LogonType"], "3")
        for event, role in ((logon, "Target"), (rights, "Subject"), (process, "Target"), (end, "Target")):
            fields = evtx.compact(event)["meta"]
            self.assertEqual(fields[role + "LogonId"], "0x5a")
            self.assertEqual(fields[role + "UserSid"], sample_registry.SID)
            self.assertEqual(fields[role + "UserName"], "Casey")
            self.assertEqual(fields[role + "DomainName"], "NORTHWIND")
        self.assertEqual(evtx.compact(rights)["meta"]["PrivilegeList"], "SeBackupPrivilege SeRestorePrivilege")
        created = evtx.compact(process)["meta"]
        self.assertEqual((created["SubjectUserName"], created["SubjectLogonId"]), ("SYSTEM", "0x3e7"))
        self.assertEqual(created["NewProcessName"], r"C:\Northwind\Inventory.exe")

    def test_remote_disconnect_and_logoff_do_not_supply_a_session_end(self):
        # Windows uses a capital D on station events, unlike the logon itself.
        self.assertIn("LogonID".encode("utf-16-le"), self.log.read_bytes())
        with self.log.open("rb") as stream:
            events = [evtx.compact(e)["meta"] for e in evtx.events(stream, self.fail)]
        logon, disconnect, reconnect, logoff = events[-4:]
        self.assertEqual([e["Event ID"] for e in events[-4:]], [4624, 4779, 4778, 4647])
        self.assertEqual(logon["LogonType"], "10")
        self.assertEqual((logon["TargetUserName"], logon["TargetLogonId"]), ("Morgan", "0x72bc"))
        for row in (disconnect, reconnect):
            self.assertEqual(row["LogonId"], logon["TargetLogonId"])
            self.assertEqual(row["AccountName"], logon["TargetUserName"])
            self.assertEqual(row["ClientAddress"], logon["IpAddress"])
        self.assertEqual(logoff["TargetLogonId"], logon["TargetLogonId"])
        self.assertFalse(any(e["Event ID"] == 4634 and e["TargetLogonId"] == "0x72bc" for e in events))

    def test_timeline_anchors_and_source_hash(self):
        case.build(self.log.parent, self.database, demo=True)
        with closing(readonly(self.database)) as db:
            records = timeline.page(db, {"computer": "demo.invalid", "event_id": "4624"})["records"]
            earlier, later = [boots.page(db, {"anchor": r["id"]})["anchor"] for r in records]
        self.assertEqual([json.loads(r["details"])["Record ID"] for r in records], [40, 53])
        self.assertEqual({r["sha256"] for r in records}, {sha256(self.log.read_bytes()).hexdigest()})
        self.assertIsNone(earlier["before"])
        self.assertEqual(earlier["after"]["record_id"], "212")
        self.assertEqual(later["before"]["record_id"], "214")
        self.assertIsNone(later["after"])
