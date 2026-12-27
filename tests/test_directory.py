"""Account and directory audit role projections against generated BinXML."""
import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, directory, evtx, investigation, sample_evtx
from tests.test_evtx import fixture


class DirectoryAudit(unittest.TestCase):
    def test_subject_member_and_group_are_distinct(self):
        when = "2026-03-12T08:09:10.1234567Z"
        raw = sample_evtx.generate([
            (1, 4729, [("MemberSid", "S-1-5-18"), ("TargetUserName", "Group"),
                       ("SubjectUserName", "Actor")], when),
            (2, 5136, [("ObjectDN", "CN=Group"), ("AttributeLDAPDisplayName", "member"),
                       ("AttributeValue", "excluded")], when),
            (3, 4724, [("SubjectUserName", "Actor"), ("TargetUserName", "A"),
                       ("TargetUserName", "B")], when),
            (4, 4769, [("TargetUserName", "Actor"), ("TicketEncryptionType", "0x12"),
                       ("ServiceName", "Host$"), ("Status", "0x0")], when),
        ])
        with TemporaryDirectory() as temp:
            root = Path(temp)
            paths = [root / str(i) for i in range(2)]
            for i, path in enumerate(paths):
                src = root / (str(i) + "-inputs")
                src.mkdir()
                (src / "Security.evtx").write_bytes(raw if i == 0 else fixture())
                case.build(src, path)
            results = investigation.scan(paths, "directory")
            self.assertNotIn("excluded", str(results))
            a, b = results["cases"]
            self.assertEqual(a["warnings"], 1)
            self.assertEqual(a["stages"], {"Directory objects": 1, "Accounts": 1, "Groups": 1, "Authentication": 1})
            self.assertEqual(b["stages"], {"Authentication": 1})
            self.assertFalse(investigation.scan(paths, "account", "Group")["records"])
            group, = investigation.scan(paths, "directory-changes", "Group")["records"]
            self.assertEqual(group["matches"], {"Group": "Group"})
            self.assertEqual(group["details"]["MemberSid"], "S-1-5-18")
            change, = investigation.scan(paths, "directory", "CN=group")["records"]
            self.assertEqual(change["details"]["AttributeLDAPDisplayName"], "member")
            self.assertEqual(investigation.scan(paths, "directory-auth", "Actor")["records"][0]
                             ["details"]["TicketEncryptionType"], "0x12")
            reset, = [r for r in results["records"] if r["details"]["Event ID"] == "4724"]
            self.assertNotIn("TargetUserName", reset["details"])
            self.assertIn("attempted", reset["action"])

    def test_new_events_require_security_channel(self):
        for code in directory.EVENTS.keys() - directory.LEGACY:
            with self.subTest(code=code):
                raw = sample_evtx.generate([(1, code, [("SubjectUserName", "Actor")],
                                             "2026-03-12T08:09:10.1234567Z")], channel="System")
                evtx.read(io.BytesIO(raw), lambda **r: self.fail(), self.fail)
