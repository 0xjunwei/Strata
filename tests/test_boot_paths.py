"""Exercise reused Windows logon IDs through search, direct follow and export."""
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import jobs, relationships
from tests.test_connections import event, write_case


HOST = "desk.example"


def logon(seconds):
    return event("Security-Auditing", 4624, seconds, TargetUserName="Robin", TargetLogonId="0x2a")


def process(seconds):
    return event("Sysmon", 1, seconds, User="Robin", LogonId=42, Image=r"C:\Tools\Viewer.exe")


class BootPathTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))

    def fixture(self, marker=None, computer=HOST):
        rows = {1: logon(0), 2: process(3), 3: logon(12), 4: process(14)}
        if marker:
            rows[5] = marker
        suffix = f"{marker['event_id']}-{computer}" if marker else "legacy"
        path = write_case(self.folder / f"case-{suffix}.sqlite", HOST, rows)
        if marker is None:
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("DROP INDEX IF EXISTS boot_activity")
        if computer != HOST:
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE events SET details=json_replace(details, '$.Computer', ?) WHERE id=5",
                           (computer,))
        return path

    def review(self, path, *steps):
        return relationships.PathReview((path,), (relationships._stamp(path),), steps, "fixture")

    def search(self, path, anchor=1, kind="session", **filters):
        review = self.review(path, (0, anchor, None))
        key, = [k for k in review.read()[1] if k.kind == kind]
        result = relationships._scan(review, key, 0, progress=lambda *_: None, stopped=lambda: False)
        return relationships._page(review, result, filters)

    def test_only_direct_startup_splits_session_search_in_both_directions(self):
        for marker in (dict(event("Kernel-General", 12, 8), channel="System"),
                       event("Security-Auditing", 4608, 8)):
            with self.subTest(provider=marker["provider"]):
                path = self.fixture(marker, HOST.upper())
                for anchor, expected in ((1, 2), (2, 1), (3, 4), (4, 3)):
                    result = self.search(path, anchor)
                    self.assertEqual([r["id"] for r in result["rows"]], [expected])
                    self.assertEqual((result["boot_excluded"], result["issues"]), (2, 0))
                filtered = self.search(path, role="TargetLogonId")
                self.assertEqual((filtered["total"], filtered["all"], filtered["boot_excluded"]), (0, 1, 2))
                account = self.search(path, kind="account")
                self.assertIn(3, [r["id"] for r in account["rows"]])
                self.assertEqual(account["boot_excluded"], 0)

    def test_direct_follow_and_report_revalidate_the_adjacent_records(self):
        path = self.fixture(event("Security-Auditing", 4608, 8))
        explorer = relationships.Explorer()
        start = explorer.action("test", path, dict(action="open", id=1))
        field = next(i for i, key in enumerate(start["keys"]) if key["kind"] == "session")
        self.assertIn("startup", start["keys"][field]["caution"])
        args = dict(action="follow", reviewed=start["reviewed"], target=0, field=field)
        with self.assertRaisesRegex(ValueError, "startup"):
            explorer.action("test", path, dict(args, id=4))
        forged = self.review(path, (0, 1, None), (0, 4, field))
        with self.assertRaisesRegex(ValueError, "startup"):
            forged.read()
        kept = explorer.action("test", path, dict(args, id=2))
        report = explorer.report("test", kept["reviewed"])
        self.assertEqual([row["id"] for row in report["records"]], [1, 2])
        self.assertIn("reboot", report["links"][0]["caution"])

    def test_no_startup_service_restart_or_other_computer_preserve_candidates(self):
        for marker, computer in (
            (None, HOST),
            (dict(event("Kernel-General", 12, 8), channel="System"), "desk"),
            (dict(event("Kernel-General", 13, 8), channel="System"), HOST),
            (dict(event("EventLog", 6005, 8), provider="EventLog", channel="System"), HOST),
            (dict(event("Kernel-Power", 41, 8), channel="System"), HOST),
        ):
            with self.subTest(marker=marker, computer=computer):
                path = self.fixture(marker, computer)
                result = self.search(path)
                self.assertEqual([r["id"] for r in result["rows"]], [2, 3, 4])
                self.assertEqual(result["boot_excluded"], 0)

    def test_equal_time_is_ambiguous_but_missing_time_is_disclosed(self):
        path = self.fixture(event("Security-Auditing", 4608, 3))
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET time=NULL WHERE id=4")
        result = self.search(path)
        self.assertEqual([r["id"] for r in result["rows"]], [4])
        self.assertEqual((result["boot_excluded"], result["undated"]), (2, 1))
        anchor = self.review(path, (0, 1, None))
        field = next(i for i, k in enumerate(anchor.read()[1]) if k.kind == "session")
        report, _ = self.review(path, (0, 1, None), (0, 4, field)).read()
        self.assertIn("missing or invalid timestamp", report["links"][0]["caution"])
        self.assertTrue(self.search(path, 4)["boot_anchor_undated"])
        self.assertFalse(result["boot_anchor_undated"])

    def test_cancelled_or_failed_marker_checks_never_publish_a_partial_search(self):
        path = self.fixture(event("Security-Auditing", 4608, 8))
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET details=json_replace(details, '$.Channel', 'System') WHERE id=5")
        review = self.review(path, (0, 1, None))
        (field, key), = [(i, k) for i, k in enumerate(review.read()[1]) if k.kind == "session"]
        with self.assertRaises(jobs.Cancelled):
            relationships._scan(review, key, 0, progress=lambda *_: None, stopped=lambda: True)
        with self.assertRaisesRegex(ValueError, "Invalid boot"):
            self.search(path)
        with self.assertRaisesRegex(ValueError, "Invalid boot"):
            self.review(path, (0, 1, None), (0, 2, field)).read()
        self.assertGreater(self.search(path, kind="account")["total"], 0)
