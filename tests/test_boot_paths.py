"""Exercise local Windows identifiers through search, direct follow and export."""
import sqlite3
import unittest
from contextlib import closing
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import jobs, lineage, relationship_report, relationships
from tests.test_connections import event, write_case
from tests.test_lineage import guid


HOST = "desk.example"


def logon(seconds):
    return event("Security-Auditing", 4624, seconds, TargetUserName="Robin", TargetLogonId="0x2a")


def process(seconds):
    return event("Sysmon", 1, seconds, User="Robin", LogonId=42, ProcessGuid=guid(1), Image=r"C:\Tools\Viewer.exe")


class BootPathTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.case_numbers = count(1)

    def fixture(self, marker=None, computer=HOST):
        rows = {1: logon(0), 2: process(3), 3: logon(12), 4: process(14)}
        if marker:
            rows[5] = marker
        # Host names can differ only in case on a case-insensitive filesystem.
        path = write_case(self.folder / f"case-{next(self.case_numbers)}.sqlite", HOST, rows)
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
                    self.assertFalse(result["logon_warning"])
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

    def test_process_guid_search_and_follow_stop_at_or_across_startup(self):
        path = self.fixture(event("Security-Auditing", 4608, 8))
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET details=json_remove(json_set(details, '$.ParentProcessGuid', ?), "
                       "'$.ProcessGuid') WHERE id=4", (guid(1),))
        for anchor, target in ((2, 4), (4, 2)):
            result = self.search(path, anchor, "process")
            self.assertEqual((result["total"], result["boot_excluded"]), (0, 1))
            explorer = relationships.Explorer()
            start = explorer.action("test", path, dict(action="open", id=anchor))
            field = next(i for i, k in enumerate(start["keys"]) if k["kind"] == "process")
            with self.assertRaisesRegex(ValueError, "startup"):
                explorer.action("test", path, dict(action="follow", reviewed=start["reviewed"],
                                                  target=0, field=field, id=target))
            with self.assertRaisesRegex(ValueError, "startup"):
                self.review(path, (0, anchor, None), (0, target, field)).read()
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE events SET time=(SELECT time FROM events WHERE id=?) WHERE id=5", (target,))

    def test_undated_startup_warns_on_mixed_path_without_guessing_order(self):
        path = self.fixture(dict(event("Kernel-General", 12, 8), channel="System"))
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET time=NULL WHERE id=5")
            self.assertIn("undated startup", " ".join(lineage.page(db, {})["warnings"]))
        self.assertFalse(self.search(path, kind="account")["undated_startup"])
        steps = [(0, 2, None)]
        for kind, target in (("process", 4), ("session", 3)):
            result = self.search(path, steps[-1][1], kind)
            self.assertIn(target, [r["id"] for r in result["rows"]])
            self.assertIn("undated startup", result["undated_startup"])
            keys = self.review(path, *steps).read()[1]
            steps.append((0, target, next(i for i, k in enumerate(keys) if k.kind == kind)))
        report, _ = self.review(path, *steps).read()
        self.assertEqual(relationship_report.render(report).count(result["undated_startup"]), 2)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET time=NULL WHERE id=2")
        self.assertTrue(self.search(path, 2, "process")["boot_anchor_undated"])
        self.assertEqual(self.search(path, 4, "process")["undated"], 1)
        note = self.review(path, *steps).read()[0]["links"][0]["caution"]
        self.assertIn("missing or invalid timestamp", note)
        self.assertNotIn("session end", note)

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
                self.assertIn("2 Security 4624", result["logon_warning"])

    def test_repeated_logons_remain_leads_with_citations_across_filters_and_export(self):
        path = self.fixture()
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET time=(SELECT time FROM events WHERE id=1) WHERE id=3")
        for anchor in (1, 2, 3, 4):
            result = self.search(path, anchor, role="LogonId")
            self.assertNotIn(3, [r["id"] for r in result["rows"]])
            warning = result["logon_warning"]
            self.assertIn("2 Security 4624", warning)
            self.assertIn("case rows #1 and #3", warning)
            self.assertIn("reuse", warning)
            self.assertFalse(self.search(path, anchor, "account")["logon_warning"])
        review = self.review(path, (0, 2, None))
        field = next(i for i, k in enumerate(review.read()[1]) if k.kind == "session")
        report, _ = self.review(path, (0, 2, None), (0, 4, field)).read()
        self.assertIn(warning, report["links"][0]["caution"])
        self.assertIn(warning, relationship_report.render(report))

    def test_undated_or_conflicting_logons_cannot_establish_dated_reuse(self):
        path = self.fixture(dict(logon(8), channel="System"))
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET time=NULL WHERE id=3")
        result = self.search(path)
        self.assertIn("Undated Security 4624", result["logon_warning"])
        self.assertNotIn("2 Security 4624", result["logon_warning"])
        self.assertEqual(result["undated"], 1)
        self.assertEqual(result["total"], 4)

    def test_session_end_allows_earlier_records_but_never_a_later_reuse(self):
        path = self.fixture(event("Security-Auditing", 4634, 8, TargetLogonId="0X002A"))
        before, after = {1, 2, 5}, {3, 4}
        for anchor in before | after:
            group = before if anchor in before else after
            result = self.search(path, anchor)
            self.assertEqual({r["id"] for r in result["rows"]}, group - {anchor})
            self.assertEqual(result["end_excluded"], 5 - len(group))
            self.assertFalse(result["logon_warning"])
            self.assertEqual(result["boot_excluded"], 0)
        self.assertEqual(self.search(path, role="LogonId")["end_excluded"], 2)
        self.assertIn(4, [r["id"] for r in self.search(path, kind="account")["rows"]])
        explorer = relationships.Explorer()
        start = explorer.action("test", path, dict(action="open", id=1))
        field = next(i for i, key in enumerate(start["keys"]) if key["kind"] == "session")
        args = dict(action="follow", reviewed=start["reviewed"], target=0, field=field)
        with self.assertRaisesRegex(ValueError, "4634"):
            explorer.action("test", path, dict(args, id=4))
        with self.assertRaisesRegex(ValueError, "4634"):
            self.review(path, (0, 1, None), (0, 4, field)).read()
        kept = explorer.action("test", path, dict(args, id=5))
        self.assertIn("4634", explorer.report("test", kept["reviewed"])["links"][0]["caution"])

    def test_only_scoped_session_ends_separate_logon_ids(self):
        for marker, host in (
                (event("Security-Auditing", 4647, 8, SubjectLogonId=42), HOST),
                (event("Security-Auditing", 4779, 8, LogonID=42), HOST),
                (event("Security-Auditing", 4634, 8, TargetLogonId=43), HOST),
                (event("Security-Auditing", 4634, 8, TargetLogonId=42), HOST + ".other"),
                (dict(event("Security-Auditing", 4634, 8, TargetLogonId=42), channel="System"), HOST.upper())):
            path = self.fixture(marker, host)
            result = self.search(path)
            self.assertIn(4, [r["id"] for r in result["rows"]])
            self.assertEqual(result["end_excluded"], 0)

    def test_session_end_ties_and_invalid_times_do_not_order_by_case_row(self):
        path = self.fixture(event("Security-Auditing", 4634, 3, TargetLogonId=42))
        self.assertEqual({r["id"] for r in self.search(path, 2)["rows"]}, {1, 5})
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET time=NULL WHERE id=5")
        result = self.search(path)
        self.assertEqual((result["total"], result["undated_ends"], result["end_excluded"]), (4, 1, 0))
        start = self.review(path, (0, 1, None))
        field = next(i for i, k in enumerate(start.read()[1]) if k.kind == "session")
        report, _ = self.review(path, (0, 1, None), (0, 4, field)).read()
        self.assertIn("undated Security 4634", report["links"][0]["caution"])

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
