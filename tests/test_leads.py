"""Independent event fixtures. Cases need no preloaded indicators or threat families."""
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from strata import case, evtx, lead_report, leads, jobs

GUID = "51ae49f3-dfc3-48a3-b9ff-b440d84ab6bd"


def event(second, code=11, name="", **changes):
    attrs = dict(Provider="Microsoft-Windows-Sysmon", Computer="engineering-07", ProcessGuid=GUID,
                 ProcessId=91, Image=r"D:\Projects\dist\assemble.exe", Initiated="true")
    attrs["Event ID"] = code
    if name:
        attrs["TargetFilename"] = "D:\\Exports\\" + name
    attrs.update(changes)
    return (f"2026-06-12T18:{second//60:02}:{second%60:02}.0000000Z", evtx.SYSMON[code][1], attrs)


def burst():
    return [event(0, 1), event(2, 3), event(3, name="alpha.rtf"), event(4, name="draft.png"),
            event(5, name="omega.tmp"), event(9, name="delivery.cab")]


class LeadTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(tmp) / "project.sqlite"

    def create(self, rows):
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(case.SCHEMA)
            db.create_function("fold", 1, str.casefold)
            db.execute("INSERT INTO info VALUES (?,0)", ("<script>fake()</script>",))
            db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (1,?,?,?)",
                       (case.EVENTS, "fixture.evtx", "ad"*32))
            for i, (ts, action, attrs) in enumerate(rows, 1):
                attrs["Record ID"] = i + 10
                db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (i, 1, "group", "tool.exe", "tool.exe", attrs["Image"], action,
                            ts, f"EVTX record {i + 10}", json.dumps(attrs)))
            case.build_paths(db)
            db.executescript(case.INDEXES)
            db.commit()

    def test_unrelated_program_outputs_are_reviewable_not_a_malware_verdict(self):
        self.create(burst())
        before = self.path.read_bytes()
        report = leads.scan(self.path)
        self.assertEqual(before, self.path.read_bytes())
        row, = [x for x in report["leads"] if x["rule"] == "writes-before-archive"]
        self.assertEqual(row["records"][0]["id"], 6)
        self.assertEqual({r["id"] for r in row["records"]}, set(range(1, 7)))
        self.assertTrue(all(r["sha256"] == "ad"*32 for r in row["records"]))
        self.assertIn("Backup", row["limit"])
        rendered = lead_report.render(report)
        self.assertNotIn("<script>", rendered)
        self.assertIn("EVTX record 16", rendered)
        self.assertIn("ad"*32, rendered)
        self.assertTrue(any("Older case" in s for s in report["warnings"]))

    def test_false_joins(self):
        initial = burst()
        variants = [
            initial[0:4] + [event(5, name="alpha.rtf"), initial[-1]],
            initial[:-1]+[event(360, name="export.zip")],
            initial + [event(7, 5)], initial + [event(1, 1)],
            initial[:-1]+[event(6, name="export.unknown")],
            initial[:-1]+[event(5, name="export.zip")],
        ]
        for patch_attrs in (dict(Computer="engineering-08"), dict(ProcessGuid="0"*32), dict(ProcessId=92),
                            dict(Provider="Other provider"), dict(Image=r"C:\Other\assemble.exe"),
                            dict(TargetFilename=r"D:\Unrelated\delivery.7z")):
            variants.append(initial[:-1]+[event(10, name="delivery.7z", **patch_attrs)])
        for n, rows in enumerate(variants):
            with self.subTest(variant=n):
                self.path = self.path.with_name(f"variant{n}.sqlite")
                self.create(rows)
                result = leads.scan(self.path)
                self.assertNotIn("writes-before-archive", [l["rule"] for l in result["leads"]])

    def test_sysmon_grouping_and_bounds(self):
        self.create([event(i, 8, SourceImage=r"C:\Lab\helper.exe", TargetImage=r"C:\Lab\canvas.exe")
                     for i in range(18)] + [event(23, 10, TargetImage=r"C:\Lab\canvas.exe"),
                                            event(24, 25)])
        data = leads.scan(self.path)
        row, = [r for r in data["leads"] if r["rule"] == "create-remote-thread"]
        self.assertEqual(len(row["records"]), 12)
        self.assertEqual(row["records"][-1]["id"], 18)
        self.assertIn("18 Sysmon", row["summary"])
        counts = {r["code"]: r["count"] for r in data["telemetry"] if r["provider"] == "Sysmon"}
        self.assertEqual((counts[8], counts[10], counts[25], counts[1]), (18, 1, 1, 0))
        self.assertNotIn("security-process-access", [r["rule"] for r in data["leads"]])

    def test_group_limits_cannot_hide_other_rules_or_skip_warning(self):
        self.create(burst())

        def common(db, emit, check):
            for _ in range(100):
                emit("frequent", "Common", "Observed", "Verify", [1])
            emit("rare", "Uncommon", "Observed", "Verify", [2])

        def over_limit(db, emit, check):
            emit("unfinished", "Partial", "Observed", "Verify", [3])
            raise leads.CoverageLimit("Source too large.")

        with patch.object(leads, "_detectors", return_value=[("Core", common), ("Excess", over_limit)]):
            report = leads.scan(self.path)
            self.assertEqual(report["total"], 101)
            self.assertEqual(len(report["leads"]), leads.GROUP_LIMIT)
            self.assertEqual({l["rule"] for l in report["leads"]}, {"frequent", "rare"})
            self.assertTrue(report["groups"][1]["skipped"])
            self.assertTrue(any("Excess skipped" in s for s in report["warnings"]))

    def test_cancel_cannot_publish_partial_report(self):
        started, proceed = threading.Event(), threading.Event()

        def wait(*, progress, stopped):
            started.set()
            proceed.wait(3)
            return {"partial": True}

        reviews = jobs.Searches()
        job = reviews.start("one", wait)["job"]
        self.assertTrue(started.wait(2))
        with self.assertRaises(ValueError):
            reviews.start("two", wait)
        self.assertEqual(reviews.action("one", job, "cancel")["status"], "cancelling")
        proceed.set()
        for _ in range(300):
            data = reviews.action("one", job, "status")
            if data["status"] == "cancelled":
                break
            time.sleep(.01)
        self.assertEqual(data["status"], "cancelled")
        self.assertIsNone(data["result"])
        with self.assertRaises(ValueError):
            reviews.report("one", job)
