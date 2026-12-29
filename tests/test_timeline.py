import csv
import io
import json
import os
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import __version__, case, sample, sample_registry, timeline
from strata.manager import default_library, picker, readonly
from strata.web import query


class TimelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        folder = Path(tmp.name)
        cls.path = folder / "Northwind.sqlite"
        sample.generate(folder / "sample")
        case.build(folder / "sample", cls.path, demo=True)

    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        original = readonly(self.path)
        try:
            original.backup(self.db)
        finally:
            original.close()

    def page(self, **args):
        return query(self.db, "timeline", args)

    def test_time_coverage_uses_indexed_instants_only(self):
        all_rows = timeline.histogram(self.db, {})
        for scope in ("undated", "dated"):
            options = {"time_scope": scope}
            page = self.page(**options)
            hist = timeline.histogram(self.db, options)
            self.assertGreater(page["total"], 0)
            self.assertEqual(page["total"], all_rows[scope])
            self.assertEqual(hist[scope], all_rows[scope])
            self.assertEqual(hist["dated"] + hist["undated"], all_rows[scope])
            self.assertTrue(all(bool(r["time"]) == (scope == "dated") for r in page["records"]))
        for options in ({"time_scope": "unknown"}, {"time_scope": "undated", "start": "2026-01-01T00:00"},
                        {"time_scope": "undated", "end": "2026-01-01T00:00"}):
            with self.assertRaises(ValueError):
                self.page(**options)
            with self.assertRaises(ValueError):
                timeline.histogram(self.db, options)
            with self.assertRaises(ValueError):
                b"".join(timeline.export(self.db, options, "csv"))

    def test_windows_event_family_and_log_coverage(self):
        self.assertEqual(self.page(family="Logon", event_id="4624")["total"], 2)
        row, = self.page(family="Logon", event_id="4624", principal="Casey")["records"]
        record = json.loads(row["details"])["Record ID"]
        self.assertEqual(self.page(record_id=str(record), event_id="4624")["total"], 1)
        self.assertEqual(self.page(record_id=str(record+1), event_id="4624")["total"], 0)
        self.assertEqual(self.page(record_id=str(record-1))["total"], 0)
        with self.assertRaises(ValueError):
            self.page(record_id="0")
        self.assertEqual(self.page(family="RDP", event_id="4624")["total"], 0)
        with self.assertRaises(ValueError):
            self.page(family="invalid")
        logs = [s for s in case.summary(self.db)["sources"] if s["kind"] == case.EVENTS]
        log, = (s for s in logs if s["path"] == "Security.evtx")
        scheduler, = (s for s in logs if "TaskScheduler" in s["path"])
        self.assertEqual(scheduler["log_range"]["decoded"], 7)
        self.assertEqual(scheduler["n"], 6)
        self.assertEqual(self.page(activity="tasks")["total"], 10)
        self.assertEqual(self.page(family="Task", activity="tasks")["total"], 6)
        self.assertEqual(self.page(principal=r"NORTHWIND\Robin", kind=case.TASK_XML)["total"], 2)
        self.assertEqual(log["log_range"]["decoded"], 11)
        self.assertEqual(self.page(event_id="4688", activity="launch")["total"], 3)
        self.assertEqual(log["log_range"]["earliest"], log["first"])
        self.db.execute("DROP TABLE log_ranges")
        self.assertNotIn("log_range", next(s for s in case.summary(self.db)["sources"] if s["kind"] == case.EVENTS))

    def report(self, **args):
        return json.loads(b"".join(timeline.export(self.db, args, "json")))

    def csv(self, **args):
        data = b"".join(timeline.export(self.db, args, "csv")).decode("utf-8-sig")
        return list(csv.DictReader(io.StringIO(data)))

    def test_registry_search_roles_and_time_semantics(self):
        rows = self.page(activity="registry")["records"]
        self.assertEqual(len(rows), 4)
        self.assertEqual(len({r["entity"] for r in rows}), 4)
        self.assertTrue(all(r["time"] is None for r in rows))
        self.assertEqual(self.page(activity="registry", start="2026-03-12T00:00:00")["total"], 0)
        self.assertEqual(self.page(kind=case.STARTUP, activity="launch")["total"], 0)
        self.assertEqual(self.page(kind=case.SERVICES, principal="localsystem")["total"], 1)
        self.assertEqual(self.page(kind=case.PROFILES, principal=sample_registry.SID)["total"], 1)
        self.assertEqual(self.page(kind=case.PROFILES, principal="Casey")["total"], 0)
        self.assertEqual(self.page(kind=case.STARTUP, registry_q=r"users\casey")["total"], 1)
        self.assertEqual(self.page(kind=case.STARTUP, registry_q="Tools/example.exe")["total"], 1)
        self.assertEqual(self.page(kind=case.SERVICES, registry_filter="Disabled")["total"], 0)
        self.assertEqual(self.page(kind=case.SERVICES, registry_filter="Automatic")["total"], 1)
        self.assertEqual(self.page(kind=case.SERVICES, registry_q="EXAMPLESERVICE")["total"], 1)
        self.assertEqual(self.page(kind=case.STARTUP, registry_filter="User")["total"], 1)
        self.assertEqual(self.page(kind=case.STARTUP, registry_filter="Machine")["total"], 1)
        self.assertEqual(self.page(kind=case.STARTUP, registry_q="' OR 1=1")["total"], 0)

    def test_registry_export_keeps_key_time_separate_and_matches_selection(self):
        args = dict(kind=case.STARTUP, registry_sort="modified", registry_q="RUN")
        with patch.object(timeline, "PAGE_SIZE", 1):
            a, = self.page(**args)["records"]
            b, = self.page(offset=1, **args)["records"]
            export = self.report(**args)
            self.assertEqual(export["filters"], args)
            self.assertEqual([r["id"] for r in export["records"]], [a["id"], b["id"]])
            csv_rows = self.csv(**args)
        self.assertEqual([r["time"] for r in csv_rows], ["", ""])
        first, second = [json.loads(r["details"])["Key last write (UTC)"] for r in csv_rows]
        self.assertGreater(first, second)
        self.assertTrue(all(r["source"] and len(r["sha256"]) == 64 and r["locator"] for r in csv_rows))
        self.assertEqual(self.page(kind=case.PROFILES, registry_sort="name")["total"], 1)

    def test_registry_filter_rejects_invalid_scopes(self):
        for args in (dict(registry_q="Tools"), dict(kind=case.EVENTS, registry_sort="name"),
                     dict(kind=case.STARTUP, registry_filter="Manual"),
                     dict(kind=case.PROFILES, registry_sort="time"),
                     dict(kind=case.SERVICES, registry_q="x" * 513)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.page(**args)

    def test_historical_names_and_reference(self):
        rows = self.page(q="pLANNING/Budget", status="reconstructed", kind="USN Journal")
        self.assertEqual(rows["total"], 4)
        event = rows["records"][0]
        self.assertEqual(event["historical_path"], r"\Planning\Budget draft.xlsx")
        group, = query(self.db, "file", {"id": event["id"]})
        self.assertEqual(group["name"], "Budget Q1.xlsx")
        self.assertEqual(self.page(file=group["id"]), self.page(reference="008:03"))
        self.assertEqual(self.page(reference="8:3")["total"], 7)
        self.assertEqual(self.page(reference="8:4")["total"], 0)
        self.assertEqual(self.page(q="%")["total"], 0)

    def test_inclusive_time_range_and_nulls(self):
        second = "2026-03-12T09:12:41"
        last = second + ".9999999Z"
        self.db.execute("UPDATE events SET time=? WHERE action=? AND entity=?",
                        (last, "Rename · new name", "ntfs:8:3"))
        rows = self.page(start=second, end=second)["records"]
        self.assertEqual([a["time"] for a in rows], [second + ".0000000Z", last])
        self.assertEqual(self.page(start="2026-03-12T09:12:42", reference="8:3")["total"], 2)
        self.assertEqual(self.page(end="2026-03-12T10:00", kind="MFT")["total"], 0)
        self.assertIsNone(self.page()["records"][-1]["time"])

    def test_invalid_filters(self):
        for args in ({"reference": "8"}, {"reference": "1:65536"}, {"start": "bad"},
                     {"reference": "281474976710656:1"}, {"kind": "unrecognized"},
                     {"event_id": "65536"}, {"event_id": "4624,"}, {"ip": "invalid"},
                     {"event_id": "1,"*16+"1"}, {"principal": "   "},
                     {"status": "not available"}, {"activity": "unsupported"},
                     {"start": "2026-03-12T09:00", "end": "2026-03-12T08:59"}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.page(**args)

    def test_demo_event_advanced_filters(self):
        single, = self.page(event_id="4624", principal="Casey", ip="192.0.2.18")["records"]
        self.assertEqual(single["kind"], case.EVENTS)
        self.assertEqual(json.loads(single["details"])["Event ID"], 4624)
        inputs = {"event_id": "4625, 4624", "principal": r"northwind\CASEY",
                  "ip": "::ffff:192.0.2.18", "detail": "0x5a"}
        self.assertEqual(self.page(**inputs)["records"], [single])
        self.assertEqual(self.report(**inputs)["records"][0]["id"], single["id"])
        self.assertEqual(self.page(event_id="4625")["total"], 0)
        self.assertEqual(self.page(principal="Case")["total"], 0)
        self.assertEqual(self.page(ip="192.0.2.1")["total"], 0)
        process, = self.page(kind=case.MEMORY, detail="1044")["records"]
        self.assertEqual(process["source"], "demo-pslist.csv")
        self.assertEqual(process["action"], "Memory process observed")
        self.assertEqual(process["time"], "2026-03-12T09:10:00.0000000Z")

    def test_combined_reasons_and_undated_references(self):
        self.db.execute("UPDATE events SET action='File deleted + Close' WHERE action='Close'")
        self.assertEqual(self.page(activity="delete")["total"], 1)
        self.assertEqual(self.page(activity="modify")["total"], 2)
        self.assertEqual(self.page(activity="bin")["total"], 1)
        self.assertEqual(self.page(activity="references")["total"], 4)
        self.assertEqual(self.page(activity="snapshot", status="snapshot")["total"], 10)

    def test_export_preserves_metadata_and_handles_csv_cells(self):
        self.db.execute("UPDATE events SET name=? WHERE entity='ntfs:8:3'", (' =1+1,"abc"\n',))
        report = self.report(reference="08:03", activity="rename")
        self.assertEqual(report["strata"], __version__)
        self.assertEqual(report["filters"], {"reference": "8:3", "activity": "rename"})
        sources = report["case"]["sources"]
        self.assertEqual(sum(s["kind"] not in case.EXTRA for s in sources), 34)
        profile, = [s for s in sources if s["kind"] == case.network_profiles.KIND]
        self.assertEqual((profile["n"], profile["undated"]), (1, 1))
        zone, = [s for s in sources if s["kind"] == case.clock_settings.WINDOWS]
        self.assertEqual(zone["n"], 1)
        names, = [s for s in sources if s["kind"] == case.configured_names.WINDOWS]
        self.assertEqual(names["n"], 1)
        self.assertCountEqual([s["kind"] for s in sources if s["kind"] in case.EXTRA],
                              [case.device_history.BAGS, case.device_history.SYSTEM])
        a, b = report["records"]
        self.assertEqual(a["name"], ' =1+1,"abc"\n')
        self.assertIsInstance(a["details"], dict)
        self.assertEqual(len(a["sha256"]), 64)
        self.assertNotEqual(a["historical_path"], b["historical_path"])
        first, second = self.csv(reference="8:3", activity="rename")
        self.assertEqual(first["name"], "'" + a["name"])
        self.assertEqual(second["locator"], b["locator"])
        self.assertEqual(json.loads(first["details"]), a["details"])

    def test_export_spans_pages_and_batches(self):
        self.db.executemany("""INSERT INTO events(source_id,entity,name,path,action,time,details)
            VALUES(1,'ntfs:400:4','name','name','File created',?,?)""",
            [("2026-03-12T00:00:00.0000000Z", json.dumps({"text": "a" * 1050}))]
            * (timeline.PAGE_SIZE + 1))
        args = {"reference": "400:4"}
        page = self.page(**args)
        args["offset"] = page["page_size"]
        final = self.page(**args)
        self.assertEqual(len(final["records"]), 1)
        ids = [r["id"] for r in page["records"] + final["records"]]
        self.assertEqual(ids, sorted(set(ids)))
        report = self.report(**args)
        self.assertNotIn("offset", report["filters"])
        self.assertEqual(ids, [r["id"] for r in report["records"]])
        self.assertEqual(ids, [int(r["id"]) for r in self.csv(**args)])

    def test_older_case_and_empty_exports(self):
        self.db.execute("DROP TABLE historical")
        self.assertEqual(self.page(q="draft")["total"], 3)
        self.assertEqual(self.report(status="reconstructed")["records"], [])
        self.assertEqual(self.csv(q="missing.txt"), [])


class BundleTests(unittest.TestCase):
    @patch.dict(os.environ, {"STRATA_STANDALONE": "1"})
    @patch("strata.manager.subprocess.run")
    @patch("strata.manager.sys.platform", "win32")
    def test_portable_storage_and_picker(self, run):
        with TemporaryDirectory() as home, patch.object(Path, "home", return_value=Path(home)):
            self.assertEqual(default_library(), Path(home) / "STRATA Cases")
        run.return_value.returncode = 0
        run.return_value.stdout = b'"test.E01"'
        self.assertEqual(picker("image"), "test.E01")
        self.assertEqual(run.call_args.args[0][1:], ["-I", "-B", "-m", "strata.dialogs", "image"])
