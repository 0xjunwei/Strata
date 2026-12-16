"""Recorded computer names scope Windows events without inferring host aliases."""
import csv
import io
import json
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import assistant, case, evtx, timeline
from tests.test_evtx_visibility import SECURITY


STAMP = "2026-02-03T10:11:12.0000000Z"


class HostFilterTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "review.sqlite"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('Synthetic host review', 1)")
        self.db.executemany("INSERT INTO sources(kind,path) VALUES (?,?)", [
            (case.EVENTS, "Security.evtx"), (case.EVENTS, "ForwardedEvents.evtx"),
            (case.MEMORY, "processes.csv"), (case.EVENTS, "System.evtx")])

    def add(self, computer, source=1, *, when=STAMP, meta=None):
        details = meta or {"Computer": computer, "Provider": SECURITY, "Event ID": 4624, "Record ID": 5,
                           "Category": "Logon", "TargetUserName": "Ada"}
        return self.db.execute(
            """INSERT INTO events(source_id, entity, name, folded, path, action, time, locator, details)
               VALUES (?, 'fixture', 'Ada', 'ada', 'Ada', 'Observation', ?, 'example', ?)""",
            (source, when, json.dumps(details))).lastrowid

    def index(self):
        case.build_paths(self.db)
        self.db.create_function("fold", 1, str.casefold)
        self.db.executescript(case.INDEXES)
        self.db.commit()

    def test_only_exact_recorded_windows_computers_match(self):
        first, second = self.add("Desk"), self.add("DESK", 2)
        long_name = self.add("desk.example")
        self.add("desk.example.")
        self.add("Desk", 3)
        self.add(None, meta={"WorkstationName": "Desk", "TargetServerName": "Desk"})
        special = self.add("Lab_100%")
        self.add("LabA100B")
        international = self.add("BÜRO")
        self.add("büro")
        longest = self.add("A" * 255)
        for bad in (True, 1, ["Desk"], {}, None, "Desk\x00tail"):
            self.add(bad)
        broken = self.add("Desk")
        self.index()
        self.db.execute("UPDATE events SET details='{' WHERE id=?", (broken,))
        for value, expected in (("dEsK", [first, second]), ("desk.example", [long_name]),
                                ("lab_100%", [special]), ("bÜro", [international]), ("a" * 255, [longest]),
                                ("DES", []), ("1", []), ('["Desk"]', []), ("'OR'1'='1", [])):
            with self.subTest(computer=value):
                page = timeline.page(self.db, {"computer": value})
                self.assertEqual([row["id"] for row in page["records"]], expected)

    def test_filter_survives_paging_histogram_exports_and_private_preview(self):
        name = "Desk.example"
        expected = [self.add(name) for _ in range(timeline.PAGE_SIZE)]
        expected.append(self.add(name.upper(), when=None))
        self.add(name, 2)
        self.add("Desk")
        self.index()
        filters = dict(computer=name.lower(), log_source=1, provider=SECURITY, family="Logon",
                       event_id="4624", principal="Ada", offset=timeline.PAGE_SIZE)
        page = timeline.page(self.db, filters)
        self.assertEqual(page["total"], len(expected))
        self.assertEqual([r["id"] for r in page["records"]], expected[-1:])
        hist = timeline.histogram(self.db, filters)
        self.assertEqual((hist["dated"], hist["undated"]), (timeline.PAGE_SIZE, 1))
        text = b"".join(timeline.export(self.db, filters, "csv")).decode("utf-8-sig")
        self.assertEqual([int(r["id"]) for r in csv.DictReader(io.StringIO(text))], expected)
        report = json.loads(b"".join(timeline.export(self.db, filters, "json")))
        self.assertEqual([r["id"] for r in report["records"]], expected)
        self.assertEqual(report["filters"]["computer"], name.lower())
        self.assertEqual(report["records"][-1]["details"]["Computer"], name.upper())
        selection = dict(scope="timeline", filters=filters)
        snapshot = assistant.preview(self.path, None, selection)
        self.assertEqual(snapshot["matched"], len(expected))
        self.assertEqual([r["id"] for r in snapshot["records"]], expected[-1:])
        self.assertNotIn(name.lower(), json.dumps(snapshot).lower())
        with self.assertRaises(ValueError):
            assistant.preview(self.path, None, dict(selection, filters={"computer": "Missing"}))

    def test_invalid_filter_never_widens_the_scope(self):
        self.add("Desk")
        self.index()
        for bad in (None, True, 0, [], {}, "", " ", "-", " Desk", "Desk ", "A B", "A\tB",
                    "A\nB", "A\u00a0B", "A\x00B", "x" * 256):
            args = {"computer": bad}
            with self.subTest(computer=bad):
                with self.assertRaises(ValueError):
                    timeline.page(self.db, args)
                with self.assertRaises(ValueError):
                    timeline.histogram(self.db, args)
                for fmt in ("csv", "json"):
                    with self.assertRaises(ValueError):
                        timeline.export(self.db, args, fmt)
                with self.assertRaises(ValueError):
                    assistant.preview(self.path, None, dict(scope="timeline", filters=args))
        with patch.object(assistant.providers, "complete", return_value='{"computer":"Desk"}'):
            with self.assertRaisesRegex(ValueError, "valid filter"):
                assistant._plan({}, {"question": "Review this host"})

    def test_name_change_matches_recorded_computer_only(self):
        event = evtx.compact(dict(provider="EventLog", event_id=6011, channel="System",
                                  computer="Recorder.example", record_id=7, time=STAMP,
                                  data={"Data": ["OLD-DESK", "NEW-DESK"]}))
        self.assertIsNotNone(event)
        self.assertEqual(event["meta"]["Category"], "Host")
        self.assertEqual((event["meta"]["PreviousName"], event["meta"]["NewName"]), ("OLD-DESK", "NEW-DESK"))
        change = self.add("Recorder.example", 4, meta=event["meta"])
        self.add("Recorder.example")
        self.index()
        args = dict(computer="RECORDER.EXAMPLE", family="Host", event_id="6011")
        row, = timeline.page(self.db, args)["records"]
        self.assertEqual(row["id"], change)
        self.assertEqual(timeline.histogram(self.db, args)["dated"], 1)
        self.assertEqual(assistant.preview(self.path, None, dict(scope="timeline", filters=args))["matched"], 1)
        for name in ("OLD-DESK", "NEW-DESK", "Recorder"):
            filters = dict(args, computer=name)
            self.assertEqual(timeline.page(self.db, filters)["total"], 0)
            with self.assertRaises(ValueError):
                assistant.preview(self.path, None, dict(scope="timeline", filters=filters))
        for family in ("Logon", "RDP", "Process", "Clock"):
            self.assertEqual(timeline.page(self.db, dict(args, family=family))["total"], 0)
