"""Exact Windows log and provider selection across all timeline surfaces."""
import csv
import io
import json
import sqlite3
import unittest

from strata import case, sample_evtx, timeline
from strata.web import query


SECURITY = "Microsoft-Windows-Security-Auditing"
TIME = "2026-03-12T08:00:15.9999999Z"


class LogFilterTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('Synthetic log review',1)")
        # Two acquisitions can have the same label, provider and event record ID.
        self.one = case.ingest(self.db, case.EVENTS, "Security.evtx",
                               lambda: io.BytesIO(sample_evtx.generate()))
        extra = (41, 4688, (("NewProcessName", r"C:\Tools\demo.exe"),), TIME)
        self.two = case.ingest(self.db, case.EVENTS, "Security.evtx",
                               lambda: io.BytesIO(sample_evtx.generate((*sample_evtx.DEMO, extra))))
        self.empty = self.source(case.EVENTS)
        self.non_log = self.source(case.MEMORY)
        self.add(self.non_log, SECURITY)

    def source(self, kind):
        return self.db.execute("INSERT INTO sources(kind,path,sha256) VALUES (?,?,?)",
                               (kind, "Fixture", "c" * 64)).lastrowid

    def add(self, source, provider, when=TIME, **overrides):
        fields = {"Provider": provider, "Event ID": 4624, "Record ID": 40, "Category": "Logon", **overrides}
        return self.db.execute(
            "INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details) "
            "VALUES (?,?,?,?,?,?,?,?,?)", (source, "fixture", "Casey", "casey", "Casey",
                                           "Test observation", when, "record", json.dumps(fields))
        ).lastrowid

    def index(self):
        case.build_paths(self.db)
        self.db.create_function("fold", 1, str.casefold)
        self.db.executescript(case.INDEXES)
        self.db.execute("PRAGMA query_only=ON")

    def page(self, **filters):
        return query(self.db, "timeline", filters)

    def histogram(self, **filters):
        return query(self.db, "histogram", filters)

    def test_source_distinguishes_duplicate_labels_and_record_ids(self):
        self.index()
        self.assertEqual(self.page(log_source=self.one)["total"], 1)
        self.assertEqual(self.page(log_source=str(self.two))["total"], 2)
        self.assertEqual(self.histogram(log_source=self.two)["dated"], 2)
        self.assertEqual(self.page(log_source=self.empty)["total"], 0)
        self.assertEqual(self.histogram(log_source=self.empty)["bins"], [])
        a, = self.page(log_source=self.one, record_id="40")["records"]
        b, = self.page(log_source=self.two, record_id="40")["records"]
        self.assertEqual(a["source"], b["source"])
        self.assertEqual(a["locator"], b["locator"])
        self.assertNotEqual(a["sha256"], b["sha256"])
        self.assertEqual(self.page(log_source=self.one, record_id="41")["total"], 0)
        self.assertEqual(self.page(log_source=self.two, kind=case.MEMORY)["total"], 0)

    def test_provider_is_exact_and_casefolded_only_for_windows_events(self):
        log = self.source(case.EVENTS)
        expected = self.add(log, "Straße_100%")
        self.add(log, "Straße_100% extra")
        self.add(log, "StraßeA100B")
        self.add(log, 23)
        self.add(log, None)
        self.add(log, ["Private"])
        self.add(log, "x" * 256)
        self.index()
        match, = self.page(provider="STRASSE_100%")["records"]
        self.assertEqual(match["id"], expected)
        self.assertEqual(json.loads(match["details"])["Provider"], "Straße_100%")
        self.assertEqual(self.page(provider="X" * 256)["total"], 1)
        self.assertEqual(self.page(provider=SECURITY.lower())["total"], 3)
        self.assertEqual(self.histogram(provider=SECURITY)["dated"], 3)
        self.assertEqual(self.page(provider=SECURITY, kind=case.MEMORY)["total"], 0)
        for text in ("23", '["Private"]', "Security", SECURITY + " ", "' OR 1=1 --"):
            with self.subTest(provider=text):
                self.assertEqual(self.page(provider=text)["total"], 0)

    def test_filters_intersect_with_event_fields_and_inclusive_times(self):
        self.index()
        args = dict(log_source=str(self.two), provider=SECURITY.swapcase(), event_id="4624,4688",
                    family="Logon", principal=r"northwind\casey", ip="192.0.2.18", record_id="40",
                    start=TIME[:19], end=TIME[:19])
        self.assertEqual(self.page(**args)["total"], 1)
        self.assertEqual(self.histogram(**args)["dated"], 1)
        for change in (dict(event_id="4688"), dict(provider="Other"), dict(log_source=str(self.empty))):
            with self.subTest(change=change):
                self.assertEqual(self.page(**(args | change))["total"], 0)
                self.assertEqual(self.histogram(**(args | change))["dated"], 0)
        self.assertEqual(self.page(log_source=self.two, provider=SECURITY, q="demo.exe")["total"], 1)

    def test_bad_siblings_cannot_break_matching_or_be_coerced_to_identifiers(self):
        log = self.empty
        expected = self.add(log, "Fixture", **{"Event ID": 1, "Record ID": 1},
                            TargetUserName="Casey", IpAddress="192.0.2.10")
        for value in (True, 1.0, "1", None, [1], {}):
            self.add(log, value, **{"Event ID": value, "Record ID": value},
                     Category=value, TargetUserName=value, IpAddress=value)
        # Simulate damage in an existing indexed case, after path reconstruction.
        damaged = [(raw, self.add(log, "Broken"))
                   for raw in ("{", '["Casey"]', "null", "false", None, '{"Provider":"\\ud800"}')]
        self.index()
        self.db.execute("PRAGMA query_only=OFF")
        self.db.executemany("UPDATE events SET details=? WHERE id=?", damaged)
        self.db.execute("PRAGMA query_only=ON")
        for key, value in (("provider", "Fixture"), ("event_id", "1"), ("record_id", "1"),
                           ("family", "Logon"), ("principal", "Casey"), ("ip", "192.0.2.10")):
            with self.subTest(key=key):
                args = {"log_source": log, key: value}
                self.assertEqual([r["id"] for r in self.page(**args)["records"]], [expected])
                self.assertEqual(self.histogram(**args)["dated"], 1)
                report = json.loads(b"".join(timeline.export(self.db, args, "json")))
                self.assertEqual([r["id"] for r in report["records"]], [expected])
        self.assertEqual(self.page(log_source=log, principal="True")["total"], 0)

    def test_record_id_is_exact_across_unsigned_64_bit_range(self):
        ids = (1, 2**53 + 1, 2**63 - 1, 2**63, 2**63 + 1, 2**64 - 2, 2**64 - 1)
        expected = {n: self.add(self.empty, "Fixture", **{"Record ID": n}) for n in ids}
        self.index()
        for number, row_id in expected.items():
            with self.subTest(number=number):
                args = dict(log_source=self.empty, record_id=str(number).zfill(20))
                row, = self.page(**args)["records"]
                self.assertEqual(row["id"], row_id)
                self.assertEqual(self.histogram(**args)["dated"], 1)
                report = json.loads(b"".join(timeline.export(self.db, args, "json")))
                record, = report["records"]
                self.assertEqual(record["details"]["Record ID"], number)
                csv_text = b"".join(timeline.export(self.db, args, "csv")).decode("utf-8-sig")
                record, = csv.DictReader(io.StringIO(csv_text))
                self.assertEqual(json.loads(record["details"])["Record ID"], number)

    def test_event_queries_narrow_by_source_before_reading_json(self):
        self.index()
        filters = dict(log_source=self.two, provider=SECURITY, event_id="4624", family="Logon", record_id="40")
        for times_only in (False, True):
            sql, _, params, _ = timeline._filter(self.db, filters, times_only=times_only)
            steps = [row[3] for row in self.db.execute("EXPLAIN QUERY PLAN " + sql, params)]
            self.assertTrue(any("by_source" in step for step in steps), steps)
            self.assertFalse(any(step.startswith("SCAN e ") for step in steps), steps)

    def test_paging_histogram_and_exports_use_one_selection(self):
        other = self.source(case.EVENTS)
        ids = [self.add(other, "Fixture") for _ in range(timeline.PAGE_SIZE + 1)]
        ids.append(self.add(other, "FIXTURE", None))
        self.add(other, "Other")
        self.add(self.source(case.EVENTS), "Fixture")
        self.index()
        args = dict(log_source=str(other), provider="Fixture")
        first = self.page(**args)
        tail = self.page(**args, offset=timeline.PAGE_SIZE)
        self.assertEqual(first["total"], len(ids))
        self.assertEqual([r["id"] for r in first["records"] + tail["records"]], ids)
        distribution = self.histogram(**args)
        self.assertEqual((distribution["dated"], distribution["undated"]), (len(ids) - 1, 1))
        options = dict(args, offset=timeline.PAGE_SIZE)
        report = json.loads(b"".join(timeline.export(self.db, options, "json")))
        self.assertEqual(report["filters"], dict(log_source=other, provider="Fixture"))
        self.assertEqual([r["id"] for r in report["records"]], ids)
        text = b"".join(timeline.export(self.db, options, "csv")).decode("utf-8-sig")
        self.assertEqual([int(r["id"]) for r in csv.DictReader(io.StringIO(text))], ids)

    def test_invalid_input_never_broadens_query_or_starts_download(self):
        self.index()
        invalid = {
            "log_source": (0, -1, True, 1.0, "", "1x", "١", "+1", "1 OR 1=1", str(2**63), 9999, self.non_log),
            "provider": (23, False, "", "  ", "name\n", "a\x00b", "a\x7fb", "a" * 257),
            "event_id": (False, "", 0, 1, None, [], "65536", "1,"),
            "record_id": (False, "", 0, 1, None, [], "0", str(2**64), "-1", "1.0", "١"),
            "family": (False, "", None, [], "Incorrect"),
            "principal": (False, "", None, [], " "),
            "ip": (False, "", None, [], " "),
        }
        for key, values in invalid.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    args = {key: value}
                    with self.assertRaises(ValueError):
                        self.page(**args)
                    with self.assertRaises(ValueError):
                        self.histogram(**args)
                    for fmt in ("json", "csv"):
                        with self.assertRaises(ValueError):
                            timeline.export(self.db, args, fmt)
