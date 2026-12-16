import json
import sqlite3
import unittest
from datetime import datetime, timedelta

from strata import case, timeline


class HistogramTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.executemany("INSERT INTO sources(id,kind) VALUES(?,?)",
                            [(1, "USN Journal"), (2, "MFT"), (3, case.EVENTS)])
        self.db.execute("CREATE INDEX by_time ON events(time) WHERE time IS NOT NULL")
        self.db.execute("CREATE INDEX chronology ON events(time IS NULL,time,id)")
        self.db.execute("CREATE INDEX by_source ON events(source_id)")

    def add(self, when, source=1, **fields):
        action = {1: "File created", 2: "File record snapshot", 3: "Logon succeeded"}[source]
        self.db.execute("""INSERT INTO events(source_id,entity,path,time,action,details)
                           VALUES(?, 'ntfs:9:3', 'Demo.txt', ?, ?, ?)""", (source, when, action, json.dumps(fields)))

    def test_empty_and_undated(self):
        self.assertEqual(timeline.histogram(self.db, {}), {"bins": [], "peak": 0, "dated": 0, "undated": 0})
        self.add(None, source=2)
        for filters in ({}, {"kind": "MFT"}):
            self.assertEqual(timeline.histogram(self.db, filters),
                             {"bins": [], "peak": 0, "dated": 0, "undated": 1})
        self.assertEqual(timeline.histogram(self.db, {"start": "2023-02-03"})["undated"], 0)

    def test_whole_second_endpoints_and_offset(self):
        second = "2024-01-02T03:04:05"
        self.add(second + ".0000000Z")
        self.add(second + ".9999999Z")
        self.add("2024-01-02T03:04:06.0000000Z")
        self.add(None)
        args = {"start": second, "end": second, "offset": 5000}
        self.db.execute("PRAGMA query_only=ON")
        for extra in ({}, {"activity": "create"}):
            self.assertEqual(timeline.histogram(self.db, {**args, **extra}),
                             {"bins": [{"start": second, "end": second, "count": 2}],
                              "dated": 2, "undated": 0, "peak": 2})

    def test_gap_and_pre_epoch_dates(self):
        self.add("1970-01-01T00:00:01.0000000Z")
        self.add("1969-12-31T23:59:59.9999999Z")
        self.add(None)
        for filters in ({}, {"reference": "9:3"}):
            result = timeline.histogram(self.db, filters)
            self.assertEqual([b["count"] for b in result["bins"]], [1, 0, 1])
            self.assertEqual((result["peak"], result["dated"], result["undated"]), (1, 2, 1))

    def test_bounded_equal_bins_round_trip_to_timeline_filters(self):
        origin = datetime(2020, 8, 31, 23, 59)
        for i in range(250, -1, -1):
            self.add((origin + timedelta(seconds=i * i)).isoformat() + ".9999999Z")
        self.add(None, source=2)
        self.db.execute("PRAGMA query_only=ON")
        result = timeline.histogram(self.db, {"offset": 75})
        self.assertEqual(result["dated"], 251)
        self.assertEqual(result["undated"], 1)
        self.assertEqual(result, timeline.histogram(self.db, {"q": "demo"}))
        self.assertLessEqual(len(result["bins"]), 64)
        widths = set()
        previous = None
        for b in result["bins"]:
            start, end = (datetime.fromisoformat(b[k]) for k in ("start", "end"))
            widths.add(end - start)
            if previous:
                self.assertEqual(start, previous + timedelta(seconds=1))
            previous = end
            self.assertEqual(b["count"], timeline.page(self.db, b)["total"])
        self.assertEqual(len(widths), 1)
        self.assertEqual(result["peak"], max(b["count"] for b in result["bins"]))

    def test_event_and_historical_filters(self):
        self.db.execute("CREATE TABLE historical(event_id INTEGER PRIMARY KEY, path, status, explanation)")
        self.add("2023-09-01T00:00:00.0000000Z")
        self.db.execute("INSERT INTO historical VALUES (1, 'original.txt', 'reconstructed', NULL)")
        self.add("2023-09-02T00:00:00.0000000Z", source=3,
                 **{"Event ID": 4624, "Category": "Logon", "TargetUserName": "User", "IpAddress": "192.0.2.4"})
        self.add(None, source=3, **{"Event ID": 4625})
        args = {"event_id": "4624", "family": "Logon", "principal": "USER", "ip": "192.0.2.4"}
        self.assertEqual(timeline.histogram(self.db, args)["dated"], 1)
        self.assertEqual(timeline.histogram(self.db, dict(args, ip="192.0.2.5"))["bins"], [])
        self.assertEqual(timeline.histogram(self.db, {"q": "original", "status": "reconstructed"})["dated"], 1)

    def test_bad_filters(self):
        for filters in ({"start": "bad"}, {"end": "2024-01-01T09:00:00+01:00"},
                        {"start": "2024-01-03", "end": "2024-01-02"}, {"event_id": "bad"}, {"reference": "5"}):
            with self.subTest(filters=filters), self.assertRaises(ValueError):
                timeline.histogram(self.db, filters)
