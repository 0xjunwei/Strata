"""Computer-name review handles copies, failed imports and legacy cases."""
import csv
import io
import json
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch

from strata import case, hosts, log_coverage


STAMP = "2026-01-01T01:02:03.0000007Z"


class NamesTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES('Review',0)")

    def source(self, sid, names, path="System.evtx"):
        self.db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES(?,?,?,?)", (sid, case.EVENTS, path, "d"*64))
        tally = log_coverage.Tally()
        for i, name in enumerate(names):
            tally.add("EventLog", 6011, STAMP, 2**64-1-i, "Computer name change recorded", computer=name)
        tally.save(self.db, sid, {"decoded": len(names), "first": STAMP, "last": STAMP})

    def change(self, key, **updates):
        meta = {"Event ID": 6011, "Record ID": 2**64-key, "Computer": "NEW.lab",
                "Channel": "System", "Provider": "EventLog", "Category": "Host",
                "PreviousName": "OLD", "NewName": "NEW", **updates}
        self.db.execute("INSERT INTO events(id,source_id,action,time,details) VALUES(?,1,?,?,?)",
                        (key, "Computer name change recorded", STAMP, json.dumps(meta)))

    def test_distinct_names_remain_separate_per_log(self):
        self.source(1, ["PC", "pc", "PC.lab", "", "pc.lab."])
        self.source(2, ["pc", "-", None])
        data = hosts.page(self.db, {})
        self.assertEqual((data["total"], data["name_count"], data["unknown"]), (4, 3, 3))
        self.assertEqual(data["source_count"], 2)
        self.assertEqual([(r["computer"], r["source_id"], r["indexed"]) for r in data["records"]],
                         [("PC", 1, 2), ("pc", 2, 1), ("PC.lab", 1, 1), ("pc.lab.", 1, 1)])
        self.assertEqual(data["records"][0]["max_record"], "18446744073709551615")
        self.assertEqual(hosts.page(self.db, {"q": "LAB"})["name_count"], 2)

    def test_no_alias_inference_and_ambiguous_changes(self):
        self.source(1, ["NEW.lab"]*4)
        self.change(1)
        self.change(2, NewName="host.suffix")
        self.change(3, **{"Event ID": 6011.0})
        self.change(4, Channel="Application")
        opts = {"scope": "changes"}
        data = hosts.page(self.db, opts)
        self.assertIn("2 invalid", data["notices"][0])
        first, other = data["records"]
        self.assertEqual((first["previous"], first["current"], first["computer"]), ("OLD", "NEW", "NEW.lab"))
        self.assertIsNone(other["previous"])
        self.assertIsNone(other["current"])
        self.assertEqual(other["computer"], "NEW.lab")
        view = hosts.page(self.db, dict(opts, q="Old"))
        self.assertEqual((view["names_total"], view["total"]), (0, 1))

    def test_filtered_exports_are_full_and_safe(self):
        self.source(1, ["@book"+str(i) for i in range(56)], path="=book")
        opts = {"q": "@book", "offset": "40"}
        page = hosts.page(self.db, opts)
        self.assertEqual(len(page["records"]), 16)
        report = json.loads(b"".join(hosts.export(self.db, opts, "json")))
        self.assertEqual(report["records"][40:], page["records"])
        self.assertNotIn("offset", report["filters"])
        rows = list(csv.DictReader(io.StringIO(b"".join(hosts.export(self.db, opts, "csv")).decode("utf-8-sig"))))
        self.assertEqual(len(rows), 56)
        self.assertTrue(all(r["source"] == "'=book" and r["computer"].startswith("'@book") for r in rows))

    def test_partial_and_invalid_ranges_are_surfaced(self):
        self.source(1, ["alpha", "bravo", "charlie"])
        with patch.object(hosts, "MAX_ROWS", 1):
            result = hosts.page(self.db, {"q": "charlie"})
            self.assertEqual(result["total"], 0)
            self.assertIn("Partial", result["notices"][0])
        self.db.execute("UPDATE log_computers SET indexed=9 WHERE computer='alpha'")
        self.db.execute("UPDATE log_computers SET min_record='-1' WHERE computer='bravo'")
        self.db.execute("UPDATE log_computers SET first='bad' WHERE computer='charlie'")
        result = hosts.page(self.db, {})
        self.assertEqual(result["total"], 0)
        self.assertIn("3 invalid", result["notices"][0])

    def test_legacy_no_scan_and_missing_source(self):
        self.assertIn("No Windows", hosts.page(self.db, {})["notices"][0])
        self.source(1, ["alpha"])
        self.db.execute("DROP TABLE log_computers")
        self.db.execute("UPDATE log_counts SET indexed=0,omitted=1")
        queries = []
        self.db.set_trace_callback(queries.append)
        result = hosts.page(self.db, {})
        self.assertIn("Reimport", result["notices"][0])
        self.assertIn("1 EventLog", result["notices"][1])
        self.assertFalse(any("FROM events" in query for query in queries))

    def test_invalid_input(self):
        for args in ({"extra": True}, {"offset": True}, {"offset": "00x"}, {"offset": -1},
                     {"q": "\n"}, {"q": None}, {"scope": "all"}, {"scope": []}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                hosts.page(self.db, args)
        with self.assertRaises(ValueError):
            hosts.export(self.db, {}, "text")
