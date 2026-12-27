"""Exercise startup review with independent case rows and 100 ns timestamps."""
from contextlib import closing
import csv
import io
import json
import sqlite3
import unittest
from unittest.mock import patch

from strata import boots, case, evtx, log_coverage


def stamp(tick):
    return f"2026-04-08T05:06:07.{tick:07d}Z"


class BootReviewTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('Study', 1)")
        self.db.execute("CREATE TABLE parser_info(version TEXT)")
        self.db.execute("INSERT INTO parser_info VALUES ('0.15.0')")
        for sid, path in enumerate(("System.evtx", "Security.evtx"), 1):
            self.db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES(?,?,?,?)",
                            (sid, case.EVENTS, path, str(sid)*64))

    def add(self, key, code, tick, host="NODE", **fields):
        if code in (4608, 4609, 4624):
            provider = "Microsoft-Windows-Security-Auditing"
        elif code in (12, 13):
            provider = "Microsoft-Windows-Kernel-General"
        else:
            provider = {41: "Microsoft-Windows-Kernel-Power", 1074: "User32"}.get(code, "EventLog")
        security = provider == "Microsoft-Windows-Security-Auditing"
        category, action = evtx.PROVIDERS[provider.lower()][code]
        data = {"Provider": provider, "Channel": "Security" if security else "System",
                "Event ID": code, "Record ID": key + 1000, "Category": category, "Computer": host, **fields}
        self.db.execute("INSERT INTO events(id,source_id,time,action,details) VALUES(?,?,?,?,?)",
                        (key, 2 if security else 1, stamp(tick) if tick is not None else None, action,
                         json.dumps(data)))

    def test_reported_times_remain_separate_and_counts_are_observations(self):
        self.add(1, 12, 30, StartTime=stamp(11), BootMode="0", **{"Record ID": 2**64-1})
        self.add(2, 4608, 31)
        self.add(3, 13, 100, StopTime=stamp(99))
        self.add(4, 41, 41, BugcheckCode="42")
        self.add(5, 6008, 40, StartTime=stamp(1), BugcheckCode="44")
        self.add(6, 6005, 32)
        self.add(7, 6006, 33)
        self.add(8, 1074, 50)
        self.add(9, 4609, 90)
        result = boots.page(self.db, {})
        self.assertEqual(result["counts"], dict(start=2, stop=2, service=2, unexpected=2, request=1))
        rows = {r["id"]: r for r in result["records"]}
        self.assertEqual(len(rows), 9)
        self.assertEqual(rows[1]["record_id"], "18446744073709551615")
        self.assertEqual((rows[1]["time"], rows[1]["reported_time"], rows[1]["boot_mode"]),
                         (stamp(30), stamp(11), 0))
        self.assertEqual((rows[3]["time"], rows[3]["reported_time"]), (stamp(100), stamp(99)))
        self.assertEqual(rows[4]["bugcheck"], 42)
        self.assertIsNone(rows[5]["bugcheck"])
        self.assertIsNone(rows[5]["reported_time"])
        self.assertEqual([rows[k]["kind"] for k in (6, 7)], ["service_start", "service_stop"])

    def test_anchor_uses_logged_ticks_and_same_computer_even_when_filtered(self):
        self.add(1, 12, 10, "node")
        self.add(2, 4608, 20, "Node")
        self.add(3, 4624, 21)
        self.add(4, 13, 23, StopTime=stamp(9))
        self.add(5, 4609, 22)
        self.add(6, 6005, 22)
        self.add(7, 12, 22, "NODE.lab")
        self.add(8, 13, 22, "NODE.")
        self.add(9, 12, 24, StartTime=stamp(19))
        self.add(10, 6008, 21)
        self.add(11, 12, 21, "NODE.lab")
        data = boots.page(self.db, {"anchor": "3", "scope": "service"})
        self.assertEqual([r["id"] for r in data["records"]], [6])
        anchor = data["anchor"]
        self.assertEqual((anchor["before"]["id"], anchor["after"]["id"]), (2, 4))
        self.assertEqual((anchor["time"], anchor["coincident"]), (stamp(21), 0))
        self.assertEqual(anchor["record_id"], "1003")

    def test_unusable_computers_allow_text_search_without_boot_context(self):
        for index, host in enumerate(("Unknown", "unknown.", "node..example", "host?")):
            first = index * 4 + 1
            self.add(first, 4608, 1, host.upper())
            self.add(first + 1, 4624, 2, host)
            self.add(first + 2, 13, 3, host.lower())
            self.add(first + 3, 12, 2, host)
            with self.subTest(host=host):
                args = {"anchor": first + 1}
                page = boots.page(self.db, args)
                focus = page["anchor"]
                self.assertFalse(focus["computer_usable"])
                self.assertIsNone(focus["before"])
                self.assertIsNone(focus["after"])
                self.assertIsNone(focus["coincident"])
                self.assertEqual(page["total"], 3)
                self.assertEqual(page["records"], boots.page(self.db, {"computer": host})["records"])
                self.assertIn("computer names", " ".join(page["notices"]))
                for exact in (True, False):
                    bounds = boots.boundaries(self.db, exact=exact)
                    self.assertFalse(bounds.separates(host, stamp(0), stamp(4)))
                    self.assertIsNone(bounds.segment(host, stamp(4)))
                csv_data = b"".join(boots.export(self.db, args, "csv")).decode("utf-8-sig")
                for row in csv.DictReader(io.StringIO(csv_data)):
                    self.assertEqual((row["before_id"], row["after_id"]), ("", ""))
                    self.assertEqual(row["anchor_computer"], host)
                    self.assertIn("computer names", row["notices"])

    def test_filtered_exports_keep_marker_references_and_distinct_clocks(self):
        self.add(1, 12, 1, StartTime=stamp(8))
        self.add(2, 4624, 2, **{"Event creation SystemTime": stamp(2)[:-1] + "+00:00"})
        self.add(3, 6005, 3, **{"Event creation FILETIME": str(2**64 - 1)})
        self.add(4, 13, 4, StopTime=stamp(3))
        self.db.execute("UPDATE events SET locator='row '||id")
        self.db.execute("UPDATE events SET time=replace(time,'Z','+00:00') WHERE id=3")
        self.db.execute("PRAGMA query_only=ON")
        args = {"anchor": 2, "scope": "service"}
        data = json.loads(b"".join(boots.export(self.db, args, "json")))
        focus = data["anchor"]
        self.assertEqual(focus["locator"], "row 2")
        self.assertEqual(focus["before"]["reported_time"], stamp(8))
        self.assertEqual(focus["after"]["locator"], "row 4")
        self.assertEqual(focus["system_time_raw"], stamp(2)[:-1] + "+00:00")
        self.assertEqual(boots.page(self.db, {"anchor": 1})["anchor"]["reported_time"], stamp(8))
        self.assertEqual(data["records"][0]["indexed_time"], stamp(3)[:-1] + "+00:00")
        csv_data = b"".join(boots.export(self.db, args, "csv")).decode("utf-8-sig")
        row, = csv.DictReader(io.StringIO(csv_data))
        self.assertEqual((row["before_id"], row["after_id"]), ("1", "4"))
        self.assertEqual(row["anchor_locator"], focus["locator"])
        self.assertEqual(row["anchor_system_time_raw"], focus["system_time_raw"])
        self.assertEqual(row["locator"], "row 3")
        self.assertEqual(row["creation_filetime"], str(2**64 - 1))

    def test_tied_direct_markers_do_not_pick_a_record_by_row_id(self):
        for i, tick in enumerate((1, 2, 2, 3, 3, 4, 4, 5), 1):
            self.add(i, 12, tick)
        focus = boots.page(self.db, {"anchor": 4})["anchor"]
        self.assertEqual(focus["coincident"], 1)
        self.assertIsNone(focus["before"])
        self.assertIsNone(focus["after"])
        self.add(9, 4624, 3)
        self.assertEqual(boots.page(self.db, {"anchor": 9})["anchor"]["coincident"], 2)

    def test_reject_invalid_anchors_and_other_sources(self):
        self.add(1, 4624, None)
        self.add(2, 4624, 3, "-")
        self.add(3, 4624, 4, **{"Record ID": True})
        self.add(4, 4624, 5)
        self.db.execute("UPDATE events SET source_id=3 WHERE id=4")
        self.db.execute("INSERT INTO sources(id,kind,path) VALUES (3,'Other','inventory')")
        for anchor in (1, 2, 3, 4, 5, False, None, [], 0.1, "9"*40):
            with self.subTest(anchor=anchor), self.assertRaises(ValueError):
                boots.page(self.db, {"anchor": anchor})

    def test_review_skips_ambiguous_metadata_but_guards_reject_partial_data(self):
        self.add(1, 12, 2, StartTime="bad", BootMode=True)
        self.add(2, 41, 3, BugcheckCode=2**32)
        self.add(3, 12, 4, Channel="Security")
        self.add(4, 12, 5, Provider="Example")
        self.add(5, 12, 6, Category="Other")
        self.add(6, 12, 7, **{"Event ID": 12.0})
        self.add(7, 12, 8, **{"Record ID": 2**64})
        self.add(8, 12, 9)
        self.db.execute("UPDATE events SET details=replace(details, '{', '{\"Computer\":\"OTHER\",') WHERE id=8")
        self.add(9, 12, 10, Unrelated="x"*65536)
        self.add(10, 12, 11)
        self.db.execute("UPDATE events SET details='{' WHERE id=10")
        page = boots.page(self.db, {})
        self.assertIn("8 invalid", " ".join(page["notices"]))
        self.assertEqual({r["id"] for r in page["records"]}, {1, 2})
        for row in page["records"]:
            self.assertIsNone(row["reported_time"])
            self.assertIsNone(row["boot_mode"])
            self.assertIsNone(row["bugcheck"])
        with self.assertRaises(ValueError):
            boots.boundaries(self.db)

    def test_boundaries_exclude_only_direct_startup_markers(self):
        self.add(1, 12, 11, StartTime=stamp(1))
        self.add(2, 4608, 12)
        for i, code in enumerate((6005, 6006, 13, 4609, 41, 6008, 1074), 3):
            self.add(i, code, 14)
        self.add(10, 12, 15, "NODE.lab")
        marks = boots.boundaries(self.db)
        self.assertTrue(marks.separates("node", stamp(12), stamp(11)))
        self.assertTrue(marks.separates("NODE", stamp(11), stamp(11)))
        self.assertFalse(marks.separates("NODE", stamp(13), stamp(16)))
        self.assertFalse(marks.separates("NODE", stamp(1), stamp(10)))
        self.assertIsNone(marks.segment("node", stamp(12)))
        self.assertNotEqual(marks.segment("node", stamp(10)), marks.segment("NODE", stamp(13)))

    def test_explicit_utc_spelling_uses_same_ticks_for_anchors_and_guards(self):
        self.add(1, 12, 7)
        self.add(2, 4624, 8)
        self.db.execute("UPDATE events SET time=replace(time,'Z','+00:00')")
        context = boots.page(self.db, {"anchor": 2})["anchor"]
        self.assertEqual(context["before"]["time"], stamp(7))
        starts = boots.boundaries(self.db)
        self.assertTrue(starts.separates("NODE", stamp(6), stamp(8).replace("Z", "+00:00")))
        self.assertIsNone(starts.segment("NODE", stamp(7).replace("Z", "+00:00")))
        self.assertIsNone(boots.logged_utc(stamp(7).replace("Z", "+08:00")))

    def test_legacy_and_partial_indexes_report_their_limits(self):
        self.db.execute("UPDATE parser_info SET version='0.14.9'")
        self.db.execute("UPDATE sources SET issues=3 WHERE id=1")
        tally = log_coverage.Tally()
        for provider, code in (("EventLog", 6008), ("eventlog", 6008), ("Other", 6008),
                               ("EventLog", 6011), ("Microsoft-Windows-Kernel-General", 12)):
            tally.add(provider, code, stamp(2), 1, None)
        tally.save(self.db, 1, {"decoded": 5})
        page = boots.page(self.db, {})
        self.assertEqual((page["source_count"], page["total"]), (2, 0))
        warnings = " ".join(page["notices"])
        self.assertIn("3 import warnings", warnings)
        self.assertIn("3 decoded events", warnings)
        self.assertIn("Reimport", warnings)
        self.db.executescript("DROP TABLE parser_info; DROP TABLE log_counts;")
        self.assertIn("Reimport", " ".join(boots.page(self.db, {})["notices"]))
        self.db.execute("DELETE FROM sources")
        self.assertIn("No Windows", " ".join(boots.page(self.db, {})["notices"]))

    def test_missing_computer_time_and_hash_cannot_supply_context(self):
        self.db.execute("UPDATE sources SET sha256=? WHERE id=1", ("z"*64,))
        self.add(1, 12, None, StartTime=stamp(4))
        self.add(2, 4608, 5, "-")
        self.add(3, 4624, 6)
        page = boots.page(self.db, {})
        self.assertEqual(page["total"], 2)
        self.assertEqual([r["id"] for r in page["records"]], [2, 1])
        self.assertIsNone(page["records"][1]["time"])
        self.assertIsNone(page["records"][1]["sha256"])
        self.assertIn("hashes", " ".join(page["notices"]))
        self.assertIn("computer", " ".join(page["notices"]))
        anchor = boots.page(self.db, {"anchor": 3})["anchor"]
        self.assertIsNone(anchor["before"])
        self.assertIsNone(anchor["after"])
        self.assertFalse(boots.boundaries(self.db).separates("NODE", stamp(1), stamp(10)))

    def test_full_exports_preserve_citations_and_escape_untrusted_cells(self):
        self.db.execute("UPDATE sources SET path='=export' WHERE id=1")
        self.db.execute("UPDATE sources SET path='  +source' WHERE id=2")
        self.add(1, 4624, 1, "@node", **{"Record ID": 2**64-1})
        for i in range(2, boots.PAGE_SIZE+5):
            self.add(i, 6005, i, "@NODE")
        self.add(1000, 6005, 2, "@NODE.example")
        self.add(1001, 6008, 2, "@NODE")
        args = {"anchor": 1, "scope": "service", "offset": boots.PAGE_SIZE}
        page = boots.page(self.db, args)
        self.assertEqual(len(page["records"]), 3)
        report = json.loads(b"".join(boots.export(self.db, args, "json")))
        self.assertEqual(report["records"][boots.PAGE_SIZE:], page["records"])
        self.assertEqual(report["anchor"], page["anchor"])
        self.assertEqual(report["anchor"]["source"], "  +source")
        self.assertNotIn("offset", report["filters"])
        self.assertEqual({r["source"] for r in report["records"]}, {"=export"})
        self.assertEqual({r["computer"] for r in report["records"]}, {"@NODE"})
        text = b"".join(boots.export(self.db, args, "csv")).decode("utf-8-sig")
        rows = list(csv.DictReader(io.StringIO(text, newline="")))
        self.assertEqual(len(rows), boots.PAGE_SIZE+3)
        for row, original in zip(rows, report["records"], strict=True):
            self.assertEqual((row["source"], row["anchor_source"], row["computer"]),
                             ("'=export", "'  +source", "'@NODE"))
            self.assertEqual((row["anchor_record_id"], row["anchor_sha256"]), (str(2**64-1), "2"*64))
            self.assertEqual((row["record_id"], row["sha256"]), (original["record_id"], "1"*64))

    def test_caps_apply_before_selection_export_and_automatic_linking(self):
        self.add(1, 12, 1, "OTHER")
        self.add(2, 12, 2)
        for cap in ("MAX_ROWS", "MAX_BYTES"):
            with self.subTest(cap=cap), patch.object(boots, cap, 1):
                with self.assertRaises(ValueError):
                    boots.page(self.db, {"computer": "NODE"})
                for fmt in ("csv", "json"):
                    with self.assertRaises(ValueError):
                        boots.export(self.db, {}, fmt)
                with self.assertRaises(ValueError):
                    boots.boundaries(self.db)

    def test_review_uses_partial_index_on_current_schema(self):
        self.add(1, 4608, 1)
        self.add(2, 4624, 2)
        self.db.create_function("fold", 1, lambda value: (value or "").lower())
        self.db.execute("CREATE TABLE historical(event_id INTEGER, path TEXT)")
        self.db.executescript(case.INDEXES)
        plan = self.db.execute("EXPLAIN QUERY PLAN " + boots._QUERY, (case.EVENTS, 51)).fetchall()
        self.assertTrue(any("boot_activity" in r[-1] for r in plan), plan)
        self.assertEqual(boots.page(self.db, {})["total"], 1)
