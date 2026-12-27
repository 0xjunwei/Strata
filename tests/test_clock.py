"""Clock review tests with independently constructed, in-memory case rows."""
import csv
import io
import json
import sqlite3
import unittest
from unittest.mock import patch

from strata import case, clock, __version__


START = "2024-02-29T23:59:59.9999999Z"
END = "2024-03-01T00:00:00.0000000Z"


class ClockTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('Test', 1)")
        self.db.execute("CREATE TABLE parser_info(version TEXT)")
        self.db.execute("INSERT INTO parser_info VALUES (?)", (__version__,))
        for i, path in enumerate(("Security.evtx", "System.evtx"), 1):
            self.db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (?,?,?,?)",
                            (i, case.EVENTS, path, str(i)*64))

    def add(self, k, sid=1, *, host="PC", old=START, new=END, time=END, **fields):
        security = sid == 1
        data = {"Provider": clock.SECURITY if security else clock.KERNEL,
                "Event ID": 4616 if security else 1, "Record ID": k, "Computer": host,
                "Channel": "Security" if security else "System", "Category": "Clock",
                "PreviousTime" if security else "OldTime": old, "NewTime": new, **fields}
        self.db.execute("INSERT INTO events(id,source_id,time,action,details) VALUES (?,?,?,?,?)",
                        (k, sid, time, "System time change recorded", json.dumps(data)))

    def test_one_tick_and_midnight(self):
        self.add(1, **{"Record ID": 2**64-1})
        self.add(2, old=END, new=START, time=START)
        self.add(3, old=END)
        self.add(4, old=None)
        p = clock.page(self.db, {})
        self.assertEqual([r["delta_seconds"] for r in p["records"]],
                         ["-0.0000001", "+0.0000001", "0.0000000", None])
        self.assertEqual(p["records"][1]["record_id"], "18446744073709551615")
        self.assertEqual(p["counts"], dict(forward=1, backward=1, unchanged=1, unknown=1, paired=0))
        self.assertEqual(clock.page(self.db, {"minimum": "0.0000001"})["total"], 2)
        self.assertEqual(clock.page(self.db, {"minimum": "0.0000002"})["total"], 0)
        self.assertEqual(clock.page(self.db, {"direction": "unknown"})["records"][0]["id"], 4)

    def test_wide_correction_preserves_last_tick_and_order(self):
        self.add(1, new="2024-03-01T00:00:01Z")
        self.add(2, old="1601-01-01T00:00:00Z", new="9999-12-31T23:59:59.9999999Z", time=None)
        p = clock.page(self.db, {})
        self.assertEqual([r["delta_seconds"] for r in p["records"]],
                         ["+265046774399.9999999", "+1.0000001"])
        self.assertEqual(clock.page(self.db, {"order": "time"})["records"][0]["id"], 1)

    def test_match_uses_both_recorded_times_host_and_other_provider(self):
        self.add(1)
        self.add(2, 2, host="pc", time=START, new="2024-03-01T00:00:00Z")
        self.add(3, 2, host="PC.lan")
        self.add(4, 2, old=END)
        self.add(5, 2, new="2024-03-01T00:00:00.0000001Z")
        self.add(6, 2, host="-")
        self.add(7, host="")
        self.add(8, old=None)
        self.add(9, 2, old=None)
        self.add(10, host="PC.lan.example")
        data = clock.page(self.db, {"order": "time"})
        self.assertEqual(data["counts"]["paired"], 2)
        one, two = data["records"][:2]
        self.assertEqual(one["id"], 2)
        self.assertEqual(two["peers"], [dict(id=2, record_id="2", source_id=2)])
        self.assertEqual(one["peers"], [dict(id=1, record_id="1", source_id=1)])
        self.assertEqual(clock.page(self.db, {"host": "Lan"})["total"], 2)

    def test_unusable_names_are_searchable_but_cannot_link_providers(self):
        for i, value in enumerate(("Unknown", "?", "PC..lan", "PC/lan", "pc.."), 1):
            self.add(2*i, host=value)
            self.add(2*i+1, 2, host=value.upper())
            page = clock.page(self.db, {"host": value})
            self.assertTrue(page["records"])
            self.assertEqual(page["counts"]["paired"], 0)
            self.assertTrue(all(not r["computer_usable"] and not r["peers"] for r in page["records"]))
            self.assertIn("computer", " ".join(page["notices"]))
        self.add(20, host="PC.")
        self.add(21, 2, host="PC")
        self.assertEqual(clock.page(self.db, {})["counts"]["paired"], 0)

    def test_logged_utc_and_provider_values_have_distinct_validation(self):
        indexed = END[:-1] + "+00:00"
        self.add(1, time=indexed, **{"Recorded PreviousTime": END, "Recorded NewTime": "invalid"})
        self.add(2, 2, time=indexed, new=indexed)
        first, second = clock.page(self.db, {})["records"]
        self.assertEqual((first["time"], first["indexed_time"]), (END, indexed))
        self.assertEqual((first["previous_raw"], first["current_raw"]), (START, END))
        self.assertEqual(second["current_raw"], indexed)
        self.assertIsNone(second["current"])
        self.assertIsNone(second["delta_seconds"])
        self.assertFalse(second["peers"])

    def test_multiple_copies_never_prove_unique_changes(self):
        for i in range(1, 51):
            self.add(i)
        self.assertEqual(clock.page(self.db, {})["counts"]["paired"], 0)
        self.add(51, 2)
        options = {"offset": "40", "direction": "forward"}
        data = clock.page(self.db, options)
        self.assertEqual(data["counts"]["paired"], 51)
        self.assertEqual(len(data["records"]), 11)
        peer = data["records"][-1]
        self.assertEqual(peer["peer_count"], 50)
        self.assertEqual([p["id"] for p in peer["peers"]], [1, 2, 3])
        full = json.loads(b"".join(clock.export(self.db, options, "json")))
        self.assertEqual(len(full["records"]), 51)
        self.assertNotIn("offset", full["filters"])
        self.assertEqual(full["records"][40:], data["records"])

    def test_malformed_record_wrong_channel_and_provider(self):
        for k, fields in enumerate(({"Provider": "Microsoft-Windows-Sysmon"}, {"Channel": "security"},
                                    {"Category": "Task"}, {"Event ID": True}, {"Event ID": 1.0},
                                    {"Record ID": 2**64}, {"Record ID": 0}, {"Record ID": 1.0}), 1):
            self.add(k, 2, **fields)
        for k, payload in enumerate(("[]", "null", "broken", "["*2000, "x"*70000), 20):
            self.add(k)
            self.db.execute("UPDATE events SET details=? WHERE id=?", (payload, k))
        self.add(40, old="2024-02-29T23:59:59.99999999Z")
        self.add(41, 2, old=None, PreviousTime=START)
        page = clock.page(self.db, {})
        self.assertEqual(page["total"], 2)
        self.assertTrue(any("13 invalid" in n for n in page["notices"]))
        self.assertEqual(page["counts"]["unknown"], 2)
        self.assertEqual(page["counts"]["paired"], 0)

    def test_export_has_no_unselected_fields_and_protects_csv_cells(self):
        self.add(1, host="@display", CommandLine="sensitive example")
        self.db.execute("UPDATE sources SET path='  =test',sha256=NULL")
        data = b"".join(clock.export(self.db, {}, "csv")).decode("utf-8-sig")
        row, = csv.DictReader(io.StringIO(data))
        self.assertEqual(row["computer"], "'@display")
        self.assertEqual(row["source"], "'  =test")
        self.assertEqual(row["delta_seconds"], "+0.0000001")
        self.assertIn("hashes", row["notices"])
        self.assertNotIn("sensitive example", data)
        self.assertNotIn(b"sensitive example", b"".join(clock.export(self.db, {}, "json")))

    def test_bounded_partial_results_are_visible_after_filtering_and_export(self):
        self.add(1)
        self.add(2, old=END)
        with patch.object(clock, "MAX_ROWS", 1):
            data = json.loads(b"".join(clock.export(self.db, {"direction": "unchanged"}, "json")))
            self.assertEqual(data["total"], 0)
            self.assertIn("partial", data["notices"][0])
        with patch.object(clock, "MAX_BYTES", 1):
            self.assertIn("partial", clock.page(self.db, {})["notices"][0])

    def test_no_evidence_and_legacy_omissions(self):
        self.db.execute("UPDATE parser_info SET version='0.12.0'")
        self.db.execute("CREATE TABLE log_counts(source_id,provider,event_id,omitted)")
        self.db.execute("INSERT INTO log_counts VALUES(2,?,1,8)", (clock.KERNEL,))
        self.db.execute("INSERT INTO log_counts VALUES(2,'Microsoft-Windows-Sysmon',1,100)")
        data = clock.page(self.db, {})
        self.assertIn("Reimport", data["notices"][0])
        self.assertIn("8 decoded", data["notices"][1])
        self.db.execute("DELETE FROM sources")
        self.assertIn("No Windows event logs", clock.page(self.db, {})["notices"][0])

    def test_duplicate_keys_and_lookalike_providers_do_not_supply_clock_evidence(self):
        self.add(1)
        self.add(2, 2, Provider="Microsoft-Windows-Kernel-General")
        d, = self.db.execute("SELECT details FROM events WHERE id=1").fetchone()
        duplicate = '{"NewTime": "2021-01-01T00:00:00Z",' + d[1:]
        self.db.execute("UPDATE events SET details=? WHERE id=1", (duplicate,))
        page = clock.page(self.db, {})
        self.assertEqual(page["total"], 0)
        self.assertIn("2 invalid", page["notices"][0])

    def test_index_and_legacy_scan_limits(self):
        sql = []
        self.db.set_trace_callback(sql.append)
        self.db.execute("DROP TABLE parser_info")
        self.assertIn("Reimport", clock.page(self.db, {})["notices"][0])
        self.assertFalse(any("FROM events" in text for text in sql))
        self.db.executescript(case.INDEXES.split("CREATE TABLE files")[0])
        self.add(1)
        self.assertEqual(clock.page(self.db, {})["total"], 1)
        plan = list(self.db.execute("EXPLAIN QUERY PLAN "+clock._QUERY, (case.EVENTS, 1)))
        self.assertTrue(any("clock_changes" in r[-1] for r in plan))

    def test_invalid_selections(self):
        for args in ({"other": "bad"}, {"host": False}, {"host": "bad\n"}, {"direction": "reverse"},
                     {"minimum": "-1"}, {"minimum": "1e10"}, {"minimum": "1.00000001"}, {"minimum": True},
                     {"order": "desc"}, {"offset": True}, {"offset": -1}, {"offset": "1.0"}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                clock.page(self.db, args)
        with self.assertRaises(ValueError):
            clock.export(self.db, {}, "html")
