"""Read-only visit context in synthetic, isolated Chromium profiles."""
from contextlib import closing
import json
import sqlite3
import unittest

from strata import case, navigation


URL = "https://example.invalid/Download?p=One#Here"
PATH = "User Data/Default/History"
SHA = "b" * 64


def stamp(tick):
    return f"2026-03-04T05:06:07.{tick:07d}Z" if tick is not None else None


class NavigationTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.executescript(case.SCHEMA)
        self.db.create_function("fold", 1, str.casefold)
        self.db.executescript("CREATE TABLE historical(event_id INTEGER,path TEXT);" + case.INDEXES)
        # Even identical copies sharing a path and hash must remain separate.
        for sid, kind in enumerate([case.BROWSER, case.VISITS] * 2, 1):
            self.db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (?,?,?,?)",
                            (sid, kind, PATH, SHA))
        self.db.executemany("INSERT INTO browser_profiles VALUES (?,?)", [(1, 2), (3, 4)])

    def visit(self, number, parent=None, tick=1000, url=URL, source=2, **extras):
        fields = {"Visit ID": str(number), "URL": url, "Title": "Page",
                  "Visit source": "Synced", "Transition": "Link"}
        if parent is not None:
            fields["From visit ID"] = parent
        fields.update(extras)
        return self.db.execute("""INSERT INTO events(source_id,action,entity,locator,time,details)
                                   VALUES (?,'Browser visit',?,?,?,?)""",
                               (source, navigation.visit_entity(source, url), f"visits.id={number}",
                                stamp(tick), json.dumps(fields))).lastrowid

    def download(self, tick=1000, **extras):
        return self.db.execute("""INSERT INTO events(source_id,action,locator,time,details)
                                   VALUES (1,'Browser download','downloads.id=11',?,?)""",
                               (stamp(tick), json.dumps(extras))).lastrowid

    def page(self, key):
        return navigation.page(self.db, {"record": str(key)})

    def test_trail_uses_same_source_and_preserves_int64_visit_ids(self):
        top = 2**63 - 1
        self.visit(top, source=4)
        parent = self.visit(top, 0, 800)
        selected = self.visit(23, str(top), 901)
        self.db.execute("PRAGMA query_only=ON")
        result = self.page(selected)
        self.assertEqual((result["mode"], result["source"], result["sha256"]), ("trail", PATH, SHA))
        self.assertEqual(result["warnings"], [])
        self.assertEqual([r["id"] for r in result["records"]], [selected, parent])
        self.assertEqual(result["records"][1], dict(
            id=parent, time=stamp(800), visit_id=str(top), locator=f"visits.id={top}",
            title="Page", visit_source="Synced", url=URL, transition="Link", roles=[]))

    def test_missing_ambiguous_and_invalid_parents_never_bridge(self):
        selected = self.visit(23, "20")
        self.visit(20, source=4)
        self.assertIn("missing", self.page(selected)["warnings"][0])
        self.visit(20)
        self.visit(20)
        result = self.page(selected)
        self.assertIn("ambiguous", result["warnings"][0])
        self.assertEqual([r["id"] for r in result["records"]], [selected])
        for number, invalid in enumerate([True, -1, 1.5, "9e2", "02", 2**63], 30):
            result = self.page(self.visit(number, invalid))
            self.assertEqual(len(result["records"]), 1)
            self.assertIn("Invalid From", result["warnings"][0])

    def test_cycle_out_of_order_and_limit(self):
        first = self.visit(1, "2", 1000)
        self.visit(2, "1", 1001)
        result = self.page(first)
        self.assertEqual([r["visit_id"] for r in result["records"]], ["1", "2"])
        self.assertIn("later", result["warnings"][0])
        self.assertIn("Cycle", result["warnings"][1])
        for n in range(10, 10 + navigation.LIMIT + 1):
            key = self.visit(n, n - 1)
        result = self.page(key)
        self.assertEqual(len(result["records"]), navigation.LIMIT)
        self.assertIn("limited", result["warnings"][0])

    def test_exact_matches_rank_utc_differences_and_combine_roles(self):
        first = self.visit(100, tick=999)
        second = self.visit(101, tick=1002)
        third = self.visit(102, tick=990, url=URL + "2")
        fourth = self.visit(103, tick=None)
        self.visit(104, url=URL.lower())
        self.visit(105, url=URL.split("#")[0])
        self.visit(100, tick=1000, source=4)
        key = self.download(**{"URL [12]": URL, "URL [1]": URL, "Referrer": URL + "2", "Tab URL": URL,
                               "Site URL": URL.lower(), "Tab referrer URL": URL, "URL": URL})
        self.db.execute("PRAGMA query_only=ON")
        result = self.page(key)
        self.assertEqual(result["mode"], "matches")
        records = result["records"]
        self.assertEqual([r["id"] for r in records], [first, second, third, fourth])
        self.assertEqual([r["delta_seconds"] for r in records],
                         ["-0.0000001", "+0.0000002", "-0.0000010", None])
        self.assertEqual(records[0]["roles"], ["Tab URL", "Tab referrer URL", "URL", "URL [1]", "URL [12]"])
        self.assertEqual(records[2]["roles"], ["Referrer"])
        self.assertTrue(any("UTC" in w for w in result["warnings"]))

    def test_nearest_limited_matches_and_unknown_start_time(self):
        for i in range(1, 251):
            self.visit(i, tick=i * 10)
        result = self.page(self.download(URL=URL))
        self.assertEqual(len(result["records"]), navigation.LIMIT)
        self.assertEqual([r["visit_id"] for r in result["records"][:3]], ["100", "99", "101"])
        self.assertIn("limited", result["warnings"][0])
        result = self.page(self.download(None, URL=URL))
        self.assertEqual(result["records"][0]["visit_id"], "250")
        self.assertIsNone(result["records"][0]["delta_seconds"])
        self.assertIn("No download start", result["warnings"][0])

    def test_index_key_alone_is_never_a_match(self):
        key = self.visit(110)
        self.db.execute("UPDATE events SET details=? WHERE id=?",
                        (json.dumps({"Visit ID": "110", "URL": URL.lower()}), key))
        result = self.page(self.download(URL=URL))
        self.assertEqual(result["records"], [])
        self.assertIn("different URL", result["warnings"][0])

    def test_empty_old_and_missing_profiles(self):
        self.assertIn("no supported URL", self.page(self.download())["warnings"][0])
        key = self.download(URL=URL)
        self.assertEqual(self.page(key)["records"], [])
        self.db.execute("DELETE FROM browser_profiles WHERE downloads=1")
        self.assertIn("No visit source", self.page(key)["warnings"][0])
        self.db.execute("DROP TABLE browser_profiles")
        self.assertIn("new case", self.page(key)["warnings"][0])

    def test_main_file_warnings_deduplicate_and_profiles_require_identical_sources(self):
        notes = ["Found History-wal alongside History", "Some URLs were omitted"]
        self.db.execute("UPDATE sources SET warnings=?,issues=2", (json.dumps(notes),))
        key = self.download(URL=URL)
        self.assertEqual(self.page(key)["warnings"], notes)
        self.db.execute("UPDATE sources SET sha256=? WHERE id=2", ("c" * 64,))
        with self.assertRaises(ValueError):
            self.page(key)
        self.db.execute("UPDATE sources SET sha256=?,path='other' WHERE id=2", (SHA,))
        with self.assertRaises(ValueError):
            self.page(key)

    def test_reject_invalid_requests_sources_and_metadata(self):
        key = self.visit(12)
        for args in ({}, {"record": key, "offset": 0}, [], {"record": True}, {"record": "01"},
                     {"record": "-1"}, {"record": 2**53}, {"record": "1e2"}, {"record": 999}):
            with self.assertRaises(ValueError):
                navigation.page(self.db, args)
        self.db.execute("UPDATE events SET source_id=1")
        with self.assertRaises(ValueError):
            self.page(key)
        self.db.execute("UPDATE events SET source_id=2")
        for raw in ('{}', 'null', 'malformed', '{"Visit ID":"12","Visit ID":"13","URL":"x"}',
                    json.dumps({"Visit ID": "12", "URL": "\ud800"}), '{"Visit ID":"11","URL":"x"}'):
            self.db.execute("UPDATE events SET details=?", (raw,))
            with self.assertRaises(ValueError):
                self.page(key)

    def test_long_display_compares_full_url_before_shortening(self):
        prefix = URL + "x" * navigation.MAX_DISPLAY
        self.visit(1, url=prefix + "a")
        self.visit(2, url=prefix + "b")
        result = self.page(self.download(URL=prefix + "a"))
        self.assertEqual([r["visit_id"] for r in result["records"]], ["1"])
        self.assertTrue(result["records"][0]["url"].endswith("…"))
        self.assertIn("shortened", result["warnings"][0])
