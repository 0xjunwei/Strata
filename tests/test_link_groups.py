"""Per-role shortcut groups, with strict timeline and export scoping."""
from contextlib import closing
import csv
import io
import json
import sqlite3
import unittest

from strata import case, link_groups, timeline


VOLUME = "10203040-1122-3344-5566-7788aabbccdd"
FILE = "11223344-5566-7788-99aa-112233445566"
BIRTH_VOLUME = "aabbccdd-1234-5678-90ab-112233445566"
BIRTH_FILE = "8899aabb-7654-3210-abcd-112233445566"
NIL = "00000000-0000-0000-0000-000000000000"
TRACKER = {"Tracker volume ID": VOLUME, "Tracker file ID": FILE}
BIRTH = {"Birth volume ID": BIRTH_VOLUME, "Birth file ID": BIRTH_FILE}
MACHINE = "TRAVEL-WS"
SERIAL = "1A2B3C4D"
SHARE = r"\\Files.example.invalid\Case Notes$"
WHEN = "2026-03-01T01:02:03.1234567Z"
META = {**TRACKER, **BIRTH, "Tracker machine": MACHINE, "Volume serial": SERIAL, "Network share": SHARE}


class LinkGroupsTest(unittest.TestCase):
    def setUp(self):
        db = self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        db.executescript(case.SCHEMA + "CREATE INDEX by_source ON events(source_id)")
        db.execute("INSERT INTO info VALUES ('Example', 0)")
        db.executescript("CREATE TABLE files(id,entity)")
        self.selected = self.add(META)

    def add(self, meta, *, name="Report.docx", jump=False, kind=None, action=None, stamp=None):
        kind = kind or ("Jump Lists" if jump else "Shortcuts")
        source = "Example.automaticDestinations-ms" if jump else "Schedule.lnk"
        action = action or ("Jump List reference" if jump else "Shortcut reference")
        locator = "OLE stream 01" if jump else "Shell Link · offset 0"
        sid = self.db.execute("INSERT INTO sources(kind,path,bytes,sha256) VALUES(?,?,?,?)",
                              (kind, source, 650, "b" * 64)).lastrowid
        path = "C:\\Docs\\" + name
        raw = meta if isinstance(meta, str) else json.dumps(meta)
        return self.db.execute("""INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details)
                                  VALUES(?,?,?,?,?,?,?,?,?)""",
                               (sid, "path:" + path.casefold(), name, name.casefold(), path, action,
                                stamp, locator, raw)).lastrowid

    def review(self):
        return link_groups.page(self.db, {"record": str(self.selected)})

    def scope(self, role, **filters):
        return dict(link_anchor=str(self.selected), link_key=role, **filters)

    def ids(self, role, **filters):
        return {r["id"] for r in timeline.page(self.db, self.scope(role, **filters))["records"]}

    def test_legacy_unicode_path_group_still_has_verifiable_metadata(self):
        self.selected = self.add(META, name="Straße.docx")
        self.assertTrue(self.review()["groups"])
        self.db.execute("UPDATE events SET entity='path:unrelated' WHERE id=?", (self.selected,))
        with self.assertRaises(ValueError):
            self.review()

    def test_pairs_require_both_members_in_the_same_roles(self):
        t = self.add(TRACKER, name="Renamed.txt", jump=True, stamp=WHEN)
        b = self.add(BIRTH)
        self.add({"Birth volume ID": VOLUME, "Birth file ID": FILE,
                  "Tracker volume ID": BIRTH_VOLUME, "Tracker file ID": BIRTH_FILE})
        self.add({"DestList volume droid": VOLUME, "DestList file droid": FILE}, jump=True)
        self.add({"Tracker volume ID": VOLUME, "Birth file ID": BIRTH_FILE})
        self.add({"Tracker volume ID": FILE, "Tracker file ID": VOLUME})
        self.add({**TRACKER, "Tracker file ID": BIRTH_FILE})
        self.add({**BIRTH, "Birth volume ID": VOLUME})
        self.db.execute("PRAGMA query_only=ON")
        self.assertEqual(self.ids("tracker"), {self.selected, t})
        self.assertEqual(self.ids("birth"), {self.selected, b})
        self.assertEqual(self.ids("tracker", kind="Jump Lists", q="renamed"), {t})
        self.assertEqual(self.ids("birth", kind="Jump Lists"), set())
        groups = self.review()
        self.assertEqual([g["count"] for g in groups["groups"]], [2, 2, 1, 1, 1])
        self.assertEqual([g["key"] for g in groups["groups"]],
                         ["tracker", "birth", "machine", "serial", "share"])
        for value in META.values():
            self.assertNotIn(value, json.dumps(groups))
        self.assertFalse(groups["warnings"])

    def test_windows_names_ignore_case_only_and_allow_a_single_trailing_root_separator(self):
        machine = self.add({"Tracker machine": MACHINE.lower()})
        serial = self.add({"Volume serial": SERIAL})
        share = self.add({"Network share": SHARE.swapcase() + "\\"})
        self.add({"Tracker machine": MACHINE + "2", "Network share": SHARE + "copy"})
        self.add({"Tracker machine": MACHINE + " ", "Network share": SHARE + r"\Folder"})
        self.add({"Volume serial": SERIAL.lower()})
        self.assertEqual(self.ids("machine"), {self.selected, machine})
        self.assertEqual(self.ids("serial"), {self.selected, serial})
        self.assertEqual(self.ids("share"), {self.selected, share})

    def test_similar_spelling_does_not_expand_a_share_name(self):
        self.selected = self.add({"Network share": r"\\host\Straße"})
        exact = self.add({"Network share": r"\\HOST\straße"})
        self.add({"Network share": r"\\HOST\STRASSE"})
        self.assertEqual(self.ids("share"), {self.selected, exact})

    def test_invalid_keys_do_not_enable_an_unsafe_scope(self):
        invalids = [
            {"Tracker file ID": value, "Tracker volume ID": VOLUME,
             "Birth volume ID": value, "Birth file ID": BIRTH_FILE}
            for value in (NIL, NIL.replace("0", "f"), None, 0, False, [],
                          FILE + " ", FILE.replace("-", ""), "{" + FILE + "}", FILE.upper())
        ]
        invalids.extend({"Volume serial": serial} for serial in ("00000000", "AABBccDD", "", 99, "1" * 9, "?"))
        invalids.extend({"Tracker machine": name} for name in (
            None, "", " ", "host\x00", "host\u202e", "A" * 16, "host:10", r"C:\Path",
            "mail@sample", "A B", "192.0.2.999", "desk..example"))
        invalids.extend({"Network share": value} for value in (
            None, r"\\?\Test", r"\\.\Device", r"\single\name", r"\\server", r"\\server\..",
            r"\\server\share\child", r"\\server\A?", "//host/share", "\\\\host\\share\\\\",
            "\\\\host\\share\x00", r"\\server\share:alias", r"\\..\share", " https://files.invalid"))
        for meta in invalids:
            row = self.add(meta)
            with self.subTest(meta=meta):
                self.assertFalse(link_groups.page(self.db, {"record": row})["groups"])
                for role in ("tracker", "birth", "machine", "serial", "share"):
                    with self.assertRaises(ValueError):
                        timeline.page(self.db, {"link_anchor": row, "link_key": role})

    def test_unrelated_and_orphan_entries_do_not_supply_keys(self):
        embedded = self.add(META, jump=True)
        orphan = self.add(META, jump=True, action="DestList reference", stamp=WHEN)
        self.add(META, kind="RecentDocs", action="RecentDocs reference")
        fake = self.add(META, kind="MFT")
        self.assertEqual(timeline.page(self.db, {"activity": "shortcut"})["total"], 3)
        self.assertEqual(timeline.histogram(self.db, {"activity": "shortcut"})["dated"], 1)
        self.assertIn(orphan, {r["id"] for r in timeline.page(self.db, {"activity": "references"})["records"]})
        self.assertEqual(self.ids("tracker", activity="shortcut"), {self.selected, embedded})
        self.assertTrue(all(g["count"] == 2 for g in self.review()["groups"]))
        for row in (orphan, fake):
            with self.assertRaises(ValueError):
                link_groups.page(self.db, {"record": row})

    def test_citations_and_ambiguous_json_fail_closed(self):
        invalid = [self.add('{"Tracker machine":"TRAVEL-WS","Tracker machine":"TRAVEL-WS"}'),
                   self.add('{"Tracker machine":"TRAVEL-WS","DestList score (raw float)":1e999}'),
                   self.add({**META, "DestList path match": "Different"}, jump=True, stamp=WHEN),
                   self.add({**META, "DestList last modified": WHEN.replace("03.", "04.")}, jump=True, stamp=WHEN),
                   self.add(META, stamp=WHEN), self.add(META, jump=True, stamp="bad"), self.add("{"),
                   self.add(r'{"Tracker machine":"TRAVEL-WS","name":"\ud800"}')]
        for expr in ("locator=CAST(x'ff' AS TEXT)", "details=zeroblob(10)", "entity='ntfs:100:1'",
                     "details=printf('%.*c',1048578,'A')", "locator=''"):
            row = self.add(META)
            self.db.execute("UPDATE events SET " + expr + " WHERE id=?", (row,))
            invalid.append(row)
        self.db.execute("INSERT INTO sources(kind,issues) VALUES('Jump Lists',1)")
        self.assertEqual(self.ids("machine"), {self.selected})
        self.assertEqual(len(self.review()["warnings"]), 2)
        for row in invalid:
            with self.assertRaises(ValueError):
                link_groups.page(self.db, {"record": row})

    def test_icon_only_references_are_searchable_without_tracker_associations(self):
        data = {**META, "Target source": "Icon reference only", "Icon location": r"\\192.0.2.25\Icons\app.ico"}
        references = {self.add(data, jump=jump, action="Shortcut icon reference") for jump in (False, True)}
        for activity in ("shortcut", "references"):
            result = timeline.page(self.db, dict(activity=activity, ip="192.0.2.25"))
            self.assertEqual({row["id"] for row in result["records"]}, references)
        for activity in ("network", "launch"):
            self.assertEqual(timeline.page(self.db, dict(activity=activity))["total"], 0)
        self.assertFalse(self.review()["warnings"])
        self.assertEqual(self.ids("machine"), {self.selected})
        for row in references:
            with self.assertRaises(ValueError):
                link_groups.page(self.db, {"record": row})

    def test_ip_filter_only_includes_literal_address_fields(self):
        addr = "192.0.2.7"
        share = rf"\\{addr}\Icons"
        dest = share + r"\app.ico"
        hits = {self.add({**TRACKER, "Network share": share}),
                self.add({**TRACKER, "Tracker machine": addr}),
                self.add({**TRACKER, "Icon location": dest}),
                self.add({**TRACKER, "DestList host": addr}, jump=True, stamp=WHEN)}
        self.add({**TRACKER, "Link arguments": dest, "Working directory": share, "IpAddress": addr})
        self.add({**TRACKER, "Tracker machine": addr + "0"})
        self.add({**TRACKER, "DestList path": dest, "DestList path match": "Different"}, jump=True)
        orphan = self.add({"DestList path": dest}, jump=True, action="DestList reference", stamp=WHEN)
        args = self.scope("tracker", ip=addr)
        self.assertEqual(self.ids("tracker", ip=addr), hits)
        self.assertEqual(timeline.histogram(self.db, args)["undated"], 3)
        self.assertEqual(timeline.histogram(self.db, args)["dated"], 1)
        result = json.loads(b"".join(timeline.export(self.db, args, "json")))
        self.assertEqual({r["id"] for r in result["records"]}, hits)
        self.assertEqual(result["filters"]["ip"], addr)
        page = timeline.page(self.db, {"activity": "shortcut", "ip": addr})
        self.assertEqual({r["id"] for r in page["records"]}, hits | {orphan})

    def test_exports_and_histogram_intersect_with_the_selected_role(self):
        n = timeline.PAGE_SIZE + 3
        for _ in range(n):
            self.add(TRACKER, jump=True, stamp=WHEN)
        self.add(BIRTH, jump=True, stamp=WHEN)
        args = self.scope("tracker", offset=timeline.PAGE_SIZE)
        page = timeline.page(self.db, args)
        self.assertEqual((page["total"], len(page["records"])), (n + 1, 4))
        counts = timeline.histogram(self.db, args)
        self.assertEqual((counts["dated"], counts["undated"]), (n, 1))
        self.assertEqual(timeline.page(self.db, dict(args, start="2026-03-01T01:02:03"))["total"], n)
        data = json.loads(b"".join(timeline.export(self.db, args, "json")))
        self.assertEqual(data["filters"], {"link_anchor": self.selected, "link_key": "tracker"})
        self.assertEqual(len(data["records"]), n + 1)
        content = b"".join(timeline.export(self.db, args, "csv")).decode("utf-8-sig")
        self.assertEqual(len(list(csv.DictReader(io.StringIO(content)))), n + 1)

    def test_required_pair_cannot_be_dropped_from_otherwise_valid_queries(self):
        for value in (0, -1, 2**53, None, 1.0, True, "", "01", " 1", [], {}):
            with self.assertRaises(ValueError):
                link_groups.page(self.db, {"record": value})
        for args in ({"link_anchor": self.selected}, {"link_key": "share"}, self.scope(""),
                     self.scope("TRACKER"), self.scope(None), self.scope({}), self.scope("unsupported")):
            for method in (timeline.page, timeline.histogram):
                with self.assertRaises(ValueError):
                    method(self.db, args)
            with self.assertRaises(ValueError):
                timeline.export(self.db, args, "json")

    def test_zone_and_shortcut_scopes_intersect_to_empty(self):
        data = b"[ZoneTransfer]\nZoneId=3\n"
        sid = case.ingest(self.db, case.ZONE, "Plan.docx.Zone.Identifier", lambda: io.BytesIO(data))
        zoned, = self.db.execute("SELECT id FROM events WHERE source_id=?", (sid,)).fetchone()
        args = self.scope("tracker", zone_anchor=zoned, zone_key="digest")
        self.assertEqual(timeline.page(self.db, args)["total"], 0)
        self.assertEqual(timeline.histogram(self.db, args)["undated"], 0)
        self.assertFalse(json.loads(b"".join(timeline.export(self.db, args, "json")))["records"])
