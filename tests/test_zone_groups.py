"""One case's exact same-field groups and strict timeline scopes."""
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import case, sample, timeline, zone_groups
from strata.manager import readonly


WEB = "https://portal.invalid/page?token=Private#Fragment"
LOCAL = r"D:\Users\Example\Archive.zip"
HOST = "https://files.invalid/Item?id=7"


def stream(host=HOST, referrer=WEB, zone=3):
    text = f"[ZoneTransfer]\nZoneId={zone}\n"
    if host is not None:
        text += "HostUrl=" + host + "\n"
    if referrer is not None:
        text += "ReferrerUrl=" + referrer + "\n"
    return text.encode()


class ZoneGroupsTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "exports"
        self.folder.mkdir()
        self.out = self.root / "view.sqlite"

    def add(self, name, **kwargs):
        (self.folder / (name + ".Zone.Identifier")).write_bytes(stream(**kwargs))

    def build(self):
        case.build(self.folder, self.out)
        self.db = self.enterContext(closing(readonly(self.out)))
        self.ids = dict(self.db.execute("SELECT name,id FROM events"))

    def review(self, name="anchor.txt"):
        return zone_groups.page(self.db, {"record": str(self.ids[name])})

    def filters(self, field, name="anchor.txt"):
        return {"zone_anchor": str(self.ids[name]), "zone_key": field}

    def names(self, field, **filters):
        args = {**self.filters(field), **filters}
        return {r["name"] for r in timeline.page(self.db, args)["records"]}

    def counts(self, name="anchor.txt"):
        return {g["key"]: g["count"] for g in self.review(name)["groups"]}

    def test_equal_means_literal_same_role_even_when_browser_history_absent(self):
        self.add("anchor.txt")
        self.add("copy.txt")
        self.add("marker.txt", zone=4)
        self.add("swap.txt", host=WEB, referrer=HOST)
        self.add("case.txt", host=HOST.upper(), referrer=WEB.lower())
        self.add("fragment.txt", host=HOST + "#extra", referrer=WEB.split("#")[0])
        self.add("prefix.txt", host=HOST + "0", referrer=WEB + "/")
        self.add("elsewhere.txt", host=None)
        self.build()
        self.assertEqual(self.counts(), {"host": 3, "referrer": 4, "digest": 2})
        self.assertEqual(self.names("host"), {"anchor.txt", "copy.txt", "marker.txt"})
        self.assertEqual(self.names("referrer", zone_id="4"), {"marker.txt"})
        self.assertEqual(self.names("referrer", q="else"), {"elsewhere.txt"})
        self.assertEqual(self.names("digest"), {"anchor.txt", "copy.txt"})
        self.assertFalse(self.names("digest", kind=case.BROWSER))
        self.assertFalse(self.names("referrer", start="2021-05-17T00:00:00"))
        self.assertFalse(self.review()["warnings"])
        self.assertEqual(self.review()["record"], self.ids["anchor.txt"])
        text = json.dumps(self.review())
        for key in (WEB, HOST, "Private", *[r[0] for r in self.db.execute("SELECT sha256 FROM sources")]):
            self.assertNotIn(key, text)

    def test_local_drive_paths_do_not_cross_roles_or_normalize(self):
        self.add("anchor.txt", host=LOCAL, referrer=LOCAL)
        self.add("local.txt", host=None, referrer=LOCAL)
        self.add("host.txt", host=LOCAL, referrer=WEB)
        self.add("drive.txt", referrer=LOCAL.replace("D:", "C:"))
        self.add("case.txt", referrer=LOCAL.lower())
        self.add("slashes.txt", referrer=LOCAL.replace("\\", "/"))
        self.add("basename.txt", referrer="Archive.zip")
        self.build()
        self.assertEqual([g["type"] for g in self.review()["groups"]], ["local", "local", "digest"])
        self.assertEqual(self.names("referrer"), {"anchor.txt", "local.txt"})
        self.assertEqual(self.names("host"), {"anchor.txt", "host.txt"})
        self.assertNotIn("Archive.zip", json.dumps(self.review()))

    def test_unsupported_roles_are_unavailable_and_fail_closed(self):
        values = [None, r"\\server\Share\Data.zip", "file:///C:/test", "ftp://files.invalid/test",
                  "data:text/plain,test", r"D:\Docs\..\path", "https://example.invalid:wrong/item",
                  " https://example.invalid/value", r"C:\Tools\con.txt"]
        for i, value in enumerate(values):
            self.add(str(i), host=value, referrer=value)
        self.build()
        for name in self.ids:
            with self.subTest(name=name):
                self.assertEqual(self.counts(name), {"digest": 1})
                for key in ("host", "referrer"):
                    with self.assertRaises(ValueError):
                        timeline.page(self.db, self.filters(key, name))

    def test_malformed_or_partial_scopes_never_broaden_results(self):
        self.add("anchor.txt")
        self.build()
        rid = self.ids["anchor.txt"]
        invalid = (True, -1, 1.0, "", None, [], {}, 0, "0", f"+{rid}", f"0{rid}", f" {rid}", 2**53, rid+1)
        for params in [{}, {"record": rid, "extra": ""}, *({"record": val} for val in invalid)]:
            with self.subTest(params=params), self.assertRaises(ValueError):
                zone_groups.page(self.db, params)
        cases = [{"zone_anchor": rid}, {"zone_key": "digest"}]
        cases.extend(dict(zone_anchor=val, zone_key="host") for val in invalid)
        cases.extend(dict(zone_anchor=rid, zone_key=val) for val in (None, [], True, "", "HostUrl", "HOST", "digest "))
        for args in cases:
            with self.subTest(args=args):
                for operation in (timeline.page, timeline.histogram):
                    with self.assertRaises(ValueError):
                        operation(self.db, args)
                for fmt in ("csv", "json"):
                    with self.assertRaises(ValueError):
                        timeline.export(self.db, args, fmt)

    def test_scope_applies_before_paging_histogram_and_both_exports(self):
        n = timeline.PAGE_SIZE + 4
        for i in range(n):
            self.add(f"member{i:03}.txt", host=HOST + str(i), referrer=LOCAL)
        self.add("excluded.txt", host=LOCAL, referrer=WEB)
        self.build()
        selected = "member000.txt"
        args = dict(self.filters("referrer", selected), offset=timeline.PAGE_SIZE)
        self.assertEqual(self.counts(selected)["referrer"], n)
        page = timeline.page(self.db, args)
        self.assertEqual(page["total"], n)
        self.assertEqual(len(page["records"]), 4)
        counts = timeline.histogram(self.db, args)
        self.assertEqual((counts["dated"], counts["undated"]), (0, n))
        report = json.loads(b"".join(timeline.export(self.db, args, "json")))
        self.assertEqual(report["filters"], {"zone_key": "referrer", "zone_anchor": self.ids[selected]})
        raw = b"".join(timeline.export(self.db, args, "csv")).decode("utf-8-sig")
        for rows in (report["records"], list(csv.DictReader(io.StringIO(raw)))):
            self.assertEqual(len(rows), n)
            self.assertEqual({r["name"] for r in rows}, set(self.ids) - {"excluded.txt"})

    def test_mft_and_export_share_observation_fields_with_distinct_entities(self):
        raw = stream()
        self.add("anchor.txt")
        records = [sample.file_record(i, f"{i}.bin", "08:00:00", zone=raw if i == 7 else None)
                   for i in range(8)]
        (self.folder / "$MFT").write_bytes(b"".join(records))
        self.build()
        self.assertEqual(self.counts(), {"host": 2, "referrer": 2, "digest": 2})
        row, = timeline.page(self.db, {**self.filters("digest"), "reference": "7:3"})["records"]
        self.assertEqual(row["entity"], "ntfs:7:3")
        self.assertEqual(json.loads(row["details"])["Stream storage"], "Resident")
        groups = zone_groups.page(self.db, {"record": row["id"]})
        self.assertEqual([g["count"] for g in groups["groups"]], [2, 2, 2])
        snapshot = self.db.execute("SELECT id FROM events WHERE action='File record snapshot' LIMIT 1").fetchone()[0]
        with self.assertRaises(ValueError):
            zone_groups.page(self.db, {"record": snapshot})
        with self.assertRaises(ValueError):
            timeline.page(self.db, {"zone_anchor": snapshot, "zone_key": "digest"})

    def test_digest_only_when_no_page_or_url_and_repeated_content(self):
        self.add("anchor.txt", host=None, referrer=None, zone=0)
        self.add("duplicate.txt", host=None, referrer=None, zone=0)
        self.add("different.txt", host=None, referrer=None, zone=5)
        self.build()
        self.assertEqual(self.counts(), {"digest": 2})
        self.assertEqual(self.names("digest", zone_id="0"), {"anchor.txt", "duplicate.txt"})
        self.assertEqual(self.names("digest", zone_id="other"), set())
        self.assertEqual(self.counts("different.txt"), {"digest": 1})

    def test_invalid_siblings_and_duplicate_json_do_not_join(self):
        self.add("anchor.txt")
        self.add("copy.txt")
        changes = {
            "duplicate": """details=replace(details, '"ZoneId": 3','"ZoneId": 3,"ZoneId": 3')""",
            "nested": """details=json_set(details, '$.HostUrl', json('[]'))""",
            "surrogate": r"""details=replace(details, 'Internet', '\ud800')""",
            "size": "details=printf('%.*c', 1048578, 'a')",
            "json": "details='{'",
            "date": "time='2020-01-01T01:02:03Z'",
            "other": "action='Browser download'",
            "scope": """details=replace(details, 'Zone.Identifier stream','Target file')""",
            "entity": "entity='ntfs:9:3'",
            "name": "path='another.txt'",
            "binary": "locator=x'22'",
            "large": "locator=printf('%.*c', 4097, 'Z')",
            "badref": "locator=cast(x'ff' as text)",
            "storage": """details=replace(details, 'Export','Other')""",
            "utf": "details=cast(x'ff' as text)",
        }
        for key in (*changes, "hash", "length"):
            self.add(key)
        (self.folder / "unavailable.Zone.Identifier").write_bytes(b"bad")
        case.build(self.folder, self.out)
        with closing(sqlite3.connect(self.out)) as db:
            for name, change in changes.items():
                db.execute("UPDATE events SET " + change + " WHERE name=?", (name,))
            db.execute("UPDATE sources SET sha256='bad' WHERE path='hash.Zone.Identifier'")
            db.execute("UPDATE sources SET bytes=-1 WHERE path='length.Zone.Identifier'")
            db.commit()
        self.db = self.enterContext(closing(readonly(self.out)))
        self.ids = dict(self.db.execute("SELECT name,id FROM events"))
        self.assertEqual(self.counts(), {"host": 2, "referrer": 2, "digest": 2})
        self.assertEqual(len(self.review()["warnings"]), 2)
        for key in ("host", "referrer", "digest"):
            self.assertEqual(self.names(key), {"anchor.txt", "copy.txt"})
        for name in (*changes, "hash", "length"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.review(name)
                with self.assertRaises(ValueError):
                    timeline.page(self.db, self.filters("digest", name))
