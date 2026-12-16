"""Exact, local pivots over synthetic SYSTEM and Amcache.hve records."""
from contextlib import closing
from io import BytesIO
from pathlib import Path
import sqlite3
from struct import pack
from tempfile import TemporaryDirectory
import unittest

from strata import case, indicators, notebook, observables, relationships
from strata.relationship_keys import extract
from strata.sample_registry import hive, SID


BAM = "ControlSet002\\Services\\bam\\State\\UserSettings\\" + SID
DAM = "ControlSet002\\Services\\dam\\UserSettings\\" + SID
INVENTORY = r"Root\InventoryApplicationFile\record"
PATH = r"C:\Review\Chart.exe"
DEVICE = r"\Device\HarddiskVolume8\Review\Chart.exe"
PACKAGE = "Example.Render_123456789abcd"
ACTIVITY = pack("<Q8xII", 134003782451234567, 0, 2)


def build(path):
    system = hive({"Select": {"Current": 2}, BAM: {PATH: ACTIVITY, DEVICE: ACTIVITY},
                   DAM: {r"C:\Review\Report.exe": ACTIVITY, PACKAGE: ACTIVITY}})
    inventory = hive({INVENTORY: {"LowerCaseLongPath": PATH.lower(), "OriginalFilename": "Old.exe",
                                  "FileID": "0000" + "a" * 40, "ProgramID": "ignored.exe"}})
    profile = hive({"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + SID:
                    {"ProfileImagePath": r"C:\Users\Alex"}})
    with closing(sqlite3.connect(path)) as db:
        db.executescript(case.SCHEMA)
        db.execute("INSERT INTO info VALUES ('Pivots', 0)")
        case.build_paths(db)
        for family, source, data in ((case.BAM, "SYSTEM", system), (case.AMCACHE, "Amcache.hve", inventory),
                                     (case.PROFILES, "SOFTWARE", profile)):
            case.ingest(db, family, source, lambda: BytesIO(data))
        db.create_function("fold", 1, str.casefold)
        db.executescript(case.INDEXES)
        return notebook.records(db, [i for i, in db.execute("SELECT id FROM events")])


class ProgramPivotTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "synthetic.sqlite"
        self.rows = build(self.path)
        self.bam = next(row for row in self.rows if row["path"] == PATH)
        self.inventory = next(row for row in self.rows if row["kind"] == case.AMCACHE)

    def review(self, *steps):
        return relationships.PathReview((self.path,), (relationships._stamp(self.path),), steps, "fixture")

    def hits(self, row, kind):
        key, = extract(row, kind)
        review = self.review((0, row["id"], None))
        result = relationships._scan(review, key, 0, progress=lambda *args: None, stopped=lambda: False)
        return relationships._page(review, result, {})["rows"]

    def test_indicator_scan_respects_device_and_hive_namespaces(self):
        wanted = observables.parse("\n".join([
            "chart.exe", PATH, DEVICE, SID, "HKLM\\SYSTEM\\" + BAM, "Amcache\\" + INVENTORY,
            "HKLM\\SOFTWARE\\" + INVENTORY, "Old.exe", "ignored.exe", "a" * 64, PACKAGE,
            "account," + SID.lower(), "registry,Amcache.hve\\" + INVENTORY,
        ]))
        result, = indicators.scan([self.path], wanted)["cases"]
        buckets = result["results"]
        self.assertEqual([b["count"] for b in buckets], [3, 2, 1, 5, 2, 1, 0, 0, 0, 0, 0])
        self.assertEqual(buckets[3]["by_field"], {"User SID": 4, "Profile SID": 1})
        self.assertEqual(buckets[1]["undated"], 1)
        self.assertEqual(buckets[2]["by_source"], {case.BAM: 1})
        warnings = " ".join(result["warnings"])
        self.assertIn("does not establish execution", warnings)
        self.assertIn("cannot identify the person", warnings)

    def test_sid_keys_across_source_families_and_hive_local_registry_keys(self):
        profile = next(row for row in self.rows if row["kind"] == case.PROFILES)
        self.assertEqual({r["id"] for r in self.hits(profile, "sid")},
                         {r["id"] for r in self.rows if r["kind"] == case.BAM})
        self.assertFalse(extract(self.bam, "account"))
        self.assertEqual([r["path"] for r in self.hits(self.bam, "registry")], [DEVICE])
        for row in (self.bam, self.inventory):
            key, = extract(row, "registry")
            self.assertFalse(key.portable)
            other, = extract(dict(row, entity="registry:900:1"), "registry")
            self.assertFalse(relationships._same(key, other))
            self.assertFalse(extract(dict(row, entity="?"), "registry"))

    def test_path_links_show_both_limits_in_either_direction(self):
        for start, end in ((self.bam, self.inventory), (self.inventory, self.bam)):
            self.assertEqual([r["id"] for r in self.hits(start, "path")], [end["id"]])
            self.assertEqual(len(self.hits(start, "filename")), 2)
            index = next(i for i, key in enumerate(extract(start)) if key.kind == "path")
            review = self.review((0, start["id"], None), (0, end["id"], index))
            link, = review.read()[0]["links"]
            self.assertIn("does not establish execution", link["caution"])
            self.assertIn("cannot identify the person", link["caution"])

    def test_no_identifier_filenames_hash_substitution_or_nested_old_values(self):
        package = next(row for row in self.rows if row["path"] == PACKAGE)
        self.assertEqual({key.kind for key in extract(package)}, {"sid", "registry"})
        previous = {"Image path": r"C:\Prior.exe", "Registry key": "Old", "User SID": SID}
        for target in ("Example.Render_123456789abcd!View", "legacy.exe", PATH):
            details = {"Target type": "Identifier", "Main hive fields": previous, "User SID": SID}
            row = dict(self.bam, path=target, name=target, details=details)
            self.assertEqual([k.kind for k in extract(row)], ["sid"])
        for value in ("S-1-0-0", "S-1-5-4294967296", "Alex", None):
            self.assertFalse(extract(dict(self.bam, details={"User SID": value}), "sid"))
        data = {"Main hive fields": previous, "User SID": SID, "Amcache SHA-1": "a" * 64,
                "File SHA-256": "a" * 64, "Program ID": "another.exe", "Original filename": "old.exe"}
        keys = extract(dict(self.inventory, path=r"\\share.example\archive\report.exe", details=data))
        self.assertEqual({key.kind: key.value for key in keys},
                         {"path": r"\\share.example\archive\report.exe", "filename": "report.exe"})
