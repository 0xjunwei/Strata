"""Exercise both History readers on the same synthetic evidence bytes."""
import hashlib
import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch

from strata import case, navigation, sample, timeline
from tests.test_download_import import TARGET, history, ntfs_history
from tests.test_images import ewf_part
from tests.test_vmdk import descriptor


URL = "https://example.invalid/budget.xlsx"
CAPITALIZED_URL = "https://example.invalid/Budget.xlsx"


def browsing_history(path):
    history(path)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
            CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
                                from_visit INTEGER, transition INTEGER);
        """)
        db.executemany("INSERT INTO urls VALUES (?, ?, 'Budget')",
                       [(7, URL), (8, CAPITALIZED_URL)])
        db.executemany("INSERT INTO visits VALUES (?, ?, ?, ?, 0)", [
            (41, 7, sample.stamp("12:01") // 10, 0),
            (42, 8, sample.stamp("12:02") // 10, 41),
            (43, 7, sample.stamp("12:03") // 10, 42),
        ])
        db.commit()
    return path.read_bytes()


class VisitImportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "extracted"
        self.folder.mkdir()
        self.output = self.root / "case.sqlite"

    def check_profile(self, db, result, path, payload):
        sources = {s["kind"]: s for s in result["sources"] if s["path"] == path}
        downloads, visits = sources[case.BROWSER], sources[case.VISITS]
        self.assertEqual((downloads["n"], visits["n"]), (1, 3), sources)
        for source in (downloads, visits):
            self.assertEqual(source["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(source["bytes"], len(payload))
        self.assertEqual(db.execute("SELECT visits FROM browser_profiles WHERE downloads=?",
                                    (downloads["id"],)).fetchone(), (visits["id"],))
        return downloads, visits

    def test_identical_profile_bytes_do_not_join_histories_or_sidecars(self):
        chrome = self.folder / "Chrome" / "User Data" / "Default"
        edge = self.folder / "Edge" / "User Data" / "Profile 1"
        chrome.mkdir(parents=True)
        edge.mkdir(parents=True)
        payload = browsing_history(chrome / "History")
        (edge / "HISTORY").write_bytes(payload)
        (chrome / "History-WAL").write_bytes(b"not replayed")
        (edge / "History-journal").write_bytes(b"unsupported")
        before = {p: p.read_bytes() for p in self.folder.rglob("*") if p.is_file()}
        result = case.build(self.folder, self.output)
        self.assertEqual(before, {p: p.read_bytes() for p in self.folder.rglob("*") if p.is_file()})
        self.assertEqual(len(result["sources"]), 4)
        with closing(sqlite3.connect(self.output)) as db:
            for path, present, absent in [
                    ("Chrome/User Data/Default/History", "history-wal", "history-journal"),
                    ("Edge/User Data/Profile 1/HISTORY", "history-journal", "history-wal")]:
                for source in self.check_profile(db, result, path, payload):
                    self.assertIn(present, source["warnings"].lower())
                    self.assertNotIn(absent, source["warnings"].lower())
            groups = case.search(db, "example.invalid")
            self.assertEqual(sorted(g["n"] for g in groups), [1, 1, 2, 2])
            identities = set()
            for group in groups:
                records = case.history(db, group["id"])
                self.assertEqual(len({e["source"] for e in records}), 1)
                self.assertEqual(len({json.loads(e["details"])["URL"] for e in records}), 1)
                url = json.loads(records[0]["details"])["URL"]
                self.assertEqual([e["locator"] for e in records],
                                 ["visits.id=41", "visits.id=43"] if url == URL else ["visits.id=42"])
                identities.add((records[0]["source"], url))
            self.assertEqual(identities, {(s["path"], url) for s in result["sources"]
                                          for url in (URL, CAPITALIZED_URL)})
            visits = {r["id"]: r["source"] for r in timeline.page(db, {"activity": "visit"})["records"]}
            self.assertEqual(len(visits), 6)
            downloads = timeline.page(db, {"activity": "download"})["records"]
            self.assertEqual(len(downloads), 2)
            for download in downloads:
                matches = navigation.page(db, {"record": download["id"]})["records"]
                self.assertEqual([m["visit_id"] for m in matches], ["43", "41"])
                self.assertEqual({visits[m["id"]] for m in matches}, {download["source"]})

    def test_same_filename_is_never_a_browser_visit_match(self):
        browsing_history(self.folder / "History")
        (self.folder / "link.lnk").write_bytes(sample.link(r"C:\Temp\example.invalid"))
        case.build(self.folder, self.output)
        with closing(sqlite3.connect(self.output)) as db:
            groups = case.search(db, "example.invalid")
            self.assertEqual(len(groups), 3)
            self.assertEqual({e["kind"] for g in groups for e in case.history(db, g["id"])},
                             {"Shortcuts", case.VISITS})
            for group in groups:
                self.assertEqual(case.history(db, group["id"], related=True), [])

    def test_nonresident_history_in_raw_segmented_e01_and_flat_vmdk(self):
        payload = browsing_history(self.root / "History")
        disk = ntfs_history(payload)
        raw = self.root / "source.dd"
        raw.write_bytes(disk)
        first = self.root / "source.E01"
        first.write_bytes(ewf_part(1, disk[:32768], len(disk), False))
        (self.root / "source.E02").write_bytes(ewf_part(2, disk[32768:], len(disk), True))
        vmdk = self.root / "disk.vmdk"
        (self.root / "disk-flat.vmdk").write_bytes(disk)
        vmdk.write_bytes(descriptor(f'RW {len(disk)//512} FLAT "disk-flat.vmdk" 0'))
        for image in (raw, first, vmdk):
            with self.subTest(image=image.name):
                out = self.root / (image.name + ".sqlite")
                result = case.build(image, out)
                with closing(sqlite3.connect(out)) as db:
                    path = r"\User Data\Profile 2\History"
                    for source in self.check_profile(db, result, path, payload):
                        self.assertIn("History-journal", source["warnings"])
                        self.assertNotIn("History-wal", source["warnings"])
                    records = timeline.page(db, {"kind": case.VISITS})["records"]
                    self.assertEqual(len(records), 3)
                    event, = [r for r in records if r["locator"] == "visits.id=43"]
                    self.assertEqual(event["time"], "2026-03-12T12:03:00.0000000Z")
                    self.assertEqual(event["sha256"], hashlib.sha256(payload).hexdigest())
                    self.assertEqual(event["source"], path)
                    self.assertEqual(event["action"], "Browser visit")

    def test_unsupported_visits_leave_download_evidence_readable(self):
        path = self.folder / "History"
        history(path)
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT);
                CREATE TABLE visits(id INTEGER PRIMARY KEY, unsupported TEXT);
            """)
        result = case.build(self.folder, self.output)
        sources = {s["kind"]: s for s in result["sources"]}
        self.assertEqual(sources[case.VISITS]["n"], 0)
        self.assertTrue(json.loads(sources[case.VISITS]["warnings"]))
        self.assertEqual(sources[case.BROWSER]["issues"], 0)
        with closing(sqlite3.connect(self.output)) as db:
            download, = timeline.page(db, {})["records"]
            self.assertEqual((download["path"], download["locator"]), (TARGET, "downloads.id=23"))

    def test_visits_survive_a_missing_download_table(self):
        path = self.folder / "History"
        browsing_history(path)
        with closing(sqlite3.connect(path)) as db:
            db.executescript("DROP TABLE downloads; DROP TABLE downloads_url_chains;")
        result = case.build(self.folder, self.output)
        visits, = [s for s in result["sources"] if s["kind"] == case.VISITS]
        self.assertEqual((visits["n"], visits["issues"]), (3, 0))
        with closing(sqlite3.connect(self.output)) as db:
            records = timeline.page(db, {})["records"]
            self.assertEqual([r["locator"] for r in records],
                             ["visits.id=41", "visits.id=42", "visits.id=43"])

    def test_cancellation_during_visit_read_discards_partial_import(self):
        path = self.folder / "History"
        payload = browsing_history(path)
        cancel = Event()
        read = case.READERS[case.VISITS]
        seen = []

        def interrupt(stream, emit, warn, *, check):
            def first(*args, **kwargs):
                emit(*args, **kwargs)
                seen.append(args[2])
                cancel.set()

            read(stream, first, warn, check=check)

        with patch.dict(case.READERS, {case.VISITS: interrupt}), self.assertRaises(case.ImportCancelled):
            case.build(self.folder, self.output, cancel=cancel)
        self.assertEqual(seen, ["visits.id=41"])
        self.assertEqual(path.read_bytes(), payload)
        self.assertEqual(set(self.root.iterdir()), {self.folder})
