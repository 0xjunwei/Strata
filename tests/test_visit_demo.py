"""Follow the synthetic download into the source-local browser visit trail."""
from contextlib import closing
import csv
from decimal import Decimal
from hashlib import sha256
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import case, navigation, sample, timeline
from strata.manager import readonly


PORTAL = "https://intranet.northwind.invalid/"
PAGES = (
    ("201", "7", "07:58:00", "Northwind home", PORTAL),
    ("205", "19", "07:58:45", "Employee policies", PORTAL + "policies"),
    ("211", "26", "07:59:12", "Travel policy", PORTAL + "policies/travel"),
)


class VisitDemoTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        folder, database = root / "input", root / "demo.sqlite"
        sample.generate(folder)
        history, = folder.rglob("History")
        self.source = history.relative_to(folder).as_posix()
        self.digest = sha256(history.read_bytes()).hexdigest()
        case.build(folder, database, demo=True)
        self.db = self.enterContext(closing(readonly(database)))

    def test_tab_match_leads_to_visits_in_reverse_link_order(self):
        download, = timeline.page(self.db, {"activity": "download"})["records"]
        self.assertEqual(download["name"], "Travel.pdf")
        matches = navigation.page(self.db, {"record": str(download["id"])})
        self.assertEqual(matches["mode"], "matches")
        match, = matches["records"]
        self.assertEqual(match["roles"], ["Tab URL"])
        self.assertEqual(match["url"], json.loads(download["details"])["Tab URL"])
        self.assertEqual(Decimal(match["delta_seconds"]), -18)
        trail = navigation.page(self.db, {"record": str(match["id"])})
        self.assertEqual(trail["mode"], "trail")
        for result in (download, matches, trail):
            self.assertEqual((result["source"], result["sha256"]), (self.source, self.digest))
        self.assertEqual([r["visit_id"] for r in trail["records"]], ["211", "205", "201"])
        self.assertEqual([r["transition"] for r in trail["records"]], ["Link", "Link", "Typed"])
        visits = timeline.page(self.db, {"kind": "Browser visits"})["records"]
        self.assertEqual([r["id"] for r in trail["records"]], [v["id"] for v in reversed(visits)])
        root = navigation.page(self.db, {"record": str(visits[0]["id"])})
        self.assertEqual([r["visit_id"] for r in root["records"]], ["201"])

    def test_visit_exports_keep_url_ids_separate_and_cite_main_database(self):
        filters = {"kind": "Browser visits"}
        report = json.loads(b"".join(timeline.export(self.db, filters, "json")))
        csv_text = b"".join(timeline.export(self.db, filters, "csv")).decode("utf-8-sig")
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(report["filters"], filters)
        for record, row, expected in zip(report["records"], rows, PAGES, strict=True):
            visit, url_id, clock, title, url = expected
            self.assertEqual(record["action"], "Browser visit")
            self.assertEqual(record["time"], f"2026-03-12T{clock}.0000000Z")
            self.assertEqual(record["locator"], "visits.id=" + visit)
            self.assertEqual((record["source"], record["sha256"]), (self.source, self.digest))
            for field in ("action", "time", "locator", "source", "sha256"):
                self.assertEqual(row[field], record[field])
            details = record["details"]
            self.assertEqual(json.loads(row["details"]), details)
            self.assertEqual((str(details["Visit ID"]), str(details["URL ID"])), (visit, url_id))
            self.assertEqual((details["Title"], details["URL"]), (title, url))
