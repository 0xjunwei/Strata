"""Programs GET, drill-down and source citations on both local HTTP surfaces."""
from contextlib import closing
import csv
from hashlib import sha256
from http.client import HTTPConnection
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from urllib.parse import urlencode, urlsplit

from strata import case, sample
from strata.manager import Manager
from strata.web import server


PROGRAM = "example.exe"
INVENTORY_PATH = r"c:\tools\example.exe"
SECOND = "2026-03-12T09:10:00"


class ProgramsWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(TemporaryDirectory()))
        evidence, database = root / "inputs", root / "demo.sqlite"
        sample.generate(evidence)
        cls.hive = "Windows/appcompat/Programs/Amcache.hve"
        cls.digest = sha256((evidence / cls.hive).read_bytes()).hexdigest()
        case.build(evidence, database, demo=True)
        manager = Manager(root / "library")
        cls.addClassCleanup(manager.close)
        view = manager.register(database, remember=False)
        cls.surfaces = {}
        for name, prefix, args in (("manager", view, {"manager": manager}),
                                   ("viewer", "", {"path": database})):
            try:
                http, url = server(**args)
            except PermissionError as exc:
                raise unittest.SkipTest(f"Loopback bind denied: {exc}") from exc
            cls.addClassCleanup(http.server_close)
            worker = threading.Thread(target=http.serve_forever, args=(0.02,))
            worker.start()
            cls.addClassCleanup(worker.join)
            cls.addClassCleanup(http.shutdown)
            cls.surfaces[name] = http.server_port, urlsplit(url).path + prefix

    def get(self, surface, route="programs", *, status=200, **filters):
        port, base = self.surfaces[surface]
        url = base + route + ("?" + urlencode(filters) if filters else "")
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            client.request("GET", url)
            response = client.getresponse()
            body = response.read()
            self.assertEqual(response.status, status, (surface, route, filters, body[:150]))
            if status != 200:
                self.assertIsNone(response.getheader("Content-Disposition"))
                return
            if route in ("programs.csv", "programs.json"):
                self.assertIn("attachment", response.getheader("Content-Disposition", ""))
            if route == "programs.csv":
                return list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"), newline="")))
            if route in ("programs", "programs.json", "record"):
                return json.loads(body)
            return body

    def test_programs_tab_and_assets_load_in_both_views(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                page = self.get(mode, "")
                for marker in (b'id="programs"', b'id="programView"', b'src="programs.js"', b'href="programs.css"'):
                    self.assertIn(marker, page)
                self.assertIn(b"programs.json", self.get(mode, "programs.js"))
                self.assertIn(b"programView", self.get(mode, "programs.css"))

    def test_grouping_coverage_and_paging(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                first = self.get(mode, sort="name")
                names = [item["key"] for item in first["items"]]
                self.assertEqual(names, sorted(names))
                self.assertIn("archive.exe", names)
                self.assertEqual(first["offset"], 0)
                self.assertGreaterEqual(first["page_size"], len(names))
                self.assertEqual(first["observations"], sum(i["n"] for i in first["items"]))
                self.assertGreaterEqual(first["omitted"], 0)
                coverage = {c["source"]: c for c in first["coverage"]}
                inventory = coverage["Amcache"]
                self.assertEqual((inventory["kind"], inventory["category"], inventory["inputs"], inventory["n"]),
                                 ("Amcache", "Inventory", 1, 2))
                self.assertEqual((inventory["issues"], inventory["partial"]), (0, 0))
                second = self.get(mode, sort="name", offset=1)
                self.assertEqual(second["items"], first["items"][1:])
                self.assertEqual((second["offset"], second["total"]), (1, first["total"]))
                page = self.get(mode, q="EXAMPLE.EXE", sort="count")
                self.assertEqual((page["total"], page["observations"]), (1, 9))
                item, = page["items"]
                self.assertEqual((item["key"], item["name"].lower(), item["n"]), (PROGRAM, PROGRAM, 9))
                self.assertEqual(item["sources"], dict.fromkeys(
                    ("Security", "Memory", "PCA", "Prefetch", "UserAssist", "BAM", "Services", "Amcache", "Startup"), 1))
                self.assertGreater(item["paths"], 1)
                self.assertGreater(item["bare"], 0)
                self.assertEqual(item["identifiers"], 0)
                self.assertTrue(item["latest"].endswith("Z"))

    def test_drill_down_separates_exact_paths_bare_names_and_dated_activity(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                result = self.get(mode, program=PROGRAM, sort="latest")
                self.assertEqual(result["total"], 9)
                self.assertEqual(sum(location["n"] for location in result["locations"]), 9)
                self.assertIn(INVENTORY_PATH, {r["path"] for r in result["locations"]})
                self.assertEqual(self.get(mode, program=PROGRAM, offset=2)["records"], result["records"][2:])
                self.assertEqual(self.get(mode, program="example")["total"], 0)
                bare = self.get(mode, program=PROGRAM, location="EXAMPLE.EXE", source="Prefetch")
                trace, = bare["records"]
                self.assertEqual((trace["location_type"], trace["category"]), ("Name only", "Launch trace"))
                event, = self.get(mode, program=PROGRAM, source="Security", category="Process creation",
                                  start=SECOND, end=SECOND)["records"]
                self.assertTrue(event["time"].startswith(SECOND + ".212"))
                self.assertEqual(self.get(mode, program=PROGRAM, source="Amcache", start=SECOND)["total"], 0)
                self.assertEqual(self.get(mode, category="Process creation", source="Amcache")["total"], 0)
                for route in ("programs.csv", "programs.json"):
                    empty = self.get(mode, route, program=PROGRAM, source="Amcache", start=SECOND)
                    self.assertEqual(empty if route.endswith(".csv") else empty["records"], [])

    def test_filtered_exports_ignore_offset_and_retain_original_citations(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                filters = dict(program=PROGRAM, q="tools/example.exe", source="Amcache",
                               category="Inventory", location=INVENTORY_PATH)
                observed, = self.get(mode, **filters)["records"]
                self.assertIsNone(observed["time"])
                self.assertFalse(self.get(mode, offset=1, **filters)["records"])
                exported = self.get(mode, "programs.json", offset=1, **filters)
                self.assertEqual(exported["filters"], filters)
                record, = exported["records"]
                csv_row, = self.get(mode, "programs.csv", offset=1, **filters)
                self.assertEqual(record["id"], observed["id"])
                self.assertEqual((record["source"], record["program"]), ("Amcache", INVENTORY_PATH))
                self.assertEqual(record["sha256"], self.digest)
                self.assertEqual(record["artifact_path"].replace("\\", "/"), self.hive)
                self.assertIn("InventoryApplicationFile", record["locator"])
                self.assertIsInstance(record["details"], dict)
                original = self.get(mode, "record", id=observed["id"])
                self.assertEqual((record["artifact_path"], record["locator"], record["sha256"]),
                                 (original["source"], original["locator"], original["sha256"]))
                self.assertEqual(record["details"], json.loads(original["details"]))
                self.assertEqual(json.loads(csv_row["details"]), record["details"])
                for key in ("id", "program", "source", "category", "locator", "sha256", "artifact_path", "meaning"):
                    self.assertEqual(csv_row[key], str(record[key]))
                self.assertEqual(csv_row["time"], "")

    def test_summary_exports_include_every_matching_observation(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                params = dict(source="Amcache", sort="name", offset=1)
                self.assertEqual(len(self.get(mode, **params)["items"]), 1)
                exported = self.get(mode, "programs.json", **params)["records"]
                rows = self.get(mode, "programs.csv", **params)
                self.assertEqual({row["program"] for row in exported}, {INVENTORY_PATH, r"c:\packages\archive.exe"})
                self.assertEqual([int(r["id"]) for r in rows], [r["id"] for r in exported])
                self.assertEqual(len(rows), 2)

    def test_bad_filters_return_400_before_any_download_starts(self):
        bad = (dict(source="amcache"), dict(category="inventory"), dict(sort="unrecognized"),
               dict(location=INVENTORY_PATH), dict(offset="-1"), dict(offset="invalid"),
               dict(start="2026-02-30T00:00:00"), dict(end="invalid"),
               dict(start="2026-03-13T00:00:00", end=SECOND), dict(q="x" * 513), dict(unknown="1"))
        for mode in self.surfaces:
            for route in ("programs", "programs.csv", "programs.json"):
                for filters in bad:
                    with self.subTest(mode=mode, route=route, filters=filters):
                        self.get(mode, route, status=400, **filters)
