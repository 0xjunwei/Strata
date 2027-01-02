"""Check host attribution, rename records and exact timeline filters on both interfaces."""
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

from strata import case, evtx, sample
from strata.manager import Manager
from strata.web import server


class HostsWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(TemporaryDirectory()))
        inputs, database = root / "inputs", root / "demo.sqlite"
        sample.generate(inputs)
        info = case.build(inputs, database, demo=True)
        cls.logs = {s["path"]: s for s in info["sources"] if s["kind"] == case.EVENTS}
        cls.hashes, cls.decoded = {}, {}
        for name in cls.logs:
            data = (inputs / name).read_bytes()
            cls.hashes[name] = sha256(data).hexdigest()
            cls.decoded[name] = list(evtx.events(io.BytesIO(data)))
        manager = cls.enterClassContext(closing(Manager(root / "library")))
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

    def get(self, mode, route="hosts", *, status=200, **filters):
        port, base = self.surfaces[mode]
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            client.request("GET", base + route + ("?" + urlencode(filters, doseq=True) if filters else ""))
            response = client.getresponse()
            body = response.read()
            self.assertEqual(response.status, status, (mode, route, filters, body[:150]))
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            if status != 200:
                self.assertIsNone(response.getheader("Content-Disposition"))
                return
            if route in ("", "hosts.js", "hosts.css"):
                return body
            if route.endswith((".csv", ".json")):
                self.assertEqual(response.getheader("Content-Disposition"), f'attachment; filename="STRATA-{route}"')
            if route.endswith(".csv"):
                return list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"), newline="")))
            return json.loads(body)

    def test_page_references_working_assets(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                page = self.get(mode, "")
                for asset in ("hosts.js", "hosts.css"):
                    self.assertTrue(asset.encode() in page, f"Missing asset {asset}")
                    self.assertTrue(self.get(mode, asset))

    def test_names_keep_source_specific_counts_time_and_record_ranges(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                page = self.get(mode)
                self.assertEqual((page["scope"], page["name_count"], page["unknown"]), ("names", 1, 0))
                self.assertEqual((page["names_total"], page["changes_total"]), (len(self.logs), 1))
                self.assertEqual((page["source_count"], page["total"]), (len(self.logs), len(self.logs)))
                self.assertTrue(page["limitation"])
                self.assertIsInstance(page["notices"], list)
                self.assertCountEqual([row["source"] for row in page["records"]], self.logs.keys())
                for row in page["records"]:
                    path = row["source"]
                    events = self.decoded[path]
                    times = [e["time"] for e in events]
                    ids = [e["record_id"] for e in events]
                    self.assertEqual(row["computer"], "demo.invalid")
                    self.assertEqual(row["source_id"], self.logs[path]["id"])
                    self.assertEqual(row["sha256"], self.hashes[path])
                    self.assertEqual((row["decoded"], row["indexed"]), (len(events), self.logs[path]["n"]))
                    self.assertEqual((row["first"], row["last"]), (min(times), max(times)))
                    self.assertEqual((row["min_record"], row["max_record"]), (str(min(ids)), str(max(ids))))
                self.assertTrue(any(row["decoded"] > row["indexed"] for row in page["records"]))
                self.assertEqual(self.get(mode, q="MO.Inv")["records"], page["records"])

    def test_previous_name_finds_change_without_inventing_a_computer(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                names = self.get(mode, q="demo-OLD")
                self.assertEqual((names["name_count"], names["names_total"], names["changes_total"]), (0, 0, 1))
                self.assertEqual(names["records"], [])
                row, = self.get(mode, scope="changes", q="-old")["records"]
                self.assertEqual((row["previous"], row["current"], row["computer"]),
                                 ("DEMO-OLD", "DEMO", "demo.invalid"))
                self.assertEqual(row["source_id"], self.logs[row["source"]]["id"])
                self.assertEqual(row["sha256"], self.hashes[row["source"]])
                original = self.get(mode, "record", id=row["id"])
                details = json.loads(original["details"])
                self.assertEqual(details["Event ID"], 6011)
                self.assertEqual(row["record_id"], str(details["Record ID"]))
                for key in ("source", "sha256", "time"):
                    self.assertEqual(row[key], original[key])
                self.assertEqual(self.get(mode, scope="changes", q="invalid")["records"], [row])

    def test_filtered_exports_ignore_offset_and_keep_source_citations(self):
        common = ("computer", "source_id", "source", "sha256")
        for mode in self.surfaces:
            for scope, q, fields in (
                    ("names", "demo.inv", ("decoded", "indexed", "first", "last", "min_record", "max_record")),
                    ("changes", "OLD", ("id", "record_id", "previous", "current", "time"))):
                with self.subTest(mode=mode, scope=scope):
                    filters = dict(scope=scope, q=q)
                    page = self.get(mode, **filters)
                    self.assertTrue(page["records"])
                    self.assertEqual(self.get(mode, offset=1, **filters)["records"], page["records"][1:])
                    filters["offset"] = page["total"]
                    self.assertEqual(self.get(mode, **filters)["records"], [])
                    report = self.get(mode, "hosts.json", **filters)
                    self.assertEqual(report["records"], page["records"])
                    self.assertEqual(report["scope"], scope)
                    rows = self.get(mode, "hosts.csv", **filters)
                    self.assertEqual(len(rows), page["total"])
                    for data, row in zip(report["records"], rows):
                        for field in common + fields:
                            self.assertEqual(row[field], str(data[field]), field)
                        self.assertEqual(row["limitation"], page["limitation"])
                        self.assertIn("notices", row)
                    self.assertEqual(self.get(mode, "hosts.csv", scope=scope, q="absent"), [])
                    self.assertEqual(self.get(mode, "hosts.json", scope=scope, q="absent")["records"], [])

    def test_exact_timeline_filter_never_broadens_on_blank_input(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                row, = self.get(mode, scope="changes")["records"]
                query = dict(computer="DEMO.INVALID", log_source=row["source_id"], event_id="6011")
                exact, = self.get(mode, "timeline", **query)["records"]
                self.assertEqual(exact["id"], row["id"])
                self.assertEqual(self.get(mode, "histogram", **query)["dated"], 1)
                for route in ("timeline.csv", "timeline.json"):
                    exported = self.get(mode, route, **query)
                    item, = exported if route.endswith(".csv") else exported["records"]
                    self.assertEqual(int(item["id"]), row["id"])
                # A rename payload and a Computer field are distinct evidence.
                self.assertEqual(self.get(mode, "timeline", computer="DEMO")["total"], 0)
                for route in ("timeline", "histogram", "timeline.csv", "timeline.json"):
                    self.get(mode, route, computer="", status=400)

    def test_invalid_filters_rejected_before_export_headers(self):
        invalid = (dict(scope="archive"), dict(offset="-1"), dict(offset="x"), dict(q="x" * 256),
                   dict(q=["x", "y"]), dict(unknown="1"), dict(layout="Nested path"),
                   dict(scope="configured", layout=""), dict(scope="configured", layout="active"))
        for mode in self.surfaces:
            for route in ("hosts", "hosts.csv", "hosts.json"):
                for filters in invalid:
                    with self.subTest(mode=mode, route=route, filters=filters):
                        self.get(mode, route, status=400, **filters)
