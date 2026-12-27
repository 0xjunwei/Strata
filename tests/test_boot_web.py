"""Exercise startup review, event pivots and exports on both local interfaces."""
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

from strata import case, sample_evtx
from strata.manager import Manager
from strata.web import server


class BootWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(TemporaryDirectory()))
        inputs, database = root / "inputs", root / "machine.sqlite"
        inputs.mkdir()
        system = sample_evtx.generate([
            (81, 12, (("StartTime", "2026-03-12T07:57:00.1234567Z"),), "2026-03-12T07:57:03.1234567Z"),
            (82, 6005, (), "2026-03-12T07:57:08.0000000Z", "EventLog"),
            (83, 6008, (), "2026-03-12T07:57:08.0010000Z", "EventLog"),
            (84, 1074, (), "2026-03-12T08:10:00.0000000Z", "User32"),
            (85, 13, (("StopTime", "2026-03-12T08:11:00.1234567Z"),), "2026-03-12T08:11:00.2345678Z"),
        ], provider="Microsoft-Windows-Kernel-General", channel="System")
        security = sample_evtx.generate([
            (41, 4608, (), "2026-03-12T07:57:04.1234567Z"),
            (42, 4624, (("TargetUserName", "Example"),), "2026-03-12T08:00:00.0000007Z"),
        ])
        cls.hashes = {}
        for name, raw in (("System.evtx", system), ("Security.evtx", security)):
            (inputs / name).write_bytes(raw)
            cls.hashes[name] = sha256(raw).hexdigest()
        case.build(inputs, database, demo=True)
        manager = cls.enterClassContext(closing(Manager(root / "library")))
        view = manager.register(database, remember=False)
        cls.surfaces = {}
        for mode, prefix, args in (("manager", view, {"manager": manager}),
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
            cls.surfaces[mode] = http.server_port, urlsplit(url).path + prefix
            if mode == "manager":
                cls.home = http.server_port, urlsplit(url).path

    def get(self, mode, route="boots", *, status=200, **filters):
        port, base = self.home if mode == "home" else self.surfaces[mode]
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            client.request("GET", base + route + ("?" + urlencode(filters) if filters else ""))
            response = client.getresponse()
            body = response.read()
            self.assertEqual(response.status, status, (mode, route, filters, body[:150]))
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            if status != 200:
                self.assertIsNone(response.getheader("Content-Disposition"))
                self.assertEqual(json.loads(body), {})
                return
            if route in ("", "boots.js", "boots.css"):
                return body
            if route.endswith((".csv", ".json")):
                self.assertEqual(response.getheader("Content-Disposition"), f'attachment; filename="STRATA-{route}"')
            if route.endswith(".csv"):
                return list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"), newline="")))
            return json.loads(body)

    def test_boot_assets_are_linked_and_served(self):
        for mode in self.surfaces:
            page = self.get(mode, "")
            for asset in ("boots.js", "boots.css"):
                with self.subTest(mode=mode, asset=asset):
                    self.assertIn(asset.encode(), page)
                    self.assertTrue(self.get(mode, asset))

    def test_manager_needs_a_registered_case_view(self):
        for route in ("boots", "boots.json", "boots.csv"):
            for prefix in ("", "view/unknown/"):
                with self.subTest(prefix=prefix, route=route):
                    self.get("home", prefix + route, status=404)

    def test_each_scope_and_record_citation(self):
        for mode in self.surfaces:
            for scope, expected in (("start", {12, 4608}), ("stop", {13}), ("unexpected", {6008}),
                                    ("request", {1074}), ("service", {6005})):
                with self.subTest(mode=mode, scope=scope):
                    page = self.get(mode, scope=scope)
                    self.assertEqual(page["total"], len(expected))
                    self.assertEqual({r["event_id"] for r in page["records"]}, expected)
                    for row in page["records"]:
                        record = self.get(mode, "record", id=row["id"])
                        detail = json.loads(record["details"])
                        self.assertEqual(row["record_id"], str(detail["Record ID"]))
                        self.assertEqual(row["time"], record["time"])
                        self.assertEqual(row["locator"], record["locator"])
                        self.assertEqual(row["sha256"], self.hashes[record["source"]])
                        self.assertEqual(row["computer"], "demo.invalid")

    def test_exact_computer_and_exports_across_pages(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                all_rows = self.get(mode)
                self.assertEqual(all_rows["total"], 6)
                self.assertEqual(self.get(mode, scope="all", computer="DEMO.INVALID")["records"],
                                 all_rows["records"])
                self.assertEqual(self.get(mode, computer="demo")["total"], 0)
                self.assertEqual(self.get(mode, "boots.json", computer="demo")["records"], [])
                self.assertEqual(self.get(mode, "boots.csv", computer="demo"), [])
                query = dict(scope="start", computer="demo.invalid")
                expected = self.get(mode, **query)["records"]
                self.assertEqual(self.get(mode, offset=1, **query)["records"], expected[1:])
                query["offset"] = 2
                self.assertEqual(self.get(mode, **query)["records"], [])
                self.assertEqual(self.get(mode, "boots.json", **query)["records"], expected)
                csv_rows = self.get(mode, "boots.csv", **query)
                for row, exported in zip(expected, csv_rows, strict=True):
                    for key in ("record_id", "event_id", "source", "sha256", "computer", "time"):
                        self.assertEqual(exported[key], str(row[key]), key)

    def test_logon_row_as_anchor_and_conflicting_filters(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                logon, = self.get(mode, "timeline", event_id="4624")["records"]
                params = dict(anchor=logon["id"])
                page = self.get(mode, **params)
                self.assertEqual(page["anchor"]["id"], logon["id"])
                self.assertEqual(page["records"], self.get(mode, computer="demo.invalid")["records"])
                report = self.get(mode, "boots.json", **params)
                self.assertEqual(report["anchor"], page["anchor"])
                self.assertEqual(report["records"], page["records"])
                for route in ("boots", "boots.csv", "boots.json"):
                    self.get(mode, route, status=400, computer="demo.invalid", **params)

    def test_bad_filters_fail_before_any_download(self):
        invalid = ("anchor", "anchor=", "anchor=0", "anchor=-1", "anchor=not-an-id", "anchor=99",
                   "anchor=1&anchor=2", "anchor=1&anchor=", "computer=", "computer=+",
                   "computer=demo&computer=demo.invalid", "computer=%ff", "scope=", "scope=bad",
                   "scope=all&scope=start", "scope=all&s%63ope=start", "offset=", "offset=-1",
                   "unknown=", "unknown=1")
        for mode in self.surfaces:
            for route in ("boots", "boots.json", "boots.csv"):
                for params in invalid:
                    with self.subTest(mode=mode, route=route, params=params):
                        self.get(mode, route + "?" + params, status=400)
