"""Exercise clock-change review and exports over both local HTTP interfaces."""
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


class ClockWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(TemporaryDirectory()))
        inputs, database = root / "inputs", root / "demo.sqlite"
        sample.generate(inputs)
        cls.hashes = {p.name: sha256(p.read_bytes()).hexdigest() for p in inputs.glob("*.evtx")}
        info = case.build(inputs, database, demo=True)
        cls.sources = {s["path"]: s["id"] for s in info["sources"] if s["kind"] == case.EVENTS}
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

    def get(self, mode, route="clock", *, status=200, **filters):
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
            if route in ("", "clock.js", "clock.css"):
                return body
            if route in ("clock.csv", "clock.json"):
                self.assertEqual(response.getheader("Content-Disposition"), f'attachment; filename="STRATA-{route}"')
            if route == "clock.csv":
                return list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"), newline="")))
            return json.loads(body)

    def test_page_includes_clock_scripts_and_styles(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                page = self.get(mode, "")
                for asset in ("clock.js", "clock.css"):
                    self.assertTrue(asset.encode() in page, f"Missing asset {asset}")
                    self.assertTrue(self.get(mode, asset))

    def test_two_logs_keep_their_own_record_times_and_link_both_ways(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                review = self.get(mode, order="largest")
                self.assertEqual(review["total"], 3)
                self.assertTrue(review["limitation"])
                self.assertIn("notices", review)
                for key, n in (("backward", 2), ("forward", 1), ("paired", 2), ("unknown", 0), ("unchanged", 0)):
                    self.assertEqual(review["counts"][key], n)
                rows = {r["record_id"]: r for r in review["records"]}
                self.assertEqual(set(rows), {"52", "210", "211"})
                self.assertEqual(review["records"][-1]["record_id"], "211")
                for key, other, event, log, when in (
                        ("52", "210", 4616, "Security.evtx", "2026-03-12T09:09:00.1250000Z"),
                        ("210", "52", 1, "System.evtx", "2026-03-12T09:09:00.1240000Z")):
                    row = rows[key]
                    self.assertEqual((row["time"], row["event_id"], row["computer"]), (when, event, "demo.invalid"))
                    self.assertEqual((row["direction"], row["delta_seconds"]), ("backward", "-300.0000000"))
                    self.assertEqual(row["previous"], "2026-03-12T09:14:00.1234567Z")
                    self.assertEqual(row["current"], "2026-03-12T09:09:00.1234567Z")
                    self.assertEqual((row["source_id"], row["sha256"]), (self.sources[log], self.hashes[log]))
                    peer, = row["peers"]
                    for field in ("id", "source_id", "record_id"):
                        self.assertEqual(peer[field], rows[other][field])
                    original = self.get(mode, "record", id=row["id"])
                    self.assertEqual((original["source"], original["time"]), (log, when))
                    self.assertEqual(json.loads(original["details"])["Provider"], row["provider"])
                self.assertEqual(rows["211"]["peers"], [])

    def test_filters_keep_seventh_digit_and_do_not_invent_missing_directions(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                filters = dict(host="DEMO.INVALID", direction="forward")
                row, = self.get(mode, minimum="0.1250000", **filters)["records"]
                self.assertEqual((row["record_id"], row["delta_seconds"]), ("211", "+0.1250000"))
                self.assertEqual(row["previous"], "2026-03-12T10:14:20.0000001Z")
                self.assertEqual(row["current"], "2026-03-12T10:14:20.1250001Z")
                self.assertEqual(self.get(mode, minimum="0.1250001", **filters)["total"], 0)
                self.assertEqual(self.get(mode, minimum="300")["total"], 2)
                self.assertEqual(self.get(mode, minimum="300.0000001")["total"], 0)
                self.assertEqual(self.get(mode, host="absent.invalid")["total"], 0)
                for direction in ("unknown", "unchanged"):
                    self.assertEqual(self.get(mode, direction=direction)["records"], [])

    def test_exports_keep_filters_and_source_references_and_ignore_offset(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                filters = dict(host="demo.invalid", direction="backward", minimum="1", order="time")
                page = self.get(mode, **filters)
                self.assertEqual(page["total"], 2)
                self.assertEqual([r["record_id"] for r in page["records"]], ["210", "52"])
                self.assertEqual((page["counts"]["forward"], page["counts"]["paired"]), (0, 2))
                self.assertEqual(self.get(mode, offset=1, **filters)["records"], page["records"][1:])
                self.assertEqual(self.get(mode, offset=2, **filters)["records"], [])
                report = self.get(mode, "clock.json", offset=2, **filters)
                self.assertEqual(report["records"], page["records"])
                self.assertEqual(report["limitation"], page["limitation"])
                rows = self.get(mode, "clock.csv", offset=2, **filters)
                self.assertEqual(len(rows), 2)
                for data, row in zip(report["records"], rows):
                    for field in ("id", "computer", "time", "previous", "current", "delta_seconds", "direction",
                                  "provider", "event_id", "record_id", "source_id", "source", "sha256",
                                  "channel", "locator", "computer_usable", "indexed_time", "previous_field",
                                  "previous_raw", "current_raw"):
                        self.assertTrue(data[field], field)
                        self.assertEqual(row[field], str(data[field]), field)
                    self.assertEqual(row["peer_count"], "1")
                    self.assertEqual(row["peer_ids"], str(data["peers"][0]["id"]))
                    self.assertEqual(row["limitation"], page["limitation"])
                forward, = self.get(mode, "clock.csv", direction="forward")
                self.assertEqual((forward["delta_seconds"], forward["peer_count"]), ("+0.1250000", "0"))
                self.assertEqual(self.get(mode, "clock.csv", direction="unchanged"), [])
                self.assertEqual(self.get(mode, "clock.json", direction="unknown")["records"], [])

    def test_invalid_requests_fail_before_attachment_headers(self):
        invalid = (dict(direction="near"), dict(order="other"), dict(minimum="-1"), dict(minimum="NaN"),
                   dict(minimum="0.00000001"),
                   dict(offset="-1"), dict(offset="two"), dict(host=["x", "y"]), dict(unexpected="1"))
        for mode in self.surfaces:
            for route in ("clock", "clock.csv", "clock.json"):
                for filters in invalid:
                    with self.subTest(mode=mode, route=route, filters=filters):
                        self.get(mode, route, status=400, **filters)
