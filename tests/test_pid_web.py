"""Check process ID comparisons and citations in both local case views."""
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
from strata.manager import Manager, readonly
from strata.web import server


ROUTES = ("pids", "pids.json", "pids.csv")
COMPUTER = "demo.invalid"


class PidWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(TemporaryDirectory()))
        inputs, database = root / "inputs", root / "demo.sqlite"
        sample.generate(inputs)
        cls.hashes = {p.name: sha256(p.read_bytes()).hexdigest() for p in inputs.glob("*.evtx")}
        case.build(inputs, database, demo=True)
        with closing(readonly(database)) as db:
            records = db.execute("""SELECT e.id,e.details FROM events e
                                    JOIN sources s ON s.id=e.source_id WHERE s.kind=?""", (case.EVENTS,))
            cls.ids = {}
            for key, raw in records:
                data = json.loads(raw)
                cls.ids[data["Event ID"], data["Record ID"]] = key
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

    def get(self, mode, route="pids", *, status=200, **filters):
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
            if route in ("", "pids.js", "pids.css"):
                return body
            if route.endswith((".csv", ".json")):
                self.assertEqual(response.getheader("Content-Disposition"), f'attachment; filename="STRATA-{route}"')
            if route.endswith(".csv"):
                return list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"), newline="")))
            return json.loads(body)

    def test_case_assets_and_view_isolation(self):
        for mode in self.surfaces:
            page = self.get(mode, "")
            for asset in ("pids.js", "pids.css"):
                with self.subTest(mode=mode, asset=asset):
                    self.assertIn(asset.encode(), page)
                    self.assertTrue(self.get(mode, asset))
        for route in ROUTES:
            for prefix in ("", "view/unknown/"):
                self.get("home", prefix + route, status=404, computer=COMPUTER, pid=3280)

    def test_exact_computer_and_source_pid_spellings(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                data = self.get(mode, computer=COMPUTER, pid=3280)
                self.assertEqual((data["total"], data["pid"], data["anchor"]), (2, 3280, None))
                self.assertEqual(data["counts"], dict(start=1, exit=0, network=0, task=1, shell=0))
                self.assertEqual(data["start_guids"], 0)
                self.assertFalse(any(r["selected"] for r in data["records"]))
                other = self.get(mode, computer=COMPUTER.upper(), pid="0xcd0")
                self.assertEqual(other["records"], data["records"])
                self.assertEqual(self.get(mode, computer="demo", pid=3280)["total"], 0)
                self.assertEqual(self.get(mode, computer=COMPUTER, pid=3281)["total"], 0)
                rows = {r["event_id"]: r for r in data["records"]}
                for code, num, raw, field in ((4688, 50, "0xcd0", "NewProcessId"), (129, 113, "3280", "ProcessID")):
                    row = rows[code]
                    self.assertEqual((row["id"], row["record_id"]), (self.ids[code, num], str(num)))
                    self.assertEqual((row["pid"], row["pid_raw"], row["field"]), (3280, raw, field))
                    record = self.get(mode, "record", id=row["id"])
                    self.assertEqual(row["sha256"], self.hashes[record["source"]])
                    self.assertEqual(row["time"], record["time"])
                    self.assertEqual(json.loads(record["details"])[field], raw)

    def test_anchor_and_downloads_keep_the_entire_selection(self):
        for mode in self.surfaces:
            for key in (self.ids[4688, 50], self.ids[129, 113]):
                with self.subTest(mode=mode, anchor=key):
                    data = self.get(mode, anchor=key)
                    self.assertEqual((data["anchor"], data["computer"], data["pid"]), (key, COMPUTER, 3280))
                    rows = data["records"]
                    self.assertEqual({r["record_id"] for r in rows}, {"50", "113"})
                    self.assertEqual([r["id"] for r in rows if r["selected"]], [key])
                    self.assertEqual(self.get(mode, anchor=key, offset=1)["records"], rows[1:])
                    self.assertEqual(self.get(mode, anchor=key, offset=2)["records"], [])
                    report = self.get(mode, "pids.json", anchor=key, offset=2)
                    self.assertEqual(report["records"], rows)
                    self.assertEqual(report["anchor"], key)
                    csv_rows = self.get(mode, "pids.csv", anchor=key, offset=2)
                    for row, exported in zip(rows, csv_rows, strict=True):
                        for field in ("record_id", "event_id", "pid", "pid_raw", "field", "source", "sha256"):
                            self.assertEqual(exported[field], str(row[field]), field)
            self.assertEqual(self.get(mode, "pids.csv", computer="demo", pid=3280), [])
            self.assertEqual(self.get(mode, "pids.json", computer="demo", pid=3280)["records"], [])

    def test_invalid_queries_and_unsupported_anchors_fail_before_download(self):
        anchor = f"anchor={self.ids[4688, 50]}"
        pair = f"computer={COMPUTER}&pid=3280"
        invalid = ("", "anchor", "anchor=", "anchor=0", "anchor=-1", "anchor=1.0", "anchor=999999",
                   f"anchor={self.ids[4624, 40]}", anchor+"&"+anchor, anchor+"&"+pair, anchor+"&pid=3280",
                   anchor+"&computer="+COMPUTER, pair+"&unknown=1", pair+"&p%69d=3280", pair+"&offset=",
                   pair+"&offset=-1", "pid=3280", "computer=demo.invalid", "computer=+&pid=3280",
                   "computer=%ff&pid=3280", "computer=demo.invalid&pid=", "computer=demo.invalid&pid=-1",
                   "computer=demo.invalid&pid=1.5", "computer=demo.invalid&pid=4294967296")
        for mode in self.surfaces:
            for route in ROUTES:
                for params in invalid:
                    with self.subTest(mode=mode, route=route, params=params):
                        self.get(mode, route + "?" + params, status=400)
