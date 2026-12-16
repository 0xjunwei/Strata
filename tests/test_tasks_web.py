"""Exercise the task review and its exports from both local HTTP interfaces."""
from collections import Counter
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


NAME = r"\Northwind\Daily report"
KEY = NAME.casefold()


class TasksWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(TemporaryDirectory()))
        evidence, database = root / "inputs", root / "demo.sqlite"
        sample.generate(evidence)
        cls.hashes = {p.relative_to(evidence).as_posix(): sha256(p.read_bytes()).hexdigest()
                      for p in evidence.rglob("*") if p.is_file()}
        case.build(evidence, database, demo=True)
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

    def get(self, mode, route="tasks", *, status=200, **filters):
        port, base = self.surfaces[mode]
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            client.request("GET", base + route + ("?" + urlencode(filters) if filters else ""))
            response = client.getresponse()
            body = response.read()
            self.assertEqual(response.status, status, (mode, route, filters, body[:150]))
            if status != 200:
                self.assertIsNone(response.getheader("Content-Disposition"))
                return
            if route in ("tasks.csv", "tasks.json"):
                self.assertIn("attachment", response.getheader("Content-Disposition", ""))
            if route == "tasks.csv":
                return list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"), newline="")))
            if route in ("tasks", "tasks.json", "record", "task-process"):
                return json.loads(body)
            return body

    def test_tab_and_assets(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                page = self.get(mode, "")
                for marker in (b'id="tasks"', b'id="taskView"', b'src="tasks.js"', b'href="tasks.css"'):
                    self.assertIn(marker, page)
                self.assertIn(b"tasks.json", self.get(mode, "tasks.js"))
                self.assertIn(b"taskView", self.get(mode, "tasks.css"))

    def test_name_groups_and_source_filters_keep_snapshots_undated(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                result = self.get(mode, q="Daily")
                self.assertEqual(result["total"], 1)
                item, = result["items"]
                self.assertEqual((item["name"], item["key"]), (NAME, KEY))
                detail = self.get(mode, task=item["key"])
                rows = detail["records"]
                self.assertEqual(detail["total"], 9)
                self.assertEqual(len({row["id"] for row in rows}), 9)
                self.assertEqual(Counter(r["origin"] for r in rows),
                                 {"XML": 1, "Tree": 1, "Tasks": 1, "Scheduler": 6})
                self.assertEqual((item["starts"], item["failures"], item["processes"]), (1, 1, 1))
                creation, = (r for r in rows if r["pid"])
                self.assertIsNone(creation["instance"])
                comparison = self.get(mode, "task-process", id=creation["id"])
                candidate, = comparison["candidates"]
                self.assertEqual((candidate["path_status"], candidate["delta_ticks"]), ("match", -210000))
                self.assertEqual(candidate["pid"], int(creation["pid"]))
                self.assertEqual(candidate["sha256"], self.hashes["Security.evtx"])
                for row in rows:
                    if row["origin"] == "Scheduler":
                        self.assertTrue(row["time"].endswith("Z"))
                    else:
                        self.assertIsNone(row["time"])
                self.assertEqual(self.get(mode, task=KEY, offset=2)["records"], rows[2:])
                events = self.get(mode, task=KEY, origin="Scheduler")
                self.assertEqual(events["records"], [r for r in rows if r["origin"] == "Scheduler"])
                self.assertEqual(self.get(mode, task=KEY, origin="Security")["total"], 0)

    def test_xml_only_scope_and_empty_exports(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                item, = self.get(mode, scope="xml_only")["items"]
                self.assertNotEqual(item["key"], KEY)
                record, = self.get(mode, task=item["key"])["records"]
                self.assertEqual(record["origin"], "XML")
                exported, = self.get(mode, "tasks.json", scope="xml_only")["records"]
                self.assertEqual(exported["id"], record["id"])
                filters = dict(task=KEY, origin="Security")
                self.assertEqual(self.get(mode, "tasks.csv", **filters), [])
                self.assertEqual(self.get(mode, "tasks.json", **filters)["records"], [])

    def test_exports_include_all_filtered_records_with_original_citations(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                selected = self.get(mode, task=KEY)["records"]
                self.assertEqual(self.get(mode, task=KEY, offset=len(selected))["records"], [])
                records = self.get(mode, "tasks.json", task=KEY, offset=len(selected))["records"]
                csv_rows = self.get(mode, "tasks.csv", task=KEY, offset=len(selected))
                self.assertEqual([r["id"] for r in records], [r["id"] for r in selected])
                self.assertEqual([int(r["id"]) for r in csv_rows], [r["id"] for r in records])
                for row, csv_row in zip(records, csv_rows):
                    original = self.get(mode, "record", id=row["id"])
                    self.assertEqual(row["artifact_path"], original["source"])
                    self.assertEqual(row["sha256"], self.hashes[row["artifact_path"].replace("\\", "/")])
                    self.assertTrue(row["locator"])
                    for field in ("sha256", "locator", "time", "action"):
                        self.assertEqual(row[field], original[field])
                    self.assertEqual(row["details"], json.loads(original["details"]))
                    self.assertEqual(json.loads(csv_row["details"]), row["details"])
                    for field in ("origin", "action", "artifact_path", "locator", "sha256", "time"):
                        self.assertEqual(csv_row[field], row[field] or "")
                tree, = self.get(mode, "tasks.csv", task=KEY, origin="Tree", offset=1)
                self.assertEqual(tree["origin"], "Tree")
                expected = [r["id"] for r in records if r["origin"] == "Tree"]
                self.assertEqual([int(tree["id"])], expected)

    def test_invalid_filters_rejected_before_export_headers(self):
        invalid = (dict(scope="unknown"), dict(offset="-1"), dict(offset="x"),
                   dict(task=KEY, origin="unknown"), dict(unknown="1"))
        for mode in self.surfaces:
            for route in ("tasks", "tasks.csv", "tasks.json"):
                for filters in invalid:
                    with self.subTest(mode=mode, route=route, filters=filters):
                        self.get(mode, route, status=400, **filters)
