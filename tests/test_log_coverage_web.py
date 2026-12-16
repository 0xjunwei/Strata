"""Check source-specific Windows log coverage through both local HTTP interfaces."""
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


PROVIDER = "Microsoft-Windows-Security-Auditing"
FIRST = "2026-04-15T12:13:14.1234567Z"
LAST = "2026-04-15T12:13:14.7654321Z"
OMITTED = range(63000, 63060)
RECORD_ID = 2**53 + 1  # A JSON number would lose precision in the browser.
LOG = "Current/Security.evtx"
ARCHIVE = "Archive/Security.evtx"
NON_LOG = "PcaAppLaunchDic.txt"


class LogCoverageWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(TemporaryDirectory()))
        evidence, database = root / "inputs", root / "review.sqlite"
        # The two sources share a filename, a provider, an event ID and a record ID.
        # Only the first has multiple records of the same omitted type, out of order.
        entries = [(RECORD_ID - 1, 4624, [("TargetUserName", "SyntheticUser")], FIRST),
                   (RECORD_ID, 63000, [("Other", "OnlyInPayload")], LAST)]
        entries.extend((i, code, [], FIRST) for i, code in enumerate(OMITTED, RECORD_ID + 1))
        raw = sample_evtx.generate(entries)
        cls.digest = sha256(raw).hexdigest()
        for path, data in ((LOG, raw), (ARCHIVE, sample_evtx.generate(entries[1:2]))):
            (evidence / path).parent.mkdir(parents=True)
            (evidence / path).write_bytes(data)
        (evidence / NON_LOG).write_bytes(b"C:\\Tools\\example.exe|2026-04-15 12:13:14.123\r\n")
        info = case.build(evidence, database)
        cls.ids = {s["path"]: s["id"] for s in info["sources"]}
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

    def get(self, mode, route="log-coverage", *, status=200, **filters):
        port, base = self.surfaces[mode]
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            client.request("GET", base + route + ("?" + urlencode(filters) if filters else ""))
            response = client.getresponse()
            body = response.read()
            self.assertEqual(response.status, status, (mode, route, filters, body[:150]))
            if status != 200:
                self.assertIsNone(response.getheader("Content-Disposition"))
                return
            if route in ("", "log-coverage.js", "log-coverage.css"):
                return body
            if route.endswith((".csv", ".json")):
                self.assertIn("attachment", response.getheader("Content-Disposition", ""))
            if route.startswith("log-coverage"):
                self.assertNotIn(b"OnlyInPayload", body)
                self.assertNotIn(b"SyntheticUser", body)
            if route.endswith(".csv"):
                return list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"), newline="")))
            return json.loads(body)

    def test_referenced_assets_are_served(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                page = self.get(mode, "")
                for asset in ("log-coverage.js", "log-coverage.css"):
                    self.assertTrue(asset.encode() in page, f"Page is missing {asset}")
                    self.assertTrue(self.get(mode, asset))

    def test_source_isolation_provider_and_event_id(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                filters = dict(log_source=self.ids[LOG], event_id="63000", q="security-AUD")
                page = self.get(mode, **filters)
                source = page["source"]
                self.assertEqual((source["id"], source["path"], source["sha256"]),
                                 (self.ids[LOG], LOG, self.digest))
                self.assertEqual((page["mode"], page["groups"], page["total"]), ("decoded", len(OMITTED) + 1, 1))
                self.assertEqual((source["decoded"], source["indexed"]), (len(OMITTED) + 2, 1))
                record, = page["records"]
                self.assertEqual((record["provider"], int(record["event_id"])), (PROVIDER, 63000))
                self.assertEqual((record["decoded"], record["indexed"], record["omitted"]), (2, 0, 2))
                self.assertEqual((record["first"], record["last"]), (FIRST, LAST))
                other = self.get(mode, log_source=self.ids[ARCHIVE])
                row, = other["records"]
                self.assertEqual((row["decoded"], row["first"], row["last"]), (1, LAST, LAST))
                self.assertEqual(row["sample_record_id"], str(RECORD_ID))
                self.assertNotEqual(other["source"]["sha256"], self.digest)
                self.assertEqual(self.get(mode, log_source=self.ids[LOG], q="Scheduler")["total"], 0)
                self.assertEqual(self.get(mode, scope="indexed", **filters)["records"], [])

    def test_indexed_group_matches_the_same_log_on_the_timeline(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                log = self.ids[LOG]
                record, = self.get(mode, log_source=log, scope="indexed")["records"]
                self.assertEqual(int(record["event_id"]), 4624)
                self.assertEqual((record["decoded"], record["indexed"], record["omitted"]), (1, 1, 0))
                timeline = self.get(mode, "timeline", log_source=log, provider=record["provider"],
                                    event_id=record["event_id"])
                self.assertEqual(timeline["total"], record["indexed"])
                self.assertEqual(timeline["records"][0]["sha256"], self.digest)
                self.assertEqual(self.get(mode, "timeline", log_source=log, event_id=63000)["total"], 0)

    def test_exports_keep_filters_and_citations_across_pages(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                filters = dict(log_source=self.ids[LOG], scope="omitted")
                page = self.get(mode, **filters)
                self.assertEqual(page["total"], len(OMITTED))
                self.assertEqual(len(page["records"]), min(page["page_size"], len(OMITTED)))
                self.assertEqual(self.get(mode, offset=len(OMITTED), **filters)["records"], [])
                exported = self.get(mode, "log-coverage.json", offset=len(OMITTED), **filters)
                rows = self.get(mode, "log-coverage.csv", offset=len(OMITTED), **filters)
                self.assertEqual(exported["source"]["sha256"], self.digest)
                self.assertCountEqual([int(r["event_id"]) for r in exported["records"]], OMITTED)
                after = self.get(mode, offset=1, **filters)
                self.assertEqual(after["offset"], 1)
                self.assertEqual(after["records"], exported["records"][1:1 + page["page_size"]])
                self.assertEqual(len(rows), len(OMITTED))
                self.assertTrue({"mode", "issues", "unclassified", "action", "sample_record_id"} <= rows[0].keys())
                for item, row in zip(exported["records"], rows):
                    self.assertEqual((row["source_id"], row["source"], row["sha256"]),
                                     (str(self.ids[LOG]), LOG, self.digest))
                    for field in ("provider", "event_id", "decoded", "indexed", "omitted", "first", "last",
                                  "sample_record_id"):
                        self.assertEqual(row[field], str(item[field]))
                self.assertEqual(self.get(mode, "log-coverage.csv", event_id=4624, **filters), [])
                self.assertEqual(self.get(mode, "log-coverage.json", event_id=4624, **filters)["records"], [])

    def test_invalid_requests_fail_before_attachment_headers(self):
        selected = dict(log_source=self.ids[LOG])
        invalid = ({}, dict(log_source="no"), dict(log_source=self.ids[NON_LOG]),
                   dict(log_source=max(self.ids.values()) + 1), dict(selected, scope="other"),
                   dict(selected, event_id="65536"), dict(selected, sort="other"), dict(selected, q="x" * 257),
                   dict(selected, event_id="x"), dict(selected, offset="-1"), dict(selected, unknown="1"))
        for mode in self.surfaces:
            for route in ("log-coverage", "log-coverage.csv", "log-coverage.json"):
                for filters in invalid:
                    with self.subTest(mode=mode, route=route, filters=filters):
                        self.get(mode, route, status=400, **filters)

    def test_blank_log_scope_cannot_expand_a_timeline_request(self):
        for mode in self.surfaces:
            for route in ("timeline", "histogram", "timeline.json", "timeline.csv"):
                for field in ("provider", "log_source"):
                    with self.subTest(mode=mode, route=route, field=field):
                        self.get(mode, route, status=400, **{field: ""})
