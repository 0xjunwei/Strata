"""Review a precise set of synthetic notebook entries without sharing unrelated case data."""
from contextlib import closing
import csv
from hashlib import sha256
from http.client import HTTPConnection
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from strata import case, finding_export as exports, manager, notebook, sample_evtx, timeline, web


def fixtures():
    frame = "*"*22
    raw = "\r\n".join((frame, "PowerShell transcript start", "Start time: 20251102013000",
                       "Machine: SYNTH", "Username: Analyst", "Process ID: 33",
                       "Host Application: pwsh OMIT_TOKEN", frame, "OMIT_TOKEN", frame,
                       "PowerShell transcript end", "End time: 20251102023000", frame))
    return {"PowerShell_transcript.SYNTH.txt": raw.encode("utf-8-sig"), "Other-Source.evtx": sample_evtx.generate()}


class FindingExports(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root / "index.sqlite"
        folder = self.root / "inputs"
        folder.mkdir()
        self.inputs = fixtures()
        for label, raw in self.inputs.items():
            (folder / label).write_bytes(raw)
        case.build(folder, self.path, title="Other case title", transcript_zone="America/New_York")
        self.digest = sha256(self.path.read_bytes()).hexdigest()
        self.notes = notebook.Notebook(self.root)
        with closing(manager.readonly(self.path)) as db:
            self.start, = [r["id"] for r in timeline.page(db, {"kind": case.TRANSCRIPTS})["records"]
                           if r["action"] == "Transcript started"]
            self.other = timeline.page(db, {"kind": case.EVENTS})["records"][0]["id"]
        self.note = '  =example,"Δ"\n<script>inert</script>'
        self.notes.save(self.path, self.start, self.note)
        self.saved = exports.reviewed(self.notes.save(self.path, self.other, "Other note"))
        self.args = dict(action="export", format="json", reviewed=self.saved["revision"], selection=[1])
        self.assertEqual(self.saved["findings"][1]["record"]["id"], self.start)

    def export(self, **changes):
        return exports.export(self.notes, self.path, dict(self.args, **changes))

    def test_selected_report_excludes_other_sources_and_preserves_ambiguous_clocks(self):
        with patch.object(case, "summary", side_effect=AssertionError("Read unrelated inventory")):
            data = self.export()
            html = self.export(format="html")
            table = self.export(format="csv")
        for body in (data, html, table):
            for hidden in ("Other-Source.evtx", "Other note", "Other case title", "OMIT_TOKEN", self.saved["revision"]):
                self.assertNotIn(hidden.encode(), body)
            for required in ("20251102013000", "2025-11-02T05:30:00", "2025-11-02T06:30:00",
                             self.digest, sha256(self.inputs["PowerShell_transcript.SYNTH.txt"]).hexdigest()):
                self.assertIn(required.encode(), body)
        self.assertNotIn(b"<script>inert", html)
        self.assertIn(b"inventory and coverage omitted", html)
        selected = json.loads(data)
        self.assertEqual(selected["scope"], "selected")
        self.assertNotIn("sources", selected["case"])
        self.assertEqual(selected["findings"], [self.saved["findings"][1]])
        row, = csv.DictReader(StringIO(table.decode("utf-8-sig")))
        record = selected["findings"][0]["record"]
        self.assertEqual(row["scope"], "selected")
        self.assertEqual(row["note"], "'" + self.note)
        self.assertEqual(row["saved_utc"], selected["findings"][0]["saved_utc"])
        self.assertEqual(row["time"], "")
        self.assertEqual(row["locator"], record["locator"])
        self.assertEqual(json.loads(row["details"]), record["details"])
        self.assertEqual(self.digest, sha256(self.path.read_bytes()).hexdigest())

    def test_full_and_select_all_have_different_disclosure(self):
        full = json.loads(self.export(selection="all"))
        self.assertEqual(full["case"]["title"], "Other case title")
        self.assertTrue(full["case"]["sources"])
        self.assertIn(b"Other-Source.evtx", self.export(selection="all", format="html"))
        subset = json.loads(self.export(selection=[1, 0]))
        self.assertEqual(subset["findings"], full["findings"])
        self.assertNotIn("sources", subset["case"])
        table = self.export(selection="all", format="csv")
        self.assertNotIn(b"Other case title", table)
        self.assertTrue(table.startswith(b"\xef\xbb\xbf"))
        rows = list(csv.DictReader(StringIO(table.decode("utf-8-sig"))))
        self.assertEqual([r["id"] for r in rows], [str(self.other), str(self.start)])
        self.assertTrue(all(r["scope"] == "all" for r in rows))

    def test_malformed_exports_never_expand(self):
        for bad in (None, "", "All", False, 0, {}, [], [False], [[1]], ["1"], [-1], [2], [1, 1], [1.0]):
            with self.subTest(selection=bad), self.assertRaises(ValueError):
                self.export(selection=bad)
        for changes in ({"format": "unknown"}, {"action": "save"}, {"record": {}}, {"note": "override"}):
            with self.assertRaises(ValueError):
                self.export(**changes)
        incomplete = self.args.copy()
        incomplete.pop("selection")
        with self.assertRaises(ValueError):
            exports.export(self.notes, self.path, incomplete)

    def test_revision_covers_case_and_every_note(self):
        with patch.object(notebook, "_now", return_value=self.saved["findings"][0]["saved_utc"]):
            other = notebook.Notebook(self.root)
            other.save(self.path, self.other, "Revised note")
        for fmt in ("html", "csv", "json"):
            with self.assertRaises(exports.StaleFindings):
                self.export(format=fmt)
        revision = exports.reviewed(other.remove(self.path, self.other))["revision"]
        with self.assertRaises(exports.StaleFindings):
            self.export(selection="all")
        self.assertEqual(len(json.loads(self.export(reviewed=revision, selection=[0]))["findings"]), 1)
        with self.assertRaises(exports.StaleFindings):
            self.export(reviewed="0"*64)

    def test_manager_download_requires_local_review_and_headers(self):
        app = manager.Manager(self.root)
        self.addCleanup(app.close)
        http, base = web.server(manager=app)
        self.addCleanup(http.server_close)
        worker = Thread(target=http.serve_forever, args=(0.02,))
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(http.shutdown)
        route = urlsplit(base).path + app.register(self.path) + "findings"

        def request(path, args=None, status=200, header=True):
            with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as client:
                headers = {"Content-Type": "application/json"}
                if header:
                    headers["X-STRATA"] = "1"
                if args is not None:
                    client.request("POST", path, json.dumps(args), headers)
                else:
                    client.request("GET", path)
                response = client.getresponse()
                body = response.read()
                self.assertEqual(response.status, status)
                self.assertEqual(response.getheader("Cache-Control"), "no-store")
                if status == 200 and args and args["action"] == "export":
                    self.assertIn("STRATA-findings."+args["format"], response.getheader("Content-Disposition"))
                return body

        self.assertEqual(json.loads(request(route))["revision"], self.args["reviewed"])
        for fmt in ("json", "html", "csv"):
            self.assertNotIn(b"Other note", request(route, dict(self.args, format=fmt)))
        request(route, self.args, 403, header=False)
        request(route, dict(self.args, selection=[]), 400)
        changed = json.loads(request(route, dict(action="save", id=self.start, note="Different")))
        self.assertNotEqual(changed["revision"], self.args["reviewed"])
        self.assertNotIn(b"Different", request(route, self.args, 409))
        removed = json.loads(request(route, dict(action="remove", id=self.start)))
        self.assertNotEqual(removed["revision"], changed["revision"])
        for ext in (".html", ".json", ".csv"):
            request(route + ext, status=404)
