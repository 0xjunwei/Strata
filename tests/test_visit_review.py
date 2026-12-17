"""Audit privacy, source scope and portable review routes using synthetic data."""
from contextlib import closing
from http.client import HTTPConnection
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import threading
import unittest
from urllib.parse import urlsplit

from strata import assistant, case, indicator_fields, notebook, timeline
from strata.manager import Manager, readonly
from strata.web import server
from tests.test_visit_import import browsing_history


class VisitReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(cls.enterClassContext(TemporaryDirectory()))
        inputs = cls.root / "inputs"
        inputs.mkdir()
        first = inputs / "First" / "History"
        first.parent.mkdir()
        browsing_history(first)
        with closing(sqlite3.connect(first)) as db:
            db.execute("UPDATE urls SET url=?,title=? WHERE id=7",
                       ("https://user:private@site.invalid/report.pdf?t=private", "Confidential title"))
            db.commit()
        second = inputs / "Second" / "History"
        second.parent.mkdir()
        second.write_bytes(first.read_bytes())
        cls.path = cls.root / "case.sqlite"
        case.build(inputs, cls.path)
        with closing(readonly(cls.path)) as db:
            cls.download, cls.visits = db.execute("SELECT downloads,visits FROM browser_profiles ORDER BY downloads").fetchone()
            cls.key, = db.execute("SELECT id FROM events WHERE source_id=? AND locator='visits.id=41'",
                                  (cls.visits,)).fetchone()

    def test_both_readers_scope_pages_histograms_exports_and_analyst_preview(self):
        with closing(readonly(self.path)) as db:
            for source in (self.visits, self.download):
                filters = dict(history_source=str(source))
                page = timeline.page(db, filters)
                self.assertEqual(page["total"], 4)
                self.assertEqual({r["source"] for r in page["records"]}, {"First/History"})
                self.assertEqual(timeline.histogram(db, filters)["dated"], 4)
                export = json.loads(b"".join(timeline.export(db, filters, "json")))
                self.assertEqual(export["filters"], {"history_source": source})
                self.assertEqual(len(export["records"]), 4)
                self.assertEqual(timeline.page(db, dict(filters, activity="visit"))["total"], 3)
                self.assertEqual(timeline.page(db, dict(filters, q="Confidential"))["total"], 2)
                rows = assistant.preview(self.path, None, dict(scope="timeline", filters=filters))
                self.assertEqual(rows["matched"], 4)
            for bad in ("", True, 2**63, "1.0", "0", "-1", 9999):
                with self.assertRaises(ValueError):
                    timeline.page(db, {"history_source": bad})

    def test_disclosure_requires_details_in_all_selection_modes(self):
        book = notebook.Notebook(self.root / "notes")
        book.save(self.path, self.key, "Private note")
        for selection in ({"scope": "record", "id": self.key}, {"scope": "findings"},
                          {"scope": "timeline", "filters": {"activity": "visit"}}):
            for paths in (True, False):
                preview = assistant.preview(self.path, book, dict(selection, paths=paths))
                for field in ("Confidential", "site.invalid", "private", "report.pdf", "https:", "History/"):
                    self.assertNotIn(field, json.dumps(preview))
            explicit = assistant.preview(self.path, book, dict(selection, details=True))
            self.assertIn("Confidential title", json.dumps(explicit))
            self.assertIn("report.pdf?t=private", json.dumps(explicit))

    def test_indicator_fields_never_match_filename_or_title(self):
        observed = indicator_fields.fields({"ip", "domain", "path", "filename"}, case.VISITS,
            "site.invalid", "site.invalid · report.pdf", None, None,
            {"URL": "https://user:private@site.invalid/report.pdf?t=private",
             "Title": "second.invalid", "External referrer URL": "http://192.0.2.1/"})
        self.assertEqual(set(observed), {("domain", "site.invalid", "URL"),
                                         ("ip", "192.0.2.1", "External referrer URL")})

    def test_endpoint_scope_and_invalid_requests(self):
        manager = self.enterContext(closing(Manager(self.root / "library")))
        view = manager.register(self.path, remember=False)
        for prefix, args in [("", dict(path=self.path)), (view, dict(manager=manager))]:
            try:
                http, url = server(**args)
            except PermissionError as exc:
                self.skipTest(f"Loopback bind denied: {exc}")
            base = urlsplit(url).path
            worker = threading.Thread(target=http.serve_forever, args=(0.02,))
            worker.start()
            try:
                def get(route, status=200):
                    with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as client:
                        client.request("GET", base + route)
                        res = client.getresponse()
                        payload = res.read()
                        self.assertEqual(res.status, status, route)
                        self.assertEqual(res.getheader("Cache-Control"), "no-store")
                        return payload

                if prefix:
                    get("navigation?record=1", 404)
                for asset in ("navigation.css", "navigation.js"):
                    self.assertIn(asset.encode(), get(prefix))
                    self.assertTrue(get(prefix + asset))
                result = json.loads(get(prefix + f"navigation?record={self.key}"))
                self.assertEqual(result["records"][0]["visit_id"], "41")
                self.assertEqual(result["source_id"], self.visits)
                for invalid in ("navigation", "navigation?record=", "navigation?record=1&record=2",
                                "navigation?record=0", "navigation?record=1&url=x",
                                "timeline?history_source=", "timeline.json?history_source=-1",
                                "timeline.csv?history_source=2&history_source=3"):
                    get(prefix + invalid, 400)
            finally:
                http.shutdown()
                worker.join()
                http.server_close()
