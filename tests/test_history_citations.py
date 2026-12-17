"""Verify provenance across compact browser exports using synthetic case rows."""
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, indicator_report, indicators, observables
from strata import relationship_report, relationships, report, timeline


MAIN, SIDECAR, VIEW, FILE = (letter * 64 for letter in "abcd")
WAL = {"History view": "Committed WAL", "History comparison": "View only", "WAL commit frame": 13,
       "History sidecar": "History-WAL", "History sidecar SHA-256": SIDECAR,
       "History view SHA-256": VIEW, "History caution": "Check <source> & timing."}
ROLLBACK = {"History view": "Rollback candidate", "History sidecar": "History-journal",
            "History sidecar SHA-256": "e" * 64, "History view SHA-256": "f" * 64}


class HistoryCitations(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "case.sqlite"
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(case.SCHEMA)
            db.execute("INSERT INTO info VALUES ('Practice', 0)")
            case.build_paths(db)
            for i, (kind, name, locator, details) in enumerate([
                (case.VISITS, "site.invalid", "visits.id=1", WAL),
                (case.BROWSER, "plan.pdf", "downloads.id=2", {**ROLLBACK, "Browser SHA-256": FILE}),
                (case.VISITS, "site.invalid", "visits.id=3", {"History view": "Main database"}),
                (case.VISITS, "site.invalid", "visits.id=4", {}),
            ], 1):
                db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (?,?,?,?)",
                           (i, kind, f"Profile {i}/History", MAIN))
                meta = {**details, "URL": "https://site.invalid/page?private-token", "History other": "omitted"}
                action = "Browser visit" if kind == case.VISITS else "Browser download"
                db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,NULL,?,?)",
                           (i, i, f"item:{i}", name, name, name, action, locator, json.dumps(meta)))
            db.create_function("fold", 1, str.casefold, deterministic=True)
            db.executescript(case.INDEXES)

    def test_sweep_cites_both_inputs_without_matching_source_digests_as_files(self):
        sweep = indicators.scan([self.path], observables.parse(
            "\n".join(["domain,site.invalid", FILE, MAIN, SIDECAR, VIEW])))
        domain, content, *digests = sweep["cases"][0]["results"]
        self.assertEqual([domain["count"], content["count"]], [4, 1])
        self.assertTrue(all(result["count"] == 0 for result in digests))
        visit, download, main, older = domain["samples"]
        self.assertEqual(visit["history"], WAL)
        self.assertEqual(download["history"], ROLLBACK)
        self.assertEqual(content["samples"][0]["sha256"], MAIN)
        self.assertNotIn("history", main)
        self.assertNotIn("history", older)
        self.assertNotIn("private-token", json.dumps(sweep))
        html = indicator_report.render(sweep)
        for value in (MAIN, SIDECAR, VIEW, "History-WAL", "View only", "WAL commit frame", "Rollback candidate",
                      "History-journal", "Check &lt;source&gt; &amp; timing."):
            self.assertIn(value, html)

    def test_relationships_retain_the_original_locator_and_only_expected_citation_fields(self):
        explorer = relationships.Explorer()
        for i, citation in enumerate((WAL, ROLLBACK, None, None), 1):
            token = explorer.action("test", self.path, {"action": "open", "id": i})["reviewed"]
            data = explorer.report("test", token)
            row, = data["records"]
            self.assertEqual(row["sha256"], MAIN)
            self.assertEqual(row.get("history"), citation)
            self.assertNotIn("private-token", json.dumps(data))
            if citation:
                row["history"]["<script>"] = "untrusted key"
                html = relationship_report.render(data)
                for value in (row["locator"], MAIN, citation["History view"], citation["History sidecar"],
                              citation["History sidecar SHA-256"], citation["History view SHA-256"]):
                    self.assertIn(value, html)
                self.assertNotIn("<script>", html)
                self.assertNotIn("untrusted key", html)

    def test_findings_group_citations_once_and_ai_preview_remains_redacted(self):
        with closing(sqlite3.connect(self.path)) as db:
            data = json.loads(b"".join(timeline.export(db, {}, "json")))
        row = next(r for r in data["records"] if r["id"] == 1)
        data.update(case_sha256="0" * 64, findings=[dict(saved_utc="", note="", record=row)])
        before = deepcopy(data)
        html = report.render(data).decode()
        self.assertEqual(data, before)
        citation, metadata = html.split("<h4>Parser details</h4>")
        for value in (MAIN, SIDECAR, VIEW, "visits.id=1", "Check &lt;source&gt; &amp; timing."):
            self.assertIn(value, citation)
            self.assertNotIn(value, metadata)
        self.assertIn("private-token", metadata)
        self.assertNotIn("Only the main database was read", html)
        preview = assistant.preview(self.path, None, dict(scope="record", id=1, paths=True))
        for value in ("private-token", "site.invalid", "History-WAL", "History view", SIDECAR, VIEW):
            self.assertNotIn(value, json.dumps(preview))
