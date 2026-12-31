"""Synthetic Prefetch slot citations across case, program and combined review."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, indicators, investigation, notebook, observables, programs, report, timeline
from strata.manager import readonly
from tests.test_prefetch import compressed, sample


BAD = str(2**64-1)
RUNS = (int(BAD), 0, 116444736001234567)


class SlotCoverage(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.notes = notebook.Notebook(self.root / "reviews")
        self.file = self.root / "collection" / "Trial.exe-01020304.pf"
        self.file.parent.mkdir()
        self.raw = compressed(sample(runs=RUNS, paths=(r"\Device\HarddiskVolume4\Trial.exe", r"\Other\OMIT_PRIVATE")))
        self.file.write_bytes(self.raw)
        self.path = self.root / "a.sqlite"
        self.source, = case.build(self.file.parent, self.path)["sources"]

    def test_clock_coverage_and_filters(self):
        self.assertEqual(self.file.read_bytes(), self.raw)
        self.assertEqual(self.source["sha256"], sha256(self.raw).hexdigest())
        self.assertEqual(self.source["issues"], 1)
        self.assertNotIn(b"OMIT_PRIVATE", self.path.read_bytes())
        with closing(readonly(self.path)) as db:
            self.assertEqual(timeline.histogram(db, {"kind": "Prefetch"})["dated"], 1)
            dated, = timeline.page(db, {"activity": "launch"})["records"]
            self.assertEqual(dated["time"], "1970-01-01T00:00:00.1234567Z")
            self.assertEqual(dated["locator"], "SCCA run 3 · decoded offset 144")
            bad, = timeline.page(db, {"kind": "Prefetch", "time_scope": "undated"})["records"]
            self.assertIsNone(bad["time"])
            self.assertEqual(bad["action"], "Prefetch record")
            self.assertEqual(json.loads(bad["details"])["FILETIME"], BAD)
            self.assertEqual(timeline.page(db, {"kind": "Prefetch", "start": "1970-01-01"})["records"], [dated])
            self.assertEqual(timeline.page(db, {"time_scope": "undated", "activity": "launch"})["total"], 0)
            filters = {"program": "trial.exe", "source": "Prefetch"}
            self.assertEqual(programs.page(db, filters)["total"], 2)
            row, = programs.page(db, dict(filters, category="Metadata"))["records"]
            self.assertEqual(row["id"], bad["id"])
            self.assertEqual(row["event"]["FILETIME"], BAD)
            self.assertIn("No UTC", row["meaning"])
            self.assertEqual(row["location_type"], "Name only")
            self.assertNotIn("Candidate executable path", row["event"])
            self.assertEqual(row["event"]["Decoded path offset"], 296)
            self.assertEqual(row["event"]["Matching entries"], 1)
            hit, = programs.page(db, dict(filters, category="Launch trace"))["records"]
            self.assertEqual(hit["id"], dated["id"])
            for fmt in ("csv", "json"):
                for raw in (b"".join(timeline.export(db, {"time_scope": "undated"}, fmt)),
                            b"".join(programs.export(db, dict(filters, category="Metadata"), fmt))):
                    self.assertIn(BAD.encode(), raw)
                    self.assertIn(b"Decoded path offset", raw)
                    self.assertIn(b"Path bytes (UTF-16LE)", raw)
                    self.assertIn(b"decoded offset 128", raw)
                    self.assertNotIn(b"decoded offset 144", raw)
                    self.assertIn(self.source["sha256"].encode(), raw)
                    self.assertNotIn(b"OMIT_PRIVATE", raw)

    def test_path_indicator_matches_and_legacy_unicode_disagreement(self):
        before = self.path.read_bytes()
        query = observables.parse(r"path,\Device\HarddiskVolume4\Trial.exe")
        scan, = indicators.scan([self.path], query)["cases"]
        hit, = scan["results"]
        self.assertEqual(hit["count"], 2)
        self.assertTrue(any("accessed names" in note for note in scan["warnings"]))
        for item in hit["samples"]:
            self.assertEqual(item["prefetch"]["Decoded path offset"], 296)
            self.assertEqual(item["sha256"], self.source["sha256"])
            self.assertNotIn("Candidate executable path", item["prefetch"])
        self.assertEqual(self.path.read_bytes(), before)
        legacy = self.root / "older.sqlite"
        legacy.write_bytes(before)
        with closing(sqlite3.connect(legacy)) as db, db:
            db.execute("UPDATE events SET name=?, path=?, details=?", ("STRASSE.exe", "STRASSE.exe",
                       json.dumps({"Candidate executable path": r"\Device\HarddiskVolume4\Straße.exe"})))
        saved = legacy.read_bytes()
        query = observables.parse(r"path,\Device\HarddiskVolume4\Straße.exe")
        result, = indicators.scan([legacy], query)["cases"][0]["results"]
        self.assertEqual(result["count"], 0)
        self.assertEqual(legacy.read_bytes(), saved)

    def test_immutable_legacy_program_index(self):
        # Earlier cases classified the count-only observation as a launch trace.
        self.file.write_bytes(sample(runs=()))
        dest = self.root / "legacy.sqlite"
        case.build(self.file.parent, dest)
        with closing(sqlite3.connect(dest)) as db, db:
            db.execute("UPDATE program_index SET category='Launch trace'")
            db.execute("UPDATE events SET details=?", (json.dumps({"Version": 30, "Run count": 11}),))
        raw = dest.read_bytes()
        with closing(readonly(dest)) as db:
            self.assertEqual(programs.page(db, {"category": "Launch trace"})["observations"], 0)
            entry, = programs.page(db, {"program": "trial.exe", "category": "Metadata"})["records"]
            self.assertEqual(entry["category"], "Metadata")
            self.assertEqual(entry["event"], {"Version": 30, "Run count": 11})
            self.assertEqual(json.loads(b"".join(programs.export(db, {}, "json")))["records"][0]["category"], "Metadata")
        self.assertEqual(dest.read_bytes(), raw)

    def test_cross_case_notes_citations_and_opt_in(self):
        self.file.write_bytes(sample(runs=RUNS))
        second = self.root / "b.sqlite"
        case.build(self.file.parent, second)
        paths = [self.path, second]
        before = [p.read_bytes() for p in paths]
        query = {"kind": "Prefetch", "time_scope": "undated"}
        rows = combined.page(paths, query, lambda _: self.notes)["records"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({r["sha256"] for r in rows}), 2)
        for row in rows:
            self.notes.save(paths[row["case_index"]], row["id"], "Verify raw clock")
        query["scope"] = "findings"
        page = combined.page(paths, query, lambda _: self.notes)
        for fmt in ("csv", "json"):
            payload = b"".join(combined.export(paths, query, lambda _: self.notes, fmt, page["fingerprint"]))
            for term in (BAD.encode(), b"Verify raw clock", b"decoded offset 128", b"MAM XPRESS Huffman",
                         b"Decoded path offset", b"Path bytes (UTF-16LE)"):
                self.assertIn(term, payload)
            self.assertNotIn(b"decoded offset 144", payload)
        finding = report.render(self.notes.report(self.path))
        self.assertIn(BAD.encode(), finding)
        self.assertIn(b"Decoded path offset", finding)
        self.assertIn(self.source["sha256"].encode(), finding)
        rows = investigation.scan(paths, "filename", "trial.exe")["records"]
        self.assertEqual(len(rows), 4)
        for row in rows:
            self.assertFalse(row["stages"])
            if row["time"] is None:
                self.assertEqual(row["details"]["FILETIME"], BAD)
                self.assertEqual(row["details"]["Decoded slot offset"], "128")
        args = {"scope": "findings"}
        masked = json.dumps(assistant.preview(self.path, self.notes, args))
        self.assertNotIn(BAD, masked)
        self.assertNotIn("HarddiskVolume4", masked)
        detail = json.dumps(assistant.preview(self.path, self.notes, dict(args, details=True)))
        self.assertIn(BAD, detail)
        self.assertNotIn("Verify raw clock", detail)
        self.assertEqual([p.read_bytes() for p in paths], before)
