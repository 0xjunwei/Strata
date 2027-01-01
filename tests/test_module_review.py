"""Synthetic, offline Volatility module CSV comparisons."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, investigation, jobs, memory, module_review,
                    notebook, report, sample_tasks, timeline)
from strata.manager import readonly

MODE = module_review.MODE
LIST = sample_tasks.MODULES["windows.modules.Modules.csv"]
SCAN = sample_tasks.WINDOWS_SCAN
BASE = "0xffffabcd12345678"
ACTIVITY = {"activity": "kernel-modules"}


def build(root, exports=None, title="Modules"):
    folder = root / title
    folder.mkdir(parents=True)
    for label, raw in (exports if exports is not None else {
            "windows.modules.csv": LIST, "windows.modscan.ModScan.csv": SCAN}).items():
        path = folder / label
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(raw)
    dest = folder.with_suffix(".sqlite")
    case.build(folder, dest, title=title)
    return dest


class ModuleReview(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def pair(self, scan, listed=LIST, title="Test"):
        return build(self.root, {"A.windows.modscan.csv": scan, "A.windows.modules.Modules.csv": listed}, title)

    def test_exact_spans_offsets_and_bases(self):
        path = build(self.root)
        before = path.read_bytes()
        result = investigation.scan([path], MODE)
        a, b, extra = result["records"]
        self.assertEqual(result["cases"][0]["module_pair"], "Paired exports")
        self.assertEqual(a["details"]["CSV method"], "modules")
        self.assertEqual(b["details"]["CSV method"], "modscan")
        self.assertNotEqual(a["details"]["Offset"], b["details"]["Offset"])
        self.assertEqual(a["details"]["Comparison"], "Fields agree")
        self.assertEqual(a["details"]["Other case record"], b["id"])
        self.assertEqual(b["details"]["Other CSV SHA-256"], sha256(LIST).hexdigest())
        self.assertEqual(b["details"]["Module base"], BASE.upper().replace("0X", "0x"))
        self.assertEqual(extra["details"]["Comparison"], "Scan only")
        self.assertNotIn("Other case record", extra["details"])
        self.assertFalse(any(r["host"] or r["time"] or r["stages"] for r in result["records"]))
        for row in (a, b, extra):
            raw = LIST if row is a else SCAN
            d = row["details"]
            start, length = int(d["CSV byte offset"]), int(d["CSV row bytes"])
            self.assertEqual(raw[start:start+length], raw.splitlines(keepends=True)[int(d["CSV first line"])-1])
            self.assertEqual(row["sha256"], sha256(raw).hexdigest())
        self.assertEqual(investigation.scan([path], MODE, ":review")["records"], [extra])
        self.assertEqual(investigation.scan([path], MODE, "base:"+BASE)["records"], [a, b])
        self.assertEqual(len(investigation.scan([path], "memory-kernel")["records"]), 3)
        self.assertNotIn(b"OMIT_", before)
        self.assertNotIn("OMIT_", str(result))
        self.assertEqual(before, path.read_bytes())

    def test_filters_never_hide_peer_disagreements(self):
        for i, (name, size, status) in enumerate(((b"example.sys", b"0x2000", "Names differ"),
                                                 (b"Example.sys ", b"0x2000", "Names differ"),
                                                 (b"Example.sys", b"0x02001", "Sizes differ"),
                                                 (b"Other.sys", b"0x3000", "Names and sizes differ"))):
            path = self.pair(SCAN.replace(b"Example.sys", name).replace(b"0x2000", size), title=str(i))
            result = investigation.scan([path], MODE, "Example.sys")
            d = result["records"][0]["details"]
            self.assertEqual(d["Comparison"], status)
            self.assertEqual(d["Other module"], name.decode())
            self.assertEqual(d["Other CSV locator"], "CSV row 2")
            self.assertEqual(len(result["records"]), 2 if name == b"Example.sys" else 1)
            out = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
            self.assertEqual(json.loads(out[0]["details"]), d)

    def test_repeated_base_and_same_name_at_other_address(self):
        duplicated = SCAN + SCAN.splitlines(keepends=True)[1]
        path = self.pair(duplicated, LIST.replace(b"0x2000", b"0x002000"))
        rows = investigation.scan([path], MODE, "base:"+BASE)["records"]
        self.assertEqual(len(rows), 3)
        for row in rows:
            d = row["details"]
            self.assertEqual(d["Comparison"], "Repeated base")
            self.assertEqual(d["Scan rows at base"], 2)
            self.assertNotIn("Other case record", d)
        moved = self.pair(SCAN.replace(b"0xFFFFABCD12345678", b"0x10000"), title="Mapped")
        rows = investigation.scan([moved], MODE, "Example.sys")["records"]
        self.assertEqual({r["details"]["Comparison"] for r in rows}, {"List only", "Scan only"})

    def test_no_implicit_capture_or_cross_case_pairs(self):
        cases = [build(self.root, {f"windows.{name}.csv": raw}, name)
                 for name, raw in (("modules", LIST), ("modscan", SCAN))]
        standalone = "Need one list and one scan"
        self.assertEqual({r["details"]["Comparison"] for r in investigation.scan(cases, MODE)["records"]},
                         {standalone})
        for i, (exports, reason) in enumerate((
            ({"windows.modules.csv": LIST, "windows.modscan.csv": LIST}, "Identical CSV hashes"),
            ({"x.windows.modules.csv": LIST, "X.windows.modscan.csv": SCAN}, "Different folders or prefixes"),
            ({"a/windows.modules.csv": LIST, "b/windows.modscan.csv": SCAN}, "Different folders or prefixes"),
            ({"windows.modules.csv": LIST, "windows.modscan.csv": SCAN, "windows.modscan.ModScan.csv": SCAN}, standalone)
        )):
            result = investigation.scan([build(self.root, exports, str(i))], MODE)
            self.assertEqual({r["details"]["Comparison"] for r in result["records"]}, {reason})
            self.assertFalse(any("Other CSV" in r["details"] for r in result["records"]))

    def test_partial_import_never_establishes_one_sided_results(self):
        for i, raw in enumerate((SCAN.splitlines(keepends=True)[0], SCAN+b"bad,row\r\n",
                                 SCAN.replace(b"Example.sys", b"unreadable"),
                                 SCAN.replace(b"0x2000", b"0x0"), SCAN.replace(b"0x2000", b"--"),
                                 SCAN.replace(b"0x2000", b"0x10000000000000000"),
                                 SCAN.replace(b"File output", b"Extra"), SCAN+b'"\xff\r\n')):
            result = investigation.scan([self.pair(raw, title=str(i))], MODE)
            self.assertEqual({r["details"]["Comparison"] for r in result["records"]},
                             {"Incomplete or older export"})
            self.assertNotIn("OMIT_", str(result))
        for label in ("modscan.csv", "windows.modscan.Modules.csv", "mac.modscan.csv", "notwindows.modscan.csv",
                      "windows.modſcan.csv", "windowſ.modules.csv"):
            self.assertFalse(memory.supported(label))
        self.assertTrue(memory.supported("HOST-WINDOWS.MODSCAN.ModScan.csv"))

    def test_inconsistent_citation_and_legacy_case(self):
        for i, change in enumerate(({"CSV byte offset":"999999"}, {"CSV method":"modules"},
                                    {"Module name basis":None}, {"PID":42}, {"Module base":True})):
            path = self.pair(SCAN, title=str(i))
            with closing(sqlite3.connect(path)) as db:
                eid, raw = db.execute("SELECT id,details FROM events WHERE name='PoolOnly.sys'").fetchone()
                data = {**json.loads(raw), **change}
                if "Module name basis" in change:
                    del data["Module name basis"]
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(data), eid))
                db.commit()
            before = path.read_bytes()
            result = investigation.scan([path], MODE)
            self.assertEqual(result["cases"][0]["module_pair"], "Incomplete or older export")
            self.assertEqual(result["cases"][0]["ambiguous"], int(i != 2))
            self.assertEqual(path.read_bytes(), before)

    def test_limits_cancellation_and_invalid_filters(self):
        path = build(self.root)
        for query in ("base:12", "base:0x10000000000000000", ":unknown", "a\nb"):
            with self.assertRaises(ValueError):
                investigation.scan([path], MODE, query)
        with self.assertRaises(ValueError):
            investigation.scan([path], MODE, start="2026-01-01T00:00:00")
        with self.assertRaises(jobs.Cancelled):
            investigation.scan([path], MODE, stopped=lambda: True)
        with patch.object(module_review, "MAX_ROWS", 1), self.assertRaises(ValueError):
            investigation.scan([path], MODE)
        with patch.object(investigation, "LIMIT", 1), self.assertRaises(ValueError):
            investigation.scan([path], MODE)

    def test_undated_activity_notes_masking_and_exports(self):
        path = build(self.root)
        book = notebook.Notebook(self.root/"notes")
        with closing(readonly(path)) as db:
            self.assertEqual(timeline.histogram(db, ACTIVITY)["undated"], 3)
            self.assertEqual(timeline.page(db, {"pid":"42"})["total"], 0)
            self.assertEqual(timeline.page(db, {"activity":"launch"})["total"], 0)
            for fmt in ("csv", "json"):
                payload = b"".join(timeline.export(db, ACTIVITY, fmt))
                self.assertIn(b"modscan", payload)
                self.assertNotIn(b"OMIT_", payload)
        row, = investigation.scan([path], MODE, ":review")["records"]
        book.save(path, row["id"], "Verify capture scope")
        html = report.render(book.report(path))
        for token in (row["sha256"], "CSV row 3", "modscan", "Verify capture scope", "stale"):
            self.assertIn(token.encode(), html)
        self.assertNotIn(b"OMIT_", html)
        linux = "linux.lsmod.Lsmod.csv"
        paths = [path, build(self.root, {linux: sample_tasks.MODULES[linux]}, "Peer")]
        for scope in ("events", "findings"):
            args = dict(ACTIVITY, scope=scope)
            page = combined.page(paths, args, lambda _: book)
            self.assertEqual(len(page["records"]), 4 if scope == "events" else 1)
            for fmt in ("csv", "json"):
                out = b"".join(combined.export(paths, args, lambda _: book, fmt, page["fingerprint"]))
                self.assertIn(b"PoolOnly.sys", out)
                self.assertNotIn(b"OMIT_", out)
            masked = assistant.preview(path, book, {"scope":"timeline" if scope == "events" else "findings",
                                                    "paths":True})
            for token in ("PoolOnly.sys", "0xffffabcd1234a000", "OMIT_", "Verify capture scope"):
                self.assertNotIn(token, json.dumps(masked))
