"""Synthetic log show NDJSON exports. No local log capture or macOS tooling."""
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

from strata import (assistant, case, combined, investigation, notebook, report, sample_apfs, timeline,
                    unified_log as log, unix_artifacts)
from strata.manager import readonly
from strata.sample_unix import UNIFIED, put


BOOT = "12345678-90AB-4def-8456-123456789abc"
TICK = str(2**64-1)
FILTER = {"activity": log.MODE, "pid": "42"}
UTC = "2026-04-20T04:15:00.123456789Z"


def entry(**values):
    record = json.loads(UNIFIED)
    record.update(values)
    return json.dumps(record, ensure_ascii=False).encode() + b"\n"


FIRST = b"\xef\xbb\xbf" + UNIFIED + entry(machTimestamp=0, timestamp="2026-04-20 10:00:01 -0000",
                                          timezoneName="America/New_York")
SECOND = entry(bootUUID=BOOT.lower(), timestamp="2026-04-20 10:00:00.123456788+0545", category="Network")


def fixtures(root):
    paths = []
    for title, raw in (("Primary", FIRST), ("Peer", SECOND)):
        folder = root / title
        put(folder, "review.unifiedlog.ndjson", raw)
        put(folder, "ignore.ndjson", UNIFIED)
        put(folder, "archive.logarchive/Persist/scan.tracev3", UNIFIED)
        path = folder.with_suffix(".sqlite")
        case.build(folder, path, title=title)
        paths.append(path)
    return paths


def parse(raw, check=lambda: None):
    rows, issues = [], []
    log.read(io.BytesIO(raw), lambda *args, time=None: rows.append((*args, time)), issues.append, check=check)
    for label, action, loc, data, when in rows:
        assert log.verified(action, when, loc, label, data, source_size=len(raw))
    return rows, issues


class UnifiedTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_exact_bytes_offsets_and_wall_clock(self):
        (first, other), issues = parse(FIRST)
        self.assertEqual(len(issues), 1)
        self.assertEqual(first[0], "Example Agent")
        self.assertEqual(first[4], UTC)
        data = first[3]
        self.assertEqual(data["Mach timestamp"], TICK)
        self.assertEqual(data["Thread ID"], "9007199254740993")
        self.assertEqual(data["Boot UUID"], BOOT)
        self.assertEqual(data["Recorded offset"], "+0545")
        self.assertEqual(data["Fraction digits"], 9)
        self.assertEqual(data["Line bytes"], 3+len(UNIFIED))
        self.assertEqual(other[3]["Byte offset"], 3+len(UNIFIED))
        self.assertEqual(other[3]["Mach timestamp"], "0")
        self.assertEqual(other[3]["Recorded offset"], "-0000")
        self.assertEqual(other[3]["Time status"], "Undated")
        self.assertIsNone(other[4])
        self.assertNotIn("OMIT_TOKEN", str(first))

    def test_offsets_are_per_event_and_invalid_clocks_stay_unresolved(self):
        rows, issues = parse(b"".join(entry(timestamp=stamp) for stamp in (
            "2026-11-01 01:30:00.010000-0400", "2026-11-01 01:30:00.010000-0500",
            "2026-11-01 01:30:00", "2026-04-31 23:00:00Z", "2026-01-01T01:00:00+14:01",
            "OMIT_TOKEN", None)))
        self.assertEqual([r[4] for r in rows[:2]], ["2026-11-01T05:30:00.0100000Z", "2026-11-01T06:30:00.0100000Z"])
        self.assertTrue(all(r[4] is None for r in rows[2:]))
        self.assertEqual(len(issues), 5)
        self.assertNotIn("OMIT_TOKEN", str((rows, issues)))

    def test_isolate_untrusted_rows_and_retain_original_locator(self):
        bad = (b'{"eventType":"logEvent","bootUUID":null}\n[{}]\n\xff\n'
               + UNIFIED.replace(b'"processID":42', b'"processID":42,"processID":44')
               + UNIFIED.replace(b'"formatString"', b'"unknown":NaN,"formatString"')
               + b"["*1600 + b"]"*1600 + b"\n")
        raw = bad + entry(processImagePath="/OMIT_TOKEN/Example\u00a0Agent", threadID=True, processID=-1,
                          subsystem="argument OMIT_TOKEN", category="OMIT_TOKEN\n", machTimestamp=2**64,
                          processImageUUID="00000000-0000-0000-0000-000000000000").rstrip(b"\n")
        (row,), issues = parse(raw)
        self.assertEqual(row[0], "logEvent")
        self.assertEqual(row[3]["Byte offset"], len(bad))
        self.assertEqual(row[3]["Line"], 7)
        self.assertNotIn("PID", row[3])
        self.assertNotIn("Mach timestamp", row[3])
        self.assertNotIn("OMIT_TOKEN", str((row, issues)))
        self.assertGreaterEqual(len(issues), 12)

    def test_limits_loss_and_cancel(self):
        large = b"A" * (log.MAX_LINE*2) + b"\r\n"
        (row,), issues = parse(large+entry(eventType="lossEvent"))
        self.assertEqual(row[3]["Byte offset"], len(large))
        self.assertIn("skipped", issues[0])
        self.assertIn("loss event", issues[1])
        with patch.object(log, "MAX_LINES", 1):
            rows, warnings = parse(UNIFIED*2)
            self.assertEqual(len(rows), 1)
            self.assertIn("limit", warnings[0])
        def cancel():
            raise case.ImportCancelled
        with self.assertRaises(case.ImportCancelled):
            parse(UNIFIED, cancel)
        folder = self.root/"large"
        put(folder, "unifiedlog.ndjson", UNIFIED)
        with patch.object(log, "MAX_FILE", 100):
            source, = case.build(folder, self.root/"test.sqlite")["sources"]
            self.assertGreater(source["issues"], 0)
            self.assertEqual(source["n"], 0)

    def test_folder_coverage_and_no_false_correlations(self):
        path, _ = fixtures(self.root)
        self.assertEqual(unix_artifacts.identify(["unifiedlog.ndjson"]), log.KIND)
        self.assertIsNone(unix_artifacts.identify(["unrelated.ndjson"]))
        self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
        with closing(readonly(path)) as db:
            data = case.summary(db)
            source, = data["sources"]
            self.assertEqual(data["folder_coverage"]["tracev3"], 1)
            self.assertEqual(source["sha256"], sha256(FIRST).hexdigest())
            self.assertEqual(source["unified_clock"]["counts"], {"Exact UTC": 1, "Undated": 1})
            self.assertEqual(source["undated"], 1)
            self.assertEqual(timeline.histogram(db, FILTER)["undated"], 1)
            rows = timeline.page(db, FILTER)["records"]
            self.assertEqual(len({r["entity"] for r in rows}), 2)
            self.assertEqual(timeline.page(db, dict(FILTER, pid="0x2a"))["total"], 2)
            for query in ({"pid":"43"}, {"activity":"launch"}, {"activity":"network"}, {"ip":"192.0.2.5"}):
                self.assertEqual(timeline.page(db, query)["total"], 0)
            for fmt in ("csv", "json"):
                payload = b"".join(timeline.export(db, FILTER, fmt))
                for value in (TICK, UTC, BOOT, "NDJSON line 2", "-0000", source["sha256"]):
                    self.assertIn(value.encode(), payload)
                self.assertNotIn(b"OMIT_TOKEN", payload)

    def test_apfs_and_citation_validation(self):
        raw = sample_apfs.image(directory="Logs", name="unifiedlog.ndjson", payload=UNIFIED)
        src, dest = self.root/"volume.raw", self.root/"volume.sqlite"
        src.write_bytes(raw)
        case.build(src, dest)
        self.assertEqual(src.read_bytes(), raw)
        row, = investigation.scan([dest], log.MODE)["records"]
        self.assertIn("Inode", row["details"])
        self.assertEqual(row["sha256"], sha256(UNIFIED).hexdigest())
        self.assertEqual(row["details"]["Byte offset"], 0)
        with closing(sqlite3.connect(dest)) as db:
            db.execute("UPDATE events SET locator='NDJSON line 1 · byte 1' WHERE id=?", (row["id"],))
            db.commit()
        result = investigation.scan([dest], log.MODE)
        self.assertEqual(result["cases"][0]["ambiguous"], 1)
        self.assertFalse(result["records"])

    def test_coordinates_clock_differences_and_filters(self):
        paths = fixtures(self.root)
        for needle in (BOOT.lower(), "PID 42", "Example Agent", "org.example.render", "logEvent", "Default"):
            self.assertEqual(len(investigation.scan(paths, log.MODE, needle)["records"]), 3)
        key = BOOT+"@"+TICK
        result = investigation.scan(paths, log.MODE, key)
        a, b = result["records"]
        self.assertEqual(a["case_index"], 1)
        self.assertEqual(b["time"], UTC)
        for r in (a, b):
            self.assertEqual(r["details"]["Distinct citations"], 2)
            self.assertEqual(r["details"]["Distinct UTC readings"], 2)
        self.assertEqual(len(investigation.scan(paths, "macos", "Network")["records"]), 1)
        self.assertFalse(investigation.scan(paths, log.MODE, TICK)["records"])
        self.assertFalse(investigation.scan(paths, log.MODE, "example agent")["records"])
        self.assertEqual(len(investigation.scan(paths, log.MODE, BOOT, start="2026-04-20T04:15:00")["records"]), 2)
        rows = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual(len(rows), 2)
        self.assertEqual(json.loads(rows[0]["details"])["Mach timestamp"], TICK)
        self.assertNotIn("OMIT_TOKEN", str(result))

    def test_tick_reuse_across_boots_and_source_bounds(self):
        other = "aaaaaaaa-90ab-4def-8456-123456789abc"
        folder, dest = self.root/"logs", self.root/"logs.sqlite"
        put(folder, "unifiedlog.ndjson", UNIFIED + entry(bootUUID=other) + entry(bootUUID=None))
        case.build(folder, dest)
        rows = investigation.scan([dest], log.MODE)["records"]
        self.assertEqual([r["details"].get("Rows at boot and tick") for r in rows], [1, 1, None])
        self.assertEqual(len(investigation.scan([dest], log.MODE, other+"@"+TICK)["records"]), 1)
        with closing(sqlite3.connect(dest)) as db:
            db.execute("UPDATE sources SET bytes=?", (len(UNIFIED),))
            db.commit()
        for mode in (log.MODE, "macos"):
            scan = investigation.scan([dest], mode)
            self.assertEqual(len(scan["records"]), 1)
            self.assertEqual(scan["cases"][0]["ambiguous"], 2)

    def test_duplicate_exports_and_typed_pid(self):
        one, two = fixtures(self.root)
        three = self.root/"copy.sqlite"
        three.write_bytes(one.read_bytes())
        result = investigation.scan([one, two, three], log.MODE, BOOT+"@"+TICK)
        for r in result["records"]:
            self.assertEqual(r["details"]["Rows at boot and tick"], 3)
            self.assertEqual(r["details"]["Distinct citations"], 2)
        (row,), _ = parse(entry(processImagePath="/bin/PID 42", processID=0))
        self.assertFalse(log.match(row[3], "PID 42"))
        self.assertTrue(log.match(row[3], "PID 0"))

    def test_findings_combined_and_masked_preview(self):
        paths = fixtures(self.root)
        before = [p.read_bytes() for p in paths]
        book = notebook.Notebook(self.root/"notebook")
        for p in paths:
            with closing(readonly(p)) as db:
                row = timeline.page(db, FILTER)["records"][0]
            book.save(p, row["id"], "Verify clock context")
            html = report.render(book.report(p))
            for token in ("Verify clock context", json.loads(row["details"])["Boot UUID"], row["sha256"], "NDJSON line", "Mach tick"):
                self.assertIn(token.encode(), html)
            for scope in ("timeline", "findings"):
                options = dict(scope=scope, paths=True, details=True, citations=True)
                if scope == "timeline":
                    options["filters"] = FILTER
                preview = json.dumps(assistant.preview(p, book, options))
                for private in (BOOT, "org.example.render", "Example Agent", "OMIT_TOKEN", "Verify clock context"):
                    self.assertNotIn(private, preview)
        for scope in ("findings", "events"):
            query = dict(FILTER, scope=scope)
            page = combined.page(paths, query, lambda _: book)
            self.assertEqual(len(page["records"]), 2 if scope == "findings" else 3)
            for fmt in ("csv", "json"):
                payload = b"".join(combined.export(paths, query, lambda _: book, fmt, page["fingerprint"]))
                self.assertIn(BOOT.encode(), payload)
                self.assertEqual(b"Verify clock context" in payload, scope == "findings")
                self.assertNotIn(b"OMIT_TOKEN", payload)
        self.assertEqual([p.read_bytes() for p in paths], before)
