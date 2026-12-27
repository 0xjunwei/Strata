"""Exercise explicitly identified Linux and macOS pslist CSVs only."""
from contextlib import closing
from hashlib import sha256
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, investigation, memory, notebook, sample_tasks, timeline
from strata.manager import readonly


class TaskTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = []
        self.notes = notebook.Notebook(self.root / "notes")
        for folder in sample_tasks.folders(self.root):
            out = folder.with_suffix(".sqlite")
            case.build(folder, out)
            self.paths.append(out)

    def test_linux_threads_and_mac_wall_clocks(self):
        records = investigation.scan(self.paths, "memory-process", "73")["records"]
        self.assertEqual(len(records), 2)
        linux, mac = records
        self.assertEqual(linux["time"], "2025-04-02T01:02:03.1234560Z")
        self.assertEqual(linux["details"]["Offset (V)"], "0xffffab1000001111")
        self.assertEqual(linux["details"]["Task name"], "worker/2:0")
        self.assertEqual(linux["details"]["EUID"], "0")
        self.assertEqual(linux["details"]["TID"], "81")
        self.assertIsNone(mac["time"])
        self.assertEqual(mac["details"]["Creation time status"], "Zone unspecified")
        self.assertEqual(mac["details"]["UID"], "501")
        self.assertNotIn("Exit evidence", mac["details"])
        self.assertNotIn("Matching observations", linux["details"])
        for r, raw, path in zip(records, (sample_tasks.LINUX, sample_tasks.MAC), self.paths):
            self.assertEqual(r["sha256"], sha256(raw).hexdigest())
            self.assertEqual(r["locator"], "CSV row 2")
            self.assertNotIn(b"OMIT_", path.read_bytes())
            with closing(readonly(path)) as db:
                self.assertEqual(timeline.page(db, {"pid": "73"})["total"], 1)
                self.assertEqual(timeline.page(db, {"pid": "81"})["total"], 0)
        self.assertFalse(investigation.scan(self.paths, "filename", "Example Worker")["records"])
        self.assertFalse(investigation.scan(self.paths, "memory", "81")["records"])
        self.assertEqual(len(investigation.scan(self.paths, "memory", start="2025-01-01T00:00")["records"]), 1)

    def test_findings_exports_and_ai_preview(self):
        filters = {"pid": "73"}
        page = combined.page(self.paths, filters, lambda _: self.notes)
        self.assertEqual(len(page["records"]), 2)
        for row in page["records"]:
            self.notes.save(self.paths[row["case_index"]], row["id"], "Confirm lifetime")
        query = dict(filters, scope="findings")
        page = combined.page(self.paths, query, lambda _: self.notes)
        for fmt in ("csv", "json"):
            raw = b"".join(combined.export(self.paths, query, lambda _: self.notes, fmt, page["fingerprint"]))
            self.assertIn(b"Confirm lifetime", raw)
            self.assertIn(b"worker/2:0", raw)
            self.assertIn(b"Zone unspecified", raw)
            self.assertNotIn(b"OMIT_", raw)
        args = {"scope": "timeline", "filters": filters, "paths": True}
        masked = json.dumps(assistant.preview(self.paths[0], self.notes, args))
        self.assertNotIn("worker/2:0", masked)
        self.assertNotIn("PID 73", masked)
        shown = json.dumps(assistant.preview(self.paths[0], self.notes, dict(args, details=True)))
        self.assertIn("worker/2:0", shown)
        self.assertIn("CSV row 2", shown)
        self.assertNotIn("OMIT_", shown)

    def test_header_mismatch_bounds_and_invalid_fields(self):
        def parse(raw, filename="linux.pslist.csv"):
            events, warnings = [], []
            memory.read(io.BytesIO(raw), lambda *a, **kw: events.append((a, kw)), warnings.append, filename=filename)
            self.assertEqual(events, [])
            self.assertTrue(warnings)
            self.assertNotIn("OMIT_", str(warnings))
        for name in ("pslist.csv", "windows.pslist.PsList.csv", "mac.pslist.csv"):
            parse(sample_tasks.LINUX, name)
        parse(memory.sample())
        for a, b in ((b"1001", b"-99"), (b"0xffffab1000001111", b"0xz"), (b",81,", b",--,"),
                     (b"COMM", b"Name"), (b"worker/2:0", b"x"*257), (b"Args", b"UID")):
            parse(sample_tasks.LINUX.replace(a, b))
        with patch.object(memory, "_UNIX_ROWS", 0):
            parse(sample_tasks.LINUX)
        with patch.object(memory, "_UNIX_BYTES", len(sample_tasks.LINUX)-1):
            parse(sample_tasks.LINUX)
