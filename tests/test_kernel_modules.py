"""Synthetic Volatility 3 kernel-list exports. No memory images or symbols."""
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


class KernelModules(unittest.TestCase):
    def imports(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.notes = notebook.Notebook(root / "notes")
        paths = []
        for folder in sample_tasks.modules(root):
            out = folder.with_suffix(".sqlite")
            case.build(folder, out)
            paths.append(out)
        return paths

    def test_sources_are_distinct_even_at_the_same_offset(self):
        paths = self.imports()
        rows = investigation.scan(paths, "memory-kernel")["records"]
        self.assertEqual(len(rows), 3)
        self.assertEqual([r["details"]["Platform"] for r in rows], ["Windows", "Linux", "macOS"])
        self.assertEqual(rows[0]["details"]["Module base"], "0xffffabcd12345678")
        self.assertEqual(rows[1]["details"]["Code size"], "0x1000")
        self.assertEqual(rows[2]["details"]["Size (bytes)"], "4096")
        for path, row, data in zip(paths, rows, sample_tasks.MODULES.values()):
            self.assertIsNone(row["time"])
            self.assertIsNone(row["host"])
            self.assertEqual(row["sha256"], sha256(data).hexdigest())
            self.assertEqual(row["locator"], "CSV row 2")
            self.assertNotIn("PID", row["details"])
            self.assertNotIn(b"OMIT_", path.read_bytes())
            with closing(readonly(path)) as db:
                self.assertEqual(timeline.histogram(db, {})["undated"], 1)
                self.assertEqual(timeline.page(db, {"pid": "73"})["total"], 0)
        self.assertEqual(investigation.scan(paths, "memory-kernel", "Example.sys")["records"], rows[:1])
        self.assertFalse(investigation.scan(paths, "memory-kernel", "example.sys")["records"])
        self.assertFalse(investigation.scan(paths, "memory-kernel", end="2026-12-01T12:00")["records"])
        for mode in ("memory-process", "memory-region"):
            self.assertFalse(investigation.scan(paths, mode)["records"])
        self.assertEqual(len(investigation.scan(paths, "memory")["records"]), 3)
        self.assertFalse(investigation.scan(paths, "memory", "0")["records"])

    def test_notes_and_masking(self):
        paths = self.imports()
        for row in combined.page(paths, {}, lambda _: self.notes)["records"]:
            path = paths[row["case_index"]]
            self.notes.save(path, row["id"], "Verify symbols")
            args = {"scope": "timeline", "paths": True}
            masked = json.dumps(assistant.preview(path, self.notes, args))
            self.assertNotIn(row["path"], masked)
            shown = json.dumps(assistant.preview(path, self.notes, dict(args, details=True)))
            self.assertIn(row["path"], shown)
            self.assertIn("CSV row 2", shown)
            self.assertNotIn("OMIT_", shown)
        query = {"scope": "findings"}
        page = combined.page(paths, query, lambda _: self.notes)
        self.assertEqual(len(page["records"]), 3)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, query, lambda _: self.notes, fmt, page["fingerprint"]))
            for marker in (b"Verify symbols", b"0xffffabcd00112233", b"Code size", b"org.example.driver", b"CSV row 2"):
                self.assertIn(marker, data)
            self.assertNotIn(b"OMIT_", data)

    def test_bounded_schema_and_values(self):
        def parse(name, raw, accepted=False):
            events, warnings = [], []
            memory.read(io.BytesIO(raw), lambda *a, **kw: events.append(a), warnings.append, filename=name)
            self.assertEqual(bool(events), accepted)
            self.assertNotEqual(bool(warnings), accepted)
            self.assertNotIn("OMIT_", str(warnings))
        windows, linux, mac = sample_tasks.MODULES.values()
        for name in ("lsmod.csv", "modules.csv", "nonlinux.lsmod.csv", "linux.modules.csv"):
            self.assertFalse(memory.supported(name))
        parse("host-windows.modules.csv", windows, True)
        parse("mac.lsmod.csv", linux)
        parse("linux.lsmod.csv", windows)
        parse("windows.modules.csv", mac)
        for old, new in ((b"0xffffabcd00112233", b"0x10000000000000000"), (b"0x1000", b"-1"),
                         (b"Taints", b"PID"), (b"Code Size", b"Offset"), (b"example_lkm", b"../name"),
                         (b"example_lkm", b"x"*257), (b"OMIT_ARGS", b"x"*65536)):
            parse("linux.lsmod.csv", linux.replace(old, new))
        parse("mac.lsmod.csv", mac.replace(b"4096", b"-1"))
        with patch.object(memory, "_UNIX_ROWS", 0):
            parse("windows.modules.csv", windows)
        with patch.object(memory, "_UNIX_BYTES", len(mac)-1):
            parse("mac.lsmod.csv", mac)

    def test_unix_task_nanoseconds_keep_the_explicit_offset(self):
        rows = []
        raw = sample_tasks.LINUX.replace(b"01:02:03.123456 UTC", b"06:47:03.123456789 +05:45")
        memory.read(io.BytesIO(raw), lambda *a, **kw: rows.append((a[3], kw["time"])),
                    self.fail, filename="linux.pslist.csv")
        meta, utc = rows[0]
        self.assertEqual(utc, "2025-04-02T01:02:03.123456789Z")
        self.assertIn("06:47:03.123456789 +05:45", meta["Recorded creation"])
