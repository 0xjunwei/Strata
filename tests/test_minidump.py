"""Synthetic byte layouts only. No acquired memory or external engine."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from strata import case, combined, investigation, memory, memory_layout as layout, notebook, sample_tasks, timeline
from strata.manager import Manager, readonly
from tests.test_memory_layout import changed


def csv_rows(data):
    return list(csv.DictReader(StringIO(data.decode("utf-8-sig"))))


class Minidumps(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.src = self.root / "=synthetic.dmp"
        self.dest = self.root / "case.sqlite"

    def test_explicit_and_contiguous_lists_with_unordered_addresses(self):
        for wide, name, file, header in ((True, "Memory64ListStream", 269, 112),
                                         (False, "MemoryListStream", 208, 100)):
            raw = sample_tasks.minidump(wide=wide)
            self.src.write_bytes(raw)
            dest = self.root / (name + ".sqlite")
            with patch.dict(case.READERS, {case.firewall.KIND: self.fail, case.MEMORY: self.fail}), \
                    patch.object(case.raw_memory, "read", side_effect=AssertionError("payload scan")):
                summary = case.build(self.src, dest, fmt="memory", memory_os="windows")
            source, = summary["sources"]
            self.assertEqual((source["kind"], source["n"], source["issues"]), (case.MEMORY, 0, 0))
            self.assertEqual(self.src.read_bytes(), raw)
            self.assertNotIn(b"OMIT_", dest.read_bytes())
            self.src.rename(self.root / (name + ".moved"))
            original = sha256(dest.read_bytes()).digest()
            with closing(readonly(dest)) as db:
                data = layout.page(db)
                self.assertEqual(data["sha256"], sha256(raw).hexdigest())
                self.assertEqual(data["source"], self.src.name)
                self.assertEqual(data["file_size"], str(len(raw)))
                coverage = data["coverage"]
                self.assertEqual(coverage["Layout"], "Minidump · " + name)
                self.assertEqual(coverage["File-backed bytes"], "19")
                self.assertEqual(coverage["Outside segments (bytes)"], str(len(raw) - 19))
                self.assertEqual(coverage["Address gaps between segments"], 1)
                self.assertEqual(coverage["Address role"], "Virtual address")
                self.assertEqual(coverage["TimeDateStamp / Reserved (raw)"], "1700000000")
                self.assertEqual(coverage["Directory entry offset"], "56")
                self.assertEqual(coverage["List offset"], "96")
                for i, (address, start, size) in enumerate(((0xffff800000002000, 256, 13), (0x4000, file, 6))):
                    segment = data["segments"][i]
                    self.assertEqual(segment["header_offset"], str(header + 16*i))
                    self.assertEqual(segment["file_offset"], str(start))
                    for delta in range(size):
                        a = layout.lookup(db, address=str(address+delta))
                        b = layout.lookup(db, file_offset=hex(start+delta))
                        self.assertEqual(a, b)
                        self.assertEqual(a["segment"], segment)
                        self.assertEqual(a["lookup"]["address"], hex(address+delta))
                    self.assertEqual(layout.lookup(db, address=hex(address+size))["lookup"]["status"],
                                     "Outside declared ranges")
                for pos in (0, 56, 96, 160, 255):
                    self.assertEqual(layout.lookup(db, file_offset=str(pos))["lookup"]["status"],
                                     "Outside file-backed segments")
                self.assertEqual(timeline.page(db, {})["total"], 0)
                self.assertEqual(json.loads(layout.export(db, "json")), data)
                rows = csv_rows(layout.export(db, "csv"))
                self.assertEqual(rows[0]["source"], "'" + self.src.name)
                self.assertEqual(rows[1]["sha256"], data["sha256"])
                self.assertEqual(json.loads(rows[0]["coverage_json"]), coverage)
                self.assertEqual(rows[1]["header_offset"], str(header+16))
                self.assertNotIn("OMIT_", str(rows))
            for mode in ("network", "memory-banner"):
                self.assertFalse(investigation.scan([dest], mode)["records"])
            self.assertEqual(sha256(dest.read_bytes()).digest(), original)

    def test_damage_and_conflicts_never_fall_back_to_flat_ram(self):
        raw = sample_tasks.minidump()
        narrow = sample_tasks.minidump(wide=False)
        cases = [raw[:4], raw[:-1], b"PMDM"+raw[4:], narrow[:-1]]
        for pos, fmt, value in (
                (4, "H", 1), (8, "I", 0), (8, "I", 4097), (12, "I", 24), (12, "I", 251),
                (32, "I", 5), (32, "I", 9), (40, "I", 112), (40, "I", 256), (40, "I", 270),
                (56, "I", 7), (60, "I", 8), (60, "I", 47), (64, "I", 32),
                (96, "Q", 0), (96, "Q", 4097), (104, "Q", 120), (104, "Q", 2**64-1),
                (112, "Q", 0x4004), (112, "Q", 2**64-1), (120, "Q", 0), (136, "Q", 2**64-1)):
            cases.append(changed(raw, pos, fmt, value))
        for pos, value in ((96, 3), (108, 0), (112, 204), (128, 260), (128, 0)):
            cases.append(changed(narrow, pos, "I", value))
        for i, data in enumerate(cases):
            with self.subTest(i=i), self.assertRaises(ValueError):
                layout.inspect(BytesIO(data))
        self.src.write_bytes(raw[:-1])
        with self.assertRaises(ValueError):
            case.build(self.src, self.dest, fmt="memory")
        self.assertFalse(self.dest.exists())

    def test_bounded_reads_and_u64_end(self):
        class OnlyHeaders(BytesIO):
            def read(self, length=-1):
                if length < 0 or self.tell()+length > 144:
                    raise AssertionError("Followed an opaque stream or memory payload")
                return super().read(length)

        data = changed(sample_tasks.minidump(), 112, "Q", 2**64-13)
        mapped = layout.inspect(OnlyHeaders(data))
        self.assertEqual(mapped.ranges[0].row()["address_end"], "0xffffffffffffffff")
        with self.assertRaises(case.ImportCancelled):
            layout.inspect(BytesIO(data), check=Mock(side_effect=case.ImportCancelled))

    def test_independent_process_export_and_findings(self):
        self.src.write_bytes(sample_tasks.minidump())
        folder = self.root / "exports"
        folder.mkdir()
        csv_file = folder / "sample-pslist.csv"
        csv_file.write_bytes(memory.sample().replace(b"0x10104000", b"0x4001"))
        plain = self.root / "plain.sqlite"
        case.build(self.src, plain, fmt="memory")
        case.build(self.src, self.dest, fmt="memory", memory_dir=folder, memory_files=[csv_file.name])
        process_hash = sha256(csv_file.read_bytes()).hexdigest()
        with closing(readonly(self.dest)) as db:
            record, = timeline.page(db, {"pid": "1044"})["records"]
            self.assertEqual(record["sha256"], process_hash)
            self.assertNotIn("Segment", record["details"])
            self.assertNotIn(process_hash.encode(), layout.export(db, "json"))
        notes = notebook.Notebook(self.root / "library")
        notes.save(self.dest, record["id"], "Verify address space independently")
        paths = [plain, self.dest]
        filters = {"pid": "1044", "scope": "findings"}
        found = combined.page(paths, filters, lambda _: notes)
        self.assertEqual(len(found["records"]), 1)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, filters, lambda _: notes, fmt, found["fingerprint"]))
            self.assertIn(b"Verify address space independently", data)
            self.assertIn(process_hash.encode(), data)
            self.assertNotIn(b"OMIT_", data)

    def test_inspection_and_incompatible_options(self):
        self.src.write_bytes(sample_tasks.minidump())
        manager = Manager(self.root, recent_limit=0)
        self.addCleanup(manager.close)
        result = manager.inspect(str(self.src), "memory")
        self.assertEqual(result["layout"]["system"], "windows")
        for options in (dict(memory_os="linux"), dict(memory_os="macos"),
                        dict(volatility=True), dict(firewall_offset="+01:00")):
            with self.subTest(options=options):
                with self.assertRaises(ValueError):
                    manager.start(result["key"], "sample", str(self.root), **options)
                with self.assertRaises(ValueError):
                    case.build(self.src, self.dest, fmt="memory", **options)
                self.assertFalse(self.dest.exists())

    def test_cli_and_incomplete_map(self):
        self.src.write_bytes(sample_tasks.minidump())
        case.build(self.src, self.dest, fmt="memory")
        def command(*args):
            return subprocess.run([sys.executable, "-X", "utf8", "-m", "strata", "memory-map", self.dest, *args],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
        self.assertEqual(len(csv_rows(command("--format", "csv").stdout)), 2)
        self.assertEqual(json.loads(command("--file-offset", "269").stdout)["lookup"]["address"], "0x4000")
        self.assertNotEqual(command("--format", "csv", "--address", "0x4000").returncode, 0)
        with closing(sqlite3.connect(self.dest)) as db:
            for edit in ("UPDATE memory_segments SET source_id=2 WHERE id=1", "DELETE FROM memory_segments WHERE id=2",
                         "UPDATE memory_segments SET source_id=NULL WHERE id=1"):
                db.execute(edit)
                with self.assertRaises(ValueError):
                    layout.export(db, "csv")
                db.rollback()

    def test_full_exports_across_pages_and_other_layouts(self):
        lime = sample_tasks.lime([(i, b"x") for i in range(26)])
        for name, system, data in (("lime", "linux", lime), ("mach", "macos", sample_tasks.core()),
                                   ("elf", "linux", sample_tasks.elf())):
            dest = self.root / (name+".sqlite")
            self.src.write_bytes(data)
            case.build(self.src, dest, fmt="memory", memory_os=system)
            with closing(readonly(dest)) as db:
                rows = csv_rows(layout.export(db, "csv"))
                inventory = json.loads(layout.export(db, "json"))
                self.assertEqual(len(rows), inventory["total"])
                self.assertEqual(rows[-1]["address_end"], inventory["segments"][-1]["address_end"])
                if name == "lime":
                    self.assertEqual(rows[-1]["segment"], "26")
                if name == "elf":
                    self.assertEqual(rows[-1]["permissions"], "r-x")
                    self.assertEqual(rows[-1]["p_paddr"], "0x0")
