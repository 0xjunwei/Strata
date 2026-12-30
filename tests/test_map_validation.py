"""Check saved synthetic memory maps independently of the original capture."""
from contextlib import closing
from csv import DictReader
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
import unittest

from strata import case, memory_layout as layout, sample_tasks, timeline, web
from strata.manager import readonly


def legacy(db):
    """Model the previous schema in a generated test case only."""
    if not db.in_transaction:
        db.execute("BEGIN")
    db.execute("DROP TABLE memory_map_checks")
    report = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
    del report["Map checksum version"]
    db.execute("DROP TABLE IF EXISTS memory_minidump_streams")
    report.pop("ExceptionStream", None)
    for key in layout.minidump_file.summary(()):
        report.pop(key, None)
    db.execute("DROP TABLE IF EXISTS memory_mach_commands")
    for key in layout.mach_file.summary(()):
        report.pop(key, None)
    db.execute("DROP TABLE IF EXISTS memory_elf_notes")
    for key in ("PT_NOTE file bytes", "Empty PT_NOTE headers", "PT_NOTE index SHA-256"):
        report.pop(key, None)
    db.execute("UPDATE memory_runs SET report=?", (json.dumps(report),))


def change(db, segment, **changes):
    fields, = db.execute("SELECT fields FROM memory_segments WHERE id=?", (segment,)).fetchone()
    db.execute("UPDATE memory_segments SET fields=? WHERE id=?",
               (json.dumps({**json.loads(fields), **changes}), segment))


class MapValidation(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, label, platform, data):
        src, dest = self.root / (label+".mem"), self.root / (label+".sqlite")
        src.write_bytes(data)
        result = case.build(src, dest, fmt="memory", memory_os=platform)
        self.assertEqual(src.read_bytes(), data)
        self.assertNotIn(b"OMIT_", dest.read_bytes())
        src.rename(src.with_suffix(".offline"))
        self.assertEqual(result["sources"][0]["memory_run"]["Map check"], "Checksum matched")
        return dest

    def rejected(self, db):
        for read in (lambda: layout.page(db, limit=1), lambda: web.query(db, "memory-map", {"all": "1"}),
                     lambda: layout.lookup(db, file_offset="0"), lambda: layout.lookup(db, address="0", length="3"),
                     lambda: layout.export(db, "json"), lambda: layout.export(db, "csv")):
            with self.assertRaises(ValueError):
                read()
        source, = case.summary(db)["sources"]
        self.assertTrue(source["memory_map_error"])
        self.assertNotIn("memory_run", source)

    def test_cross_platform_replay_and_export_metadata(self):
        for name, platform, capture in (("lime", "linux", sample_tasks.lime()), ("mach", "macos", sample_tasks.core()),
                                        ("elf", "linux", sample_tasks.elf()), ("md", "windows", sample_tasks.minidump()),
                                        ("list", "windows", sample_tasks.minidump(wide=False))):
            path = self.build(name, platform, capture)
            for old in (False, True):
                if old:
                    with closing(sqlite3.connect(path)) as writable, writable:
                        legacy(writable)
                before = path.read_bytes()
                with self.subTest(layout=name, legacy=old), closing(readonly(path)) as db:
                    data = layout.page(db)
                    report = data["coverage"]
                    status = "Structure only" if old else "Checksum matched"
                    self.assertEqual(report["Map check"], status)
                    self.assertEqual(data["sha256"], sha256(capture).hexdigest())
                    if old:
                        self.assertNotIn("Map SHA-256", report)
                    else:
                        self.assertRegex(report["Map SHA-256"], "^[0-9a-f]{64}$")
                        self.assertNotEqual(report["Map SHA-256"], data["sha256"])
                        sid, raw = db.execute("SELECT source_id,report FROM memory_runs").fetchone()
                        header = ["STRATA memory map", 1, sid, data["source"], data["sha256"], len(capture), json.loads(raw)]
                        # Version 1 hashes the saved rows. Mach-O command citations are joined after validation.
                        rows = [json.loads(row[0]) for row in db.execute("SELECT fields FROM memory_segments ORDER BY id")]
                        for saved, exported in zip(rows, data["segments"], strict=True):
                            extra = set(layout.mach_file.SEGMENT_FIELDS) if name == "mach" else set()
                            self.assertEqual(set(exported) - set(saved), extra)
                            self.assertEqual({k: v for k, v in exported.items() if k not in extra}, saved)
                        encoded = "".join(json.dumps(v, sort_keys=True, separators=(",", ":")) + "\n"
                                          for v in [header, *rows])
                        self.assertEqual(report["Map SHA-256"], sha256(encoded.encode("ascii")).hexdigest())
                    self.assertEqual(case.summary(db)["sources"][0]["memory_run"], report)
                    self.assertEqual(json.loads(layout.export(db, "json")), data)
                    full_csv = layout.export(db, "csv").decode("utf-8-sig")
                    self.assertEqual(json.loads(next(DictReader(StringIO(full_csv)))["coverage_json"]), report)
                    span = layout.lookup(db, file_offset="0", length=str(len(capture)))
                    self.assertEqual(json.loads(layout.export_range(span, "json"))["coverage"], report)
                    for r in DictReader(StringIO(layout.export_range(span, "csv").decode("utf-8-sig"))):
                        self.assertEqual(r["map_check"], status)
                        self.assertEqual(r["map_sha256"], report.get("Map SHA-256", ""))
                self.assertEqual(path.read_bytes(), before)

    def test_legacy_offsets_cannot_point_into_headers(self):
        samples = (("lime", "linux", sample_tasks.lime(), 1, "0"),
                   ("mach", "macos", sample_tasks.core(), 2, "32"),
                   ("elf", "linux", sample_tasks.elf(), 2, "20"),
                   ("list", "windows", sample_tasks.minidump(wide=False), 2, "106"),
                   ("wide", "windows", sample_tasks.minidump(), 2, "220"))
        for name, platform, capture, key, offset in samples:
            path = self.build(name, platform, capture)
            with self.subTest(layout=name), closing(sqlite3.connect(path)) as db:
                legacy(db)
                change(db, key, file_offset=offset)
                self.rejected(db)
                db.rollback()
                legacy(db)
                change(db, key, header_offset="7")
                self.rejected(db)

    def test_structure_and_checksum_are_independent(self):
        path = self.build("mach", "macos", sample_tasks.core())
        with closing(sqlite3.connect(path)) as db:
            # Move the final byte into padding. Bounds, totals and overlap checks still pass.
            change(db, 3, file_offset="456")
            self.rejected(db)
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                layout.page(db)
            legacy(db)
            self.assertEqual(layout.page(db)["coverage"]["Map check"], "Structure only")
            self.assertEqual(layout.lookup(db, file_offset="456")["lookup"]["status"], "File-backed")

    def test_lime_chain_and_hidden_page_changes(self):
        raw = sample_tasks.lime([(2*i, b"z") for i in range(26)])
        path = self.build("chain", "linux", raw)
        with closing(sqlite3.connect(path)) as db:
            # A different but still well-formed address beyond the first page.
            change(db, 26, address_start="0x33", address_end="0x33", mapped_start="0x33")
            self.rejected(db)
            db.rollback()
            legacy(db)
            change(db, 26, file_offset="856")
            self.rejected(db)
            db.rollback()
            legacy(db)
            db.execute("UPDATE sources SET bytes=bytes+1")
            db.execute("UPDATE memory_runs SET report=replace(report,'832','833')")
            self.rejected(db)

    def test_missing_duplicate_and_malformed_checks_do_not_downgrade(self):
        path = self.build("offline", "linux", sample_tasks.lime())
        with closing(sqlite3.connect(path)) as db:
            for sql in ("DELETE FROM memory_map_checks", "DROP TABLE memory_map_checks",
                        "INSERT INTO memory_map_checks VALUES(99,'x')",
                        "UPDATE memory_map_checks SET sha256=zeroblob(64)",
                        "UPDATE memory_map_checks SET sha256=lower(hex(zeroblob(32)))",
                        "DELETE FROM memory_runs", "DROP TABLE memory_runs",
                        "UPDATE memory_runs SET report='{}'", "UPDATE memory_runs SET report='not json'",
                        "UPDATE memory_runs SET report=replace(report,'Linux','Windows')",
                        "UPDATE memory_runs SET report=replace(report,'\"Map checksum version\": 1','\"Map checksum version\": true')",
                        "UPDATE sources SET sha256=lower(hex(zeroblob(32)))",
                        "UPDATE sources SET path='different.mem'"):
                with self.subTest(sql=sql):
                    db.execute("BEGIN")
                    db.execute(sql)
                    self.rejected(db)
                    self.assertEqual(timeline.page(db, {"time_scope": "undated"})["total"], 1)
                    db.rollback()

    def test_cli_rejects_inconsistent_mapping_without_output(self):
        path = self.build("range", "windows", sample_tasks.minidump())
        with closing(sqlite3.connect(path)) as db, db:
            change(db, 2, file_offset="220")
        before = path.read_bytes()
        for args in (("--format", "json"), ("--file-offset", "220", "--length", "1", "--format", "csv")):
            with TemporaryFile() as out, TemporaryFile() as err:
                run = subprocess.run([sys.executable, "-m", "strata", "memory-map", path, *args],
                                     stdout=out, stderr=err, timeout=60)
                self.assertNotEqual(run.returncode, 0)
                self.assertEqual(out.tell(), 0)
                err.seek(0)
                self.assertIn(b"minidump", err.read(2048))
        self.assertEqual(path.read_bytes(), before)
