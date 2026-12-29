"""Synthetic layout-only lookups. The capture is offline before every query."""
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from strata import case, memory_layout as layout, sample_tasks
from strata.manager import readonly


class MemoryRanges(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root / "case.sqlite"

    def build(self, system, raw, filename="synthetic.mem"):
        source = self.root / filename
        source.write_bytes(raw)
        case.build(source, self.path, fmt="memory", memory_os=system)
        self.assertEqual(source.read_bytes(), raw)
        source.rename(source.with_suffix(".offline"))
        self.assertNotIn(b"OMIT_", self.path.read_bytes())
        return self.enterContext(closing(readonly(self.path)))

    def test_lime_gaps_zero_and_last_unsigned_address(self):
        last = (1 << 64) - 1
        raw = sample_tasks.lime([(0, b"abc"), (3, b"x"), (10, b"yz"), (last, b"z")])
        db = self.build("linux", raw)
        digest = sha256(self.path.read_bytes()).hexdigest()
        result = layout.lookup(db, address="0", length="0x10")
        self.assertEqual(result["selection"], {"axis": "address", "start": "0x0", "end": "0xf",
                                               "requested_bytes": "16", "file_backed_bytes": "6"})
        self.assertEqual(result["sha256"], sha256(raw).hexdigest())
        self.assertEqual(result["coverage"]["Address role"], "Physical address")
        self.assertEqual([(p["segment"], p["file_offset"], p["bytes"]) for p in result["parts"]],
                         [(1, "32", "3"), (2, "67", "1"), (None, None, "6"), (3, "100", "2"), (None, None, "4")])
        # A huge address space must require work proportional to the segment count only.
        huge = layout.lookup(db, address="1", length=str(last))
        self.assertEqual(sum(int(p["bytes"]) for p in huge["parts"]), last)
        self.assertEqual(huge["selection"]["file_backed_bytes"], "6")
        self.assertEqual(huge["parts"][-1]["address_end"], hex(last))
        self.assertEqual(huge["parts"][-1]["file_offset"], str(len(raw)-1))
        self.assertEqual(sha256(self.path.read_bytes()).hexdigest(), digest)

    def test_elf_omitted_range_and_partial_load(self):
        raw = sample_tasks.elf()
        db = self.build("linux", raw)
        parts = layout.lookup(db, address="0x3fffff", length="4098")["parts"]
        self.assertEqual([p["status"] for p in parts],
                         ["Outside declared ranges", "Unbacked", "Outside declared ranges"])
        self.assertEqual(parts[1]["permissions"], "rw-")
        self.assertEqual(parts[1]["bytes"], "4096")
        self.assertIsNone(parts[1]["file_offset"])
        parts = layout.lookup(db, address="0XFFFF800000001003", length="4094")["parts"]
        self.assertEqual([p["status"] for p in parts], ["File-backed", "Unbacked", "Outside declared ranges"])
        self.assertEqual(parts[0]["file_offset"], "4099")
        self.assertEqual(parts[0]["file_end"], str(len(raw)-1))
        self.assertEqual(parts[0]["p_paddr"], "0x0")
        self.assertEqual(parts[0]["permissions"], "r-x")
        self.assertEqual(parts[1]["address_end"], "0xffff800000001fff")
        self.assertIsNone(parts[2]["segment"])
        self.assertEqual(parts[2]["bytes"], "1")

    def test_mach_high_vm_and_discontinuous_translation(self):
        raw = sample_tasks.core()
        db = self.build("macos", raw)
        hole, backed = layout.lookup(db, address="0xffff80000000003d", length="0x5")["parts"]
        self.assertEqual(hole["bytes"], "3")
        self.assertIsNone(hole["file_offset"])
        self.assertEqual((backed["file_offset"], backed["file_end"]), ("512", "513"))
        self.assertTrue(hole["high_vm"] and backed["high_vm"])
        tail, low, beyond = layout.lookup(db, file_offset=str(len(raw)-2), length="4")["parts"]
        self.assertEqual([p["segment"] for p in (tail, low, beyond)], [2, 3, None])
        self.assertEqual(low["address_start"], "0x2000")
        self.assertEqual((beyond["status"], beyond["bytes"]), ("Outside capture", "2"))
        self.assertIsNone(beyond["address_start"])
        for part in (hole, backed, tail):
            self.assertEqual((part["initial_rwx"], part["maximum_rwx"]), ("rw-", "rwx"))
            self.assertEqual((part["initprot"], part["maxprot"]), ("0x00000003", "0x00000007"))
        self.assertEqual((low["initial_rwx"], low["maximum_rwx"]), ("r--", "r-x"))
        self.assertIsNone(beyond["initprot"])
        self.assertIsNone(beyond["maxprot"])
        missing, _, gap = layout.lookup(db, address="0x1fff", length="3")["parts"]
        self.assertEqual(missing["initial_rwx"], "---")
        self.assertIsNone(gap["initial_rwx"])

    def test_mach_protection_export_and_legacy_map(self):
        raw = sample_tasks.core()
        db = self.build("macos", raw)
        selection = layout.lookup(db, file_offset="511", length="2")
        for payload, index in ((layout.export(db, "csv"), 1), (layout.export_range(selection, "csv"), 1)):
            rows = list(csv.DictReader(StringIO(payload.decode("utf-8-sig"))))
            self.assertEqual(rows[index]["initial_rwx"], "rw-")
            self.assertEqual(rows[index]["maxprot"], "0x00000007")
            self.assertEqual(rows[index]["sha256"], sha256(raw).hexdigest())
            self.assertNotIn(b"OMIT_", payload)
        self.assertEqual(json.loads(layout.export_range(selection, "json")), selection)
        self.assertEqual(json.loads(layout.export(db, "json")), layout.page(db))
        # Simulate a pre-protection index with no new fields anywhere in the map.
        with closing(sqlite3.connect(self.path)) as writable:
            from tests.test_map_validation import legacy
            legacy(writable)
            report = json.loads(writable.execute("SELECT report FROM memory_runs").fetchone()[0])
            del report["Mach-O protections"], report["Segments with protection warnings"]
            writable.execute("UPDATE memory_runs SET report=?", (json.dumps(report),))
            for key, raw_row in writable.execute("SELECT id, fields FROM memory_segments").fetchall():
                row = json.loads(raw_row)
                for field in layout._MACH_FIELDS:
                    del row[field]
                writable.execute("UPDATE memory_segments SET fields=? WHERE id=?", (json.dumps(row), key))
            writable.commit()
        original = self.path.read_bytes()
        with closing(readonly(self.path)) as legacy:
            old = layout.lookup(legacy, address="0xffff800000000040")
            self.assertEqual(old["lookup"]["file_offset"], "512")
            self.assertNotIn("initprot", old["segment"])
            for fmt in ("csv", "json"):
                self.assertNotIn(b"initprot", layout.export(legacy, fmt))
                self.assertNotIn(b"initprot", layout.export_range(layout.lookup(legacy, file_offset="511", length="2"), fmt))
        self.assertEqual(self.path.read_bytes(), original)

    def test_reject_inconsistent_mach_protection_citations(self):
        self.build("macos", sample_tasks.core())
        with closing(sqlite3.connect(self.path)) as db:
            row = json.loads(db.execute("SELECT fields FROM memory_segments WHERE id=2").fetchone()[0])
            for change in (dict(initprot=True), dict(maxprot="0x100000000"), dict(initial_rwx="r-x"),
                           dict(protection_warning="extra text"), dict(maxprot=None)):
                db.execute("UPDATE memory_segments SET fields=? WHERE id=2", (json.dumps({**row, **change}),))
                with self.subTest(change=change), self.assertRaises(ValueError):
                    layout.page(db, limit=1)
                db.rollback()
            report = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
            for count in (False, "0", 1):
                report["Segments with protection warnings"] = count
                db.execute("UPDATE memory_runs SET report=?", (json.dumps(report),))
                with self.assertRaises(ValueError):
                    layout.lookup(db, address="0x1000")
                db.rollback()

    def test_minidump_list_descriptor_order_and_nonpayload(self):
        db = self.build("windows", sample_tasks.minidump(wide=False))
        result = layout.lookup(db, file_offset="207", length="63")
        self.assertEqual([p["status"] for p in result["parts"]], [
            "Outside file-backed segments", "File-backed", "Outside file-backed segments",
            "File-backed", "Outside capture"])
        self.assertEqual([p["header_offset"] for p in result["parts"]], [None, "116", None, "100", None])
        self.assertEqual([p["bytes"] for p in result["parts"]], ["1", "6", "42", "13", "1"])
        self.assertEqual(result["selection"]["file_backed_bytes"], "19")
        self.assertEqual(layout.lookup(db, address="0x4000", length="6")["parts"][0], result["parts"][1])
        for fmt in ("csv", "json"):
            self.assertNotIn(b"OMIT_", layout.export_range(result, fmt))

    def test_exact_csv_and_cli(self):
        raw = sample_tasks.minidump(system_info=True)
        db = self.build("windows", raw, "=demo,1.dmp")
        result = layout.lookup(db, file_offset="268", length="0x2")
        self.assertEqual([p["address_start"] for p in result["parts"]], ["0xffff80000000200c", "0x4000"])
        def command(*args):
            return subprocess.run([sys.executable, "-X", "utf8", "-m", "strata", "memory-map", self.path, *args],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
        args = ("--file-offset", "0x10c", "--length", "2")
        self.assertEqual(json.loads(command(*args).stdout), result)
        payload = command(*args, "--format", "csv").stdout
        self.assertEqual(payload, layout.export_range(result, "csv"))
        rows = list(csv.DictReader(StringIO(payload.decode("utf-8-sig"))))
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row["source"], "'=demo,1.dmp")
            self.assertEqual(row["sha256"], sha256(raw).hexdigest())
            self.assertEqual(row["address_role"], "Virtual address")
            self.assertEqual(row["requested_bytes"], "2")
            self.assertEqual(json.loads(row["system_info_json"]), result["coverage"]["SystemInfoStream"])
        self.assertEqual(rows[0]["address_end"], "0xffff80000000200c")
        for bad in (("--length", "3"), ("--length", "0", "--address", "0x5")):
            self.assertNotEqual(command(*bad).returncode, 0)

    def test_invalid_selection_and_full_width_overflow(self):
        db = self.build("linux", sample_tasks.lime())
        for count in ("", "0", "0x0", "00", "-1", "0.", ".1", "1e4", " 2", "3\n", "٣", True, 2, str(2**64)):
            with self.subTest(count=count), self.assertRaises(ValueError):
                layout.lookup(db, address="0", length=count)
        for axis in ("address", "file_offset"):
            with self.assertRaises(ValueError):
                layout.lookup(db, **{axis: hex(2**64-1)}, length="2")
            last = layout.lookup(db, **{axis: hex(2**64-1)}, length="1")
            self.assertEqual(last["selection"]["file_backed_bytes"], "0")

    def test_corrupt_index_declines_even_across_pages(self):
        src = self.root / "linux.mem"
        src.write_bytes(sample_tasks.lime([(i, b"x") for i in range(26)]))
        case.build(src, self.path, fmt="memory", memory_os="linux")
        with closing(sqlite3.connect(self.path)) as db:
            stored = db.execute("SELECT fields FROM memory_segments WHERE id=26").fetchone()[0]
            for change in (dict(segment=True), dict(header_offset="9999"), dict(high_vm=True),
                           dict(file_offset="32"), dict(address_start="0x0", address_end="0x0", mapped_start="0x0"),
                           dict(missing_bytes="1"), dict(file_bytes="99999999999999999999999999")):
                edited = json.dumps({**json.loads(stored), **change})
                db.execute("UPDATE memory_segments SET fields=? WHERE id=26", (edited,))
                for read in (layout.page, lambda db: layout.lookup(db, address="12", length="4")):
                    with self.subTest(change=change), self.assertRaises(ValueError):
                        read(db)
                db.rollback()
            for bad in (stored.replace("{", '{"segment":26,'), " "*2049, "null"):
                db.execute("UPDATE memory_segments SET fields=? WHERE id=26", (bad,))
                with self.assertRaises(ValueError):
                    layout.lookup(db, address="0", length="1")
                db.rollback()
            db.execute("UPDATE memory_runs SET report=replace(report,'Physical address','Virtual address')")
            with self.assertRaises(ValueError):
                layout.export(db, "json")
