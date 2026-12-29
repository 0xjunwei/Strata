"""Synthetic layout-only lookups. The capture is offline before every query."""
from contextlib import chdir, closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from strata import case, memory_layout as layout, sample_tasks
from strata.manager import readonly


def contiguous_dump():
    raw = bytearray(sample_tasks.minidump())
    # Memory64List stores two descriptors in file order. Move the second virtual
    # start to the byte immediately following the first virtual interval.
    struct.pack_into("<Q", raw, 128, 0xffff80000000200d)
    return bytes(raw)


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

    def check_span(self, db, mapping, runs, longest, **args):
        report = layout.lookup(db, **args)
        summary = report["continuity"]
        self.assertEqual((summary["mapping"], summary["mapped_runs"], summary["longest_run_bytes"]),
                         (mapping, runs, str(longest)))
        omitted = sum(int(summary[k]) for k in ("unbacked_bytes", "outside_declared_bytes",
                                                "outside_segments_bytes", "outside_capture_bytes"))
        self.assertEqual(omitted + int(report["selection"]["file_backed_bytes"]), int(args["length"], 0))
        if longest:
            first, last = summary["longest_start_part"], summary["longest_end_part"]
            rows = report["parts"][first-1:last]
            self.assertEqual(sum(int(p["bytes"]) for p in rows), longest)
            self.assertTrue(all(p["status"] == "File-backed" for p in rows))
            for left, right in zip(rows, rows[1:]):
                self.assertEqual(int(left["file_end"])+1, int(right["file_offset"]))
                self.assertEqual(int(left["address_end"], 16)+1, int(right["address_start"], 16))
        else:
            self.assertIsNone(summary["longest_start_part"])
            self.assertIsNone(summary["longest_end_part"])
        exported = json.loads(layout.export_range(report, "json"))
        self.assertEqual(exported, report)
        csv_data = layout.export_range(report, "csv").decode("utf-8-sig")
        for number, row in enumerate(csv.DictReader(StringIO(csv_data)), 1):
            self.assertEqual(row["part_number"], str(number))
            for key, value in summary.items():
                self.assertEqual(row[key], "" if value is None else str(value))
            self.assertEqual(row["header_offset"], report["parts"][number-1]["header_offset"] or "")
        return summary

    def test_mach_file_parts_keep_selected_and_full_bounds_separate(self):
        raw = sample_tasks.mach_commands()
        db = self.build("macos", raw)
        initial = self.path.read_bytes()
        args = dict(file_offset="0x67", length="412")  # offsets 103 through 514
        summary = self.check_span(db, "Partial", 1, 3, **args)
        self.assertEqual(summary["outside_segments_bytes"], "409")
        self.assertEqual(summary["longest_start_part"], 11)
        data = layout.lookup(db, **args)
        parts = data["parts"]
        self.assertEqual([r["region_kind"] for r in parts], [
            "LC_SEGMENT_64", "LC_NOTE", "LC_THREAD", "LC_SEGMENT_64", "LC_SEGMENT_64",
            "LC_UNIXTHREAD", "LC_NOTE", "Unclassified", "Note data", "Unclassified", "Segment data"])
        self.assertEqual([r["region_command_index"] for r in parts], [0, 1, 2, 3, 4, 5, 6, None, 1, None, 3])
        self.assertEqual(parts[0]["region_offset"], "32")
        self.assertEqual(parts[0]["bytes"], "1")
        self.assertEqual(parts[8]["region_header_offset"], "104")
        self.assertEqual(parts[-1]["address_start"], "0xffff800000000040")
        self.assertEqual(parts[-1]["file_end"], "514")
        self.assertEqual(parts[-1]["region_end"], str(len(raw)-2))
        self.assertTrue(all(p["segment"] is p["address_start"] is p["header_offset"] is None for p in parts[:-1]))
        self.assertNotIn("file_regions", data)
        command = [sys.executable, "-m", "strata", "memory-map", self.path, "--file-offset", "0x67", "--length", "412"]
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=True)
        self.assertEqual(json.loads(result.stdout), data)
        csv_data = layout.export_range(data, "csv").decode("utf-8-sig")
        self.assertNotIn("OMIT_", csv_data)
        for row, part in zip(csv.DictReader(StringIO(csv_data)), parts, strict=True):
            for key in (k for k in part if k.startswith("region_")):
                self.assertEqual(row[key], "" if part[key] is None else str(part[key]))
        self.assertEqual(self.path.read_bytes(), initial)

    def test_elf_range_cites_note_header_zero_without_assigning_load_metadata(self):
        for index, raw in enumerate((sample_tasks.elf32(), sample_tasks.elf())):
            self.path = self.root / f"elf{index}.sqlite"
            db = self.build("linux", raw, f"elf{index}.mem")
            query = dict(file_offset="257", length=str((1 << 64) - 257))
            summary = self.check_span(db, "Partial", 1, len(raw)-4096, **query)
            self.assertEqual(summary["outside_capture_bytes"], str((1 << 64)-len(raw)))
            note, gap, load, beyond = layout.lookup(db, **query)["parts"]
            self.assertEqual(note["region_kind"], "PT_NOTE")
            self.assertEqual(note["region_header_offset"], "64" if index else "52")
            self.assertEqual(note["region_program_header_index"], 0)
            self.assertEqual(note["region_offset"], "256")
            self.assertEqual(note["file_offset"], "257")
            self.assertIsNone(note["program_header_index"])
            self.assertIsNone(note["permissions"])
            self.assertEqual(gap["region_kind"], "Unclassified")
            self.assertEqual(load["region_program_header_index"], 2)
            self.assertEqual(load["region_header_offset"], load["header_offset"])
            self.assertEqual(beyond["file_end"], str((1 << 64)-1))
            self.assertIsNone(beyond["region_kind"])
            self.assertNotIn("region_kind", layout.lookup(db, address=load["address_start"], length="2")["parts"][0])
            self.assertNotIn("parts", layout.lookup(db, file_offset="257"))

    def test_lime_adjacent_addresses_skip_headers_and_ties_choose_first(self):
        db = self.build("linux", sample_tasks.lime([(0, b"ab"), (2, b"cd"), (5, b"ef")]))
        summary = self.check_span(db, "Split", 2, 2, address="0", length="4")
        self.assertEqual(summary["first_jump_part"], 2)
        self.assertIsNone(summary["first_unmapped_part"])
        self.assertEqual(summary["longest_start_part"], 1)
        partial = self.check_span(db, "Partial", 3, 2, address="1", length="6")
        self.assertEqual(partial["first_unmapped_part"], 3)
        self.assertEqual(partial["first_jump_part"], 2)
        self.assertEqual(partial["longest_start_part"], 2)
        huge = self.check_span(db, "Unmapped", 0, 0, address="7", length=str(2**64-7))
        self.assertEqual(huge["outside_declared_bytes"], str(2**64-7))
        self.assertIsNone(huge["first_jump_part"])
        self.assertNotIn("continuity", layout.lookup(db, address="0"))

    def test_elf_omitted_and_outside_are_distinct(self):
        db = self.build("linux", sample_tasks.elf())
        s = self.check_span(db, "Unmapped", 0, 0, address="0x3fffff", length="4098")
        self.assertEqual((s["unbacked_bytes"], s["outside_declared_bytes"]), ("4096", "2"))
        self.assertEqual(s["first_unmapped_part"], 1)

    def test_mach_highvm_prefix_and_file_jump(self):
        raw = sample_tasks.core()
        db = self.build("macos", raw)
        s = self.check_span(db, "Partial", 1, 2, address="0xffff80000000003d", length="5")
        self.assertEqual(s["unbacked_bytes"], "3")
        self.assertEqual(s["longest_start_part"], 2)
        s = self.check_span(db, "Split", 2, 1, file_offset=str(len(raw)-2), length="2")
        self.assertEqual(s["first_jump_part"], 2)

    def test_minidump_linear_run_can_cross_descriptors(self):
        db = self.build("windows", contiguous_dump())
        for axis in ({"address": "0xffff800000002005"}, {"file_offset": "261"}):
            s = self.check_span(db, "Contiguous", 1, 14, length="0xe", **axis)
            self.assertEqual((s["longest_start_part"], s["longest_end_part"]), (1, 2))
            self.assertIsNone(s["first_jump_part"])
        s = self.check_span(db, "Partial", 1, 19, file_offset="254", length="25")
        self.assertEqual((s["outside_segments_bytes"], s["outside_capture_bytes"]), ("2", "4"))
        self.assertEqual((s["longest_start_part"], s["longest_end_part"]), (2, 3))

    def test_file_gap_interrupts_runs_even_when_other_axis_is_adjacent(self):
        raw = bytearray(sample_tasks.minidump(wide=False))
        # The earlier file interval maps immediately before the second in memory.
        struct.pack_into("<Q", raw, 100, 0x4006)
        db = self.build("windows", bytes(raw))
        s = self.check_span(db, "Partial", 2, 13, file_offset="208", length="61")
        self.assertEqual(s["outside_segments_bytes"], "42")
        self.assertEqual(s["first_unmapped_part"], 2)
        self.assertIsNone(s["first_jump_part"])

    def test_relative_range_query_uses_exact_read_only_uri(self):
        self.path = self.root / "range #2%20.sqlite"
        self.build("windows", contiguous_dump()).close()
        before = self.path.read_bytes()
        with chdir(self.root), closing(readonly(Path(self.path.name))) as db:
            report = layout.lookup(db, file_offset="256", length="19")
            self.assertEqual(report["continuity"]["mapping"], "Contiguous")
            db.execute("PRAGMA query_only=OFF")
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("CREATE TABLE should_not_exist (i INTEGER)")
        self.assertEqual(self.path.read_bytes(), before)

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
                exported = layout.export_range(layout.lookup(legacy, file_offset="511", length="2"), fmt)
                self.assertNotIn(b"initprot", exported)
                self.assertNotIn(b"region_kind", exported)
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
        address = layout.lookup(db, address="0x4000", length="6")["parts"][0]
        self.assertEqual({**address, "region_kind": "Memory data", "region_offset": "208", "region_end": "213",
                          "region_command_index": None, "region_program_header_index": None,
                          "region_header_offset": "56", "region_directory_index": 2, "region_stream_type": 5},
                         result["parts"][1])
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
