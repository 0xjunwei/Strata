"""Native input comparison on generated closed STRATA cases."""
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
from unittest.mock import patch

from strata import capture_ranges, case, combined, investigation, jobs, memory_layout, notebook, sample_tasks, timeline, volatility
from strata.manager import readonly
from tests.test_flat_verification import WINDOWS
from tests.test_map_validation import legacy
from tests.test_memory_layout import changed

MODE = "memory-captures"


class CaptureComparison(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, label, data, system="windows", title=None):
        source = self.root / f"OMIT_{label}.raw"
        path = self.root / f"case{label}.sqlite"
        source.write_bytes(data)
        case.build(source, path, fmt="memory", memory_os=system, title=title or label)
        source.rename(source.with_suffix(".moved"))
        return path

    def test_shared_without_events_paths_or_originals(self):
        raw = sample_tasks.minidump()
        paths = [self.build(s, raw) for s in ("A", "B", "C")]
        before = [p.read_bytes() for p in paths]
        book = notebook.Notebook(self.root / "book")
        for scope in ("events", "findings"):
            empty = combined.page(paths, {"scope": scope, "source_match": "shared"}, lambda _: book)
            self.assertEqual((empty["records"], empty["source_match"]["checked"]), ([], 0))
        with patch.object(memory_layout, "inspect", side_effect=AssertionError), \
                patch.object(case.raw_memory, "read", side_effect=AssertionError), \
                patch.object(volatility, "run", side_effect=AssertionError):
            result = investigation.scan(paths, MODE, "shared")
        first, second, third = result["records"]
        self.assertEqual(first["status"], "Shared")
        self.assertEqual(first["source_id"], 1)
        self.assertEqual(first["sha256"], sha256(raw).hexdigest())
        self.assertNotEqual(first["map_sha256"], second["map_sha256"])
        self.assertEqual(first["same_map_indexes"], [1, 2])
        self.assertEqual(second["peer_indexes"], [0, 2])
        self.assertEqual(third["peer_indexes"], [0, 1])
        self.assertEqual((first["backed_bytes"], first["outside_bytes"]), ("19", "256"))
        self.assertNotIn("OMIT_", str(result))
        self.assertNotIn(str(self.root), str(result))
        self.assertEqual(before, [p.read_bytes() for p in paths])
        with closing(readonly(paths[0])) as db:
            self.assertEqual(timeline.page(db, {})["total"], 0)

    def test_cross_platform_inputs_digest_filters_and_distinct_groups(self):
        flat = b"synthetic flat input\n" * 128
        paths = [self.build("A", sample_tasks.elf(), "linux"), self.build("B", sample_tasks.mach_states(), "macos"),
                 self.build("C", flat, "linux"), self.build("D", WINDOWS), self.build("E", flat, "macos"),
                 self.build("F", sample_tasks.elf(), "linux")]
        records = investigation.scan(paths, MODE)["records"]
        self.assertEqual([r["reader"] for r in records], ["Linux", "macOS", "Linux", "Windows", "macOS", "Linux"])
        self.assertEqual(records[0]["peer_indexes"], [5])
        self.assertEqual(records[1]["status"], "No match")
        self.assertEqual(records[3]["map_check"], "No map")
        self.assertEqual(records[4]["different_reader_indexes"], [2])
        self.assertEqual(records[4]["no_map_indexes"], [2])
        self.assertIsNone(records[4]["segments"])
        for value, expected in (("shared", [0, 2, 4, 5]), (sha256(flat).hexdigest().upper(), [2, 4]), ("0"*64, [])):
            report = investigation.scan(paths, MODE, value)
            self.assertEqual([r["case_index"] for r in report["records"]], expected)
            self.assertEqual([i for i, c in enumerate(report["cases"]) if c["direct"]], expected)
        self.assertEqual(investigation.scan(paths[:1], MODE)["records"][0]["status"], "No comparison")

    def test_same_hash_conflicting_sizes_quarantines_whole_group(self):
        paths = [self.build(k, WINDOWS) for k in "ABC"]
        with closing(sqlite3.connect(paths[1])) as db, db:
            db.execute("UPDATE sources SET bytes=bytes+1")
        result = investigation.scan(paths, MODE)
        self.assertTrue(all(r["status"] == "Size conflict" and not r["peer_indexes"] for r in result["records"]))
        self.assertEqual(result["records"][1]["conflict_indexes"], [0, 2])
        filtered = investigation.scan(paths, MODE, "shared")
        self.assertEqual(filtered["records"], [])
        self.assertIn("Conflicting sizes", filtered["limits"])
        ranges = investigation.scan(paths, "memory-ranges", "physical 0 4096")
        self.assertEqual(ranges["included"], 0)
        self.assertTrue(all(c["coverage"] == "Size conflict" for c in ranges["cases"]))

    def test_changed_map_coordinates_and_stale_checks_are_separate(self):
        raw = sample_tasks.minidump()
        original, legacy_copy, damaged = (self.build(k, raw) for k in "ABC")
        with closing(sqlite3.connect(legacy_copy)) as db, db:
            legacy(db)
            fields, = db.execute("SELECT fields FROM memory_segments WHERE id=2").fetchone()
            data = json.loads(fields)
            data.update(address_start="0x5000", address_end="0x5005", mapped_start="0x5000")
            db.execute("UPDATE memory_segments SET fields=? WHERE id=2", (json.dumps(data),))
        with closing(sqlite3.connect(damaged)) as db, db:
            db.execute("UPDATE memory_map_checks SET sha256=?", ("0"*64,))
        report = investigation.scan([original, legacy_copy, damaged], MODE)
        first, second = report["records"]
        self.assertEqual(first["different_map_indexes"], [1])
        self.assertEqual(second["map_check"], "Structure only")
        self.assertEqual(report["cases"][2]["coverage"], "Invalid memory index")

    def test_exported_csv_and_json_full_hash_and_stable_selection_indexes(self):
        raw = sample_tasks.minidump()
        paths = [self.build("one", raw, title="=unsafe"), self.build("two", changed(raw, 256, "B", 0)),
                 self.build("three", raw)]
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "trace", *paths, "--mode", MODE,
                                            "--value", "shared", "--format", fmt], timeout=60, stderr=subprocess.DEVNULL)
            self.assertNotIn(b"OMIT_", data)
            self.assertNotIn(str(self.root).encode(), data)
            self.assertIn(sha256(raw).hexdigest().encode(), data)
            self.assertNotIn(sha256(changed(raw, 256, "B", 0)).hexdigest().encode(), data)
            if fmt == "json":
                first, last = json.loads(data)["records"]
                self.assertEqual((first["case_index"], last["case_index"]), (0, 2))
                self.assertEqual(first["peer_indexes"], [2])
            else:
                first, last = csv.DictReader(StringIO(data.decode("utf-8-sig")))
                self.assertEqual((first["case_index"], last["case_index"]), ("0", "2"))
                self.assertEqual(first["case_title"], "'=unsafe")
                self.assertEqual(json.loads(first["same_map_indexes"]), [2])

    def test_csv_reports_are_not_capture_indexes(self):
        folder = self.root / "csv"
        folder.mkdir()
        name, data = next(iter(sample_tasks.SOCKETS.items()))
        (folder / name).write_bytes(data)
        csv_case = self.root / "reports.sqlite"
        case.build(folder, csv_case)
        native = self.build("A", WINDOWS)
        report = investigation.scan([csv_case, native], MODE)
        row, = report["records"]
        self.assertEqual((row["case_index"], row["peer_indexes"]), (1, []))
        self.assertNotEqual(report["cases"][0]["coverage"], "Indexed")

    def test_filters_case_changes_aliases_and_cancellation(self):
        path = self.build("input", WINDOWS)
        for value in ("short", "f"*63, "x"*64, "shared ", "a"*65):
            with self.assertRaises(ValueError):
                investigation.scan([path], MODE, value)
        with self.assertRaisesRegex(ValueError, "undated"):
            investigation.scan([path], MODE, start="2026-01-01T00:00")
        with self.assertRaisesRegex(ValueError, "distinct"):
            investigation.scan([path, path], MODE)
        with self.assertRaises(jobs.Cancelled):
            investigation.scan([path], MODE, stopped=lambda: True)
        with patch.object(combined, "_stamps", side_effect=[[1], [2]]):
            with self.assertRaisesRegex(ValueError, "changed"):
                investigation.scan([path], MODE)

    def test_range_compares_coverage_without_payload_or_event_rows(self):
        captures = [sample_tasks.minidump(wide=w) for w in (True, False)]
        paths = [self.build(str(i), raw) for i, raw in enumerate(captures)]
        paths += [self.build("C", sample_tasks.lime(), "linux"), self.build("D", WINDOWS)]
        before = [p.read_bytes() for p in paths]
        with patch.object(memory_layout, "inspect", side_effect=AssertionError), \
                patch.object(case.raw_memory, "read", side_effect=AssertionError), \
                patch.object(volatility, "run", side_effect=AssertionError):
            report = investigation.scan(paths, "memory-ranges", "virtual 0x3fff 8")
        self.assertEqual([p.read_bytes() for p in paths], before)
        self.assertEqual([c["coverage"] for c in report["cases"]],
                         ["Included", "Included", "Address role differs", "No address map"])
        self.assertEqual((report["included"], report["common_bytes"]), (2, "6"))
        for row, raw, offset in zip(report["records"][:2], captures, ("269", "208")):
            self.assertEqual((row["mapping"], row["file_backed_bytes"], row["only_here_bytes"]), ("Partial", "6", "0"))
            self.assertEqual(row["sha256"], sha256(raw).hexdigest())
            self.assertEqual(row["outside_declared_bytes"], "2")
            first, stored, last = row["parts"]
            self.assertIsNone(first["segment"])
            self.assertIsNone(last["file_offset"])
            self.assertEqual((stored["address_start"], stored["address_end"]), ("0x4000", "0x4005"))
            self.assertEqual((stored["segment"], stored["file_offset"]), (2, offset))
        for row in report["records"][2:]:
            self.assertEqual(row["parts"], [])
            self.assertIsNone(row["file_backed_bytes"])
        self.assertNotIn("OMIT_", json.dumps(report))
        self.assertNotIn(str(self.root), str(report))

    def test_range_overlap_sweep_copes_with_adjacent_segments_and_partial_peers(self):
        paths = [self.build("A", sample_tasks.lime([(1, b"xy"), (3, b"xy")]), "linux"),
                 self.build("B", sample_tasks.lime([(2, b"abcd")]), "linux"),
                 self.build("C", sample_tasks.lime([(3, b"abcd")]), "linux")]
        report = investigation.scan(paths, "memory-ranges", "physical 1 0x6")
        a, b, c = report["records"]
        self.assertEqual(report["common_bytes"], "2")
        self.assertEqual([r["only_here_bytes"] for r in (a, b, c)], ["1", "0", "1"])
        self.assertEqual((a["mapped_runs"], a["first_jump_part"], a["longest_run_bytes"]), (2, 2, "2"))
        single = investigation.scan(paths[:1], "memory-ranges", "physical 1 4")
        self.assertIsNone(single["common_bytes"])
        self.assertIsNone(single["records"][0]["only_here_bytes"])
        self.assertEqual(single["records"][0]["mapping"], "Split")

    def test_spans_cite_all_backed_parts_and_preserve_original_case_indexes(self):
        paths = [self.build("flat", WINDOWS),
                 self.build("split", sample_tasks.lime([(1, b"xy"), (3, b"zw")]), "linux"),
                 self.build("wide", sample_tasks.lime([(1, b"abcde")]), "linux"),
                 self.build("peer", sample_tasks.lime([(1, b"abcdef")]), "linux")]
        before = [p.read_bytes() for p in paths]
        query = "physical 0 8"
        result = investigation.scan(paths, "memory-ranges", query)
        spans = result["spans"]
        self.assertEqual([(s["address_start"], s["address_end"], s["bytes"],
                           [r["case_index"] for r in s["backing"]]) for s in spans],
                         [("0x0", "0x0", "1", []), ("0x1", "0x4", "4", [1, 2, 3]),
                          ("0x5", "0x5", "1", [2, 3]), ("0x6", "0x6", "1", [3]), ("0x7", "0x7", "1", [])])
        self.assertEqual(spans[1]["backing"][0], dict(case_index=1, first_part=2, last_part=3))
        self.assertEqual(spans[3]["backing"][0], dict(case_index=3, first_part=2, last_part=2))
        raw = subprocess.check_output([sys.executable, "-m", "strata", "trace", *paths, "--mode",
                                       "memory-ranges", "--value", query, "--format", "spans-csv"],
                                      timeout=60, stderr=subprocess.DEVNULL)
        self.assertEqual(raw, capture_ranges.export_spans(result))
        self.assertNotIn(b"OMIT_", raw)
        rows = list(csv.DictReader(StringIO(raw.decode("utf-8-sig"))))
        self.assertEqual(len(rows), len(spans))
        for row, span in zip(rows, spans):
            self.assertEqual(row["A_coverage"], "No address map")
            self.assertEqual(row["A_first_part"], "")
            self.assertEqual(row["B_sha256"], result["records"][1]["sha256"])
            self.assertEqual(row["D_map_sha256"], result["records"][3]["map_sha256"])
            self.assertEqual(json.loads(row["backed_case_indexes"]), [r["case_index"] for r in span["backing"]])
            for key in ("address_start", "address_end", "bytes"):
                self.assertEqual(row[key], span[key])
        self.assertEqual((rows[1]["B_first_part"], rows[1]["B_last_part"]), ("2", "3"))
        self.assertEqual(rows[2]["B_first_part"], "")
        single = investigation.scan(paths[:2], "memory-ranges", query)
        self.assertEqual(single["spans"], [])
        for bad in (single, investigation.scan(paths, MODE)):
            with self.assertRaisesRegex(ValueError, "compatible maps"):
                capture_ranges.export_spans(bad)
        self.assertEqual(before, [p.read_bytes() for p in paths])

    def test_span_sweep_matches_byte_coverage_at_both_address_limits(self):
        import random
        rng = random.Random(23)
        for start in (0, 2**64-32):
            query = dict(start=hex(start), end=hex(start+31))
            for n in range(2, 9):
                indexes = sorted(rng.sample(range(8), n))
                rows = [dict(case_index=i, parts=[]) for i in indexes]
                expected = []
                for address in range(start, start+32):
                    backed = [i for i in indexes if rng.getrandbits(1)]
                    expected.append(backed)
                    for row in rows:
                        status = "File-backed" if row["case_index"] in backed else "Unbacked"
                        row["parts"].append(dict(status=status, address_start=hex(address), address_end=hex(address)))
                common, spans = capture_ranges._overlap(rows, query, lambda: False)
                self.assertEqual(int(common), expected.count(indexes))
                actual, previous = [], None
                for span in spans:
                    first = int(span["address_start"], 16) - start + 1
                    last = int(span["address_end"], 16) - start + 1
                    self.assertEqual(first, len(actual)+1)
                    self.assertEqual(last-first+1, int(span["bytes"]))
                    current = [r["case_index"] for r in span["backing"]]
                    self.assertNotEqual(current, previous)
                    previous = current
                    actual.extend([current] * int(span["bytes"]))
                    for ref in span["backing"]:
                        self.assertEqual((ref["first_part"], ref["last_part"]), (first, last))
                self.assertEqual(actual, expected)
                for row in rows:
                    self.assertEqual(int(row["only_here_bytes"]), expected.count([row["case_index"]]))
                with self.assertRaises(jobs.Cancelled):
                    capture_ranges._overlap(rows, query, lambda: True)

    def test_range_windows_physical_and_lime_different_layouts(self):
        paths = [self.build("A", sample_tasks.complete_dump()),
                 self.build("B", sample_tasks.lime([(4094, b"abcdef")]), "linux"),
                 self.build("C", sample_tasks.bitmap_dump())]
        report = investigation.scan(paths, "memory-ranges", "physical 4094 10")
        self.assertEqual(report["common_bytes"], "4")
        self.assertEqual([r["file_backed_bytes"] for r in report["records"]], ["8", "6", "8"])
        self.assertEqual(report["records"][1]["only_here_bytes"], "2")
        self.assertEqual(report["records"][0]["parts"][1]["header_offset"], "152")
        self.assertEqual(report["records"][1]["parts"][0]["file_offset"], "32")

    def test_range_unbacked_virtual_addresses_and_width_checks(self):
        paths = [self.build("M", sample_tasks.core(), "macos"), self.build("E", sample_tasks.elf(), "linux"),
                 self.build("E32", sample_tasks.elf32(), "linux")]
        report = investigation.scan(paths, "memory-ranges", "virtual 0xffff80000000003f 0x2")
        self.assertEqual(report["cases"][2]["coverage"], "Outside ELF32 address width")
        self.assertEqual(report["common_bytes"], "0")
        high, elf, _ = report["records"]
        self.assertEqual([p["status"] for p in high["parts"]], ["Unbacked", "File-backed"])
        self.assertEqual(high["parts"][1]["file_offset"], "512")
        self.assertEqual((high["unbacked_bytes"], high["only_here_bytes"]), ("1", "1"))
        self.assertEqual((elf["mapping"], elf["outside_declared_bytes"]), ("Unmapped", "2"))
        for query, expected in (("virtual 0x400000 4096", "4096"), ("virtual 0xffffffff 1", "0")):
            row = investigation.scan(paths, "memory-ranges", query)["records"][1]
            self.assertEqual(row["unbacked_bytes"], expected)
        huge = investigation.scan(paths, "memory-ranges", "virtual 1 18446744073709551615")
        self.assertEqual(huge["query"]["end"], "0xffffffffffffffff")
        self.assertEqual(sum(int(s["bytes"]) for s in huge["spans"]), 2**64-1)
        empty = investigation.scan(paths, "memory-ranges", "virtual 0 1")
        self.assertEqual(empty["spans"], [dict(address_start="0x0", address_end="0x0", bytes="1", backing=[])])
        for row in huge["records"][:2]:
            self.assertEqual(sum(int(p["bytes"]) for p in row["parts"]), 2**64-1)

    def test_range_excludes_inconsistent_indexes_and_preserves_legacy_checks(self):
        raw = sample_tasks.minidump()
        original, old, stale = [self.build(k, raw) for k in "ABC"]
        with closing(sqlite3.connect(old)) as db, db:
            legacy(db)
        with closing(sqlite3.connect(stale)) as db, db:
            db.execute("UPDATE memory_map_checks SET sha256=?", ("0"*64,))
        query = ("memory-ranges", "virtual 0x4000 1")
        report = investigation.scan([original, old, stale], *query)
        self.assertEqual(report["records"][1]["map_check"], "Structure only")
        self.assertEqual(report["records"][1]["same_capture_indexes"], [0])
        self.assertEqual(report["cases"][2]["coverage"], "Invalid memory index")
        self.assertEqual(report["common_bytes"], "1")
        with closing(sqlite3.connect(old)) as db, db:
            fields, = db.execute("SELECT fields FROM memory_segments WHERE id=2").fetchone()
            data = json.loads(fields)
            data.update(address_start="0x5000", address_end="0x5005", mapped_start="0x5000")
            db.execute("UPDATE memory_segments SET fields=? WHERE id=2", (json.dumps(data),))
        report = investigation.scan([original, old], *query)
        self.assertEqual(report["included"], 0)
        self.assertIsNone(report["common_bytes"])
        self.assertTrue(all("Conflicting maps" in c["coverage"] for c in report["cases"]))
        self.assertTrue(all(r["parts"] == [] for r in report["records"]))

    def test_range_citations_match_individual_validated_maps_without_captures(self):
        paths = [self.build("flat", WINDOWS),
                 self.build("mac", sample_tasks.core(), "macos"),
                 self.build("linux", sample_tasks.elf(), "linux"),
                 self.build("elf32", sample_tasks.elf32(), "linux"),
                 self.build("mini", sample_tasks.minidump()),
                 self.build("dump", sample_tasks.complete_dump()),
                 self.build("bitmap", sample_tasks.bitmap_dump()),
                 self.build("lime", sample_tasks.lime(), "linux")]
        before = [path.read_bytes() for path in paths]
        for axis, included in (("virtual", [1, 2, 3, 4]), ("physical", [5, 6, 7])):
            with patch.object(memory_layout, "inspect", side_effect=AssertionError), \
                    patch.object(case.raw_memory, "read", side_effect=AssertionError):
                result = investigation.scan(paths, "memory-ranges", axis+" 0 0x100000000")
            self.assertEqual(result["included"], len(included))
            raw = investigation.export_csv(result)
            rows = list(csv.DictReader(StringIO(raw.decode("utf-8-sig"))))
            for token in ("OMIT_", "SystemInfoStream", "ExceptionStream", "MiscInfoStream", "PT_NOTE", "Thread state"):
                self.assertNotIn(token, str(result))
                self.assertNotIn(token.encode(), raw)
            for i, entry in enumerate(result["records"]):
                lines = [r for r in rows if int(r["case_index"]) == i]
                if i not in included:
                    self.assertEqual(entry["parts"], [])
                    self.assertEqual(len(lines), 1)
                    self.assertFalse(any(lines[0].get(k) for k in ("segment", "program_header_index",
                                                                  "command_index_sha256", "base_page", "directory_sha256")))
                    continue
                with closing(readonly(paths[i])) as db:
                    single = memory_layout.lookup(db, address="0", length="0x100000000")
                self.assertEqual(entry["parts"], single["parts"])
                self.assertEqual(len(lines), len(entry["parts"]))
                for line, part in zip(lines, entry["parts"]):
                    for key, value in part.items():
                        if isinstance(value, bool):
                            value = str(value).lower()
                        self.assertEqual(line[key], "" if value is None else str(timeline._spreadsheet(value)))
                    if part["status"] != "File-backed":
                        self.assertEqual(line["file_offset"], "")
                    if part["segment"] is None:
                        self.assertFalse(any(line.get(k) for k in ("bitmap_bit", "program_header_index", "command_index")))
                for key, saved in (("command_index_sha256", "Mach-O command index SHA-256"),
                                   ("directory_sha256", "Minidump directory SHA-256"),
                                   ("directory_entry_offset", "Directory entry offset"), ("list_offset", "List offset"),
                                   ("elf_table_offset", "ELF table offset"), ("elf_entry_bytes", "ELF entry bytes")):
                    expected = single["coverage"].get(saved)
                    self.assertEqual(entry.get(key), expected)
                    if expected is not None:
                        self.assertTrue(all(line[key] == str(expected) for line in lines))
        self.assertEqual(before, [path.read_bytes() for path in paths])

    def test_range_keeps_declarations_distinct_from_translated_offsets(self):
        mac = self.build("core", sample_tasks.core(), "macos")
        elf = self.build("elf", sample_tasks.elf(), "linux")
        span = investigation.scan([mac, elf], "memory-ranges", "virtual 0xffff80000000003f 2")
        first, second = span["records"][0]["parts"]
        for item in (first, second):
            self.assertEqual((item["command_index"], item["high_vm"], item["declared_file_offset"]), (1, True, "512"))
            self.assertEqual((item["initial_rwx"], item["maximum_rwx"]), ("rw-", "rwx"))
        self.assertEqual((first["file_offset"], second["file_offset"]), (None, "512"))
        omitted = investigation.scan([mac, elf], "memory-ranges", "virtual 0x400001 2")["records"][1]
        part, = omitted["parts"]
        self.assertIsNone(part["file_offset"])
        self.assertEqual((part["program_header_index"], part["p_offset"], part["permissions"]), (1, "4096", "rw-"))
        self.assertEqual(int(omitted["elf_table_offset"])+omitted["elf_entry_bytes"], int(part["header_offset"]))
        bitmap = self.build("bitmap", sample_tasks.bitmap_dump())
        row, = investigation.scan([bitmap], "memory-ranges", "physical 0x2fff 16386")["records"]
        left, gap, right = row["parts"]
        self.assertEqual((left["base_page"], left["page_count"], left["bitmap_bit"]), ("1", "2", "1"))
        self.assertEqual((gap["bitmap_bit"], gap["file_offset"]), ("3", None))
        self.assertEqual((right["bitmap_bit"], right["header_offset"]), ("7", "8248"))

    def test_legacy_command_citations_and_invalid_indexes(self):
        raw = sample_tasks.core()
        old, bad = [self.build(k, raw, "macos") for k in ("old", "bad")]
        with closing(sqlite3.connect(old)) as db, db:
            legacy(db)
        with closing(sqlite3.connect(bad)) as db, db:
            db.execute("DROP TABLE memory_mach_commands")
        result = investigation.scan([old, bad], "memory-ranges", "virtual 0x1000 1")
        first, excluded = result["records"]
        self.assertNotIn("command_index_sha256", first)
        self.assertNotIn("command_index", first["parts"][0])
        self.assertEqual(first["map_check"], "Structure only")
        self.assertEqual(excluded["parts"], [])
        self.assertNotIn("command_index_sha256", excluded)
        self.assertNotIn(b"command_index", investigation.export_csv(result))

    def test_range_exports_all_intervals_and_exclusions(self):
        path = self.build("A", sample_tasks.lime([(2*i, b"x") for i in range(140)]), "linux", "=unsafe")
        flat = self.build("B", WINDOWS)
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "trace", path, flat,
                                            "--mode", "memory-ranges", "--value", "physical 0 280",
                                            "--format", fmt], timeout=60, stderr=subprocess.DEVNULL)
            self.assertNotIn(b"OMIT_", data)
            if fmt == "json":
                first, second = json.loads(data)["records"]
                self.assertEqual(len(first["parts"]), 280)
                self.assertEqual(first["parts"][-1]["address_end"], "0x117")
                self.assertEqual(second["parts"], [])
            else:
                rows = list(csv.DictReader(StringIO(data.decode("utf-8-sig"))))
                self.assertEqual(len(rows), 281)
                self.assertEqual(rows[0]["case_title"], "'=unsafe")
                self.assertEqual(rows[279]["part"], "280")
                self.assertEqual(rows[-1]["coverage"], "No address map")
                self.assertEqual(rows[-1]["part"], "")

    def test_range_rejects_incomplete_ambiguous_and_overflowing_queries(self):
        path = self.build("A", sample_tasks.elf(), "linux")
        for value in ("", "1000 4096", "virtual 1 0", "physical -1 4", "file 0 1", "virtual 0 8 8",
                      "virtual 0xffffffffffffffff 2", "virtual 0 18446744073709551616", "physical ١٢ 1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                investigation.scan([path], "memory-ranges", value)
        with self.assertRaisesRegex(ValueError, "undated"):
            investigation.scan([path], "memory-ranges", "virtual 10 3", end="2026-01-01T00:00")
        with self.assertRaises(jobs.Cancelled):
            investigation.scan([path], "memory-ranges", "virtual 10 3", stopped=lambda: True)
