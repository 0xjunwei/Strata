"""Synthetic gaps. Move the capture offline before reading the saved index."""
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

from strata import case, memory_layout as layout, sample_tasks, timeline, web
from strata.manager import readonly


def csv_rows(data):
    return list(csv.DictReader(StringIO(data.decode("utf-8-sig"))))


class MemoryGaps(unittest.TestCase):
    def build(self, system, raw, name="test.mem"):
        root = Path(self.enterContext(TemporaryDirectory()))
        capture = root / name
        capture.write_bytes(raw)
        self.path = root / "map.sqlite"
        case.build(capture, self.path, fmt="memory", memory_os=system)
        self.assertEqual(capture.read_bytes(), raw)
        capture.rename(root / "offline")
        return self.enterContext(closing(readonly(self.path)))

    def test_physical_gaps_span_only_the_declared_extent(self):
        last = (1 << 64) - 1
        raw = sample_tasks.lime([(4, b"x"), (5, b"y"), (7, b"z"), (last, b"q")])
        db = self.build("linux", raw, "=example.mem")
        before = sha256(self.path.read_bytes()).digest()
        data = web.query(db, "memory-gaps", {"scope": "all"})
        self.assertEqual(data["coverage"]["Address role"], "Physical address")
        self.assertEqual(data["sha256"], sha256(raw).hexdigest())
        self.assertEqual(data["total_bytes"], str(last - 7))
        first, final = data["intervals"]
        self.assertEqual((first["address_start"], first["address_end"], first["bytes"]), ("0x6", "0x6", "1"))
        self.assertEqual(final["address_end"], "0xfffffffffffffffe")
        self.assertEqual(final["previous_segment"], 3)
        self.assertEqual(final["next_segment"], 4)
        rows = csv_rows(layout.export_gaps(db, {"scope": "between"}, "csv"))
        self.assertEqual([r["source"] for r in rows], ["'=example.mem"] * 2)
        self.assertEqual(rows[-1]["bytes"], str(last - 8))
        self.assertFalse(rows[-1]["segment"])
        self.assertEqual(sha256(self.path.read_bytes()).digest(), before)

    def test_adjacent_segments_have_no_invented_edges(self):
        db = self.build("linux", sample_tasks.lime([(44, b"ab"), (46, b"x")]))
        for scope in layout.GAP_SCOPES:
            args = {"scope": scope}
            data = json.loads(layout.export_gaps(db, args, "json"))
            self.assertEqual((data["total"], data["total_bytes"], data["intervals"]), (0, "0", []))
            self.assertEqual(csv_rows(layout.export_gaps(db, args, "csv")), [])

    def test_mach_high_vm_and_completely_unbacked_segment(self):
        db = self.build("macos", sample_tasks.core())
        data = layout.gaps(db, {"scope": "all"})
        first, gap, last = data["intervals"]
        self.assertEqual([r["kind"] for r in data["intervals"]], ["unbacked", "between", "unbacked"])
        self.assertEqual((first["segment"], first["header_offset"], first["bytes"]), (1, "32", "4096"))
        self.assertEqual((gap["address_start"], gap["address_end"]), ("0x2001", "0xffff7fffffffffff"))
        self.assertEqual((gap["previous_segment"], gap["next_segment"]), (3, 2))
        self.assertEqual((last["address_start"], last["address_end"]), ("0xffff800000000000", "0xffff80000000003f"))
        filtered = layout.gaps(db, {"scope": "unbacked"})
        self.assertEqual((filtered["total_bytes"], filtered["intervals"]), ("4160", [first, last]))
        self.assertEqual(layout.gaps(db, {"scope": "between"})["intervals"], [gap])

    def test_elf_citations_match_byte_lookups(self):
        db = self.build("linux", sample_tasks.elf())
        args = {"scope": "all"}
        data = layout.gaps(db, args)
        omitted, hole, tail = data["intervals"]
        self.assertEqual((omitted["header_offset"], tail["header_offset"]), ("120", "176"))
        self.assertEqual((hole["previous_header_offset"], hole["next_header_offset"]), ("120", "176"))
        self.assertEqual(tail["address_end"], "0xffff800000001fff")
        self.assertNotIn("file_offset", json.dumps(data["intervals"]))
        for row in data["intervals"]:
            parts = layout.lookup(db, address=row["address_start"], length=row["bytes"])["parts"]
            part, = parts
            self.assertEqual(part["address_end"], row["address_end"])
            self.assertEqual(part["status"], "Unbacked" if row["kind"] == "unbacked" else "Outside declared ranges")
        for fmt in ("csv", "json"):
            self.assertNotIn(b"OMIT_", layout.export_gaps(db, args, fmt))

    def test_windows_reverse_descriptor_order_map_only(self):
        for wide in (True, False):
            db = self.build("windows", sample_tasks.minidump(wide=wide))
            data = layout.gaps(db, {"scope": "between"})
            self.assertEqual(data["offset_kind"], "descriptor")
            row, = data["intervals"]
            self.assertEqual(row["address_start"], "0x4006")
            self.assertEqual(row["address_end"], "0xffff800000001fff")
            self.assertEqual(row["previous_header_offset"], "128" if wide else "116")
            self.assertEqual(row["next_header_offset"], "112" if wide else "100")
            self.assertEqual(timeline.page(db, {})["total"], 0)

    def test_paging_and_cli_agree_with_complete_filtered_export(self):
        db = self.build("linux", sample_tasks.lime([(i*4, b"x") for i in range(23)]))
        args = {"scope": "between"}
        pages = [web.query(db, "memory-gaps", dict(args, offset=str(i))) for i in (0, 10, 20)]
        self.assertEqual([len(p["intervals"]) for p in pages], [10, 10, 2])
        self.assertTrue(all(p["total"] == 22 and p["total_bytes"] == "66" for p in pages))

        def command(*opts):
            return subprocess.run([sys.executable, "-m", "strata", "memory-map", str(self.path), "--gaps",
                                   "between", *opts], capture_output=True, timeout=30)

        rows = [r for page in pages for r in page["intervals"]]
        for fmt in ("csv", "json"):
            result = command("--format", fmt)
            self.assertEqual(result.returncode, 0, result.stderr[:300])
            self.assertEqual(result.stdout, layout.export_gaps(db, args, fmt))
            if fmt == "json":
                self.assertEqual(json.loads(result.stdout)["intervals"], rows)
            else:
                self.assertEqual([r["address_start"] for r in csv_rows(result.stdout)],
                                 [r["address_start"] for r in rows])
        for option in ("--address", "--file-offset", "--length"):
            self.assertNotEqual(command(option, "1").returncode, 0)

    def test_invalid_filters_never_expand_export_or_review(self):
        db = self.build("linux", sample_tasks.lime())
        for args in ({}, {"scope": ""}, {"scope": "all", "q": "x"}, {"scope": "other"},
                     *({"scope": "all", "offset": n} for n in ("-1", "20", "1", "0.1", "00", " "))):
            with self.assertRaises(ValueError):
                web.query(db, "memory-gaps", args)
            with self.assertRaises(ValueError):
                layout.export_gaps(db, args, "csv")
        with self.assertRaises(ValueError):
            layout.export_gaps(db, {"scope": "all", "offset": "0"}, "json")

    def test_hidden_corrupt_segment_blocks_all_views(self):
        self.build("linux", sample_tasks.lime([(3*i, b"x") for i in range(30)]))
        with closing(sqlite3.connect(self.path)) as db:
            for key in ("Map check", "Map SHA-256"):
                raw, = db.execute("SELECT report FROM memory_runs").fetchone()
                changed = json.dumps({**json.loads(raw), key: "forged"})
                db.execute("UPDATE memory_runs SET report=?", (changed,))
                with self.assertRaises(ValueError):
                    layout.export_gaps(db, {"scope": "all"}, "csv")
                db.rollback()
            db.execute("UPDATE memory_segments SET fields='{}' WHERE id=30")
            for scope in layout.GAP_SCOPES:
                with self.assertRaises(ValueError):
                    layout.gaps(db, {"scope": scope})
                with self.assertRaises(ValueError):
                    layout.export_gaps(db, {"scope": scope}, "json")
