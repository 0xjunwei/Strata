"""Generated MINIDUMP_MISC_INFO prefixes and synthetic Windows CSV observations."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (capture_check, case, investigation, jobs, memory, memory_layout as layout,
                    minidump_file, minidump_starts, sample_tasks, timeline)
from strata.manager import readonly
from tests.test_memory_layout import changed

MODE = minidump_starts.MODE
sample = sample_tasks.process_dump


def summary(raw):
    return layout.inspect(BytesIO(raw)).summary()["MiscInfoStream"]


def first(blob):
    return next(csv.DictReader(StringIO(blob.decode("utf-8-sig"))))


class MinidumpProcess(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, raw, name="sample"):
        src = self.root / (name + ".dmp")
        path = src.with_suffix(".sqlite")
        src.write_bytes(raw)
        source, = case.build(src, path, fmt="memory")["sources"]
        self.assertEqual(src.read_bytes(), raw)
        self.assertEqual(source["n"], 0)
        self.assertNotIn(b"OMIT_", path.read_bytes())
        return src, path

    def rows(self, data, method="pslist"):
        folder = self.root / method
        folder.mkdir()
        (folder / (method + ".csv")).write_bytes(data)
        target = self.root / (method + ".sqlite")
        case.build(folder, target)
        return target

    def test_both_lists_and_only_flagged_numbers_read(self):
        for flags in (0, 1, 2, 3, 0x80000001):
            for wide in (False, True):
                allowed = {384, 388}
                if flags & 1:
                    allowed.add(392)
                if flags & 2:
                    allowed.update((396, 400, 404))

                class Numbers(BytesIO):
                    def read(self, n=-1):
                        if self.tell()+n > 144 and (self.tell() not in allowed or n != 4):
                            raise AssertionError((self.tell(), n))
                        return super().read(n)

                info = summary(sample(flags=flags, wide=wide))
                self.assertEqual(layout.inspect(Numbers(sample(flags=flags, wide=wide))).summary()["MiscInfoStream"], info)
                self.assertEqual(info["flags"], flags)
                self.assertEqual(info.get("pid"), 1044 if flags & 1 else None)
                self.assertEqual(info.get("creation_utc"), "2026-03-12T09:10:00Z" if flags & 2 else None)
                self.assertEqual(info.get("user_seconds"), 24 if flags & 2 else None)
                self.assertEqual(info.get("kernel_seconds"), 7 if flags & 2 else None)
        self.assertEqual(summary(sample(seconds=0xffffffff))["creation_utc"], "2106-02-07T06:28:15Z")
        self.assertIsNone(summary(sample(seconds=0))["creation_utc"])
        self.assertEqual(summary(sample(pid=0))["pid"], 0)

    def test_ambiguous_truncated_and_overlapping_streams(self):
        raw = sample()
        double = changed(raw, 44, "I", 15)
        for i, (blob, reason) in enumerate(((double, "Multiple streams"), (changed(raw, 72, "I", 20), "Short stream"),
                                           (changed(raw, 384, "I", 24), "Size mismatch"),
                                           (changed(raw, 388, "I", 4), "Process fields absent"))):
            self.assertEqual(summary(blob)["status"], reason)
            self.assertNotIn("pid", summary(blob))
            _, path = self.build(blob, str(i))
            with closing(readonly(path)) as db:
                self.assertEqual(layout.lookup(db, address="0x4000")["lookup"]["file_offset"], "269")
            self.assertFalse(investigation.scan([path], MODE)["records"])
        for blob in (raw[:-1], changed(raw, 76, "I", 256), changed(raw, 76, "I", 68)):
            with self.assertRaises(ValueError):
                summary(blob)
        prefix = changed(changed(raw, 72, "I", 24), 384, "I", 24)
        self.assertEqual(summary(prefix)["creation_offset"], "396")

    def test_coverage_citations_reverification_and_no_timeline_rows(self):
        raw = sample()
        src, path = self.build(raw)
        self.assertEqual(capture_check.verify(path, src)["result"], "Matched")
        with patch.object(layout, "inspect", return_value=layout.inspect(BytesIO(sample(pid=78)))):
            self.assertEqual(capture_check.verify(path, src)["result"], "Map differs")
        src.rename(src.with_suffix(".offline"))
        before = path.read_bytes()
        info = summary(raw)
        with closing(readonly(path)) as db:
            self.assertFalse(timeline.page(db, {"pid": "1044"})["records"])
            data = layout.page(db)
            self.assertEqual(data["sha256"], sha256(raw).hexdigest())
            self.assertEqual(data["coverage"]["MiscInfoStream"], info)
            self.assertEqual(json.loads(first(layout.export(db, "csv"))["coverage_json"])["MiscInfoStream"], info)
            result = layout.lookup(db, address="0x4000", length="1")
            self.assertEqual(json.loads(first(layout.export_range(result, "csv"))["misc_info_json"]), info)
            streams = minidump_file.export(db, {"scope": "streams"}, "csv")
            self.assertEqual(json.loads(first(streams)["misc_info_json"]), info)
        self.assertEqual(path.read_bytes(), before)

    def test_saved_clock_and_coordinates_checked_even_with_updated_checksum(self):
        raw = sample()
        src, path = self.build(raw)
        regions = layout.inspect(BytesIO(raw)).ranges
        with closing(sqlite3.connect(path)) as db:
            sid, name, digest, size = db.execute("SELECT id,path,sha256,bytes FROM sources").fetchone()
            report = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])

            def save(value):
                db.execute("UPDATE memory_runs SET report=?", (json.dumps(value),))
                checksum = layout._map_digest(sid, name, digest, size, value, regions)
                db.execute("UPDATE memory_map_checks SET sha256=?", (checksum,))

            for key, bad in (("pid", True), ("pid", -1), ("flags", 1), ("size", 24), ("directory_index", 1),
                             ("stream_offset", "385"), ("pid_offset", "396"), ("creation_offset", "392"),
                             ("user_seconds", 2**32), ("creation_utc", "2026-03-12T09:10:01Z")):
                save(dict(report, MiscInfoStream={**report["MiscInfoStream"], key: bad}))
                with self.subTest(key=key), self.assertRaises(ValueError):
                    layout.page(db)
            db.commit()
            self.assertFalse(investigation.scan([path], MODE)["records"])
            del report["MiscInfoStream"]
            save(report)
            db.commit()
        before = path.read_bytes()
        self.assertFalse(investigation.scan([path], MODE)["records"])
        self.assertEqual(capture_check.verify(path, src)["result"], "Matched")
        self.assertEqual(path.read_bytes(), before)

    def test_pid_reuse_fraction_offsets_and_unresolved_clocks(self):
        src, path = self.build(sample())
        src.rename(src.with_suffix(".offline"))
        head, row = memory.sample().splitlines(keepends=True)
        raw = head + b"".join(row.replace(b"09:10:00.000000 UTC", text) for text in (
            b"10:10:00.9999999+01:00", b"09:10:01 UTC", b"09:10:00"))
        raw += row.replace(b" UTC,-,-", b" UTC,2026-03-12 09:09:59 UTC,-")
        raw += row.replace(b"1044", b"2144")
        csv_case = self.rows(raw)
        paths = [path, csv_case]
        before = [p.read_bytes() for p in paths]
        result = investigation.scan(paths, MODE, "1044")
        dump, same, after, unknown, conflict = result["records"]
        self.assertEqual(dump["comparison"], "Mixed readings")
        self.assertEqual(dump["details"]["Same second"], "B R1")
        self.assertEqual(dump["details"]["Different second"], "B R2")
        self.assertEqual(dump["details"]["Unresolved"], "B R3, B R4")
        self.assertEqual(same["utc"], "2026-03-12T09:10:00.9999999Z")
        self.assertIn("Lifetime warning", conflict["details"])
        self.assertEqual(unknown["comparison"], "Unresolved")
        self.assertIsNone(unknown["utc"])
        self.assertEqual(after["comparison"], "Different second")
        self.assertFalse(investigation.scan(paths, MODE, "2144")["records"])
        for data in (json.dumps(result).encode(), investigation.export_csv(result)):
            for term in ("B R1", "A S1", "PID byte 392", "1773306600", "CSV row 2", "CSV byte offset",
                         sha256(raw).hexdigest(), sha256(sample()).hexdigest(), "10:10:00.9999999+01:00"):
                self.assertIn(term.encode(), data)
            self.assertNotIn(b"OMIT_", data)
        self.assertEqual([p.read_bytes() for p in paths], before)

    def test_missing_identity_and_multiple_dump_clocks(self):
        cases = [self.build(raw, str(i))[1] for i, raw in enumerate((
            sample(flags=1), sample(flags=2), sample(seconds=0), sample(pid=0), sample(), sample(seconds=1700000000)))]
        csv_case = self.rows(memory.sample(), "psscan")
        result = investigation.scan([*cases, csv_case], MODE)
        self.assertEqual(len(result["records"]), 5)
        row = result["records"][-1]
        self.assertEqual(row["details"]["Same second"], "E S1")
        self.assertEqual(row["details"]["Different second"], "F S1")
        self.assertEqual(row["details"]["Unresolved"], "A S1, C S1")
        self.assertFalse(investigation.scan([csv_case], MODE)["records"])
        self.assertEqual(investigation.scan([cases[4]], MODE)["records"][0]["comparison"], "No CSV row")

    def test_invalid_csv_citations_cancel_filters_and_limits(self):
        _, path = self.build(sample())
        peer = self.rows(memory.sample(), "pstree")
        paths = [path, peer]
        self.assertEqual(len(investigation.scan(paths, MODE)["records"]), 2)
        for value in ("0", "+1", "1.5", "4294967296", "0x11"):
            with self.assertRaises(ValueError):
                investigation.scan(paths, MODE, value)
        with self.assertRaises(ValueError):
            investigation.scan(paths, MODE, start="2026-01-01T00:00:00")
        with self.assertRaises(jobs.Cancelled):
            investigation.scan(paths, MODE, stopped=lambda: True)
        with patch.object(investigation, "LIMIT", 1), self.assertRaises(ValueError):
            investigation.scan(paths, MODE)
        with closing(sqlite3.connect(peer)) as db:
            data = json.loads(db.execute("SELECT details FROM events").fetchone()[0])
            for key, bad in (("CSV byte offset", "10000000"), ("Process", "tool.exe OMIT_ARG"),
                             ("Recorded creation", "2026-03-12 09:10:01 UTC"), ("CSV first line", True),
                             ("Recorded exit", "OMIT_EXIT")):
                with db:
                    db.execute("UPDATE events SET details=?", (json.dumps({**data, key: bad}),))
                result = investigation.scan(paths, MODE)
                self.assertEqual(len(result["records"]), 1)
                self.assertEqual(result["cases"][1]["skipped"], 1)
