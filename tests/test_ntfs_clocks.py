"""A damaged timestamp must not mask otherwise bounded NTFS observations."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import case, readers, sample, timeline
from strata.manager import readonly


MAX_TICKS = 2650467743999999999  # 9999-12-31T23:59:59.9999999Z
BAD = 2**64 - 1


def change(name, number, ticks):
    data = bytearray(sample.usn(name, number, 0x100, "12:00", number))
    struct.pack_into("<Q", data, 32, ticks)
    return bytes(data)


class NtfsClockTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.src = root / "input"
        self.src.mkdir()
        self.index = root / "index.sqlite"

    def test_unrepresentable_journal_clock_preserves_row_and_following_changes(self):
        before = change("first", 1, 1)
        damaged = change("middle", 2, BAD)
        data = before + damaged + change("last", 3, MAX_TICKS)
        path = self.src / "$J"
        path.write_bytes(data)
        info = case.build(self.src, self.index)
        self.assertEqual(path.read_bytes(), data)
        source, = info["sources"]
        self.assertEqual((source["n"], source["undated"], source["issues"]), (3, 1, 1))
        self.assertIn(f"offset {len(before)}", source["warnings"])
        with closing(readonly(self.index)) as db:
            rows = timeline.page(db, {})["records"]
            self.assertEqual([r["path"] for r in rows], ["first", "last", "middle"])
            self.assertEqual([r["time"] for r in rows],
                             ["1601-01-01T00:00:00.0000001Z", "9999-12-31T23:59:59.9999999Z", None])
            self.assertEqual(rows[1]["locator"], f"USN 3 · offset {len(before)+len(damaged)}")
            self.assertEqual(rows[2]["entity"], "ntfs:2:3")
            self.assertEqual(rows[2]["sha256"], sha256(data).hexdigest())
            self.assertEqual(timeline.histogram(db, {})["undated"], 1)
            self.assertEqual(timeline.page(db, {"end": "9999-12-31T23:59:59"})["total"], 2)
            records = json.loads(b"".join(timeline.export(db, {}, "json")))["records"]
            self.assertEqual(records[-1]["details"]["FILETIME"], str(BAD))
            table = list(csv.DictReader(io.StringIO(b"".join(timeline.export(db, {}, "csv")).decode("utf-8-sig"))))
            self.assertEqual(json.loads(table[-1]["details"]), records[-1]["details"])

    def test_damaged_record_length_still_stops_at_page_boundary(self):
        malformed = struct.pack("<IHH", 7, 2, 0) + change("untrusted", 1, 10)
        data = malformed.ljust(4096, b"\0") + change("next", 2, 20)
        rows, warnings = [], []
        readers.usn(io.BytesIO(data), lambda name, *a, **kw: rows.append(name), warnings.append)
        self.assertEqual(rows, ["next"])
        self.assertIn("remainder of page", warnings[0])

    def test_snapshot_and_named_stream_survive_bad_standard_and_filename_clocks(self):
        zone = b"[ZoneTransfer]\r\nZoneId=3\r\n"
        block = sample.file_record(6, "document.pdf", "11:15", zone=zone)
        # Synthetic resident $SI begins at 56+24, $FN follows its 96-byte attribute.
        struct.pack_into("<Q", block, 56+24, BAD)
        struct.pack_into("<Q", block, 56+96+24+8+16, MAX_TICKS+1)
        data = sample.file_record(0, "$MFT", "11:15") + bytes(5*1024) + block
        (self.src / "$MFT").write_bytes(data)
        case.build(self.src, self.index)
        with closing(readonly(self.index)) as db:
            records = timeline.page(db, {})["records"]
            self.assertEqual(len(records), 3)
            snap, = [r for r in records if r["kind"] == "MFT" and r["entity"] == "ntfs:6:3"]
            self.assertIsNone(snap["time"])
            meta = json.loads(snap["details"])
            self.assertEqual(meta["$SI CreationTime FILETIME"], str(BAD))
            self.assertEqual(meta["$FN LastChangeTime FILETIME"], str(MAX_TICKS+1))
            self.assertEqual(meta["$FN CreationTime"], "2026-03-12T11:15:00.0000000Z")
            named, = [r for r in records if r["kind"] == "Zone.Identifier"]
            self.assertEqual(named["sha256"], sha256(zone).hexdigest())
            self.assertIn("FILE 6", named["locator"])

    def test_recycle_clock_preserves_path_and_size(self):
        data = struct.pack("<QQQ", 1, 23, BAD) + sample.wide(r"D:\item.txt")
        rows, issues = [], []
        readers.recycle(io.BytesIO(data.ljust(544, b"\0")), lambda *a, **kw: rows.append((a, kw)), issues.append)
        (args, options), = rows
        self.assertEqual(args[0], r"D:\item.txt")
        self.assertEqual(args[3]["Original size"], 23)
        self.assertEqual(args[3]["FILETIME"], str(BAD))
        self.assertIsNone(options["time"])
        self.assertIn("offset 16", issues[0])
