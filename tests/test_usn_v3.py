"""Synthetic USN journal v3 records and deliberate 64-bit ID collisions."""
import csv
import io
import json
import struct
import unittest
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import assistant, case, combined, investigation, notebook, readers, sample, timeline
from strata.manager import readonly


FILE = bytes.fromhex("0800000000000300abcdef0123456789")
PARENT = bytes.fromhex("05000000000001000000000000000000")
OTHER = FILE[:8] + bytes(8)
USN = 2**53 + 1


def rename():
    first = sample.usn3("draft.txt", FILE, PARENT, USN, 0x80001000, sample.stamp("11:59")+9)
    return first + sample.usn3("final.txt", FILE, OTHER, USN+len(first), 0x2000, 2**64-1)


class JournalV3(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, data, name="first"):
        src = self.root / name
        src.mkdir()
        journal = src / "$J"
        journal.write_bytes(data)
        dest = src.with_suffix(".sqlite")
        info = case.build(src, dest)
        self.assertEqual(journal.read_bytes(), data)
        source, = info["sources"]
        self.assertEqual(source["sha256"], sha256(data).hexdigest())
        return dest, source

    def test_opaque_ids_history_filtered_coverage_and_exports(self):
        data = (rename() + sample.usn3("other.txt", OTHER, FILE, USN+300)
                + sample.usn("v2.txt", 8, 0x100, "12:00", USN+400))
        dest, source = self.build(data)
        self.assertEqual((source["n"], source["undated"], source["issues"]), (4, 1, 1))
        original = dest.read_bytes()
        args = {"usn_file_id": FILE.hex().upper(), "activity": "rename"}
        with closing(readonly(dest)) as db:
            file, = case.search(db, "draft.txt")
            self.assertEqual(file["entity"], "usn3:1:" + FILE.hex())
            self.assertEqual({r["path"] for r in case.history(db, file["id"])}, {"draft.txt", "final.txt"})
            a, b = timeline.page(db, args)["records"]
            self.assertEqual((a["time"], b["time"]), ("2026-03-12T11:59:00.0000009Z", None))
            self.assertEqual(a["locator"], f"USN {USN} · offset 0")
            self.assertEqual(b["locator"], f"USN {USN+96} · offset 96")
            self.assertEqual(a["action"], "Rename · old name + Close")
            self.assertEqual(json.loads(b["details"])["FILETIME"], str(2**64-1))
            self.assertIsNone(a["historical_path"])
            self.assertEqual(a["path_status"], "unresolved")
            self.assertNotIn(FILE.hex(), json.dumps(assistant._record(a, {})))
            self.assertEqual(timeline.histogram(db, args)["undated"], 1)
            self.assertEqual(timeline.page(db, dict(args, time_scope="undated"))["records"], [b])
            self.assertEqual(timeline.page(db, dict(args, end="2026-03-12T12:00"))["records"], [a])
            self.assertEqual(timeline.page(db, {"reference": "8:3"})["total"], 1)
            self.assertEqual(timeline.page(db, dict(args, reference="8:3"))["total"], 0)
            self.assertEqual(timeline.page(db, {"usn_file_id": OTHER.hex()})["total"], 1)
            for invalid in ("", "0"*32, "F"*32, "8:3", "x"*32, FILE.hex()+"0", 5):
                with self.assertRaises(ValueError):
                    timeline.page(db, {"usn_file_id": invalid})
            exported = json.loads(b"".join(timeline.export(db, args, "json")))
            self.assertEqual(exported["filters"]["usn_file_id"], FILE.hex())
            table = list(csv.DictReader(io.StringIO(b"".join(timeline.export(db, args, "csv")).decode("utf-8-sig"))))
            self.assertEqual(len(table), 2)
            for j, c in zip(exported["records"], table):
                self.assertEqual(j["details"], json.loads(c["details"]))
                self.assertEqual(j["details"]["File ID bytes"], FILE.hex())
                self.assertEqual(c["sha256"], source["sha256"])
            self.assertEqual(exported["records"][0]["details"]["Parent ID bytes"], PARENT.hex())
            self.assertEqual(exported["records"][0]["details"]["USN"], str(USN))
        self.assertEqual(dest.read_bytes(), original)

    def test_combined_and_trace_scope(self):
        a, source = self.build(rename())
        b, _ = self.build(sample.usn3("separate.txt", FILE, PARENT), "second")
        paths = [a, b]
        original = [p.read_bytes() for p in paths]
        result = investigation.scan(paths, "filename", "draft.txt")
        self.assertEqual([r["path"] for r in result["records"]], ["draft.txt", "final.txt"])
        linked = result["records"][1]
        self.assertEqual(linked["sha256"], source["sha256"])
        self.assertEqual(linked["details"]["Parent ID bytes"], OTHER.hex())
        self.assertIn("Same journal USN v3 file ID", linked["matches"])
        self.assertIn(FILE.hex().encode(), investigation.export_csv(result))
        notes = notebook.Notebook(self.root / "library")
        notes.save(a, 2, "Recheck v3 raw time")
        notes.save(b, 1, "Different case")
        for scope, count in [("findings", 2), ("events", 3)]:
            args = {"scope": scope, "usn_file_id": FILE.hex()}
            page = combined.page(paths, args, lambda p: notes)
            self.assertEqual(len(page["records"]), count)
            self.assertIn("journal-local", page["limits"])
            for fmt in ("json", "csv"):
                raw = b"".join(combined.export(paths, args, lambda p: notes, fmt, page["fingerprint"]))
                self.assertEqual(b"Recheck v3 raw time" in raw, scope == "findings")
                self.assertIn(FILE.hex().encode(), raw)
                self.assertIn(source["sha256"].encode(), raw)
        self.assertEqual([p.read_bytes() for p in paths], original)

    def test_mixed_version_directory_boundary(self):
        # The final directory observation must not supply a historical name
        # across a record with an opaque ID, even if all USNs are contiguous.
        child = sample.usn("child", 20, 0x100, "12:00", 0, parent=8)
        mid = sample.usn3("renamed", OTHER, PARENT, len(child), 0x2000)
        folder = sample.usn("later", 8, 0x8000, "12:02", len(child+mid), seq=1, directory=True)
        path, _ = self.build(child + mid + folder)
        with closing(readonly(path)) as db:
            records = {r["name"]: r for r in timeline.page(db, {})["records"]}
            self.assertIsNone(records["child"]["historical_path"])
            self.assertIsNone(records["renamed"]["historical_path"])
            self.assertEqual(records["later"]["historical_path"], "\\later")

    def test_minor_extension_and_bad_filename_bounds(self):
        raw = bytearray(sample.usn3("A", FILE, PARENT))
        struct.pack_into("<H", raw, 6, 2)
        struct.pack_into("<H", raw, 74, 78)
        raw[76:80] = b"B\0A\0"
        for pos, value in [(74, 60), (74, 79), (72, 0), (72, 3), (72, 4), (78, 0xd800), (78, 0), (78, 47)]:
            bad = raw.copy()
            struct.pack_into("<H", bad, pos, value)
            hits, issues = [], []
            readers.usn(io.BytesIO(bad+raw), lambda *a, **kw: hits.append(a), issues.append)
            self.assertEqual(len(issues), 1)
            self.assertIn("Skipped record", issues[0])
            row, = hits
            self.assertEqual(row[0], "A")
            self.assertEqual(row[3]["USN version"], "3.2")
            self.assertEqual(row[3]["Filename offset"], 78)

    def test_short_header_and_next_page(self):
        hits, issues = [], []
        wrong = struct.pack("<IHH", 64, 3, 0) + bytes(56)
        data = (wrong + rename()).ljust(4096, b"\0") + sample.usn3("safe", FILE, PARENT)
        readers.usn(io.BytesIO(data), lambda *a, **kw: hits.append(a), issues.append)
        self.assertIn("Truncated USN v3 header", issues[0])
        self.assertEqual([row[2] for row in hits], ["USN 1 · offset 4096"])

    def test_no_grouping_for_sentinels(self):
        data = b"".join(sample.usn3(f"{i}.txt", bad, PARENT, i, ticks=0)
                        for i, bad in enumerate([bytes(16), bytes(16), b"\xff"*16, b"\xff"*16]))
        dest, src = self.build(data)
        self.assertEqual((src["n"], src["undated"], src["issues"]), (4, 4, 4))
        with closing(readonly(dest)) as db:
            self.assertEqual(len(case.search(db)), 4)
        self.assertEqual(len(investigation.scan([dest], "filename", "0.txt")["records"]), 1)
