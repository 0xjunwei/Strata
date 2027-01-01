"""Synthetic x64 physical dump headers and independently indexed System events."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from struct import pack_into
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (capture_check, case, combined, dump_header, investigation, jobs, memory_layout,
                    notebook, report, sample_evtx, sample_tasks, stop_codes, timeline)
from strata.manager import readonly

STAMP = "2026-03-12T10:59:57.7654321Z"
LOGGED = "2026-03-12T11:04:00.1000001Z"
MODE = "windows-stop-codes"


class WindowsStopCodes(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.seq = 0

    def dest(self):
        self.seq += 1
        return self.root / f"case{self.seq}.sqlite"

    def dump(self, code=159, ticks=sample_evtx._ticks(STAMP), kind=1):
        dest = self.dest()
        src = dest.with_suffix(".dmp")
        data = bytearray(sample_tasks.complete_dump() if kind == 1 else sample_tasks.bitmap_dump(kind=kind))
        pack_into("<I", data, 56, code)
        pack_into("<Q", data, 4008, ticks)
        for pos in (60, 64, 0x348, 4016, len(data)-64):
            data[pos:pos+12] = b"OMIT_CONTENT"
        src.write_bytes(data)
        case.build(src, dest, fmt="memory", title="Physical dump")
        self.assertEqual(src.read_bytes(), data)
        self.assertNotIn(b"OMIT_CONTENT", dest.read_bytes())
        return dest

    def logs(self, *codes, host="NODE"):
        dest = self.dest()
        folder = dest.with_suffix("")
        folder.mkdir()
        events = [(i, 41, ([("BugcheckCode", code)] if code is not None else []) +
                   [("BugcheckParameter1", "OMIT_PARAMETER")], LOGGED) for i, code in enumerate(codes, 87)]
        (folder / "System.evtx").write_bytes(sample_evtx.generate(
            events, provider="Microsoft-Windows-Kernel-Power", channel="System", computer=host))
        case.build(folder, dest, title="Logs")
        return dest

    def test_checked_maps_and_excluded_bytes(self):
        for kind in (1, 5, 6):
            dest = self.dump(kind=kind)
            src = dest.with_suffix(".dmp")
            with closing(readonly(dest)) as db:
                data = memory_layout.page(db)
                self.assertEqual(data["sha256"], sha256(src.read_bytes()).hexdigest())
                self.assertEqual(timeline.page(db, {})["total"], 0)
                header = data["coverage"][dump_header.MARKER]
                self.assertEqual((header["Code offset"], header["Clock offset"]), ("56", "4008"))
                self.assertEqual(header["Stop code"], "0x0000009F")
                self.assertEqual(header["Header UTC"], STAMP)
                for fmt in ("csv", "json"):
                    body = memory_layout.export(db, fmt)
                    self.assertIn(str(sample_evtx._ticks(STAMP)).encode(), body)
                    self.assertNotIn(b"OMIT_CONTENT", body)
            self.assertEqual(capture_check.verify(dest, src)["segment_check"], "Matched")
            src.rename(src.with_suffix(".away"))
            row, = investigation.scan([dest], MODE)["records"]
            self.assertEqual(row["details"]["Dump type"], kind)
            self.assertEqual(row["utc"], STAMP)
            self.assertIsNone(row["id"])
            self.assertFalse(row["counterpart_cases"])

    def test_cross_case_review_and_exports(self):
        dump, events = self.dump(), self.logs("00159", sample_evtx.uint32(42), "0")
        before = (dump.read_bytes(), events.read_bytes())
        with closing(readonly(events)) as db:
            event = timeline.page(db, {"kind": case.EVENTS})["records"][0]
            self.assertEqual(event["time"], LOGGED)
        for value in ("0x9F", "0X0000009f", "159", "000159"):
            data = investigation.scan([dump, events], MODE, value)
            header, event = data["records"]
            self.assertEqual(header["counterpart_cases"], [1])
            self.assertEqual(event["counterpart_cases"], [0])
            self.assertEqual(event["recorded"], "00159")
            self.assertEqual(event["hex_code"], header["hex_code"])
            self.assertEqual(event["computer"], "NODE")
            self.assertIsNone(header["computer"])
            self.assertEqual([header["utc"], event["utc"]], [STAMP, LOGGED])
            self.assertEqual(data["cases"][1]["events"], 3)
            self.assertEqual(data["cases"][1]["direct"], 1)
            body = investigation.export_csv(data)
            rows = list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"))))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[1]["recorded"], "00159")
            for payload in (body, json.dumps(data).encode()):
                for item in (b"EVTX record 87", b"byte 56", b"byte 4008", header["sha256"].encode(),
                             event["sha256"].encode(), STAMP.encode(), LOGGED.encode()):
                    self.assertIn(item, payload)
                self.assertNotIn(b"OMIT_", payload)
                self.assertNotIn(b"EVTX record 88", payload)
        notes = notebook.Notebook(self.root / "notes")
        notes.save(events, event["id"], "Verify power history")
        html = report.render(notes.report(events))
        self.assertIn(b"Verify power history", html)
        self.assertIn(event["sha256"].encode(), html)
        self.assertIn(b"EVTX record 87", html)
        self.assertNotIn(b"OMIT_PARAMETER", html)
        self.assertEqual((dump.read_bytes(), events.read_bytes()), before)

    def test_duplicates_are_visible_and_no_host_attribution(self):
        one, two = self.dump(), self.logs("159")
        three = self.logs("159", host="OTHER")
        four = self.dest()
        four.write_bytes(two.read_bytes())
        rows = investigation.scan([one, two, three, four], MODE)["records"]
        self.assertEqual(rows[0]["counterpart_cases"], [1, 2, 3])
        self.assertEqual([r["citation_copies"] for r in rows], [1, 2, 1, 2])
        self.assertEqual([r["computer"] for r in rows], [None, "NODE", "OTHER", "NODE"])
        same = investigation.scan([two, three], MODE)["records"]
        self.assertFalse(any(r["counterpart_cases"] for r in same))
        with self.assertRaisesRegex(ValueError, "distinct"):
            investigation.scan([one, one], MODE)

    def test_absent_invalid_zero_and_fill_values_never_link(self):
        events = self.logs(None, "0x9f", "0", "4294967295", "1162297680")
        for value in (0, 0xffffffff, 0x45474150):
            rows = investigation.scan([self.dump(value), events], MODE, str(value))["records"]
            self.assertEqual(len(rows), 2)
            self.assertFalse(any(r["counterpart_cases"] for r in rows))
            self.assertTrue(all(r["status"] in ("Zero", "Possible fill") for r in rows))
        self.assertEqual(sum(r["status"] == "Unavailable" for r in
                             investigation.scan([events], MODE)["records"]), 2)

    def test_conflicting_citation_remains_excluded_after_filtering(self):
        first, second = self.logs("159"), self.logs("42")
        with closing(readonly(first)) as db:
            digest, = db.execute("SELECT sha256 FROM sources").fetchone()
        with closing(sqlite3.connect(second)) as db:
            db.execute("UPDATE sources SET sha256=?", (digest,))
            db.commit()
        rows = investigation.scan([first, second, self.dump()], MODE, "0x9f")["records"]
        self.assertEqual(rows[1]["status"], "Conflicting codes")
        self.assertEqual(rows[1]["citation_copies"], 2)
        self.assertFalse(any(r["counterpart_cases"] for r in rows))

    def test_bad_citation_excludes_link(self):
        logs = self.logs("159")
        with closing(sqlite3.connect(logs)) as db:
            db.execute("UPDATE events SET locator='EVTX record 88 · event 41'")
            db.commit()
        header, event = investigation.scan([self.dump(), logs], MODE)["records"]
        self.assertEqual(event["status"], "Incomplete citation")
        self.assertFalse(header["counterpart_cases"] or event["counterpart_cases"])

    def test_unresolved_header_clock_is_retained(self):
        for ticks, reason in ((0, "Zero"), (2**64-1, "Outside UTC range")):
            header, = investigation.scan([self.dump(ticks=ticks)], MODE)["records"]
            self.assertIsNone(header["utc"])
            self.assertEqual(header["details"]["SystemTime"], str(ticks))
            self.assertEqual(header["details"]["Clock status"], reason)

    def test_old_map_and_changed_map(self):
        with patch.object(dump_header, "summary", return_value={}):
            old = self.dump()
        before = old.read_bytes()
        with closing(readonly(old)) as db:
            self.assertNotIn(dump_header.MARKER, memory_layout.page(db)["coverage"])
        self.assertEqual(capture_check.verify(old, old.with_suffix(".dmp"))["segment_check"], "Matched")
        bad = self.dump()
        with closing(sqlite3.connect(bad)) as db:
            report_data = json.loads(db.execute("SELECT report FROM memory_runs").fetchone()[0])
            report_data.update(dump_header.summary((42, 0)))
            db.execute("UPDATE memory_runs SET report=?", (json.dumps(report_data),))
            db.commit()
        data = investigation.scan([old, bad, self.logs("42")], MODE)
        self.assertIn("Older", data["cases"][0]["warnings"][0])
        self.assertIn("invalid", data["cases"][1]["warnings"][0])
        row, = data["records"]
        self.assertFalse(row["counterpart_cases"])
        self.assertEqual(old.read_bytes(), before)

    def test_invalid_metadata_and_filter_bounds(self):
        for field, value in (("BugCheckCode", "-1"), ("Code offset", "64"), ("SystemTime", str(2**64)),
                             ("Clock offset", 4008), ("Header UTC", LOGGED), ("Extra", 0)):
            payload = dump_header.summary((159, 0))
            payload[dump_header.MARKER][field] = value
            with self.assertRaises(ValueError):
                dump_header.validate(payload, True)
        with self.assertRaises(ValueError):
            dump_header.validate(dump_header.summary((159, 0)), False)
        dest = self.logs("159", "0")
        for value in ("0x", "0x100000000", "-1", "４", "1 ", "4294967296", "1e2"):
            with self.assertRaises(ValueError):
                investigation.scan([dest], MODE, value)
        with self.assertRaisesRegex(ValueError, "UTC"):
            investigation.scan([dest], MODE, start=STAMP)
        with self.assertRaises(jobs.Cancelled):
            investigation.scan([dest], MODE, stopped=lambda: True)
        with patch.object(investigation, "LIMIT", 1), self.assertRaisesRegex(ValueError, "Too many"):
            investigation.scan([dest], MODE)
        with patch.object(combined, "_stamps", side_effect=[[1], [2]]), self.assertRaisesRegex(ValueError, "changed"):
            investigation.scan([dest], MODE)
