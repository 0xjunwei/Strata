"""Synthetic SYSTEM ShutdownTime observations, including alternate and replayed control sets."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import (assistant, boots, case, combined, notebook, registry_shutdown as shutdown,
                    report, sample_registry as reg, sample_unix, timeline)
from strata.manager import readonly
from tests.test_registry_comparison import transaction
from tests.test_registry_recovery_images import recovery_disk

KEY = r"ControlSet001\Control\Windows"
TICKS = 134177654430000007
RAW = struct.pack("<Q", TICKS)


def hive(value, **kwargs):
    return reg.hive({"Select": {"Current": 1}, KEY: {"ShutdownTime": value}}, **kwargs)


def parse(raw, check=lambda: None):
    records, warnings = [], []
    shutdown.read(BytesIO(raw), lambda *args, time=None: records.append((*args, time)), warnings.append, check=check)
    return records, warnings


class ShutdownClock(unittest.TestCase):
    def test_selection_case_spelling_byte_offset_and_distinct_clocks(self):
        key = KEY.lower().replace("001", "002")
        raw = reg.hive({"select": {"CURRENT": 2, "Default": 1}, KEY: {"ShutdownTime": bytes(8)},
                        key: {"SHUTDOWNTIME": RAW, "Other": "OMIT_TOKEN"}}, timestamp=TICKS+11)
        rows, issues = parse(raw)
        self.assertFalse(issues)
        (path, action, loc, data, when), = rows
        self.assertEqual((path, action, loc), ("ShutdownTime", shutdown.ACTION, key+" · SHUTDOWNTIME"))
        self.assertEqual(data["Select Current"], 2)
        self.assertEqual(data["Control set"], "controlset002")
        self.assertEqual(when, "2026-03-12T05:04:03.0000007Z")
        self.assertEqual(data["Key last write (UTC)"], "2026-03-12T05:04:03.0000018Z")
        self.assertEqual(data["FILETIME"], str(TICKS))
        self.assertEqual(data["Key last write FILETIME"], str(TICKS+11))
        self.assertEqual(data["Value bytes (hex)"], RAW.hex())
        self.assertEqual(data["Data offset in hive view"], raw.index(RAW))
        self.assertNotIn("Computer", data)
        self.assertNotIn("OMIT_", str(rows))

    def test_ambiguous_missing_malformed_or_unallocated(self):
        for select in ({"Default": 1}, {"Current": 0}, {"Current": 2}, {"Current": "1"},
                       {"Current": 1, "current": 1}, {"Current": bytes(4)}):
            rows, issues = parse(reg.hive({"Select": select, KEY: {"ShutdownTime": RAW}}))
            self.assertFalse(rows)
            self.assertTrue(issues)
        for value in (0, "abc", bytes(7), bytes(9)):
            rows, issues = parse(hive(value))
            self.assertFalse(rows)
            self.assertTrue(issues)
        for other in ({KEY: {"ShutdownTime": RAW, "shutdowntime": RAW}},
                      {KEY: {"ShutdownTime": RAW}, KEY.lower(): {"ShutdownTime": RAW}}):
            rows, issues = parse(reg.hive({"Select": {"Current": 1}, **other}))
            self.assertFalse(rows)
            self.assertTrue(issues)
        for size in (16, -8, 0):
            corrupt = bytearray(hive(RAW))
            struct.pack_into("<i", corrupt, corrupt.index(RAW)-4, size)
            rows, issues = parse(corrupt)
            self.assertFalse(rows)
            self.assertTrue(issues)
        self.assertEqual(parse(reg.system()), ([], []))

    def test_unset_overflow_and_unrepresentable_key_write(self):
        for value in (0, 2**64-1):
            rows, issues = parse(hive(struct.pack("<Q", value)))
            self.assertTrue(issues)
            (_, _, _, data, when), = rows
            self.assertIsNone(when)
            self.assertEqual(data["FILETIME"], str(value))
            self.assertEqual(data["Time status"], "Unset" if not value else "Outside supported UTC range")
            self.assertTrue(data["Key last write (UTC)"])
        rows, issues = parse(hive(RAW, timestamp=2**64-1))
        self.assertTrue(issues)
        self.assertEqual(rows[0][-1], "2026-03-12T05:04:03.0000007Z")
        self.assertEqual(rows[0][3]["Key last write FILETIME"], str(2**64-1))

    def test_cancel_during_selection(self):
        calls = 0

        def check():
            nonlocal calls
            calls += 1
            if calls == 5:
                raise case.ImportCancelled

        with self.assertRaises(case.ImportCancelled):
            parse(hive(RAW), check)

    def test_replay_filters_exports_and_no_inferred_boot(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        folder, image = root / "input", root / "disk.raw"
        files = transaction("SYSTEM", hive(struct.pack("<Q", TICKS-10000000)), hive(RAW))
        for name, data in files.items():
            sample_unix.put(folder, name, data)
        disk = recovery_disk({**files, "SOFTWARE": reg.software(), "NTUSER.DAT": reg.ntuser()})
        image.write_bytes(disk)
        paths = []
        notes = notebook.Notebook(root / "library")
        query = {"kind": shutdown.KIND, "time_scope": "dated"}
        for source in (folder, image):
            path = root / (source.name+".sqlite")
            case.build(source, path)
            before = path.read_bytes()
            paths.append(path)
            with closing(readonly(path)) as db:
                row, = timeline.page(db, query)["records"]
                details = json.loads(row["details"])
                self.assertEqual(row["time"], "2026-03-12T05:04:03.0000007Z")
                self.assertEqual(details["Registry view"], "Replayed")
                self.assertEqual(details["Main hive fields"]["FILETIME"], str(TICKS-10000000))
                self.assertEqual(details["Replayed fields"]["FILETIME"], str(TICKS))
                self.assertEqual(details["Hive comparison"], "Fields differ")
                self.assertFalse(boots.page(db, {})["records"])
                self.assertFalse(timeline.page(db, dict(query, computer="Example"))["records"])
                self.assertFalse(timeline.page(db, dict(query, time_scope="undated"))["records"])
                markers = [sha256(files["SYSTEM"]).hexdigest(), sha256(files["SYSTEM.LOG2"]).hexdigest(),
                           details["Recovered hive SHA-256"], str(TICKS), RAW.hex(), "ControlSet001"]
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, query, fmt))
                    for marker in markers:
                        self.assertIn(marker.encode(), data)
                    self.assertNotIn(b"ShutdownTime", b"".join(boots.export(db, {}, fmt)))
            notes.save(path, row["id"], "Confirm shutdown source")
            html = report.render(notes.report(path))
            for marker in (*markers, "Main hive SHA-256", "cannot establish a clean shutdown"):
                self.assertIn(marker.encode(), html)
            preview = assistant.preview(path, notes, {"scope": "findings", "details": True, "paths": True})
            self.assertNotIn(RAW.hex(), json.dumps(preview))
            self.assertEqual(path.read_bytes(), before)
        self.assertEqual(image.read_bytes(), disk)
        for name, data in files.items():
            self.assertEqual((folder / name).read_bytes(), data)
        args = dict(query, scope="findings")
        page = combined.page(paths, args, lambda _: notes)
        self.assertEqual(len(page["records"]), 2)
        for fmt in ("csv", "json"):
            payload = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            for marker in (*markers, "Confirm shutdown source"):
                self.assertIn(marker.encode(), payload)

    def test_undated_source_visible_outside_utc_window(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        sample_unix.put(root / "input", "SYSTEM", hive(bytes(8)))
        path = root / "test.sqlite"
        case.build(root / "input", path)
        with closing(readonly(path)) as db:
            s, = [s for s in case.summary(db)["sources"] if s["kind"] == shutdown.KIND]
            self.assertEqual((s["n"], s["undated"], s["issues"]), (1, 1, 1))
            args = {"kind": shutdown.KIND}
            self.assertEqual(timeline.page(db, dict(args, time_scope="undated"))["total"], 1)
            self.assertFalse(timeline.page(db, dict(args, start="2000-01-01T00:00"))["records"])
