"""Synthetic systemd file layouts. No fixture depends on the host's journal."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sqlite3
from struct import pack_into
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, clock, combined, investigation, native_journal as native
from strata import notebook, sample_ext4, sample_journal as sample, sample_unix, timeline
from strata.manager import readonly


def parse(raw, check=lambda: None):
    rows, warnings = [], []

    def emit(path, action, locator, meta, *, time):
        rows.append((path, locator, meta, time))

    native.read(BytesIO(raw), emit, warnings.append, check=check)
    return rows, warnings


class NativeJournal(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.notes = notebook.Notebook(self.root / "notes")

    def build(self, raw, name="logs", *, disk=False):
        if disk:
            source = sample_unix.put(self.root, name+".raw", sample_ext4.image(
                directory=b"var/log/journal", name=b"system.journal", payload=raw))
        else:
            source = self.root / name
            sample_unix.put(source, "user-1000.journal~", raw)
        path = self.root / (name+".sqlite")
        report = case.build(source, path)
        entry, = (s for s in report["sources"] if s["kind"] == native.KIND)
        self.assertEqual(entry["sha256"], sha256(raw).hexdigest())
        self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
        return path, entry

    def test_regular_compact_and_chained_arrays(self):
        for compact in (True, False):
            for chained in (True, False):
                raw, items, data, arrays = sample.build(compact=compact, chained=chained)
                rows, warnings = parse(raw)
                self.assertEqual(warnings, [])
                self.assertEqual(len(rows), 2)
                self.assertEqual(rows[0][3], "2025-01-01T00:00:00.1234560Z")
                self.assertEqual(rows[1][3], "2024-12-31T23:59:59.1234550Z")
                self.assertEqual(items, [760 if compact else 728, 1048])
                for i, (path, locator, meta, _) in enumerate(rows):
                    slot = arrays[-1 if i else 0] + 24 + (0 if chained else i*(4 if compact else 8))
                    self.assertEqual(locator, f"Entry {i+1} · byte offset {items[i]} · index slot {slot}")
                    self.assertEqual(meta["Boot ID"], sample.BOOT)
                    self.assertEqual(meta["Layout"], "Compact" if compact else "Regular")
                    self.assertEqual(meta["Sequence number"], str(i+1))
                    self.assertEqual(meta["Unit data offset"], data[4*i])
                    self.assertEqual(path, "example-native.service")
                self.assertEqual(rows[0][2]["Transport data offset"], data[1])
                self.assertEqual(rows[0][2]["Source data offset"], data[2])
                self.assertNotIn("OMIT_TOKEN", str(rows))

    def test_damaged_directory_and_index_never_carve_payloads(self):
        raw, items, data, arrays = sample.build(chained=True)
        for offset, fmt, value in ((0, "B", 0), (12, "I", 32), (16, "B", 3), (88, "Q", 128),
                                   (96, "Q", len(raw)), (136, "Q", 0), (144, "Q", 0), (152, "Q", 3),
                                   (176, "Q", data[0]), (items[0]+8, "Q", 0), (arrays[0]+16, "Q", arrays[0]),
                                   (arrays[0]+24, "Q", data[0]+64), (arrays[1]+24, "Q", items[0]),
                                   (arrays[1]+24, "Q", items[1]+1), (items[1]+1, "B", 1)):
            sample_bytes = bytearray(raw)
            pack_into("<"+fmt, sample_bytes, offset, value)
            with self.subTest(offset=offset):
                rows, issues = parse(sample_bytes)
                self.assertFalse(rows)
                self.assertTrue(issues)
                self.assertNotIn("OMIT_TOKEN", str(issues))
        for part in (b"", raw[:144], raw[:-1]):
            rows, issues = parse(part)
            self.assertFalse(rows)
            self.assertTrue(issues)

    def test_unindexed_entries_and_bad_data_links(self):
        raw, items, data, arrays = sample.build()
        hidden = bytearray(raw)
        pack_into("<Q", hidden, 152, 1)
        self.assertFalse(parse(hidden)[0])
        pack_into("<Q", hidden, arrays[0]+32, 0)
        rows, issues = parse(hidden)
        self.assertEqual(len(rows), 1)
        self.assertIn("outside", issues[0])
        raw, items, data, arrays = sample.build((sample.ROWS[0], sample.ROWS[0], sample.ROWS[1]))
        invalid = bytearray(raw)
        pack_into("<Q", invalid, items[1]+64, items[0])
        path, source = self.build(invalid)
        self.assertEqual((source["n"], source["issues"]), (2, 1))
        with closing(readonly(path)) as db:
            result = clock.page(db, {"scope": "journal"})
            self.assertEqual(result["counts"]["paired"], 0)
            self.assertEqual(result["total"], 2)

    def test_compressed_data_withholds_uncertain_fields(self):
        raw, items, data, arrays = sample.build(compact=True)
        edited = bytearray(raw)
        edited[12] |= 8
        edited[data[3]+1] = 4
        path, source = self.build(edited)
        self.assertEqual((source["n"], source["issues"]), (2, 1))
        with closing(readonly(path)) as db:
            rows = clock.page(db, {"scope": "journal-source"})["records"]
            self.assertEqual(len(rows), 2)
            self.assertEqual({r["source_status"] for r in rows}, {"Compressed fields", "Missing"})
            self.assertTrue(all(r["delta_seconds"] is None for r in rows))
            meta = json.loads(db.execute("SELECT details FROM events ORDER BY id LIMIT 1").fetchone()[0])
            self.assertNotIn("Source Unix microseconds", meta)
            self.assertNotIn("System unit", meta)
            self.assertEqual(meta["Compressed fields"], 1)

    def test_unresolved_clocks_duplicates_and_boot_scope(self):
        flags = (b"_SYSTEMD_UNIT=one.service", b"_SYSTEMD_UNIT=two.service",
                 b"_SOURCE_REALTIME_TIMESTAMP=1", b"_SOURCE_REALTIME_TIMESTAMP=2")
        raw, items, _, _ = sample.build(((0, 0, sample.BOOT, flags),
                                        (2**64-1, 1, sample.BOOT, flags),
                                        (1735689600123456, 2, "00"*16, flags)))
        edited = bytearray(raw)
        pack_into("<Q", edited, items[1]+16, 2**64-1)
        path, source = self.build(edited)
        self.assertEqual(source["undated"], 2)
        self.assertEqual(source["journal_clock"]["counts"], {"Invalid": 1, "Outside UTC range": 1, "Recorded UTC": 1})
        with closing(readonly(path)) as db:
            rows = timeline.page(db, {"time_scope": "undated"})["records"]
            self.assertEqual(len(rows), 2)
            self.assertTrue(all("System unit" not in json.loads(r["details"]) for r in rows))
            self.assertIn(str(2**64-1).encode(), b"".join(timeline.export(db, {}, "json")))
            comparisons = clock.page(db, {"scope": "journal"})
            self.assertEqual(comparisons["total"], 2)
            self.assertEqual({r["reason"] for r in comparisons["records"]},
                             {"Boot ID unavailable", "Unresolved reception time"})
            self.assertEqual({r["source_status"] for r in clock.page(db, {"scope": "journal-source"})["records"]},
                             {"Repeated"})

    def test_inconsistent_native_provenance_breaks_comparisons(self):
        raw, items, *_ = sample.build()
        path, _ = self.build(raw)
        with closing(sqlite3.connect(path)) as db:
            original = json.loads(db.execute("SELECT details FROM events WHERE id=1").fetchone()[0])
            for key, value in (("File ID", "00"*16), ("Sequence ID", "ab"*16),
                               ("Sequence number", "2"), ("Index slot offset", items[0])):
                altered = json.dumps({**original, key: value})
                db.execute("UPDATE events SET details=? WHERE id=1", (altered,))
                self.assertEqual(clock.page(db, {"scope": "journal"})["counts"]["paired"], 0)
            for key, value in (("Source data offset", items[0]), ("Source timestamp fields", 0)):
                altered = json.dumps({**original, key: value})
                db.execute("UPDATE events SET details=? WHERE id=1", (altered,))
                result = clock.page(db, {"scope": "journal-source"})
                self.assertEqual(result["total"], 1)
                self.assertIn("Skipped 1", str(result["notices"]))

    def test_limits_and_cancellation(self):
        raw, *_ = sample.build()
        for name, limit, emitted in (("MAX_BYTES", len(raw)-1, 0), ("MAX_OBJECTS", 1, 0), ("MAX_LINKS", 4, 1)):
            with patch.object(native, name, limit):
                rows, warnings = parse(raw)
                self.assertEqual(len(rows), emitted)
                self.assertTrue(warnings)

        def cancel():
            raise case.ImportCancelled

        with self.assertRaises(case.ImportCancelled):
            parse(raw, cancel)

    def test_ext4_filters_clock_findings_exports_and_preview(self):
        paths = []
        for compact in (True, False):
            raw, items, data, arrays = sample.build(compact=compact, chained=True)
            path, entry = self.build(raw, "volume" if compact else "logs", disk=compact)
            paths.append(path)
            with closing(readonly(path)) as db:
                args = {"kind": native.KIND, "q": "example-native.service"}
                earlier, later = timeline.page(db, args)["records"]
                self.assertIn("Entry 2", earlier["locator"])
                self.assertIn("Entry 1", later["locator"])
                self.assertEqual("Filesystem UUID" in json.loads(later["details"]), compact)
                self.assertEqual(timeline.histogram(db, args)["dated"], 2)
                self.assertEqual(timeline.page(db, dict(args, activity="launch"))["total"], 0)
                self.assertEqual(timeline.page(db, dict(args, start="2025-01-01T00:00"))["total"], 1)
                self.notes.save(path, later["id"], "Verify boot boundary")
                for scope, delta in (("journal", "-3.000001"), ("journal-source", "+0.000006")):
                    query = {"scope": scope, "boot": sample.BOOT, "minimum": "0.000001"}
                    row, = clock.page(db, query)["records"]
                    self.assertEqual(row["delta_seconds"], delta)
                    for fmt in ("csv", "json"):
                        for body in (timeline.export(db, args, fmt), clock.export(db, query, fmt)):
                            exported = b"".join(body)
                            self.assertIn(entry["sha256"].encode(), exported)
                            self.assertIn(b"index slot", exported)
                            self.assertNotIn(b"OMIT_TOKEN", exported)
            hidden = assistant.preview(path, self.notes, {"scope": "timeline", "paths": True,
                                                         "filters": {"kind": native.KIND}})
            self.assertNotIn("example-native", json.dumps(hidden))
            self.assertNotIn(sample.BOOT, json.dumps(hidden))
        before = [p.read_bytes() for p in paths]
        hits = investigation.scan(paths, "linux", sample.BOOT)["records"]
        self.assertEqual(len(hits), 4)
        self.assertTrue(all("Index slot offset" in r["details"] for r in hits))
        for term in ("example-native.service", hits[0]["details"]["File ID"]):
            self.assertEqual(len(investigation.scan(paths, "linux", term)["records"]), 4)
        query = {"scope": "findings", "kind": native.KIND}
        page = combined.page(paths, query, lambda _: self.notes)
        self.assertEqual(len(page["records"]), 2)
        for fmt in ("csv", "json"):
            body = b"".join(combined.export(paths, query, lambda _: self.notes, fmt, page["fingerprint"]))
            self.assertEqual(body.count(b"Verify boot boundary"), 2)
            self.assertIn(b"index slot", body)
            self.assertNotIn(b"OMIT_TOKEN", body)
        self.assertEqual([p.read_bytes() for p in paths], before)
