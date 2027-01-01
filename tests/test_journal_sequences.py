"""Only synthetic native journals and byte-exact export frames."""
import csv
import io
import json
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from strata import assistant, boots, case, clock, combined, investigation, jobs, notebook, report, sample_journal as sample, timeline
from strata.manager import readonly
from contextlib import closing
from tests.test_journal_boots import exported
from tests.test_journal_export import binary, parse

NATIVE, ITEMS, _, _ = sample.build(compact=True)
ID = NATIVE[72:88].hex()
BOOT = sample.BOOT
WALL = "1735689600123456"


def entry(seq="1", seqid=ID.upper(), wall=WALL, mono="1000000", boot=BOOT.upper(), extra=b""):
    fields = (("__REALTIME_TIMESTAMP", wall), ("__MONOTONIC_TIMESTAMP", mono), ("_BOOT_ID", boot),
              ("__SEQNUM_ID", seqid), ("__SEQNUM", seq))
    return (b"".join(f"{k}={v}\n".encode("ascii") for k, v in fields if v is not None)
            + extra + b"_SYSTEMD_UNIT=example-native.service\nMESSAGE=OMIT_TOKEN\n_MACHINE_ID=OMIT_MACHINE\n\n")


RAW = (entry("001") + entry("2", wall="1735689599123456", mono="3000000", boot="1"*32)
       + entry("18446744073709551615", wall=None) + entry(None, None))


def pair(root, raw=RAW):
    cases = []
    for name, filename, payload in (("native", "system.journal", NATIVE), ("export", "journal.export", raw)):
        folder = root / name
        folder.mkdir()
        (folder / filename).write_bytes(payload)
        path = root / (name + ".sqlite")
        case.build(folder, path)
        cases.append(path)
    return cases


class Sequences(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = pair(self.root)
        self.path = self.paths[1]

    def scan(self, value="", **kwargs):
        return investigation.scan(self.paths, "journal-sequences", value, **kwargs)

    def test_exact_addresses_and_conflicts(self):
        result = self.scan()
        rows = result["records"]
        self.assertEqual([r["details"]["Comparison"] for r in rows],
                         ["Readings agree"]*2 + ["Conflicting readings"]*2 + ["Single entry", "Unassigned"])
        self.assertEqual([r["details"].get("Sequence number") for r in rows],
                         ["1", "001", "2", "2", str(2**64-1), None])
        self.assertEqual(rows[2]["details"]["Conflicting fields"], "Boot ID, Reception")
        self.assertEqual([c["sequence_conflicts"] for c in result["cases"]], [1, 1])
        self.assertEqual(result["cases"][1]["unassigned_sequences"], 1)
        self.assertEqual(rows[0]["details"]["Byte offset"], str(ITEMS[0]))
        self.assertIn("index slot", rows[0]["locator"])
        fields = rows[0]["details"]
        start = int(fields["Sequence ID offset"])
        self.assertEqual(NATIVE[start:start+16].hex(), ID)
        pos = int(fields["Sequence number offset"])
        self.assertEqual(int.from_bytes(NATIVE[pos:pos+8], "little"), 1)
        self.assertEqual(rows[1]["locator"], "Entry 1 · byte offset 0")
        self.assertEqual(rows[1]["details"]["Sequence ID"], ID.upper())
        self.assertEqual(rows[1]["matches"], {"Sequence ID": ID.upper(), "Sequence number": "001"})
        self.assertEqual(self.scan(ID+":1")["records"], rows[:2])
        self.assertEqual(len(self.scan(ID.upper())["records"]), 5)
        self.assertIsNone(rows[4]["time"])
        self.assertEqual(self.scan(ID+":"+str(2**64-1))["records"], [rows[4]])
        self.assertEqual(self.scan(ID, start="2025-01-01T00:00:00")["records"], rows[:2])
        self.assertTrue(all(row["host"] is None for row in rows))
        for value in (ID, ID.upper()):
            self.assertEqual(len(investigation.scan(self.paths, "linux", value)["records"]), 5)
        for value in (ID+":0", ID+":-1", ID+":", "2", "0"*32, ID+":"+str(2**64), ID+":５", ID+":1:1"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "sequence ID"):
                self.scan(value)
        with self.assertRaises(jobs.Cancelled):
            self.scan(stopped=lambda: True)
        with patch.object(investigation, "LIMIT", 1), self.assertRaisesRegex(ValueError, "2,000"):
            self.scan()

    def test_repeated_incomplete_invalid_and_binary_fields(self):
        for raw, status in ((entry("0"), "Invalid"), (entry(str(2**64)), "Invalid"),
                            (entry(seqid="0"*32), "Invalid"), (entry(seqid=None), "Incomplete"),
                            (entry(extra=b"__SEQNUM=1\n"), "Repeated"),
                            (entry(extra=binary(b"__SEQNUM_ID", b"OMIT_TOKEN")), "Repeated"),
                            (entry(None, extra=binary(b"__SEQNUM", b"1")), "Invalid")):
            rows, warnings = parse(raw)
            fields = rows[0]["details"]
            self.assertEqual(fields["Sequence status"], status)
            self.assertIn(status, str(warnings))
            self.assertNotIn("OMIT_TOKEN", str((rows, warnings)))
            self.assertEqual(rows[0]["time"], "2025-01-01T00:00:00.1234560Z")
        row, = parse(entry(extra=b"__SEQNUM=2\n"))[0]
        self.assertNotIn("Sequence number", row["details"])
        self.assertEqual(row["details"]["Sequence number fields"], 2)
        raw = entry(extra=binary(b"MESSAGE", entry("99"))) + entry("0003")
        rows, warnings = parse(raw)
        self.assertFalse(warnings)
        self.assertEqual([r["details"]["Sequence number"] for r in rows], ["1", "0003"])
        for row in rows:
            d = row["details"]
            for field, prefix in (("Sequence ID", b"__SEQNUM_ID="), ("Sequence number", b"__SEQNUM=")):
                self.assertTrue(raw[d[field+" offset"]:].startswith(prefix+d[field].encode()+b"\n"))

    def test_order_constraints_and_legacy_export_clocks(self):
        for i, (first, second, paired) in enumerate((
                (entry(), entry("2", ID, mono="2000000"), 1),
                (entry(None, None), entry(None, None, mono="2000000"), 1),
                (entry(), entry(None, None, mono="2000000"), 0),
                (entry(), entry("2", "1"*32, mono="2000000"), 0),
                (entry("2"), entry("1", mono="2000000"), 0),
                (entry(), entry("1", mono="2000000"), 0),
                (entry(), entry("2", mono="2000000", extra=b"__SEQNUM=9\n"), 0))):
            folder = self.root / f"clock-{i}"
            folder.mkdir()
            (folder / "journal.export").write_bytes(first+second)
            path = folder.with_suffix(".sqlite")
            case.build(folder, path)
            with closing(readonly(path)) as db:
                review = clock.page(db, {"scope": "journal"})
                self.assertEqual(review["counts"]["paired"], paired, i)
                self.assertEqual(boots.page(db, {"scope": "journal"})["counts"]["entries"], 2)

    def test_null_native_sequence_cannot_establish_order(self):
        folder = self.root / "missing-id"
        folder.mkdir()
        (folder / "system.journal").write_bytes(NATIVE[:72]+bytes(16)+NATIVE[88:])
        path = folder.with_suffix(".sqlite")
        case.build(folder, path)
        rows = investigation.scan([path], "journal-sequences")["records"]
        self.assertEqual([r["details"]["Comparison"] for r in rows], ["Unassigned"]*2)
        with closing(readonly(path)) as db:
            self.assertEqual(clock.page(db, {"scope": "journal"})["counts"]["paired"], 0)

    def test_duplicate_citations_missing_readings_and_monotonic_conflict(self):
        for i, (raw, comparison) in enumerate((
                (entry(), "Repeated citation"), (entry(mono=None), "Incomplete readings"),
                (entry(mono="1000001"), "Conflicting readings"))):
            paths = []
            for j, payload in enumerate((entry(), raw)):
                folder = self.root / f"copy-{i}-{j}"
                folder.mkdir()
                (folder / "journal.export").write_bytes(payload)
                paths.append(folder.with_suffix(".sqlite"))
                case.build(folder, paths[-1])
            rows = investigation.scan(paths, "journal-sequences", ID)["records"]
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["details"]["Comparison"], comparison)
            self.assertEqual(rows[0]["details"]["Distinct citations"], 1 if not i else 2)
            if i == 2:
                self.assertEqual(rows[0]["details"]["Conflicting fields"], "Monotonic")

    def test_boot_coverage_filters_reports_and_privacy(self):
        before = self.path.read_bytes()
        book = notebook.Notebook(self.root / "notes")
        with closing(readonly(self.path)) as db:
            args = dict(scope="journal-entries", source_id="1", boot=BOOT)
            for fmt in ("csv", "json"):
                data = exported(db, args, fmt)
                readings = data["records"] if fmt == "json" else data
                self.assertEqual(readings[0]["sequence_id"], ID.upper())
                self.assertEqual(readings[0]["sequence"], "001")
                self.assertEqual(readings[1]["sequence"], str(2**64-1))
            filters = dict(kind="Linux journal export", time_scope="undated")
            row, = timeline.page(db, filters)["records"]
            self.assertEqual(timeline.histogram(db, filters)["undated"], 1)
            self.assertEqual(row["sha256"], sha256(RAW).hexdigest())
            for fmt in ("csv", "json"):
                data = b"".join(timeline.export(db, filters, fmt))
                self.assertIn(str(2**64-1).encode(), data)
                self.assertIn(b"Sequence number offset", data)
        book.save(self.path, row["id"], "Check source clock")
        html = report.render(book.report(self.path)).decode()
        for label in (row["locator"], row["sha256"], "Check source clock", ID.upper(), str(2**64-1)):
            self.assertIn(label, html)
        for scope in ("events", "findings"):
            args = dict(scope=scope, **filters)
            page = combined.page(self.paths, args, lambda _: book)
            self.assertEqual(len(page["records"]), 1)
            for fmt in ("csv", "json"):
                data = b"".join(combined.export(self.paths, args, lambda _: book, fmt, page["fingerprint"]))
                self.assertIn(str(2**64-1).encode(), data)
                self.assertEqual(b"Check source clock" in data, scope == "findings")
        masked = str(assistant.preview(self.path, book, dict(scope="timeline", filters=filters, details=True)))
        for token in (ID.upper(), "OMIT_MACHINE", "OMIT_TOKEN"):
            self.assertNotIn(token, masked)
        self.assertNotIn(b"OMIT_", before)
        self.assertEqual(before, self.path.read_bytes())

    def test_invalid_stored_offsets_duplicates_and_counter_bounds(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""UPDATE events SET details=json_set(details,'$."Sequence ID offset"',-1) WHERE id=1""")
            db.execute("""UPDATE events SET details='{"Sequence number":"2",' || substr(details,2) WHERE id=2""")
            db.execute("""UPDATE events SET details=json_set(details,'$."Sequence number"','18446744073709551616')
                          WHERE id=3""")
            db.commit()
        result = self.scan(ID)
        self.assertEqual(result["cases"][1]["ambiguous"], 3)
        self.assertEqual(len(result["records"]), 2)

    def test_cli_exact_citations(self):
        expected = self.scan(ID+":2")["records"]
        for fmt in ("csv", "json"):
            raw = subprocess.check_output([sys.executable, "-B", "-m", "strata", "trace", *self.paths,
                                           "--mode", "journal-sequences", "--value", ID+":2", "--format", fmt])
            self.assertNotIn(b"OMIT_", raw)
            self.assertIn(b"Boot ID, Reception", raw)
            rows = (json.loads(raw)["records"] if fmt == "json" else
                    list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))))
            for field in ("sha256", "source", "locator"):
                self.assertEqual([r[field] for r in rows], [r[field] for r in expected])
