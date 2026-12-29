"""Only synthetic Journal Export Format entries. Binary fields use exact bytes."""
import csv
import hashlib
import io
import json
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import assistant, case, combined, investigation, journal_export as journal, notebook, timeline
from strata import sample_ext4, sample_unix, unix_artifacts
from strata.manager import Manager, readonly

BOOT = "00112233445566778899aabbccddeeff"
REAL = b"__REALTIME_TIMESTAMP="
STAMP = b"1735689600123456"
SYSTEM = b"_SYSTEMD_UNIT=example.service\n"
ONE = REAL + STAMP + b"\n" + SYSTEM + b"\n"


def parse(raw, check=lambda: None):
    rows, warnings = [], []
    journal.read(io.BytesIO(raw), lambda name, action, loc, meta, time: rows.append(
        dict(name=name, action=action, locator=loc, details=meta, time=time)), warnings.append, check=check)
    return rows, warnings


def binary(name, payload):
    return name + b"\n" + len(payload).to_bytes(8, "little") + payload + b"\n"


class JournalReader(unittest.TestCase):
    def test_binary_boundaries_and_sensitive_fields(self):
        payload = b"OMIT_TOKEN\n\n" + ONE + b"\x00" * 70000
        raw = (b"__CURSOR=OMIT_TOKEN\n_HOSTNAME=OMIT_TOKEN\n_MACHINE_ID=OMIT_TOKEN\n"
               b"_EXE=OMIT_TOKEN\n_CMDLINE=OMIT_TOKEN\n_PID=11\n_USER_UNIT=OMIT_TOKEN\n"
               b"MESSAGE=OMIT_TOKEN\n" + binary(b"MESSAGE", payload) + SYSTEM + REAL + STAMP + b"\n\n")
        rows, warnings = parse(raw + ONE)
        self.assertFalse(warnings)
        a, b = rows
        self.assertEqual(a["time"], "2025-01-01T00:00:00.1234560Z")
        self.assertEqual(a["details"]["Entry bytes"], len(raw))
        self.assertEqual(b["locator"], f"Entry 2 · byte offset {len(raw)}")
        self.assertNotIn("OMIT_TOKEN", str(rows))
        self.assertNotIn("PID", str(rows))

    def test_clock_roles_conflicts_and_boundaries(self):
        for raw, status, expected in (
                (b"", "Missing", None), (REAL+b"OMIT_TOKEN\n", "Invalid", None),
                (REAL+b"1\n"+REAL+b"1\n", "Repeated", None),
                (REAL+b"1\n"+REAL+b"2\n"+REAL+b"3\n", "Repeated", None),
                (binary(REAL[:-1], b"1"), "Invalid", None),
                (REAL+b"18446744073709551616\n", "Invalid", None),
                (REAL+b"253402300800000000\n", "Outside UTC range", None),
                (REAL+b"253402300799999999\n", "Recorded UTC", "9999-12-31T23:59:59.9999990Z"),
                (REAL+b"0000001\n", "Recorded UTC", "1970-01-01T00:00:00.0000010Z")):
            with self.subTest(raw=raw):
                rows, warnings = parse(raw + b"_SOURCE_REALTIME_TIMESTAMP=9\n__MONOTONIC_TIMESTAMP=13\n\n")
                row, = rows
                self.assertEqual(row["time"], expected)
                self.assertEqual(bool(warnings), expected is None)
                meta = row["details"]
                self.assertEqual(meta["Time status"], status)
                self.assertEqual(meta["Monotonic microseconds"], "13")
                self.assertEqual(meta["Source Unix microseconds"], "9")
                if meta["Reception fields"] == 3:
                    self.assertEqual(meta["Reception samples"], "1, 2")
                if expected:
                    self.assertEqual(meta["Recorded timestamp"], raw[len(REAL):-1].decode())
                self.assertNotIn("OMIT_TOKEN", str((rows, warnings)))

    def test_repeated_or_invalid_labels_are_not_chosen(self):
        raw = (SYSTEM + SYSTEM + b"_BOOT_ID=" + b"0"*32 + b"\n_TRANSPORT=OMIT_TOKEN\n"
               b"__MONOTONIC_TIMESTAMP=1\n__MONOTONIC_TIMESTAMP=2\n" + REAL + b"456\n\n")
        rows, warnings = parse(raw)
        row, = rows
        self.assertEqual(row["name"], "Journal entry 1")
        self.assertEqual(len(warnings), 4)
        self.assertNotIn("OMIT_TOKEN", str((rows, warnings)))
        for label in ("System unit", "Transport", "Monotonic microseconds", "Boot ID"):
            self.assertNotIn(label, row["details"])
        rows, warnings = parse(b"MESSAGE=OMIT_TOKEN\n\n" + ONE)
        self.assertEqual(len(rows), 1)
        self.assertIn("Entry 2", rows[0]["locator"])
        self.assertNotIn("OMIT_TOKEN", str(warnings))

    def test_invalid_framing_stops_without_carving(self):
        for fragment in (b"BAD NAME=OMIT_TOKEN\n\n"+ONE, b"MESSAGE\n\xff", b"MESSAGE\n"+b"\xff"*8+ONE,
                         b"MESSAGE\n"+(500).to_bytes(8, "little")+ONE, ONE[:-1], ONE[:-2],
                         binary(b"MESSAGE", ONE)[:-1]+b"X\n\n"+ONE, b"X="+b"x"*65536+b"\n\n"+ONE):
            rows, warnings = parse(ONE + fragment)
            self.assertEqual(len(rows), 1)
            self.assertIn(f"Entry 2 · byte offset {len(ONE)}", warnings[0])
            self.assertNotIn("OMIT_TOKEN", str(warnings))
        for key, limit, count in (("MAX_ENTRIES", 1, 1), ("MAX_BYTES", len(ONE), 1),
                                  ("MAX_ENTRY", len(ONE)-1, 0), ("MAX_FIELDS", 1, 0)):
            with patch.object(journal, key, limit):
                rows, warnings = parse(ONE * 2)
                self.assertEqual(len(rows), count)
                self.assertTrue(warnings)
        with self.assertRaises(case.ImportCancelled):
            parse(ONE, lambda: (_ for _ in ()).throw(case.ImportCancelled()))


class JournalCases(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "logs"
        self.path = self.root / "case.sqlite"
        self.notes = notebook.Notebook(self.root / "library")
        self.file = sample_unix.put(self.folder, "journal.export", sample_unix.JOURNAL)
        sample_unix.put(self.folder, "unrelated.journal", ONE)
        self.summary = case.build(self.folder, self.path)

    def test_coverage_filtering_and_exclusions(self):
        with closing(Manager(self.root / "library", recent_limit=0)) as manager:
            self.assertEqual(manager.inspect(str(self.folder), "folder")["count"], 2)
        native, = (s for s in self.summary["sources"] if s["kind"] == unix_artifacts.NATIVE_JOURNAL)
        self.assertEqual((native["n"], native["issues"]), (0, 1))  # Export text under a binary filename.
        source, = (s for s in self.summary["sources"] if s["kind"] == journal.KIND)
        self.assertEqual(source["kind"], journal.KIND)
        self.assertEqual(source["sha256"], hashlib.sha256(sample_unix.JOURNAL).hexdigest())
        self.assertEqual(source["journal_clock"]["counts"], {"Recorded UTC": 1, "Missing": 1})
        self.assertEqual((source["n"], source["undated"], source["issues"]), (2, 1, 1))
        self.assertEqual(self.file.read_bytes(), sample_unix.JOURNAL)
        self.assertNotIn(b"OMIT_TOKEN", self.path.read_bytes())
        with closing(readonly(self.path)) as db:
            args = {"kind": journal.KIND, "q": "example.service"}
            dated, undated = timeline.page(db, args)["records"]
            self.assertNotEqual(dated["entity"], undated["entity"])
            self.assertEqual(dated["time"], "2025-01-01T00:00:00.1234560Z")
            self.assertIsNone(undated["time"])
            for extra in (dict(time_scope="dated"), dict(start="2025-01-01T00:00")):
                self.assertEqual(timeline.page(db, dict(args, **extra))["total"], 1)
            self.assertEqual(timeline.page(db, {"activity": "launch"})["total"], 0)
            self.assertEqual(timeline.page(db, {"pid": "11"})["total"], 0)
            chart = timeline.histogram(db, args)
            self.assertEqual((chart["dated"], chart["undated"]), (1, 1))
            for fmt in ("csv", "json"):
                payload = b"".join(timeline.export(db, args, fmt))
                for field in (BOOT, source["sha256"], "Entry 1", "1735689600123450", "Microseconds"):
                    self.assertIn(field.encode(), payload)
                self.assertNotIn(b"OMIT_TOKEN", payload)
        opts = {"scope": "timeline", "paths": True, "filters": {"kind": journal.KIND}}
        masked = json.dumps(assistant.preview(self.path, self.notes, opts))
        self.assertNotIn(BOOT, masked)
        self.assertNotIn("example.service", masked)
        explicit = json.dumps(assistant.preview(self.path, self.notes, dict(opts, details=True)))
        self.assertIn("example.service", explicit)
        self.assertNotIn("OMIT_TOKEN", explicit)

    def test_ext4_cross_case_unit_boot_and_findings(self):
        disk, other = self.root / "mini.raw", self.root / "disk.sqlite"
        raw = sample_unix.JOURNAL.replace(STAMP, b"1735689600123455")
        disk.write_bytes(sample_ext4.image(name=b"unit.journal-export", directory=b"logs", payload=raw))
        case.build(disk, other)
        paths = [self.path, other]
        before = [p.read_bytes() for p in paths]
        self.assertEqual(unix_artifacts.identify(("system.journal",)), unix_artifacts.NATIVE_JOURNAL)
        report = investigation.scan(paths, "linux", BOOT)
        self.assertEqual(len(report["records"]), 2)
        indexed = next(r for r in report["records"] if r["case_index"] == 1)
        self.assertEqual(indexed["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(indexed["source"], "/logs/unit.journal-export")
        self.assertEqual(indexed["details"]["Inode"], "11")
        self.assertEqual(indexed["details"]["Filesystem UUID"], sample_ext4.UUID_TEXT)
        self.assertFalse(indexed["host"])
        self.assertEqual(len(investigation.scan(paths, "linux", "example.service")["records"]), 4)
        self.assertFalse(investigation.scan(paths, "linux", "EXAMPLE.service")["records"])
        self.assertEqual(len(list(csv.DictReader(io.StringIO(investigation.export_csv(report).decode("utf-8-sig"))))), 2)
        query = {"kind": journal.KIND, "time_scope": "dated"}
        result = combined.page(paths, query, lambda _: self.notes)
        self.assertEqual([r["case_index"] for r in result["records"]], [1, 0])
        for row in result["records"]:
            self.notes.save(paths[row["case_index"]], row["id"], "Verify boot clock")
        for scope in ("events", "findings"):
            args = dict(query, scope=scope)
            page = combined.page(paths, args, lambda _: self.notes)
            self.assertEqual(len(page["records"]), 2)
            for fmt in ("csv", "json"):
                data = b"".join(combined.export(paths, args, lambda _: self.notes, fmt, page["fingerprint"]))
                self.assertEqual(b"Verify boot clock" in data, scope == "findings")
                self.assertIn(indexed["sha256"].encode(), data)
                self.assertIn(b"1735689600123455", data)
                self.assertIn(BOOT.encode(), data)
                self.assertNotIn(b"OMIT_TOKEN", data)
        self.assertEqual([p.read_bytes() for p in paths], before)
