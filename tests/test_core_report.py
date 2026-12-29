"""Synthetic systemd-coredump metadata. No dumps or installed system journals."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, boots, case, clock, combined, core_report as core, investigation, journal_export
from strata import native_journal, notebook, sample_ext4, sample_journal, timeline
from strata.manager import readonly
from strata.sample_unix import put

ID = b"MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1"
CRASH = b"COREDUMP_TIMESTAMP=1735689600123456"
BOOT = sample_journal.BOOT
FIELDS = (ID, CRASH, b"COREDUMP_PID=7351", b"COREDUMP_COMM=Editor Worker",
          b"COREDUMP_SIGNAL=11", b"COREDUMP_SIGNAL_NAME=SIGSEGV", b"COREDUMP_CODE=1",
          b"COREDUMP_TRUNCATED=1", b"COREDUMP_FILENAME=OMIT_TOKEN", b"COREDUMP_CMDLINE=OMIT_TOKEN",
          b"COREDUMP_ENVIRON=OMIT_TOKEN", b"COREDUMP_EXE=OMIT_TOKEN", b"MESSAGE=OMIT_TOKEN",
          b"_PID=5432", b"_SYSTEMD_UNIT=report.service", b"_SOURCE_REALTIME_TIMESTAMP=1735689601123000")
SECOND = (ID, b"COREDUMP_TIMESTAMP=1735689610123456", b"COREDUMP_PID=7351", b"COREDUMP_COMM=Viewer",
          b"COREDUMP_SIGNAL=6", b"COREDUMP_SIGNAL_NAME=SIGABRT", b"COREDUMP_CODE=-6")
ENTRIES = ((1735689601123456, 1000000, BOOT, FIELDS), (1735689602123456, 2000000, BOOT, SECOND))
NATIVE = sample_journal.build(ENTRIES, compact=True)[0]
EXPORT = (b"__REALTIME_TIMESTAMP=1735689603123456\n_BOOT_ID=" + BOOT.upper().encode() + b"\n" +
          b"\n".join(FIELDS) + b"\n" + CRASH + b"\n\n_BOOT_ID=" + b"1"*32 + b"\n" +
          b"\n".join(SECOND) + b"\n\n")
FILTER = {"activity": core.MODE, "pid": "7351"}


def fixtures(root):
    paths = []
    for title, file, raw in (("Indexed", "system.journal", NATIVE), ("Export", "journal.export", EXPORT)):
        folder = root / title
        put(folder, file, raw)
        path = root / (title + ".sqlite")
        case.build(folder, path, title=title)
        paths.append(path)
    return paths


def parse(raw, *, native=False):
    rows, warnings = [], []
    reader = native_journal if native else journal_export
    reader.read(BytesIO(raw), lambda *r, time: rows.append((*r, time)), warnings.append, check=lambda: None)
    for _, action, _, data, when in rows:
        if action == core.ACTION:
            assert core.verified(data, when, native=native)
    return rows, warnings


class CoreReports(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_native_coordinates_and_separate_clocks(self):
        for compact in (False, True):
            raw, entries, offsets, _ = sample_journal.build(ENTRIES, compact=compact, chained=True)
            (row, other), warnings = parse(raw, native=True)
            self.assertEqual(len(warnings), 1)
            self.assertEqual(row[1], core.ACTION)
            self.assertIn(f"byte offset {entries[0]}", row[2])
            self.assertEqual(row[4], "2025-01-01T00:00:01.1234560Z")
            data = row[3]
            self.assertEqual(data["Crash UTC"], "2025-01-01T00:00:00.1234560Z")
            self.assertEqual(data["Source Unix microseconds"], "1735689601123000")
            self.assertEqual(data["COREDUMP_TRUNCATED"], "1")
            self.assertEqual(data["COREDUMP_PID"], "7351")
            for i, name in enumerate(("MESSAGE_ID", "COREDUMP_TIMESTAMP", "COREDUMP_PID", "COREDUMP_COMM")):
                self.assertEqual(data[name + " offset"], offsets[i])
            self.assertNotIn("OMIT_TOKEN", str((row, warnings)))
            self.assertEqual(other[3]["Clock review"], core.REVERSED)
            self.assertEqual(other[3]["COREDUMP_CODE"], "-6")
            edited = bytearray(raw)
            edited[12] |= 8
            edited[offsets[12]+1] = 4
            (hidden, visible), _ = parse(edited, native=True)
            self.assertEqual(hidden[1], journal_export.ACTION)
            self.assertNotIn("COREDUMP_PID", hidden[3])
            self.assertEqual(visible[1], core.ACTION)

    def test_export_framing_and_unresolved_clocks(self):
        (row, other), warnings = parse(EXPORT)
        self.assertEqual(len(warnings), 2)
        self.assertEqual(row[3]["Crash clock"], "Repeated")
        self.assertNotIn("Crash UTC", row[3])
        self.assertEqual(row[3]["Crash timestamp samples"], "1735689600123456, 1735689600123456")
        self.assertEqual(row[3]["MESSAGE_ID offset"], EXPORT.index(ID))
        self.assertEqual(other[3]["COREDUMP_TIMESTAMP offset"], EXPORT.index(SECOND[1]))
        self.assertEqual(other[3]["Crash UTC"], "2025-01-01T00:00:10.1234560Z")
        self.assertIsNone(other[4])
        for value, status in ((b"", "Missing"), (b"COREDUMP_TIMESTAMP=0\n", "Invalid"),
                              (b"COREDUMP_TIMESTAMP=18446744073709551615\n", "Outside UTC range"),
                              (b"COREDUMP_TIMESTAMP=OMIT_TOKEN\n", "Invalid")):
            (bad,), _ = parse(ID + b"\n" + value + b"\n")
            self.assertEqual(bad[3]["Crash clock"], status)
            self.assertNotIn("OMIT_TOKEN", str(bad))

    def test_binary_and_ambiguous_fields_never_supply_identity(self):
        self.assertFalse(core.match({"COREDUMP_COMM": "SIGSEGV"}, "SIGSEGV"))
        fake = ID + b"\n" + CRASH + b"\nCOREDUMP_PID=500\n\n"
        binary = b"COREDUMP\n" + len(fake).to_bytes(8, "little") + fake + b"\n"
        base = b"__REALTIME_TIMESTAMP=8\n"
        for fields in (binary, b"MESSAGE_ID=A\nMESSAGE_ID=B\n" + fake.rstrip(b"\n") + b"\n",
                       ID + b"\n" + ID + b"\n" + CRASH + b"\n", b"COREDUMP_PID=500\n", b"MESSAGE=" + ID + b"\n"):
            (row,), _ = parse(base + fields + b"\n")
            self.assertEqual(row[1], journal_export.ACTION)
            self.assertNotIn("MESSAGE_ID", row[3])
        for bad in (b"COREDUMP_PID=0", b"COREDUMP_PID=2147483648", b"COREDUMP_PID=5\nCOREDUMP_PID=5",
                    b"COREDUMP_COMM=/OMIT_TOKEN", b"COREDUMP_SIGNAL_NAME=<img>", b"COREDUMP_SIGNAL=200",
                    b"COREDUMP_CODE=2147483648", b"COREDUMP_TRUNCATED=0", b"COREDUMP_PID\n\x01"+bytes(7)+b"5"):
            (row,), warnings = parse(base + ID + b"\n" + binary + bad + b"\n\n")
            self.assertNotIn(bad.split(b"=")[0].split(b"\n")[0].decode(), row[3])
            self.assertNotIn("OMIT_TOKEN", str((row, warnings)))
            self.assertTrue(warnings)

    def test_ext4_and_tampered_cases(self):
        disk, path = self.root / "volume.raw", self.root / "case.sqlite"
        raw = sample_ext4.image(directory=b"var/log/journal", name=b"system.journal", payload=NATIVE)
        disk.write_bytes(raw)
        case.build(disk, path)
        row, other = investigation.scan([path], core.MODE)["records"]
        self.assertEqual(disk.read_bytes(), raw)
        self.assertEqual(row["sha256"], sha256(NATIVE).hexdigest())
        self.assertEqual(row["details"]["Inode"], "11")
        with closing(sqlite3.connect(path)) as db:
            original = json.loads(db.execute("SELECT details FROM events WHERE id=?", (row["id"],)).fetchone()[0])
            for field, bad in (("Crash UTC", row["time"]), ("Byte offset", 0), ("COREDUMP_PID", True),
                               ("MESSAGE_ID", []), ("COREDUMP_CODE offset", original["MESSAGE_ID offset"]),
                               ("COREDUMP_SIGNAL offset", 13), ("Recorded timestamp", "1"),
                               ("Compressed fields", 1), ("COREDUMP_TIMESTAMP", "1")):
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps({**original, field: bad}), row["id"]))
                db.commit()
                for mode in (core.MODE, "linux"):
                    result = investigation.scan([path], mode)
                    self.assertEqual(result["cases"][0]["ambiguous"], 1)
                    self.assertEqual([r["id"] for r in result["records"]], [other["id"]])

    def test_filters_boot_scope_clocks_and_cli(self):
        paths = fixtures(self.root)
        report = investigation.scan(paths, core.MODE)
        self.assertEqual([c["undated"] for c in report["cases"]], [0, 1])
        self.assertTrue(all(not r["host"] and not r["stages"] for r in report["records"]))
        for mode in ("linux", core.MODE):
            for key, count in ((BOOT.upper(), 3), ("Signal 11", 2), ("SIGABRT", 2), ("Viewer", 2), ("viewer", 0),
                               ("PID 7351", 4), ("PID 5432", 0), ("7351", 0)):
                self.assertEqual(len(investigation.scan(paths, mode, key)["records"]), count)
        scoped = investigation.scan(paths, core.MODE, end="2025-01-01T00:00:01")["records"]
        self.assertEqual(len(scoped), 1)
        with closing(readonly(paths[0])) as db:
            self.assertEqual(clock.page(db, {"scope": "journal"})["counts"]["paired"], 1)
            self.assertEqual(clock.page(db, {"scope": "journal-source"})["counts"]["comparable"], 1)
            group, = boots.page(db, {"scope": "journal", "boot": BOOT})["records"]
            self.assertEqual(group["entries"], 2)
        for fmt in ("csv", "json"):
            data = subprocess.check_output([sys.executable, "-m", "strata", "trace", *paths, "--mode", core.MODE,
                                            "--value", BOOT, "--format", fmt], stderr=subprocess.DEVNULL, timeout=60)
            rows = list(csv.DictReader(StringIO(data.decode("utf-8-sig")))) if fmt == "csv" else json.loads(data)["records"]
            self.assertEqual(len(rows), 3)
            for payload in (NATIVE, EXPORT):
                self.assertIn(sha256(payload).hexdigest().encode(), data)
            self.assertIn(b"COREDUMP_TIMESTAMP offset", data)
            self.assertNotIn(b"OMIT_TOKEN", data)

    def test_timeline_notes_exports_and_masked_previews(self):
        paths = fixtures(self.root)
        before = [p.read_bytes() for p in paths]
        notes = notebook.Notebook(self.root / "library")
        for path, undated in zip(paths, (0, 1)):
            self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
            with closing(readonly(path)) as db:
                rows = timeline.page(db, FILTER)["records"]
                self.assertEqual(len(rows), 2)
                self.assertEqual(timeline.histogram(db, FILTER)["undated"], undated)
                for query in ({"activity": "launch"}, {"pid": "5432"}):
                    self.assertFalse(timeline.page(db, query)["records"])
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, FILTER, fmt))
                    self.assertIn(b"COREDUMP_SIGNAL_NAME", data)
                    self.assertIn(b"Crash clock", data)
                notes.save(path, rows[0]["id"], "Check clock")
            for scope in ("timeline", "findings"):
                opts = dict(scope=scope, paths=True, details=True, citations=True)
                if scope == "timeline":
                    opts["filters"] = FILTER
                preview = json.dumps(assistant.preview(path, notes, opts))
                for omitted in ("Editor Worker", "SIGSEGV", "Check clock", "COREDUMP_PID", "Viewer"):
                    self.assertNotIn(omitted, preview)
        for scope in ("events", "findings"):
            query = dict(FILTER, scope=scope)
            page = combined.page(paths, query, lambda _: notes)
            self.assertEqual(len(page["records"]), 2 if scope == "findings" else 4)
            for fmt in ("csv", "json"):
                data = b"".join(combined.export(paths, query, lambda _: notes, fmt, page["fingerprint"]))
                self.assertIn(b"Crash clock", data)
                self.assertIn(b"SIGSEGV", data)
                self.assertEqual(b"Check clock" in data, scope == "findings")
                self.assertNotIn(b"OMIT_TOKEN", data)
        self.assertEqual([p.read_bytes() for p in paths], before)
