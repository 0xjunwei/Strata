"""Literal Windows File handle names from synthetic CSV bytes."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, investigation, notebook, report, timeline
from strata.manager import readonly

HEADER = b"PID,Process,Offset,HandleValue,Type,GrantedAccess,Name,CommandLine\r\n"
NAME = r"\Device\Example\Report"
RAW = (HEADER +
       b"73,reader.exe,0xffff800000000001,0x40,File,0x120089,\\Device\\Example\\Report,OMIT_CMD\r\n"
       b'73,reader.exe,0xffff800000000002,0x44,File,0x120089,"\\Device\\Example\\Report ",OMIT_CMD\r\n'
       b"0,viewer.exe,0xffff800000000003,0x48,File,0x80,73,OMIT_CMD\r\n"
       b"0,viewer.exe,0xffff800000000004,0x50,Key,0x01,OMIT_KEY,OMIT_CMD\r\n"
       b"1,reader.exe,0xffff800000000005,0x54,File,0x80,-,OMIT_CMD\r\n")


def build(root, raw=RAW):
    folder = root/"handle-exports"
    folder.mkdir()
    (folder/"windows.handles.csv").write_bytes(raw)
    path = root/"handles.sqlite"
    case.build(folder, path)
    return path


class HandleNames(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def scan(self, value="", mode="memory-file", **kwargs):
        return investigation.scan([self.path], mode, value, **kwargs)

    def test_original_spelling_pid_collision_and_source_spans(self):
        self.path = build(self.root)
        ordinary, = self.scan(NAME)["records"]
        spaced, = self.scan(NAME+" ")["records"]
        self.assertEqual([row["id"] for row in self.scan("73")["records"]], [ordinary["id"], spaced["id"]])
        self.assertEqual(ordinary["locator"], "CSV row 2")
        self.assertNotIn("Name spacing", ordinary["details"])
        self.assertEqual(spaced["locator"], "CSV row 3")
        self.assertEqual(spaced["sha256"], sha256(RAW).hexdigest())
        fields = spaced["details"]
        self.assertEqual(fields["Name spacing"], "1 trailing space")
        self.assertEqual(fields["Name length"], str(len(NAME)+1))
        self.assertEqual(fields["Object name"], NAME+" ")
        self.assertEqual(fields["Offset"], "0xffff800000000002")
        pos, length = int(fields["CSV byte offset"]), int(fields["CSV row bytes"])
        self.assertEqual(RAW[pos:pos+length], RAW.splitlines(keepends=True)[2])
        numeric, = self.scan("73", "memory-file-name")["records"]
        self.assertEqual(numeric["details"]["PID"], "0")
        self.assertEqual(numeric["details"]["Object name"], "73")
        self.assertEqual(len(self.scan("0")["records"]), 1)
        self.assertEqual(self.scan()["cases"][0]["unnamed_handles"], 1)
        self.assertNotIn("OMIT_", str(self.scan()))
        self.assertIsNone(numeric["time"])
        self.assertFalse(self.scan(NAME.lower())["records"])
        self.assertFalse(self.scan(NAME, end="2026-03-12T00:00")["records"])
        for bad in ("", " ", "\t", "A\nB"):
            with self.assertRaises(ValueError):
                self.scan(bad, "memory-file-name")

    def test_padded_quoted_unicode_and_renderer_escapes(self):
        names = ['  A,"quoted"  ', NAME, NAME.replace("\\", "\\\\"), "café", "cafe\u0301",
                 "0"*11, "=2+2", "<b>label</b>", "File (deleted)"]
        rows = io.StringIO(newline="")
        writer = csv.writer(rows, lineterminator="\r\n")
        for i, name in enumerate(names):
            writer.writerow([1, "reader.exe", "0xff", hex(i), "File", "0x80", name, "OMIT_CMD"])
        self.path = build(self.root, HEADER+rows.getvalue().encode())
        for i, name in enumerate(names):
            row, = self.scan(name, "memory-file-name")["records"]
            self.assertEqual(row["details"]["Object name"], name)
            self.assertEqual(row["locator"], f"CSV row {i+2}")
        self.assertEqual(self.scan(names[0])["records"][0]["details"]["Name spacing"],
                         "2 leading spaces · 2 trailing spaces")
        raw = investigation.export_csv(self.scan("=2+2"))
        entry, = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
        self.assertFalse(entry["value"].startswith("="))
        self.assertEqual(json.loads(entry["details"])["Object name"], "=2+2")

    def test_control_characters_and_overlong_names_never_become_matches(self):
        start = b"73,reader.exe,0xff,0x1,File,0x80,"
        raw = HEADER+b"".join(start+b'"'+name+b'",OMIT_CMD\r\n' for name in
                              (b"OMIT_TAB\t", b"OMIT_CTL\x00", b"OMIT_LINES\r\n", b"A"*4096+b" ", b"kept"))
        self.path = build(self.root, raw)
        row, = self.scan()["records"]
        self.assertEqual(row["details"]["Object name"], "kept")
        self.assertEqual(row["locator"], "CSV row 7")
        self.assertNotIn(b"OMIT_", self.path.read_bytes())

    def test_unmarked_names_visible_by_pid_but_never_exact(self):
        self.path = build(self.root)
        with closing(sqlite3.connect(self.path)) as db:
            raw, = db.execute("SELECT details FROM events WHERE id=1").fetchone()
            data = json.loads(raw)
            data.pop("Object name basis")
            data.pop("Name length")
            db.execute("UPDATE events SET details=? WHERE id=1", (json.dumps(data),))
            db.commit()
        before = self.path.read_bytes()
        result = self.scan(NAME)
        self.assertFalse(result["records"])
        self.assertEqual(result["cases"][0]["legacy_names"], 1)
        self.assertFalse(self.scan(NAME, "memory-file-name")["records"])
        old, current = self.scan("73")["records"]
        self.assertIn("unverified", old["details"]["Object name basis"])
        self.assertEqual(current["details"]["Object name"], NAME+" ")
        self.assertEqual(before, self.path.read_bytes())

    def test_malformed_handle_citations_cannot_join(self):
        self.path = build(self.root)
        with closing(sqlite3.connect(self.path)) as db:
            raw, = db.execute("SELECT details FROM events WHERE id=1").fetchone()
            data = json.loads(raw)
            for field, value in (("Name length", True), ("Name spacing", "1 trailing space"),
                                 ("Object name basis", "unknown"), ("CSV first line", 3),
                                 ("CSV byte offset", "999999"), ("Handle", "invalid"), ("PID", True)):
                db.execute("UPDATE events SET details=? WHERE id=1", (json.dumps({**data, field: value}),))
                db.commit()
                self.assertFalse(self.scan(NAME)["records"], field)
                self.assertEqual(self.scan()["cases"][0]["ambiguous"], 1)
            db.execute("UPDATE events SET details=? WHERE id=1", (raw[:-1]+',"Object name":"other"}',))
            db.commit()
            self.assertFalse(self.scan(NAME)["records"])

    def test_saved_findings_cli_exports_and_masked_preview(self):
        self.path = build(self.root)
        before = self.path.read_bytes()
        row, = self.scan(NAME+" ")["records"]
        book = notebook.Notebook(self.root/"notes")
        book.save(self.path, row["id"], "Verify CSV spelling")
        with closing(readonly(self.path)) as db:
            opts = {"pid": "73", "time_scope": "undated"}
            self.assertEqual(timeline.page(db, opts)["total"], 2)
            self.assertEqual(timeline.histogram(db, opts)["undated"], 2)
        html = report.render(book.report(self.path))
        for text in (NAME+" ", "1 trailing space", "CSV row 3", row["sha256"]):
            self.assertIn(text.encode(), html)
        args = {"scope": "timeline", "filters": {"pid": "73"}, "details": True, "paths": True}
        preview = str(assistant.preview(self.path, book, args))
        self.assertIn("[memory descriptor]", preview)
        for value in ("reader.exe", "Report", "Device", "trailing space", "0x44"):
            self.assertNotIn(value, preview)
        query = {"scope": "findings", "time_scope": "undated", "pid": "73"}
        other = self.root/"other"
        other.mkdir()
        paths = [self.path, build(other, RAW.replace(b"reader.exe", b"second.exe"))]
        review = combined.page(paths, query, lambda _: book)
        self.assertEqual(len(review["records"]), 1)
        for fmt in ("csv", "json"):
            cli = subprocess.check_output([sys.executable, "-B", "-m", "strata", "trace", self.path,
                                           "--mode", "memory-file-name", "--value", NAME+" ", "--format", fmt])
            if fmt == "json":
                self.assertEqual(json.loads(cli)["records"], [row])
            else:
                entry, = csv.DictReader(io.StringIO(cli.decode("utf-8-sig")))
                self.assertEqual(entry["value"], NAME+" ")
                self.assertEqual(json.loads(entry["details"]), row["details"])
            exported = b"".join(combined.export(paths, query, lambda _: book, fmt, review["fingerprint"]))
            for label in ("1 trailing space", "Verify CSV spelling", "CSV row 3", row["sha256"]):
                self.assertIn(label.encode(), exported)
            self.assertNotIn(b"OMIT_", exported)
        self.assertEqual(before, self.path.read_bytes())
