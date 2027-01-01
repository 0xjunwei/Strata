"""Windows process list and pool scan review using synthetic CRLF exports."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, investigation, jobs, manager, notebook,
                    process_review, report, sample_tasks, timeline)

MODE = process_review.MODE
HEADER = b"PID,PPID,ImageFileName,Offset(V),SessionId,CreateTime,ExitTime,File output,Args\r\n"
ROW = (b"42,10,example.exe,0xffffabcd12345678,1,2025-01-01 02:05:00.0000001 +0200,-,"
       b"OMIT_DUMP,OMIT_ARGS\r\n")
PEER = ROW.replace(b"+0200", b"UTC").replace(b"02:05", b"00:05").replace(b"0xffffabcd12345678", b"0x1234")
EXTRA = (b"88,42,other.exe,0x2000,1,2025-01-02 00:00:00 UTC,2025-01-02 00:00:01 UTC,"
         b"OMIT_DUMP,OMIT_ARGS\r\n")
LIST = HEADER + ROW
SCAN = HEADER.replace(b"(V)", b"(P)") + PEER + EXTRA
A, B = "windows.pslist.PsList.csv", "windows.psscan.PsScan.csv"


def build(root, files=None, name="Sample"):
    folder = root / name
    folder.mkdir(parents=True)
    for label, raw in (files if files is not None else {A: LIST, B: SCAN}).items():
        path = folder / label
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(raw)
    dest = folder.with_suffix(".sqlite")
    case.build(folder, dest, title=name)
    return dest


class ProcessReview(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_pair_and_review_cite_both_exports(self):
        path = build(self.root)
        before = path.read_bytes()
        data = investigation.scan([path], MODE)
        self.assertEqual(data["cases"][0]["process_basis"], "CSV labels only")
        a, b, hit = data["records"]
        self.assertEqual(a["details"]["Comparison"], "Indexed fields agree")
        self.assertEqual(a["time"], b["time"])
        self.assertEqual(a["time"], "2025-01-01T00:05:00.0000001Z")
        self.assertEqual(a["details"]["Offset (V)"], "0xffffabcd12345678")
        self.assertEqual(b["details"]["Offset (P)"], "0x1234")
        self.assertEqual(a["details"]["Other record at PID"], b["id"])
        self.assertEqual(b["details"]["Other CSV locator"], a["locator"])
        self.assertEqual(hit["details"]["Comparison"], "Scan only")
        self.assertEqual(hit["details"]["Exit evidence"], "Recorded exit")
        self.assertIn("stale", data["limits"])
        self.assertNotIn("Other record at PID", hit["details"])
        self.assertFalse(any(r["stages"] or r["host"] for r in data["records"]))
        for item, raw, line in ((a, LIST, ROW), (b, SCAN, PEER), (hit, SCAN, EXTRA)):
            d = item["details"]
            start = int(d["CSV byte offset"])
            self.assertEqual(raw[start:start+d["CSV row bytes"]], line)
            self.assertEqual(item["sha256"], sha256(raw).hexdigest())
            self.assertEqual(d["Other CSV SHA-256"], sha256(SCAN if raw == LIST else LIST).hexdigest())
        self.assertEqual(investigation.scan([path], MODE, "0042")["records"], [a, b])
        self.assertEqual(investigation.scan([path], MODE, ":review")["records"], [hit])
        self.assertNotIn("OMIT_", str(data))
        self.assertEqual(before, path.read_bytes())

    def test_pid_reuse_repetitions_zero_missing_clocks_and_conflicts(self):
        for i, (row, status, field) in enumerate((
                (PEER.replace(b"0000001", b"0000002"), "Creation times differ", "Created (UTC)"),
                (PEER.replace(b"example", b"Example"), "Fields differ", "Process"),
                (PEER.replace(b",10,", b",11,"), "Fields differ", "PPID"),
                (PEER.replace(b",1,", b",0,"), "Fields differ", "Session ID"),
                (PEER.replace(b",-,", b",2025-01-01 00:06:00 UTC,"), "Fields differ", "Exited (UTC)"),
                (PEER + PEER, "Repeated PID", None),
                (PEER.replace(b"2025-01-01 00:05:00.0000001 UTC", b"-"), "Unresolved lifetime", None),
                (PEER.replace(b"42,", b"0,", 1), "List only", None))):
            path = build(self.root, {A: LIST, B: HEADER + row}, str(i))
            rows = investigation.scan([path], MODE, "42")["records"]
            self.assertEqual({r["details"]["Comparison"] for r in rows}, {status})
            for r in rows:
                self.assertEqual(r["details"].get("Differing fields"), field)
                if field is None:
                    self.assertNotIn("Other record at PID", r["details"])
        zero, = investigation.scan([path], MODE, "0")["records"]
        self.assertEqual(zero["details"]["Comparison"], "PID zero")

    def test_coverage_checked_before_filtering(self):
        for i, raw in enumerate((HEADER, SCAN+b"bad,row\r\n", SCAN+b'"\xff\r\n',
                                 SCAN.replace(b"other.exe", b"other.exe OMIT_ARGS"),
                                 SCAN.replace(b"00:00:01 UTC", b"00:00:01"),
                                 SCAN.replace(b"00:00:01 UTC", b"2024"))):
            path = build(self.root, {A: LIST, B: raw}, str(i))
            report = investigation.scan([path], MODE, "42")
            self.assertEqual(report["cases"][0]["process_pair"], "Incomplete or older export")
            self.assertNotIn("OMIT_", str(report))
            self.assertNotIn("Other CSV", str(report))
        for i, field in enumerate(({"PID": False}, {"CSV byte offset": "100000"},
                                   {"CSV method": "pslist"}, {"Recorded exit": "2025-01-01 00:00:00Z"},
                                   {"Capture SHA-256": "a"*64}, {"Process": "invalid"}, {"PPID": 1.5},
                                   {"Offset (P)": "not hex"}, {"extra": "x"*8193}, None)):
            path = build(self.root, name=f"invalid{i}")
            with closing(sqlite3.connect(path)) as db:
                rid, raw = db.execute("SELECT id,details FROM events WHERE name='other.exe'").fetchone()
                bad = json.dumps({**json.loads(raw), **field}) if field else raw[:-1]+',"PID":88}'
                db.execute("UPDATE events SET details=? WHERE id=?", (bad, rid))
                db.commit()
            result = investigation.scan([path], MODE, "42")
            self.assertEqual(result["cases"][0]["ambiguous"], 1)
            self.assertEqual(result["cases"][0]["process_pair"], "Incomplete or older export")
        with closing(sqlite3.connect(path)) as db:
            db.execute("UPDATE events SET details=? WHERE id=?", (raw, rid))
            db.execute("DROP TABLE memory_csv")
            db.commit()
        self.assertEqual(investigation.scan([path], MODE)["cases"][0]["process_pair"], "Incomplete or older export")

    def test_pairing_does_not_cross_scopes(self):
        need = "Need one list and one scan"
        paths = [build(self.root, {name: raw}, name[:9]) for name, raw in (("list-pslist.csv", LIST),
                                                                         ("scan-psscan.csv", SCAN))]
        self.assertEqual({r["details"]["Comparison"] for r in investigation.scan(paths, MODE)["records"]}, {need})
        for i, (files, reason) in enumerate((
                ({A: LIST, B: LIST}, "Identical CSV hashes"),
                ({"x/"+A: LIST, "y/"+B: SCAN}, "Different folders or prefixes"),
                ({"x-"+A: LIST, "X-"+B: SCAN}, "Different folders or prefixes"),
                ({A: LIST, B: SCAN, "windows.psscan.csv": SCAN}, need),
                ({"linux.pslist.csv": sample_tasks.LINUX, "windows.pstree.csv": LIST, B: SCAN}, need))):
            result = investigation.scan([build(self.root, files, str(i))], MODE)
            self.assertEqual({r["details"]["Comparison"] for r in result["records"]}, {reason})
            self.assertNotIn("Other CSV", str(result))

    def test_capture_reports_must_agree_with_rows_and_each_other(self):
        for i, digest in enumerate(("a"*64, "b"*64)):
            path = build(self.root, name=str(i))
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE memory_runs(source_id INTEGER PRIMARY KEY,report TEXT)")
                for label in (A, B):
                    sid, = db.execute("SELECT id FROM sources WHERE path=?", (label,)).fetchone()
                    fields = {"Mode": "Offline", "Volatility version": "2.0", "Plugin version": "1.1",
                              "Capture SHA-256": "a"*64 if label == A else digest, "Plugin": label[:-4]}
                    db.execute("INSERT INTO memory_runs VALUES (?,?)", (sid, json.dumps(dict(fields, Status="Parsed"))))
                    for rid, raw in db.execute("SELECT id,details FROM events WHERE source_id=?", (sid,)).fetchall():
                        db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps({**json.loads(raw), **fields}), rid))
                db.commit()
            result = investigation.scan([path], MODE)
            if i:
                self.assertEqual(result["cases"][0]["process_pair"], "Capture provenance differs")
                self.assertNotIn("Other CSV", str(result))
            else:
                self.assertEqual(result["cases"][0]["process_basis"], "Shared capture hash")
                self.assertEqual(result["records"][0]["details"]["Capture SHA-256"], digest)

    def test_filters_exports_findings_and_limits(self):
        path = build(self.root)
        notes = notebook.Notebook(self.root/"notes")
        query = {"activity": MODE, "pid": "88"}
        with closing(manager.readonly(path)) as db:
            self.assertEqual(timeline.histogram(db, query)["dated"], 1)
            row, = timeline.page(db, query)["records"]
            self.assertEqual(timeline.page(db, dict(query, pid="10"))["total"], 0)
            for fmt in ("csv", "json"):
                self.assertNotIn(b"OMIT_", b"".join(timeline.export(db, query, fmt)))
        notes.save(path, row["id"], "Verify the exit")
        html = report.render(notes.report(path))
        for token in (b"psscan", b"Recorded exit", b"CSV row 3", b"Verify the exit", row["sha256"].encode()):
            self.assertIn(token, html)
        paths = [path, build(self.root, {"mac.pslist.csv": sample_tasks.MAC}, "Peer")]
        for scope in ("events", "findings"):
            args = dict(query, scope=scope)
            page = combined.page(paths, args, lambda _: notes)
            self.assertEqual(len(page["records"]), 1)
            for fmt in ("csv", "json"):
                out = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
                self.assertIn(b"other.exe", out)
                self.assertNotIn(b"OMIT_", out)
        masked = assistant.preview(path, notes, {"scope": "timeline", "filters": query})
        self.assertNotIn("other.exe", str(masked))
        self.assertNotIn("other.exe", str(assistant._record(row, {"paths": True})))
        fields = json.loads(row["details"])
        fields.update(Args="OMIT_ARGS", CommandLine="OMIT_CMD")
        explicit = assistant._record(dict(row, details=fields), {"details": True})
        self.assertEqual(explicit["details"]["Process"], "other.exe")
        self.assertNotIn("Recorded exit", explicit["details"])
        for token in ("OMIT_", "Recorded creation", "0x2000", "psscan.PsScan.csv"):
            self.assertNotIn(token, json.dumps(explicit))
        result = investigation.scan(paths, MODE, ":review")
        table = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual(json.loads(table[0]["details"])["Other CSV SHA-256"], sha256(LIST).hexdigest())
        for key in ("-1", "٤٢", "0x10", "4294967296", "PID 4", "review"):
            with self.assertRaises(ValueError):
                investigation.scan([path], MODE, key)
        with self.assertRaises(ValueError):
            investigation.scan([path], MODE, start="2025-01-01T00:00:00")
        with self.assertRaises(jobs.Cancelled):
            investigation.scan([path], MODE, stopped=lambda: True)
        for target, field in ((process_review, "MAX_ROWS"), (investigation, "LIMIT"), (investigation, "MAX_BYTES")):
            with patch.object(target, field, 1), self.assertRaises(ValueError):
                investigation.scan([path], MODE)
