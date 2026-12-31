"""Byte-exact Volatility exports built entirely in memory."""
import csv
import io
import json
import unittest
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import assistant, case, combined, investigation, memory, notebook, report, sample_tasks, timeline
from strata.manager import readonly


HEADER = b"PID,PPID,ImageFileName,CommandLine\r\n"
LAST = b"7,1,ok.exe,-\r\n"


class MemoryCSV(unittest.TestCase):
    def parse(self, data, filename="pslist.csv", **kwargs):
        events, issues, stats = [], [], {}
        stream = io.BytesIO(data)
        memory.read(stream, lambda *a, **k: events.append(a), issues.append, filename=filename,
                    csv_report=stats, **kwargs)
        self.assertEqual(stream.getvalue(), data)
        self.assertNotIn("OMIT_", str((events, issues, stats)))
        return events, issues, stats

    def test_real_boundary_after_large_quoted_row_and_exact_bytes(self):
        raw = sample_tasks.large_csv()
        rows, issues, stats = self.parse(raw)
        self.assertEqual([r[0] for r in rows], ["first.exe", "after.exe"])
        self.assertEqual([r[2] for r in rows], ["CSV row 2", "CSV row 7"])
        self.assertEqual(stats, {"next_line": 8, "next_byte": str(len(raw)), "indexed": 2,
                                 "oversized": 1, "invalid": 0, "unresolved": 1, "excluded": 0, "status": "End of file"})
        self.assertEqual(len(issues), 2)
        self.assertIn("CSV row 7", issues[1])
        self.assertIn("Invalid clock", issues[1])
        self.assertIn("CSV row 4", issues[0])
        self.assertIn("through line 6", issues[0])
        self.assertNotIn("decoy", str((rows, issues)))
        for row, first, last, start, stop in ((rows[0], 2, 3, raw.index(b"41,"), raw.index(b"42,")),
                                               (rows[1], 7, 7, raw.index(b"43,"), len(raw))):
            meta = row[3]
            self.assertEqual(memory.csv_citation(meta), {"CSV first line": first, "CSV last line": last,
                             "CSV byte offset": str(start), "CSV row bytes": stop-start})
            fields = report.source_citations(case.MEMORY, meta)["memory"]
            self.assertEqual(fields["CSV byte offset"], str(start))
            for key in memory.CSV_FIELDS:
                self.assertFalse(memory.csv_citation(dict(meta, **{key: True})))

    def test_split_utf8_escaped_quotes_crlf_and_final_row_without_newline(self):
        for fragment in ("Ω".encode(), b'""', b"\r\n"):
            prefix = b'3,1,big.exe,"'
            large = prefix.ljust(memory._ROW_LIMIT, b"a") + fragment + b'z"\r\n'
            final = b'8,2,resume.exe,"' + "資料".encode() + b'"'
            data = HEADER + b"\r\n" + large + final
            rows, issues, stats = self.parse(data)
            self.assertEqual(len(issues), 1)
            self.assertEqual(stats["oversized"], 1)
            row, = rows
            self.assertEqual(row[3]["CSV byte offset"], str(data.index(final)))
            self.assertEqual(row[3]["CSV row bytes"], len(final))
            self.assertEqual(row[2], "CSV row 5" if fragment == b"\r\n" else "CSV row 4")

    def test_multiple_short_lines_can_exceed_limit(self):
        quoted = b'1,1,x.exe,"' + b"OMIT_text,\n"*7000 + b'"\n'
        exact = b'9,1,exact.exe,'.ljust(memory._ROW_LIMIT-2, b"x") + b"\r\n"
        rows, warnings, stats = self.parse(HEADER + exact + quoted + LAST)
        self.assertEqual([r[0] for r in rows], ["exact.exe", "ok.exe"])
        self.assertEqual(rows[-1][2], "CSV row 7004")
        self.assertEqual((stats["indexed"], len(warnings)), (2, 1))

    def test_uncertain_boundaries_stop_and_do_not_echo_fields(self):
        prefix = b'3,1,x.exe,"' + b"x"*70000
        for suffix in (b'\r\n', b'\xff"\r\n', b'"trailing\r\n', b","*70000+b'"\r\n'):
            data = HEADER + LAST + prefix + suffix + b"77,1,OMIT_decoy.exe,-\r\n"
            rows, issues, stats = self.parse(data)
            self.assertEqual([r[0] for r in rows], ["ok.exe"])
            self.assertEqual(len(issues), 1)
            self.assertIn("Stopped at CSV row 3", issues[0])
            self.assertEqual(stats["next_byte"], str(len(HEADER+LAST)))
            self.assertEqual(stats["oversized"], 0)
            self.assertNotEqual(stats["status"], "End of file")
        with patch.object(memory, "_SKIP_LIMIT", 68000):
            rows, _, stats = self.parse(HEADER + prefix + b'"\n' + LAST)
            self.assertEqual(rows, [])
            self.assertEqual(stats["status"], "Record exceeds safe skip limit")
        rows, _, stats = self.parse(b"H"*70000 + b"\n" + HEADER + LAST)
        self.assertEqual(rows, [])
        self.assertEqual(stats["status"], "Header exceeds row limit")

    def test_counts_survive_warning_cap_and_distinguish_exclusions(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        src = root / "inputs"
        src.mkdir()
        name = "mac.netstat.Netstat.csv"
        count = case.MAX_WARNINGS + 2
        raw = sample_tasks.SOCKETS[name] + b"OMIT_invalid\r\n"*count
        (src / name).write_bytes(raw)
        source, = case.build(src, root / "case.sqlite")["sources"]
        self.assertEqual(source["issues"], count + 1)
        self.assertEqual(len(json.loads(source["warnings"])), case.MAX_WARNINGS)
        self.assertNotIn("OMIT_", str(source))
        self.assertEqual(source["memory_csv"], {"status": "End of file", "indexed": 1, "excluded": 1,
                         "invalid": count, "oversized": 0, "next_line": 4+count, "next_byte": str(len(raw))})

    def test_skip_is_cancellable(self):
        checks = 0

        def check():
            nonlocal checks
            checks += 1
            if checks == 4:
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.parse(HEADER + b"a"*250000 + b"\n" + LAST, check=check)

    def test_all_platforms_keep_row_and_byte_limits(self):
        for system, sample in (("mac", sample_tasks.MAC), ("linux", sample_tasks.LINUX)):
            header, valid = sample.split(b"\r\n", 1)
            large = valid.replace(b"OMIT_ARGS", b"x"*70000)
            raw = header+b"\r\n"+large+valid
            name = system+".pslist.csv"
            rows, _, stats = self.parse(raw, name)
            self.assertEqual(rows[0][2], "CSV row 3")
            self.assertEqual(rows[0][3]["CSV byte offset"], str(len(raw)-len(valid)))
            self.assertEqual(stats["indexed"], 1)
            for key, value in [("_UNIX_ROWS", 1), ("_UNIX_BYTES", len(raw)-1)]:
                with patch.object(memory, key, value):
                    rows, _, stats = self.parse(raw, name)
                    self.assertEqual(rows, [])
                    self.assertEqual(stats["next_line"], 3)
                    self.assertNotEqual(stats["status"], "End of file")

    def test_source_filter_coverage_and_reviews(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        src = root / "csv"
        src.mkdir()
        raw = sample_tasks.large_csv()
        (src / "first-pslist.csv").write_bytes(raw)
        (src / "other-pslist.csv").write_bytes(HEADER+b"43,1,other.exe,-\r\n")
        (src / "$J").write_bytes(bytes(4096))
        dest = root / "case.sqlite"
        info = case.build(src, dest)
        sources = {s["path"]: s for s in info["sources"]}
        source = sources["first-pslist.csv"]
        self.assertEqual(source["memory_csv"]["oversized"], 1)
        self.assertEqual(source["sha256"], sha256(raw).hexdigest())
        args = {"memory_source": str(source["id"]), "pid": "43"}
        original = dest.read_bytes()
        notes = notebook.Notebook(root / "library")
        with closing(readonly(dest)) as db:
            self.assertEqual(timeline.page(db, {"pid": "43"})["total"], 2)
            row, = timeline.page(db, args)["records"]
            self.assertEqual(row["name"], "after.exe")
            self.assertEqual(timeline.histogram(db, args)["undated"], 1)
            self.assertEqual(timeline.page(db, dict(args, time_scope="dated"))["total"], 0)
            for bad in (None, "", False, 1.0, -1, 2**63, sources["$J"]["id"], "1 or 1"):
                with self.assertRaises(ValueError):
                    timeline.page(db, {"memory_source": bad})
            doc = json.loads(b"".join(timeline.export(db, args, "json")))
            self.assertEqual(doc["filters"]["memory_source"], source["id"])
            table = list(csv.DictReader(io.StringIO(b"".join(timeline.export(db, args, "csv")).decode("utf-8-sig"))))
            self.assertEqual(json.loads(table[0]["details"]), doc["records"][0]["details"])
            self.assertNotIn("OMIT_", json.dumps(doc))
        preview = assistant.preview(dest, notes, {"scope": "timeline", "filters": args})
        self.assertNotIn("CSV byte offset", str(preview))
        self.assertNotIn("other.exe", str(preview))
        notes.save(dest, row["id"], "Compare exported row")
        peer = root / "peer.sqlite"
        case.build(src, peer)
        opts = {"scope": "findings"}
        page = combined.page([dest, peer], opts, lambda _: notes)
        for fmt in ("csv", "json"):
            export = b"".join(combined.export([dest, peer], opts, lambda _: notes, fmt, page["fingerprint"]))
            self.assertIn(b"CSV byte offset", export)
            self.assertIn(b"Compare exported row", export)
            self.assertNotIn(b"OMIT_", export)
        trace = investigation.scan([dest], "memory-process", "43")
        self.assertEqual(len(trace["records"]), 2)
        self.assertIn(str(raw.index(b"43,1,after")).encode(), investigation.export_csv(trace))
        self.assertEqual(dest.read_bytes(), original)
        self.assertEqual((src / "first-pslist.csv").read_bytes(), raw)
