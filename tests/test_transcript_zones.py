"""Synthetic local clocks, independent of the examiner's timezone or native EOL."""
import csv
import hashlib
import io
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, notebook, report, timeline, transcripts
from strata.manager import Manager, readonly
from tests.test_transcripts import FILENAME, FRAME, footer, header, marker, raw
from tests.test_zone_ntfs import resident, zone_disk, zone_record


ZONE = "America/New_York"
CANDIDATES = [{"UTC": "2025-11-02T05:30:00.0000000Z", "UTC offset": "-04:00"},
              {"UTC": "2025-11-02T06:30:00.0000000Z", "UTC offset": "-05:00"}]


def transitions():
    spring = (header(stamp="20250309015959") + ["PS> DO-NOT-RETAIN"] + marker("20250309023000")
              + ["DO-NOT-RETAIN"] + footer(stamp="20250309030000"))
    autumn = header(stamp="20251102005959") + marker("20251102013000") + footer(stamp="20251102020000")
    return raw(spring + autumn, "utf-16-le", b"\xff\xfe", sep="\r\n")


class TranscriptZoneTests(unittest.TestCase):
    def parse(self, data, **options):
        rows, issues = [], []

        def emit(path, action, locator, fields, time):
            rows.append((time, fields))

        transcripts.read(io.BytesIO(data), emit, issues.append, **options)
        self.assertNotIn("DO-NOT-RETAIN", json.dumps([rows, issues]))
        return rows, issues

    def test_two_sessions_across_both_transitions(self):
        data = transitions()
        rows, issues = self.parse(data, zone=ZONE)
        self.assertEqual([time for time, _ in rows], [
            "2025-03-09T06:59:59.0000000Z", None, "2025-03-09T07:00:00.0000000Z",
            "2025-11-02T04:59:59.0000000Z", None, "2025-11-02T07:00:00.0000000Z"])
        fields = [d for _, d in rows]
        self.assertEqual([d.get("UTC offset") for d in fields], ["-05:00", None, "-04:00", "-04:00", None, "-05:00"])
        self.assertEqual([d["Local time status"] for d in fields],
                         ["Unique", "Skipped", "Unique", "Unique", "Ambiguous", "Unique"])
        self.assertNotIn("UTC candidates", fields[1])
        self.assertEqual(fields[4]["UTC candidates"], CANDIDATES)
        self.assertEqual(len(issues), 2)
        for i, name in ((1, "Skipped"), (4, "Ambiguous")):
            detail = fields[i]
            offset = data.index(raw(marker(detail["Recorded time"]), "utf-16-le"))
            self.assertEqual(detail["Byte offset"], offset)
            self.assertEqual(detail["Session offset"], fields[i-1]["Byte offset"])
            self.assertIn(f"byte offset {offset}: {name}", " ".join(issues))
            self.assertEqual(detail["Recorded precision"], "second")
            self.assertEqual(detail["IANA zone"], ZONE)
            self.assertTrue(detail["Timezone database"])
            self.assertIn("analyst-supplied", detail["Time basis"])
        self.assertNotEqual(fields[1]["Session offset"], fields[4]["Session offset"])
        fixed, warnings = self.parse(data, utc_offset="-03:30")
        self.assertFalse(warnings)
        self.assertEqual(fixed[1][0], "2025-03-09T06:00:00.0000000Z")
        self.assertEqual(fixed[4][0], "2025-11-02T05:00:00.0000000Z")
        self.assertNotIn("IANA zone", fixed[1][1])

    def test_non_hour_offsets_and_invalid_session(self):
        data = raw(header(stamp="20250406014500") + footer(stamp="20251005021500"))
        rows, _ = self.parse(data, zone="Australia/Lord_Howe")
        self.assertEqual([c["UTC offset"] for c in rows[0][1]["UTC candidates"]], ["+11:00", "+10:30"])
        self.assertEqual(rows[1][1]["Local time status"], "Skipped")
        rows, issues = self.parse(raw(header() + header(stamp="20250231000000") + marker() + footer()),
                                  zone="Asia/Kathmandu")
        self.assertTrue(issues)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "2025-08-01T02:15:00.0000000Z")
        self.assertEqual(rows[0][1]["UTC offset"], "+05:45")

    def test_transcript_citations_retain_header_context_without_body_text(self):
        rows, _ = self.parse(transitions(), zone=ZONE)
        for _, details in rows:
            source = report.source_citations(case.TRANSCRIPTS, details)
            clock = source["clock"]
            for key in ("Machine", "PID", "Encoding", "Recorded time", "Time basis", "Recorded precision",
                        "Session offset", "Byte offset", "Line", "IANA zone", "Timezone database"):
                self.assertEqual(clock[key], details[key])
            self.assertIn("command writer", clock["PID role"])
            self.assertNotIn("Host executable", clock)
            self.assertNotIn("DO-NOT-RETAIN", json.dumps(source))
            fields = dict(report.citation_fields(dict(kind=case.TRANSCRIPTS, **source)))
            if details["Local time status"] == "Ambiguous":
                for i, candidate in enumerate(CANDIDATES, 1):
                    self.assertIn(candidate["UTC"], fields[f"UTC candidate {i}"])
            else:
                self.assertNotIn("UTC candidate 1", fields)

    def test_transcript_citation_rejects_invalid_host_context(self):
        for pid in (0, 2**32, True, [], {}):
            clock = report.transcript_clock(case.TRANSCRIPTS, {
                "Machine": " ", "PID": pid, "Encoding": "unsupported", "Recorded precision": "second"})
            self.assertEqual(clock, {"Recorded precision": "second"})

    def test_valid_local_time_outside_utc_range_keeps_session(self):
        for options in ({"zone": "America/New_York"}, {"utc_offset": "-03:00"}):
            rows, issues = self.parse(raw(header(stamp="99991231235959") + footer()), **options)
            self.assertIsNone(rows[0][0])
            self.assertEqual(rows[0][1]["Local time status"], "Outside UTC range")
            self.assertEqual(rows[1][1]["Session offset"], rows[0][1]["Session offset"])
            self.assertIn("outside the supported UTC range", issues[0])

    def test_invalid_rules_and_no_silent_fallback(self):
        for zone in (False, 1, [], "", "america/new_york", "localtime", "../UTC", "/etc/localtime", "A\\B"):
            with self.subTest(zone=zone), self.assertRaises(ValueError):
                self.parse(transitions(), zone=zone)
        with TemporaryDirectory() as folder, patch.object(transcripts.resources, "files", side_effect=FileNotFoundError):
            transcripts._rules.cache_clear()
            source = Path(folder) / "input"
            source.mkdir()
            (source / FILENAME).write_bytes(transitions())
            output = Path(folder) / "case.sqlite"
            with closing(Manager(Path(folder), recent_limit=0)) as manager:
                selection = manager.inspect(str(source), "folder")
                self.assertEqual(selection["transcript_zones"], [])
            with self.assertRaisesRegex(ValueError, "timezone data unavailable"):
                case.build(source, output, transcript_zone=ZONE)
            self.assertFalse(output.exists())
            for offset in (None, "+05:45"):
                rows, _ = self.parse(transitions(), utc_offset=offset)
                self.assertEqual(sum(bool(t) for t, _ in rows), 6 if offset else 0)

    def test_image_import_and_memory_scope(self):
        data = raw([FRAME, "Windows PowerShell transcript start", "Start time: 20251102013000",
                    "Machine: LAB", "Username: User", "Process ID: 7", "Host Application: pwsh", FRAME]
                   + footer(stamp="20251102020000"))
        disk = zone_disk(zone_record(resident(data, name=""), target=FILENAME))
        with TemporaryDirectory() as folder:
            image = Path(folder) / "synthetic.dd"
            image.write_bytes(disk)
            path = Path(folder) / "image.sqlite"
            with self.assertRaisesRegex(ValueError, "transcript offset or zone"):
                case.build(image, path, fmt="memory", transcript_zone=ZONE)
            case.build(image, path, transcript_zone=ZONE)
            with closing(readonly(path)) as db:
                end, repeated = timeline.page(db, {"activity": "transcript"})["records"]
                self.assertEqual(end["time"], "2025-11-02T07:00:00.0000000Z")
                self.assertIsNone(repeated["time"])
                self.assertEqual(json.loads(repeated["details"])["UTC candidates"], CANDIDATES)
                self.assertEqual(repeated["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(image.read_bytes(), disk)

    def test_filters_notes_and_exports(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "input"
            source.mkdir()
            data = transitions()
            (source / FILENAME).write_bytes(data)
            old = root / "undated.sqlite"
            case.build(source, old)
            before = old.read_bytes()
            index = root / "rules.sqlite"
            with closing(Manager(root, recent_limit=0)) as manager:
                selection = manager.inspect(str(source), "folder")
                names = selection["transcript_zones"]
                self.assertIn(ZONE, names)
                self.assertEqual(names, sorted(set(names)))
                self.assertNotIn("localtime", names)
                args = dict(key=selection["key"], title="rules", directory=str(root), transcript_zone=ZONE, command_lines=True)
                with self.assertRaisesRegex(ValueError, "either"):
                    manager.action("create", dict(args, transcript_offset="+00:00"))
                manager.action("create", args)
                manager.worker.join(10)
                self.assertEqual(manager.job["state"], "done", manager.job["message"])
            filters = {"activity": "transcript", "pid": "77", "principal": "Avery"}
            with closing(readonly(index)) as db:
                inventory, = case.summary(db)["sources"]
                with closing(sqlite3.connect(":memory:")) as legacy:
                    db.backup(legacy)
                    legacy.execute("ALTER TABLE source_clocks RENAME TO transcript_clocks")
                    self.assertEqual(case.summary(legacy)["sources"][0]["transcript_clock"],
                                     inventory["transcript_clock"])
                self.assertEqual((inventory["n"], inventory["undated"], inventory["issues"]), (6, 2, 2))
                for options, dated, undated in ((filters, 4, 2), (dict(filters, time_scope="undated"), 0, 2),
                                                (dict(filters, time_scope="dated"), 4, 0),
                                                (dict(filters, start="2025-11-02T05:00:00"), 1, 0)):
                    hist = timeline.histogram(db, options)
                    self.assertEqual((hist["dated"], hist["undated"]), (dated, undated))
                    page = timeline.page(db, options)["records"]
                    records = json.loads(b"".join(timeline.export(db, options, "json")))["records"]
                    csv_data = b"".join(timeline.export(db, options, "csv")).decode("utf-8-sig")
                    table = list(csv.DictReader(io.StringIO(csv_data)))
                    self.assertEqual([r["id"] for r in page], [r["id"] for r in records])
                    self.assertEqual([int(r["id"]) for r in table], [r["id"] for r in records])
                    self.assertEqual([json.loads(r["details"]) for r in table], [r["details"] for r in records])
                    self.assertEqual(len(records), dated + undated)
                    self.assertTrue(all(r["time"] for r in records[:dated]))
                    self.assertFalse(any(r["time"] for r in records[dated:]))
                    if undated:
                        repeated = next(r for r in records if "UTC candidates" in r["details"])
            self.assertEqual(repeated["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(repeated["details"]["UTC candidates"], CANDIDATES)
            preview = assistant._record(repeated, {"details": True, "paths": True})
            self.assertEqual(set(preview["details"]), {"PID", "Line", "Byte offset", "Session offset"})
            with patch.object(timeline, "PAGE_SIZE", 4):
                first = combined.page([old, index], filters, None)
                self.assertTrue(first["more"])
                self.assertTrue(all(r["time"] and r["case_index"] == 1 for r in first["records"]))
                second = combined.page([old, index], dict(filters, offset=4), None)
                self.assertTrue(all(r["time"] is None for r in second["records"]))
            bounded = combined.page([old, index], dict(filters, start="2025-11-02T05:00:00"), None)
            self.assertEqual([r["time"] for r in bounded["records"]], ["2025-11-02T07:00:00.0000000Z"])
            book = notebook.Notebook(root)
            book.save(index, repeated["id"], "Verify both instants")
            saved = dict(filters, scope="findings", time_scope="undated")
            result = combined.page([old, index], saved, lambda _: book)
            self.assertEqual(len(result["records"]), 1)
            dated = dict(saved, time_scope="dated")
            self.assertEqual(combined.page([old, index], dated, lambda _: book)["records"], [])
            with self.assertRaises(ValueError):
                combined.page([old, index], dict(saved, end="2025-11-02T07:00:00"), lambda _: book)
            with self.assertRaises(ValueError):
                b"".join(combined.export([old, index], dated, lambda _: book, "json", result["fingerprint"]))
            for fmt in ("json", "csv"):
                output = b"".join(combined.export([old, index], saved, lambda _: book,
                                                  fmt, result["fingerprint"]))
                self.assertIn(b"Verify both instants", output)
                for item in CANDIDATES:
                    self.assertIn(item["UTC"].encode(), output)
            self.assertEqual(book.list(index)["findings"][0]["record"], repeated)
            html = report.render(book.report(index)).decode()
            self.assertIn("4 dated · 2 undated", html)
            self.assertIn("Local clock and frame", html)
            for i, candidate in enumerate(CANDIDATES, 1):
                self.assertIn(f"UTC candidate {i}", html)
                self.assertIn(f"{candidate['UTC']} (offset {candidate['UTC offset']})", html)
            legacy = book.report(index)
            legacy["case"]["sources"][0].pop("undated")
            self.assertNotIn("4 dated", report.render(legacy).decode())
            self.assertNotIn("DO-NOT-RETAIN", html)
            self.assertEqual(old.read_bytes(), before)
            self.assertEqual((source / FILENAME).read_bytes(), data)
            self.assertNotIn(b"DO-NOT-RETAIN", index.read_bytes())
