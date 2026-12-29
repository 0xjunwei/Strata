"""Only generated timezone configuration. Clock settings never supply conversion rules."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, clock_settings as zones, combined, investigation, notebook, sample_registry, timeline
from strata.manager import readonly

KEY = r"ControlSet002\Control\TimeZoneInformation"
LABEL = "Nepal Standard Time"


def system(values=None):
    return sample_registry.hive({
        "Select": {"Current": 2},
        r"ControlSet001\Control\TimeZoneInformation": {"TimeZoneKeyName": "OMIT_TOKEN"},
        KEY: values if values is not None else {
            "TimeZoneKeyName": LABEL + "\0"*4, "Bias": 2**32-345, "ActiveTimeBias": 2**32-345,
            "DaylightBias": 2**32-60, "StandardBias": 0, "DynamicDaylightTimeDisabled": 1,
            "StandardName": "OMIT_TOKEN",
        },
    })


def fixtures():
    frame = "*"*22
    transcript = "\r\n".join((frame, "PowerShell transcript start", "Start time: 20251102013000",
                               "Machine: SYNTH", "Username: Analyst", "Process ID: 33",
                               "Host Application: pwsh OMIT_TOKEN", frame, "OMIT_TOKEN", frame,
                               "PowerShell transcript end", "End time: 20251102023000", frame))
    return {"windows": {"SYSTEM": system(), "PowerShell_transcript.SYNTH.txt": transcript.encode("utf-8-sig")},
            "linux": {"etc/timezone": b"# OMIT_TOKEN\r\n  Asia/Kathmandu\t\r\n", "other/timezone": b"OMIT_TOKEN\n"}}


def parse(reader, raw):
    rows, errors = [], []
    reader(BytesIO(raw), lambda *args: rows.append(args), errors.append, check=lambda: None)
    return rows, errors


class ZoneReaders(unittest.TestCase):
    def test_linux_name_is_literal_and_bounded(self):
        for key in ("Etc/GMT+5", "UTC", "Unknown/Local", "Asia/Kathmandu"):
            raw = b"# ignored\r\n\t" + key.encode() + b"\r\n"
            rows, errors = parse(zones.linux, raw)
            self.assertFalse(errors)
            (name, action, locator, fields), = rows
            self.assertEqual(name, key)
            self.assertEqual(fields["Byte offset"], raw.index(key.encode()))
            self.assertTrue(zones.verified(zones.LINUX, action, None, locator, name, fields))
            self.assertFalse(zones.verified(zones.LINUX, action, None, "Line 1", name, fields))
        for raw in (b"", b"# no name\n", b"UTC\nUTC\n", b"../UTC", b"/UTC", b"A//B", b"UTC\0",
                    b"UTC junk", b"TZ=UTC", b"A"*129, b"\xff", b"UTC\n#" + b"x"*zones.MAX_BYTES):
            with self.subTest(prefix=raw[:15]):
                rows, errors = parse(zones.linux, raw)
                self.assertTrue(errors)
                self.assertEqual(rows, [])

    def test_windows_unique_control_and_literal_fields(self):
        rows, errors = parse(zones.windows, system())
        self.assertFalse(errors)
        (name, action, locator, fields), = rows
        self.assertEqual((name, locator), (LABEL, KEY + " · TimeZoneKeyName"))
        self.assertEqual(fields["Bias (minutes)"], -345)
        self.assertEqual(fields["ActiveTimeBias (minutes)"], -345)
        self.assertEqual(fields["DaylightBias (minutes)"], -60)
        self.assertEqual(fields["StandardBias (minutes)"], 0)
        self.assertEqual(fields["DynamicDaylightTimeDisabled"], 1)
        self.assertTrue(zones.verified(zones.WINDOWS, action, None, locator, name, fields))
        for k, value in (("Select Current", 1), ("Control set", None), ("Registry key", KEY+"x"),
                         ("Setting", "StandardName"), ("Declared timezone", "UTC")):
            self.assertFalse(zones.verified(zones.WINDOWS, action, None, locator, name, {**fields, k: value}))
        self.assertNotIn("OMIT_TOKEN", json.dumps(rows))

    def test_ambiguous_and_invalid_settings(self):
        for raw in (system({"TimeZoneKeyName": b"bad"}), system({"TimeZoneKeyName": 12}),
                    system({"Bias": 300}), system({"TimeZoneKeyName": "UTC\0OMIT_TOKEN"}),
                    system({"TimeZoneKeyName": "UTC", "TIMEZONEKEYNAME": "Another"}),
                    sample_registry.hive({"Select": {"Current": 1, "current": 2}, KEY: {"TimeZoneKeyName": "UTC"}}),
                    sample_registry.hive({"Select": {"Current": 3}, KEY: {"TimeZoneKeyName": "UTC"}})):
            rows, errors = parse(zones.windows, raw)
            self.assertTrue(errors)
            self.assertEqual(rows, [])
        rows, errors = parse(zones.windows, system({"TimeZoneKeyName": "UTC", "Bias": b"abcd",
                                                  "DynamicDaylightTimeDisabled": 2}))
        self.assertEqual(len(errors), 2)
        self.assertNotIn("Bias (minutes)", rows[0][-1])
        self.assertNotIn("DynamicDaylightTimeDisabled", rows[0][-1])


class ZoneCases(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = []
        self.book = notebook.Notebook(self.root / "notes")
        self.raw = fixtures()
        for label, files in self.raw.items():
            for name, raw in files.items():
                file = self.root / label / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(raw)
            path = self.root / (label + ".sqlite")
            with patch.object(case.transcripts, "_rules", side_effect=AssertionError("Inferred zone")):
                case.build(self.root / label, path)
            self.paths.append(path)

    def test_configuration_cannot_date_or_override_transcript(self):
        with closing(readonly(self.paths[0])) as db:
            self.assertEqual(timeline.histogram(db, {"activity": "transcript"})["dated"], 0)
        for kw, expected in (({"transcript_zone": "America/New_York"}, 1), ({"transcript_offset": "+05:45"}, 2)):
            out = self.root / f"explicit-{expected}.sqlite"
            case.build(self.root / "windows", out, **kw)
            with closing(readonly(out)) as db:
                self.assertEqual(timeline.histogram(db, {"activity": "transcript"})["dated"], expected)
                self.assertEqual(timeline.histogram(db, {"activity": "timezone-setting"})["undated"], 1)
                data = b"".join(timeline.export(db, {"activity": "transcript"}, "json"))
                self.assertNotIn(b"OMIT_TOKEN", data)
                if expected == 1:
                    self.assertIn(b"UTC candidates", data)

    def test_trace_filters_and_masked_previews(self):
        result = investigation.scan(self.paths, "timezones")
        self.assertEqual([r["path"] for r in result["records"]], [LABEL, "Asia/Kathmandu"])
        self.assertNotIn("OMIT_TOKEN", json.dumps(result))
        self.assertNotIn("OMIT_TOKEN", investigation.export_csv(result).decode())
        self.assertIn("No timestamps were converted", result["limits"])
        self.assertEqual(len(investigation.scan(self.paths, "timezones", LABEL)["records"]), 1)
        self.assertFalse(investigation.scan(self.paths, "timezones", "nepal standard time")["records"])
        self.assertFalse(investigation.scan(self.paths, "timezones", start="2020-01-01T00:00:00")["records"])
        for r in result["records"]:
            raw = list(self.raw.values())[r["case_index"]][r["source"]]
            self.assertEqual(r["sha256"], sha256(raw).hexdigest())
            self.assertIsNone(r["time"])
            args = dict(scope="timeline", filters={"activity": "timezone-setting"}, paths=True)
            path = self.paths[r["case_index"]]
            hidden = assistant.preview(path, self.book, args)
            self.assertEqual(hidden["matched"], 1)
            self.assertNotIn(r["path"], json.dumps(hidden))
            shown = assistant.preview(path, self.book, dict(args, details=True))
            self.assertIn(r["path"], json.dumps(shown))

    def test_combined_notes_and_exports_are_read_only(self):
        before = [sha256(p.read_bytes()).digest() for p in self.paths]
        args = {"activity": "timezone-setting"}
        books = lambda _: self.book
        self.assertFalse(combined.page(self.paths, dict(args, time_scope="dated"), books)["records"])
        page = combined.page(self.paths, args, books)
        self.assertEqual(len(page["records"]), 2)
        row = page["records"][0]
        self.book.save(self.paths[0], row["id"], "Check the active zone separately")
        for scope, count in (("events", 2), ("findings", 1)):
            filters = dict(args, scope=scope)
            page = combined.page(self.paths, filters, books)
            self.assertEqual(len(page["records"]), count)
            for fmt in ("csv", "json"):
                body = b"".join(combined.export(self.paths, filters, books, fmt, page["fingerprint"]))
                self.assertNotIn(b"OMIT_TOKEN", body)
                self.assertEqual(b"Check the active zone" in body, scope == "findings")
                rows = json.loads(body)["records"] if fmt == "json" else list(csv.DictReader(StringIO(body.decode("utf-8-sig"))))
                self.assertEqual([(r["sha256"], r["locator"]) for r in rows],
                                 [(r["sha256"], r["locator"]) for r in page["records"]])
        self.assertEqual(before, [sha256(p.read_bytes()).digest() for p in self.paths])
