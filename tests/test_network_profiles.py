"""Synthetic NetworkList snapshots, local clocks, replay and redaction."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, investigation, network_profiles as profiles,
                    notebook, report, sample_registry as reg, timeline)
from strata.manager import readonly
from tests.test_registry_comparison import transaction
from tests.test_registry_recovery_images import recovery_disk


def parse(keys, check=lambda: None):
    rows, warnings = [], []
    profiles.read(BytesIO(reg.hive(keys)), lambda *row: rows.append(row), warnings.append, check=check)
    return rows, warnings


class NetworkProfileTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "hives"
        self.folder.mkdir()
        self.db = self.root / "network.sqlite"
        self.args = {"activity": "network-profiles"}

    def test_case_preserved_without_timezone_assumptions(self):
        raw = reg.network_values()
        key = reg.NETWORK_KEY.lower()
        rows, warnings = parse({key: {k.swapcase(): v for k, v in raw.items()}})
        self.assertFalse(warnings)
        (name, action, locator, details), = rows
        self.assertEqual((name, action, locator), ("Example / Guest", profiles.ACTION, key))
        self.assertIn("dATEcREATED", details["Value names"])
        self.assertEqual(details["Category code"], 0)
        self.assertEqual(details["DateCreated"], "2025-03-09T02:30:00.000")
        self.assertEqual(details["DateLastConnected"], "2025-11-02T01:30:00.123")
        for field in profiles.DATES:
            self.assertEqual(details[field+" SYSTEMTIME"], raw[field].hex())
            self.assertIn("offset unknown", details[field+" status"])
        self.assertNotIn("OMIT_TOKEN", str(rows))
        self.assertTrue(profiles.match(action, None, key, name, details, name))
        for bad in ({"Registry key": "other"}, {"Profile GUID": "invalid"}, {"Computer": "other"}):
            self.assertFalse(profiles.match(action, None, key, name, {**details, **bad}, name))

    def test_bad_readings_do_not_hide_valid_sibling_values(self):
        for value, status in ((b"\0"*16, "All zero"), (b"\xff"*16, "Invalid calendar"),
                              (pack("<8H", 2023, 2, 3, 29, 0, 0, 0, 0), "Invalid calendar"),
                              (pack("<8H", 2024, 2, 4, 29, 0, 0, 0, 1000), "Invalid calendar"),
                              (b"x"*15, "Unsupported"), (b"x"*17, "Unsupported"), ("x"*7, "Unsupported")):
            with self.subTest(status=status):
                values = dict(reg.network_values(), DateCreated=value, ProfileName="x\0bad", Category=b"bad!")
                rows, warnings = parse({reg.NETWORK_KEY: values})
                (name, _, _, fields), = rows
                self.assertEqual(name, fields["Profile GUID"])
                self.assertNotIn("ProfileName", fields)
                self.assertNotIn("Category code", fields)
                self.assertNotIn("DateCreated", fields)
                self.assertIn(status, fields["DateCreated status"])
                self.assertEqual(fields["DateLastConnected"], "2025-11-02T01:30:00.123")
                self.assertEqual("DateCreated SYSTEMTIME" in fields, status != "Unsupported")
                self.assertTrue(warnings)
        wrong = pack("<8H", 2024, 2, 1, 29, 23, 59, 59, 999)
        rows, warnings = parse({reg.NETWORK_KEY: {"DateCreated": wrong}})
        fields = rows[0][-1]
        self.assertEqual(fields["DateCreated"], "2024-02-29T23:59:59.999")
        self.assertIn("weekday", fields["DateCreated status"])
        self.assertIn("weekday", str(warnings))
        self.assertEqual(fields["DateLastConnected status"], "Missing")

    def test_ambiguous_keys_and_limits(self):
        values = reg.network_values()
        key = reg.NETWORK_KEY[:-2]+"a}"
        other = reg.NETWORK_KEY[:-2]+"A}"
        for keys in ({key: values, other: values},
                     {key: dict(values, profilename="other")}, {profiles.KEY_PATH+"\\invalid": values}):
            rows, warnings = parse(keys)
            self.assertFalse(rows)
            self.assertTrue(warnings)
        for attr in ("LIMIT", "VALUE_LIMIT"):
            with patch.object(profiles, attr, 0):
                rows, warnings = parse({key: values})
                self.assertFalse(rows)
                self.assertTrue(warnings)
        with self.assertRaises(case.ImportCancelled):
            parse({key: values}, lambda: (_ for _ in ()).throw(case.ImportCancelled()))
        self.assertFalse(parse({r"Other\Profiles": values})[0])

    def test_folder_and_disk_replay(self):
        files = transaction("SOFTWARE", reg.network_profiles(), reg.network_profiles(last_hour=3))
        for name, data in files.items():
            (self.folder / name).write_bytes(data)
        raw = recovery_disk({**files, "SYSTEM": reg.system(), "NTUSER.DAT": reg.ntuser()})
        disk = self.root / "disk.raw"
        disk.write_bytes(raw)
        for source in (disk, self.folder):
            dest = self.root / (source.name+".sqlite")
            info = case.build(source, dest)
            item, = [s for s in info["sources"] if s["kind"] == profiles.KIND]
            self.assertEqual((item["n"], item["undated"], item["issues"]), (1, 1, 0))
            self.assertEqual(item["registry"]["comparison"]["changed"], 1)
            with closing(readonly(dest)) as db:
                row, = timeline.page(db, self.args)["records"]
                self.assertIsNone(row["time"])
                self.assertEqual(row["name"], "Example / Guest")
                self.assertEqual(row["sha256"], sha256(files["SOFTWARE"]).hexdigest())
                fields = json.loads(row["details"])
                self.assertEqual(fields["Registry view"], "Replayed")
                self.assertEqual(fields["DateLastConnected"], "2025-11-02T03:30:00.123")
                self.assertEqual(fields["Main hive fields"]["DateLastConnected"], "2025-11-02T01:30:00.123")
                self.assertIn("Key last write FILETIME", fields)
                self.assertEqual(fields["Applied Registry logs"][0]["sha256"], sha256(files["SOFTWARE.LOG2"]).hexdigest())
                self.assertNotIn(b"OMIT_TOKEN", dest.read_bytes())
                self.assertEqual(timeline.histogram(db, self.args)["undated"], 1)
                for args in ({"time_scope": "dated"}, {"start": "2020-01-01T00:00"}, {"activity": "network"},
                             {"activity": "launch"}, {"activity": "tasks"}, {"computer": "Guest"}):
                    self.assertFalse(timeline.page(db, {**self.args, "kind": profiles.KIND, **args})["records"])
                subset = dict(self.args, q="Guest", time_scope="undated")
                saved, = json.loads(b"".join(timeline.export(db, subset, "json")))["records"]
                csv_raw = b"".join(timeline.export(db, subset, "csv")).decode("utf-8-sig")
                csv_row, = csv.DictReader(StringIO(csv_raw))
                self.assertEqual(saved["details"], json.loads(csv_row["details"]))
                self.assertEqual(saved["details"], fields)
            trace, = investigation.scan([dest], "network-profiles", "Example / Guest")["records"]
            self.assertEqual(trace["details"]["Recovered hive SHA-256"], fields["Recovered hive SHA-256"])
            self.assertEqual(trace["details"]["Applied Registry logs"], fields["Applied Registry logs"])
            self.assertIsNone(trace["host"])
            main = self.root / (source.name+".main.sqlite")
            case.build(source, main, registry_replay=False)
            original, = investigation.scan([main], "network-profiles")["records"]
            self.assertEqual(original["details"]["DateLastConnected"], "2025-11-02T01:30:00.123")
        self.assertEqual(disk.read_bytes(), raw)
        for name, data in files.items():
            self.assertEqual((self.folder / name).read_bytes(), data)

    def test_equal_labels_remain_separate_and_masked(self):
        label = "Example <Guest> / 1"
        paths = [self.db, self.root / "second.sqlite"]
        for index, path in enumerate(paths):
            key = reg.NETWORK_KEY[:-2] + ("a}" if not index else "b}")
            fields = dict(reg.network_values(), ProfileName=label)
            (self.folder / "SOFTWARE").write_bytes(reg.hive({key: fields}))
            case.build(self.folder, path)
        before = [p.read_bytes() for p in paths]
        notes = notebook.Notebook(self.root / "library")
        trace = investigation.scan(paths, "network-profiles", label)
        self.assertEqual(len(trace["records"]), 2)
        for i, row in enumerate(trace["records"]):
            self.assertEqual(row["case_index"], i)
            self.assertIsNone(row["time"])
            self.assertFalse(row["stages"])
            guid = row["details"]["Profile GUID"]
            self.assertEqual(len(investigation.scan(paths, "network-profiles", guid.upper())["records"]), 1)
            notes.save(paths[i], row["id"], "Check clock")
            for args in ({"scope": "findings"}, {"scope": "timeline", "filters": self.args,
                                               "paths": True, "details": True}):
                masked = json.dumps(assistant.preview(paths[i], notes, args))
                for term in ("Guest", guid, "Check clock", "DateCreated", "OMIT_TOKEN"):
                    self.assertNotIn(term, masked)
        self.assertFalse(investigation.scan(paths, "network-profiles", label.lower())["records"])
        self.assertFalse(investigation.scan(paths, "network-profiles", start="2020-01-01T00:00")["records"])
        args = dict(self.args, time_scope="undated", scope="findings")
        page = combined.page(paths, args, lambda _: notes)
        self.assertEqual(len(page["records"]), 2)
        for fmt in ("csv", "json"):
            output = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            for marker in (b"Check clock", b"DateLastConnected SYSTEMTIME", b"01:30:00.123"):
                self.assertIn(marker, output)
            self.assertNotIn(b"OMIT_TOKEN", output)
        html = report.render(notes.report(self.db))
        self.assertIn(b"Main hive SHA-256", html)
        self.assertIn(b"Check clock", html)
        self.assertIn(b"DateCreated SYSTEMTIME", html)
        self.assertNotIn(b"<Guest>", html)
        self.assertEqual(before, [p.read_bytes() for p in paths])
