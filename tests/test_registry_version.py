"""Synthetic SOFTWARE declarations, matching, provenance and redaction."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import plistlib
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import (assistant, case, combined, indicators, investigation, notebook, observables,
                    registry_version as version, report, sample_registry as reg, sample_unix, timeline)
from strata.manager import readonly
from tests.test_registry_comparison import transaction
from tests.test_registry_recovery_images import recovery_disk


def software(build):
    return reg.hive({version.KEY: {"ProductName": "Example OS", "DisplayVersion": "24H2",
                                  "EditionID": "Professional", "InstallationType": "Client",
                                  "CurrentBuild": build, "CurrentBuildNumber": build, "UBR": 0,
                                  "RegisteredOwner": "OMIT_TOKEN", "ProductId": "OMIT_TOKEN",
                                  "InstallDate": 1520000000}})


def parse(data, check=lambda: None):
    rows, warnings = [], []
    version.read(BytesIO(data), lambda *row: rows.append(row), warnings.append, check=check)
    return rows, warnings


class VersionReader(unittest.TestCase):
    def test_preserve_exact_spelling_disagreement_and_key_ticks(self):
        fields = {"productname": "Example édition", "CurrentBuild": "01234", "CURRENTBUILDNUMBER": "1235",
                  "ubr": 0xffffffff, "Other": "OMIT_TOKEN"}
        ticks = 134177802600000001
        rows, warnings = parse(reg.hive({version.KEY.lower(): fields}, timestamp=ticks))
        self.assertIn("differ", str(warnings))
        (target, action, locator, data), = rows
        self.assertEqual((target, action, locator), ("Example édition", version.ACTION, version.KEY.lower()))
        self.assertEqual(data["Value names"], "productname, CurrentBuild, CURRENTBUILDNUMBER, ubr")
        self.assertEqual(data["Key last write FILETIME"], str(ticks))
        self.assertTrue(data["Key last write (UTC)"].endswith(".0000001Z"))
        self.assertEqual(data["Time status"], "Undated")
        self.assertEqual(data["UBR"], 0xffffffff)
        self.assertEqual((data["CurrentBuild"], data["CurrentBuildNumber"]), ("01234", "1235"))
        self.assertNotIn("OMIT_TOKEN", str(rows))
        self.assertTrue(version.verified_fields(action, None, locator, target, data))
        for key, val in (("Value names", "ProductName"), ("UBR", True), ("Computer", "desk"),
                         ("ProductName", "Other"), ("Registry key", "wrong"), ("Time status", "Dated")):
            self.assertFalse(version.verified_fields(action, None, locator, target, {**data, key: val}))

    def test_reject_ambiguous_keys_values_and_unrelated_paths(self):
        for keys in ({version.KEY: {"ProductName": "X", "productname": "Y"}},
                     {version.KEY: {"ProductName": "X"}, version.KEY.lower(): {"ProductName": "Y"}}):
            rows, warnings = parse(reg.hive(keys))
            self.assertFalse(rows)
            self.assertTrue(warnings)
        for data in (reg.hive({r"Other\CurrentVersion": {"ProductName": "X"}}),
                     reg.hive({version.KEY: {"UBR": 7}}), reg.software(), b"bad"):
            self.assertFalse(parse(data)[0])

    def test_malformed_values_and_independent_build_only_fallback(self):
        for bad in ("", "with\0tail", " trailing ", "x"*129, "a\nb", b"binary", 42):
            fields = {"ProductName": bad, "CurrentBuild": "1.2", "CurrentBuildNumber": "007", "UBR": "3"}
            rows, warnings = parse(reg.hive({version.KEY: fields}))
            self.assertEqual(len(warnings), 3)
            self.assertEqual(rows[0][0], "007")
            self.assertEqual(rows[0][3]["Value names"], "CurrentBuildNumber")
        for bad in ("-1", "１２", "1"*11, "%BUILD%", b"12"):
            rows, warnings = parse(reg.hive({version.KEY: {"CurrentBuild": bad}}))
            self.assertFalse(rows)
            self.assertTrue(warnings)
        broken = software("12345").replace(b"E\0x\0", b"\0\xd8x\0")
        rows, warnings = parse(broken)
        self.assertTrue(warnings)
        self.assertNotIn("ProductName", rows[0][3])

    def test_undated_even_with_unrepresentable_clock_and_cancel(self):
        rows, warnings = parse(reg.hive({version.KEY: {"ProductName": "Desk"}}, timestamp=2**64-1))
        self.assertTrue(warnings)
        self.assertEqual(rows[0][3]["Key last write FILETIME"], str(2**64-1))
        self.assertNotIn("Key last write (UTC)", rows[0][3])

        def cancel():
            nonlocal calls
            calls += 1
            if calls == 6:
                raise InterruptedError

        calls = 0
        with self.assertRaises(InterruptedError):
            parse(software("1234"), cancel)


class VersionReview(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "win"
        self.dest = self.root / "windows.sqlite"
        self.files = transaction("SOFTWARE", software("26000"), software("26100"))
        for name, data in self.files.items():
            sample_unix.put(self.folder, name, data)
        self.main, self.log = [sha256(self.files[k]).hexdigest() for k in ("SOFTWARE", "SOFTWARE.LOG2")]
        self.query = {"activity": "os-version"}

    def test_transaction_replay_and_main_only_from_folder_and_disk(self):
        disk = self.root / "disk.raw"
        raw = recovery_disk({**self.files, "SYSTEM": reg.system(), "NTUSER.DAT": reg.ntuser()})
        disk.write_bytes(raw)
        for source in (self.folder, disk):
            dest = self.root / (source.name + ".sqlite")
            case.build(source, dest)
            self.assertNotIn(b"OMIT_TOKEN", dest.read_bytes())
            with closing(readonly(dest)) as db:
                info, = [s for s in case.summary(db)["sources"] if s["kind"] == version.KIND]
                self.assertEqual(info["registry"]["comparison"]["changed"], 1)
                derived = info["registry"]["derived_sha256"]
                self.assertEqual(len({derived, self.log, self.main}), 3)
                row, = timeline.page(db, self.query)["records"]
                self.assertEqual(row["sha256"], self.main)
                self.assertIsNone(row["time"])
                data = json.loads(row["details"])
                self.assertEqual(data["Main hive fields"]["CurrentBuild"], "26000")
                self.assertEqual(data["CurrentBuild"], "26100")
                self.assertNotIn("InstallDate", data)
                for args in ({"time_scope": "dated"}, {"start": "2025-01-01T00:00"}, {"activity": "launch"}):
                    self.assertFalse(timeline.page(db, {**self.query, "kind": version.KIND, **args})["records"])
                for fmt in ("csv", "json"):
                    payload = b"".join(timeline.export(db, self.query, fmt))
                    for marker in (self.main, derived, self.log, "26000", "26100", "SOFTWARE.LOG2"):
                        self.assertIn(marker.encode(), payload)
            trace = investigation.scan([dest], "releases", "26100")
            record, = trace["records"]
            self.assertEqual(record["matches"], {"CurrentBuild": "26100", "CurrentBuildNumber": "26100"})
            self.assertEqual(record["details"]["Applied Registry logs"][0]["sha256"], self.log)
            self.assertEqual(record["details"]["Registry view"], "Replayed")
            for marker in (self.main, derived, self.log, "SOFTWARE.LOG2", "26100"):
                self.assertIn(marker.encode(), investigation.export_csv(trace))
            self.assertFalse(investigation.scan([dest], "releases", "26000")["records"])
            original = dest.with_suffix(".main.sqlite")
            case.build(source, original, registry_replay=False)
            record, = investigation.scan([original], "releases", "26000")["records"]
            self.assertEqual(record["details"]["Registry view"], "No replay recorded")
            self.assertNotIn("Applied Registry logs", record["details"])
        self.assertEqual(disk.read_bytes(), raw)
        for name, data in self.files.items():
            self.assertEqual((self.folder / name).read_bytes(), data)

    def test_cross_case_filters_masking_and_findings(self):
        case.build(self.folder, self.dest)
        before = self.dest.read_bytes()
        paths = [self.dest]
        notes = notebook.Notebook(self.root / "notes")
        for folder, name, raw in (
                ("linux", "etc/os-release", b'NAME="Example OS"\nVERSION_ID=02.5\n'),
                ("mac", "System/Library/CoreServices/SystemVersion.plist",
                 plistlib.dumps({"ProductName": "Example OS", "ProductVersion": "14.2"}))):
            sample_unix.put(self.root / folder, name, raw)
            dest = self.root / (folder + ".sqlite")
            case.build(self.root / folder, dest)
            paths.append(dest)
        result = investigation.scan(paths, "releases", "Example OS")
        self.assertEqual(len(result["records"]), 3)
        for row in result["records"]:
            self.assertTrue(row["time"] is None and not row["host"] and not row["stages"])
            notes.save(paths[row["case_index"]], row["id"], "Verify boot volume")
        for value in ("24H2", "Professional", "Client", "0", "26100", "02.5", "14.2"):
            self.assertEqual(len(investigation.scan(paths, "releases", value)["records"]), 1)
        for value in ("example os", "24h2", "26100.0", "26000", "SOFTWARE", "OMIT_TOKEN"):
            self.assertFalse(investigation.scan(paths, "releases", value)["records"])
        for mode in ("hostnames", "linux", "macos", "packages", "filename"):
            self.assertFalse(investigation.scan([self.dest], mode, "Example OS")["records"])
        self.assertFalse(investigation.scan(paths, "releases", end="2026-07-25T00:00")["records"])
        args = dict(self.query, scope="findings")
        page = combined.page(paths, args, lambda _: notes)
        self.assertEqual(len(page["records"]), 3)
        for fmt in ("json", "csv"):
            payload = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            for marker in ("Verify boot volume", self.main, self.log, "14.2", "02.5", "26100"):
                self.assertIn(marker.encode(), payload)
            self.assertNotIn(b"OMIT_TOKEN", payload)
        html = report.render(notes.report(self.dest))
        for marker in ("Main hive SHA-256", "Verify boot volume", self.log, self.main, "cannot date installation"):
            self.assertIn(marker.encode(), html)
        for paths_flag in (True, False):
            params = {"scope": "findings", "paths": paths_flag}
            masked = json.dumps(assistant.preview(self.dest, notes, params))
            self.assertNotIn("Example OS", masked)
            self.assertNotIn("Professional", masked)
            full = json.dumps(assistant.preview(self.dest, notes, dict(params, details=True)))
            self.assertIn("Professional", full)
            self.assertIn(self.log, full)
            self.assertNotIn("26000", full)
        self.assertEqual(self.dest.read_bytes(), before)

    def test_invalid_case_details_and_mixed_log_names(self):
        case.build(self.folder, self.dest)
        with closing(sqlite3.connect(self.dest)) as db:
            row, = timeline.page(db, self.query)["records"]
            data = json.loads(row["details"])
            data["Applied Registry logs"][0]["name"] = "SYSTEM.LOG2"
            db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(data), row["id"]))
            db.commit()
            trace, = investigation.scan([self.dest], "releases")["records"]
            self.assertIn("Replay warning", trace["details"])
            self.assertNotIn("Applied Registry logs", trace["details"])
            db.execute("UPDATE events SET locator='wrong' WHERE id=?", (row["id"],))
            db.commit()
        self.assertFalse(investigation.scan([self.dest], "releases")["records"])

    def test_labels_do_not_create_file_hits_and_csv_stays_literal(self):
        folder = self.root / "fresh"
        for name, label in (("a", "tool.exe"), ("b", "=1+2")):
            sample_unix.put(folder, name + "/SOFTWARE", reg.hive({version.KEY: {"ProductName": label}}))
        case.build(folder, self.dest)
        hits = indicators.scan([self.dest], observables.parse("filename,tool.exe\ndomain,tool.exe"))
        self.assertTrue(all(r["count"] == 0 for r in hits["cases"][0]["results"]))
        trace = investigation.scan([self.dest], "releases")
        self.assertEqual(len(trace["records"]), 2)
        self.assertIn(b"'=1+2", investigation.export_csv(trace))
        with closing(readonly(self.dest)) as db:
            self.assertIn(b"'=1+2", b"".join(timeline.export(db, self.query, "csv")))
