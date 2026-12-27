"""Synthetic, offline SYSTEM hives for BAM and DAM readers."""
import io
import json
import struct
import unittest
from types import SimpleNamespace

from strata import bam, sample_registry
from strata.sample import stamp


SID = sample_registry.SID
ACTIVE = r"ControlSet002\Services"
PATH = r"\Device\HarddiskVolume4\Program Files\Example\reader.exe"
KEY = ACTIVE + "\\bam\\State\\UserSettings\\" + SID
TICKS = stamp("10:23:45") + 7


def binary(ticks=TICKS):
    return struct.pack("<Q8xII", ticks, 0, 2)


class BamTests(unittest.TestCase):
    def parse(self, keys, check=lambda: None, *, timestamp=stamp("13:14:15")):
        data = sample_registry.hive(keys, timestamp=timestamp)
        source = io.BytesIO(data)
        records, warnings = [], []

        def emit(path, action, locator, meta, *, time):
            records.append((path, action, locator, meta, time))
        bam.read(source, emit, warnings.append, check=check)
        self.assertEqual(source.getvalue(), data)
        return records, warnings

    def test_invalid_shared_clock_does_not_suppress_or_replace_activity(self):
        keys = {"Select": {"Current": 2}, KEY: {PATH: binary()}}
        records, warnings = self.parse(keys, timestamp=2**64 - 1)
        self.assertTrue(any(KEY in warning and "outside" in warning for warning in warnings))
        (*_, meta, activity), = records
        self.assertIsNone(meta["Key last write (UTC)"])
        self.assertEqual(meta["Key last write FILETIME"], str(2**64 - 1))
        self.assertEqual(meta["Activity FILETIME"], str(TICKS))
        self.assertEqual(activity, "2026-03-12T10:23:45.0000007Z")

    def test_both_managers_and_both_layouts(self):
        for service in ("bam", "DAM"):
            for layout in ("State\\", "state\\", ""):
                root = ACTIVE + "\\" + service + "\\" + layout + "UserSettings\\" + SID
                keys = {"Select": {"Current": 2, "Default": 1},
                        root: {PATH: binary()},
                        root.replace("002", "001"): {r"C:\ignored.exe": binary()}}
                with self.subTest(key=root):
                    records, warnings = self.parse(keys)
                    self.assertEqual(warnings, [])
                    (path, action, locator, meta, timestamp), = records
                    self.assertEqual(path, PATH)
                    self.assertEqual(action, service.upper() + " activity")
                    self.assertEqual(locator, root + " / " + PATH)
                    self.assertEqual(meta["Manager"], service.upper())
                    self.assertEqual(meta["Target type"], "Path")
                    self.assertEqual(meta["Registry key"], root)
                    self.assertEqual(meta["User SID"], SID)
                    self.assertEqual(meta["Key last write (UTC)"], "2026-03-12T13:14:15.0000000Z")
                    self.assertEqual(meta["Activity FILETIME"], str(TICKS))
                    self.assertEqual(timestamp, "2026-03-12T10:23:45.0000007Z")

    def test_package_family_identifier_is_not_a_file_path(self):
        app = "Example.Notebook_12345abc67890"
        records, warnings = self.parse({"Select": {"Current": 2}, KEY: {
            app: binary(), app + " --private": binary(), "other": binary()}})
        self.assertEqual(warnings, [])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0][0], app)
        self.assertEqual(records[0][3]["Target type"], "Identifier")

    def test_ordinary_filename_punctuation_and_argument_boundaries(self):
        targets = [r"C:\R&D\Agent.exe", r"C:\Tools v1=2\run.exe", r"C:\A;B\run.exe"]
        values = {k: binary() for k in [*targets, r"C:\fake.exe --omit", r"C:\fake.exe&other"]}
        records, warnings = self.parse({"Select": {"Current": 2}, KEY: values})
        self.assertCountEqual([r[0] for r in records], targets)
        self.assertEqual(warnings, [])

    def test_invalid_values_do_not_hide_later_activity(self):
        values = {r"C:\one.exe": "excluded", r"C:\two.exe": bytes(8), r"C:\three.exe": binary(0),
                  r"C:\four.exe": binary(2**64 - 1), r"C:\five.exe": binary() + b"x", PATH: binary()}
        records, warnings = self.parse({"Select": {"Current": 2}, KEY: values})
        self.assertEqual([r[0] for r in records], [PATH])
        self.assertEqual(len(warnings), 5)
        self.assertNotIn("excluded", json.dumps(warnings))

    def test_metadata_untrusted_paths_and_non_sid_keys(self):
        keys = {"Select": {"Current": 2},
                KEY: {"Version": 1, "SequenceNumber": 45, "(Default)": "excluded",
                      "Contoso.Example_123": binary(), "https://excluded/": binary(),
                      r"C:\fake.exe --excluded": binary(), r"C:\..\excluded.exe": binary(),
                      r"C:\Example\app.exe": binary(), r"\??\C:\Tools\app.exe": binary()},
                KEY.replace(SID, "NotASid"): {r"C:\excluded.exe": binary()}}
        records, warnings = self.parse(keys)
        self.assertEqual(len(records), 2)
        self.assertNotIn("excluded", json.dumps(records))
        self.assertEqual(warnings, [])

    def test_missing_artifacts_and_invalid_selector(self):
        self.assertEqual(self.parse({"Select": {"Current": 1}, KEY: {PATH: binary()}}), ([], []))
        bam.read(io.BytesIO(sample_registry.system()), self.fail, self.fail)
        for values in [{"Current": 0}, {"Current": 1000}, {"Current": "2"}, {"Current": 2, "CURRENT": 1}]:
            with self.subTest(values=values):
                records, warnings = self.parse({"Select": values, KEY: {PATH: binary()}})
                self.assertFalse(records)
                self.assertTrue(warnings)

    def test_oversize_and_truncated_values(self):
        class Oversized:
            name = PATH
            type = 3
            size = 500000

            @property
            def data(self):
                raise AssertionError("Must check declared length first")

        short = SimpleNamespace(name=PATH, type=3, size=24, data=bytes(23))
        key = SimpleNamespace(name=SID, cell=SimpleNamespace(
            LastWriteTime=TICKS, ValueList=SimpleNamespace(Count=2)), values=lambda: [Oversized(), short])
        warnings = []
        bam._settings(SimpleNamespace(subkeys=lambda: [key]), ACTIVE, "BAM", self.fail, warnings.append, lambda: None)
        self.assertEqual(len(warnings), 2)

    def test_cancellable(self):
        calls = 0

        def check():
            nonlocal calls
            calls += 1
            if calls == 6:
                raise InterruptedError
        with self.assertRaises(InterruptedError):
            self.parse({"Select": {"Current": 2}, KEY: {PATH: binary()}}, check)
