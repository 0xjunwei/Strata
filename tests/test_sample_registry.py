"""Check synthetic hive structure and the original demo import path."""
from contextlib import closing
from io import BytesIO
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
from tempfile import TemporaryDirectory
import unittest

from dissect.regf.regf import RegistryHive

from strata import case, readers, sample, sample_registry, userassist


class SampleRegistryTests(unittest.TestCase):
    def test_hive_layout_and_value_types(self):
        for generate in (sample_registry.system, sample_registry.software, sample_registry.ntuser):
            with self.subTest(hive=generate.__name__):
                raw = generate()
                self.assertEqual(len(raw), 8192)
                self.assertEqual(raw, generate())
                checksum = 0
                for word in unpack_from("<128I", raw):
                    checksum ^= word
                self.assertEqual(checksum, 0)
                hive = RegistryHive(BytesIO(raw))
                self.assertFalse(hive.in_transaction)
                cells = list(hive.walk())
                self.assertTrue(all(offset % 8 == 0 for offset, _, _ in cells))
                self.assertFalse(cells[-1][1])

        system = RegistryHive(BytesIO(sample_registry.system()))
        self.assertEqual(system.open("Select").value("Current").value, 1)
        service = system.open(r"ControlSet001\Services\ExampleService")
        self.assertEqual(service.path, sample_registry.SERVICE)
        self.assertEqual(service.value("Start").value, 2)
        self.assertEqual(service.value("Type").value, 16)
        self.assertEqual(service.value("ImagePath").value, sample_registry.EXAMPLE)
        software = RegistryHive(BytesIO(sample_registry.software()))
        self.assertEqual(software.open(sample_registry.PROFILE).value("ProfileImagePath").value,
                         r"C:\Users\Casey")
        self.assertEqual(software.open(sample_registry.RUN).value("ExampleMonitor").value,
                         sample_registry.EXAMPLE)

    def test_existing_ntuser_artifacts_and_startup_share_one_hive(self):
        data = sample.hive("Notes 🗂.txt")
        hive = RegistryHive(BytesIO(data))
        self.assertEqual(hive.open(sample_registry.USER_RUN).value("CaseyNotes").value,
                         r"C:\Users\Casey\AppData\Local\Northwind\Notes.exe")
        records = []

        def emit(path, action, locator, details, time=None):
            records.append((path, action, time))

        readers.recent(BytesIO(data), emit, self.fail)
        userassist.read(BytesIO(data), emit, self.fail)
        self.assertEqual(records, [
            ("Notes 🗂.txt", "RecentDocs reference", None),
            (sample_registry.EXAMPLE, "UserAssist activity", "2026-03-12T09:10:00.0000000Z"),
        ])

    def test_generated_case_has_no_warnings_or_invented_execution_times(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / "artifacts"
            output = root.parent / "demo.sqlite"
            sample.generate(root)
            result = case.build(root, output, demo=True)
            self.assertFalse([s for s in result["sources"] if s["issues"]])
            with closing(sqlite3.connect(output)) as db:
                records = db.execute("""SELECT action,path,time,details FROM events
                    WHERE action IN ('Service configuration snapshot','Profile mapping','Run entry')""").fetchall()
        self.assertEqual(len(records), 4)
        self.assertTrue(all(t is None for _, _, t, _ in records))
        self.assertEqual({json.loads(d)["Scope"] for a, _, _, d in records if a == "Run entry"},
                         {"Machine", "User"})
        mapping, = [json.loads(d) for a, _, _, d in records if a == "Profile mapping"]
        self.assertEqual(mapping["Profile SID"], sample_registry.SID)
        service, = [json.loads(d) for a, _, _, d in records if a == "Service configuration snapshot"]
        self.assertEqual(service["Start mode"], "Automatic")
        self.assertEqual(service["Image path"], sample_registry.EXAMPLE)
