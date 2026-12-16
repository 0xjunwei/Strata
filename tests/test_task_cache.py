"""Offline TaskCache checks using synthetic SOFTWARE hives."""
import io
import json
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from strata import sample_registry, task_cache
from strata.sample import stamp


TREE = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"
TASKS = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks"
NAME = r"\Examples\Northwind\R&D report"
GUID = "{01234567-89AB-CDEF-0123-456789ABCDEF}"
OTHER = "{D7DEF501-F010-4454-AB24-EC3AADE23BB4}"
TASK = TASKS + "\\" + GUID


class TaskCacheTests(unittest.TestCase):
    def parse(self, keys, check=lambda: None):
        data = sample_registry.hive(keys, timestamp=stamp("09:10:11") + 33)
        stream = io.BytesIO(data)
        records, warnings = [], []

        def emit(path, action, locator, details):
            self.assertEqual(details["Registry key"], locator)
            records.append((path, action, locator, details))

        task_cache.read(stream, emit, warnings.append, check=check)
        self.assertEqual(stream.getvalue(), data)
        return records, warnings

    def test_nested_id_and_guid_path_are_separate_undated_records(self):
        task = TASKS + "\\" + GUID.lower()
        records, warnings = self.parse({
            TREE + r"\Examples": {"Index": 0, "SD": b"excluded"},
            TREE + NAME: {"ID": GUID[1:-1], "Index": 3, "Other": "excluded"},
            task: {"pAtH": NAME, "Hash": bytes(range(32)), "Actions": b"excluded",
                   "Triggers": "excluded", "DynamicInfo": b"excluded"},
        })
        self.assertEqual(warnings, [])
        tree, item = records
        self.assertEqual(tree[:3], (NAME, "TaskCache tree entry", TREE + NAME))
        self.assertEqual(item[:3], (NAME, "TaskCache task entry", task))
        for *_, details in records:
            self.assertEqual(details["Task name"], NAME)
            self.assertEqual(details["Task GUID"], GUID)
            self.assertEqual(details["Key last write (UTC)"], "2026-03-12T09:10:11.0000033Z")
        self.assertEqual(tree[3]["TaskCache index"], 3)
        self.assertEqual(item[3]["TaskCache hash"], bytes(range(32)).hex())
        self.assertNotIn("excluded", json.dumps(records))

    def test_no_join_on_shared_names_or_disagreeing_paths(self):
        records, warnings = self.parse({
            TREE + NAME: {"Id": GUID.lower()}, TREE + r"\Archive": {"Id": GUID},
            TASK: {"Path": r"\Another"}, TASKS + "\\" + OTHER: {"Path": NAME},
        })
        self.assertEqual(warnings, [])
        self.assertCountEqual([(r[0], r[3]["Task GUID"]) for r in records],
                              [(NAME, GUID), (r"\Archive", GUID), (r"\Another", GUID), (NAME, OTHER)])

    def test_ambiguous_and_invalid_ids_leave_only_tree_name(self):
        for values in ({"Id": GUID, "ID": OTHER}, {"Id": GUID[1:]}, {"Id": GUID[:-1]},
                       {"Id": "excluded"}, {"Id": b"excluded"}, {"Id": 42},
                       {"Id": "{00000000-0000-0000-0000-000000000000}"}):
            with self.subTest(values=values):
                records, warnings = self.parse({TREE + NAME: values})
                self.assertTrue(warnings)
                row, = records
                self.assertEqual(row[0], NAME)
                self.assertNotIn("Task GUID", row[3])
                self.assertNotIn("excluded", json.dumps((warnings, row)))

    def test_unusable_path_never_inherits_a_name_from_the_tree(self):
        for fields in ({}, {"Path": NAME, "path": r"\Other"}, {"Path": "relative"},
                       {"Path": b"excluded"}, {"Path": r"\\Server\Task"}, {"Path": r"\..\Task"},
                       {"Path": "\\Valid\0excluded"}, {"Path": "C:\\Tools\\run.exe"},
                       {"Path": r"\Skip/this"}, {"Path": "\\Ends\\"}, {"Path": "\\."}):
            with self.subTest(fields=fields):
                records, warnings = self.parse({TREE + NAME: {"Id": GUID}, TASK: fields})
                self.assertTrue(warnings)
                tree, row = records
                self.assertEqual(tree[0], NAME)
                self.assertEqual(row[:3], (GUID, "TaskCache task entry", TASK))
                self.assertEqual(row[3]["Task GUID"], GUID)
                self.assertNotIn("Task name", row[3])
                self.assertNotIn("excluded", json.dumps((warnings, row)))

    def test_invalid_values_do_not_remove_other_fields(self):
        records, warnings = self.parse({
            TREE + NAME: {"Id": GUID, "Index": b"excluded"},
            TASK: {"Path": NAME, "Hash": "excluded"},
            TASKS + "\\" + OTHER: {"Path": r"\Résumé", "Hash": b"\x12\x34\x00\xff"},
        })
        self.assertEqual(len(warnings), 2)
        self.assertNotIn("excluded", json.dumps((records, warnings)))
        tree, first, second = records
        self.assertNotIn("TaskCache index", tree[3])
        self.assertNotIn("TaskCache hash", first[3])
        self.assertEqual(first[3]["Task name"], NAME)
        self.assertEqual(second[3]["Task name"], r"\Résumé")
        self.assertEqual(second[3]["TaskCache hash"], "123400ff")

    def test_malformed_key_names_and_unrelated_hive(self):
        self.assertEqual(self.parse({r"Unrelated\Tasks": {"Id": GUID}}), ([], []))
        records, warnings = self.parse({
            TREE + r"\..\Excluded": {"Id": GUID}, TASKS + r"\Bad": {"Path": NAME},
            TREE + NAME: {"Id": GUID},
        })
        self.assertEqual(len(warnings), 2)
        self.assertEqual([r[0] for r in records], [NAME])
        task_cache.read(io.BytesIO(b""), self.fail, warnings.append)
        self.assertIn("REGF", warnings[-1])

    def test_excessive_tree_still_allows_other_branch(self):
        keys = {TREE + NAME: {"Id": GUID}, TASK: {"Path": NAME}}
        for limit in ("MAX_KEYS", "MAX_DEPTH"):
            with self.subTest(limit=limit), patch.object(task_cache, limit, 2):
                records, warnings = self.parse(keys)
                self.assertEqual([r[2] for r in records], [TASK])
                self.assertEqual(len(warnings), 1)
                self.assertIn("limit", warnings[0])

    def test_cycle_rejected_before_repeating_the_task(self):
        loop = SimpleNamespace(name="Loop", subkeys=lambda: [loop])
        warnings = []
        task_cache._tree(loop, self.fail, warnings.append, lambda: None)
        self.assertEqual(len(warnings), 1)
        self.assertIn("Cycle", warnings[0])

    def test_oversized_data_and_unknown_fields_are_never_read(self):
        class Oversized:
            name, type, size = "Path", 1, 16384

            @property
            def data(self):
                raise AssertionError("Declared size must be checked first")

        unknown = Oversized()
        unknown.name, unknown.size = "Actions", 18
        warnings = []
        key = SimpleNamespace(values=lambda: [unknown, Oversized()])
        fields = task_cache._values(key, TASK, {"path", "hash"}, warnings.append, lambda: None)
        self.assertEqual(fields, {"path": None})
        self.assertEqual(len(warnings), 1)

    def test_truncated_value_list_preserves_the_observed_path_and_warns(self):
        data = bytearray(sample_registry.hive({TASK: {"Path": NAME}}))
        # The synthetic nk header is 76 bytes. Claim an extra value offset
        # while the four-byte list still contains exactly one reference.
        header = data.index(GUID.encode("ascii")) - 76
        self.assertEqual(data[header:header + 2], b"nk")
        struct.pack_into("<I", data, header + 36, 2)
        rows, warnings = [], []
        task_cache.read(io.BytesIO(data), lambda *row: rows.append(row), warnings.append)
        self.assertEqual([r[0] for r in rows], [NAME])
        self.assertTrue(any("declared count" in w for w in warnings))

    def test_cancellation_during_descent_propagates(self):
        calls = 0

        def check():
            nonlocal calls
            calls += 1
            if calls == 5:
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.parse({TREE + NAME: {"Id": GUID}}, check)
