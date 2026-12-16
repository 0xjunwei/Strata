"""Synthetic modern Amcache.hve inventory records, without live Registry access."""
from io import BytesIO
from struct import pack, pack_into
import unittest
from unittest.mock import patch

from strata import amcache
from strata.sample_registry import hive


_ROOT = "InventoryApplicationFile"
_KEY = _ROOT + "\\" + "0000" + "d" * 40
_PATH = r"c:\program files\éditeur\example.exe"
_SHA1 = "a123456789" * 4
_FILE_ID = "0000" + _SHA1.upper()


def _value_field(raw, name, offset, number):
    """Edit a named value cell in a single-bin synthetic hive."""
    vk = raw.index(name.encode("utf-16-le")) - 20
    if raw[vk:vk + 2] != b"vk":
        raise AssertionError("Expected value cell")
    modified = bytearray(raw)
    pack_into("<I", modified, vk + offset, number)
    return bytes(modified)


class AmcacheTests(unittest.TestCase):
    def parse(self, raw, **options):
        rows, warnings = [], []

        def emit(path, action, locator, details, *, time):
            rows.append((path, action, locator, details, time))

        stream = BytesIO(raw)
        stream.seek(42)
        amcache.read(stream, emit, warnings.append, **options)
        self.assertEqual(stream.getvalue(), raw)
        return rows, warnings

    def test_inventory_record_keeps_key_time_separate_and_selects_content_hash(self):
        for key in (_KEY, "Root\\" + _KEY):
            with self.subTest(key=key):
                raw = hive({key: {
                    "LowerCaseLongPath": _PATH, "FileId": _FILE_ID, "Size": 42,
                    "ProgramId": "0000" + "1" * 40, "Publisher": "Example Studio",
                    "Version": "2.1", "ProductName": "Example", "ProductVersion": "2",
                    "OriginalFileName": "example.exe", "BinaryType": "PE64_AMD64",
                    "LinkDate": "03/12/2025 09:00:06",
                    "LongPathHash": "0000" + "d" * 40, "CommandLine": "private arguments",
                    "UninstallString": "private arguments",
                }})
                rows, warnings = self.parse(raw)
                self.assertEqual(warnings, [])
                (path, action, locator, details, time), = rows
                self.assertEqual((path, action, locator), (_PATH, "Amcache file inventory", key))
                self.assertIsNone(time)
                self.assertEqual(details["Registry key"], key)
                self.assertEqual(details["Key last write (UTC)"], "2026-03-12T09:55:01.0000000Z")
                self.assertEqual(details["Amcache SHA-1"], _SHA1)
                self.assertEqual(details["File ID"], _FILE_ID)
                self.assertIn("large file", details["Hash scope"])
                self.assertEqual(details["Size (bytes)"], 42)
                self.assertEqual(details["Program ID"], "0000" + "1" * 40)
                self.assertEqual(details["Publisher"], "Example Studio")
                self.assertEqual(details["Version"], "2.1")
                self.assertEqual(details["Product name"], "Example")
                self.assertEqual(details["Product version"], "2")
                self.assertEqual(details["Original filename"], "example.exe")
                self.assertEqual(details["Binary type"], "PE64_AMD64")
                self.assertEqual(details["PE link date (raw)"], "03/12/2025 09:00:06")
                self.assertNotIn("private", str(rows))

    def test_qword_size_case_insensitive_values_and_no_key_time(self):
        size = 0x100000001
        raw = hive({_KEY: {"lowercaseLONGpath": _PATH, "SIZE": pack("<Q", size)}}, timestamp=0)
        raw = _value_field(raw, "SIZE", 12, 11)  # REG_QWORD
        rows, warnings = self.parse(raw)
        self.assertFalse(warnings)
        self.assertEqual(rows[0][3], {"Registry key": _KEY, "Size (bytes)": size})

    def test_key_and_path_hash_never_stand_in_for_a_missing_file_id(self):
        raw = hive({_KEY: {"LowerCaseLongPath": _PATH, "LongPathHash": _FILE_ID, "Size": 0}})
        rows, warnings = self.parse(raw)
        self.assertFalse(warnings)
        self.assertNotIn("Amcache SHA-1", rows[0][3])
        self.assertEqual(rows[0][3]["Size (bytes)"], 0)

    def test_empty_file_id_preserves_known_paths_without_hashes_or_drive_guesses(self):
        for path in (_PATH, r"\\server\share\app.dll", r"\Device\HarddiskVolume7\app.dll"):
            with self.subTest(path=path):
                rows, warnings = self.parse(hive({_KEY: {"LowerCaseLongPath": path, "FileId": ""}}))
                self.assertFalse(warnings)
                self.assertEqual(rows[0][0], path)
                self.assertNotIn("Amcache SHA-1", rows[0][3])
                self.assertNotIn("File ID", rows[0][3])

    def test_invalid_optional_fields_are_not_trusted(self):
        for file_id in (_SHA1, "1000" + _SHA1, _FILE_ID + "0", _FILE_ID[:-1] + "Z",
                        _FILE_ID[:-1], _FILE_ID + "\0hidden", b"binary"):
            with self.subTest(file_id=file_id):
                raw = hive({_KEY: {"LowerCaseLongPath": _PATH, "FileId": file_id,
                                   "Size": "12", "Publisher": "Visible"}})
                rows, warnings = self.parse(raw)
                self.assertTrue(warnings)
                details = rows[0][3]
                self.assertEqual(details["Publisher"], "Visible")
                for field in ("Amcache SHA-1", "File ID", "Size (bytes)"):
                    self.assertNotIn(field, details)

    def test_duplicate_names_and_oversized_values(self):
        raw = hive({_KEY: {"LowerCaseLongPath": _PATH, "FileId": _FILE_ID,
                           "FILEID": "0000" + "f" * 40, "Publisher": "Too large"}})
        raw = _value_field(raw, "Publisher", 4, 0x7fffffff)
        rows, warnings = self.parse(raw)
        self.assertTrue(warnings)
        self.assertNotIn("Amcache SHA-1", rows[0][3])
        self.assertNotIn("Publisher", rows[0][3])

    def test_no_path_guessing_and_corrupt_records_do_not_hide_later_files(self):
        for fields in (
            {"Name": "only-a-name.exe", "FileId": _FILE_ID},
            {"LowerCaseLongPath": "relative.exe"},
            {"LowerCaseLongPath": r"c:\folder" + "\\"},
            {"LowerCaseLongPath": _PATH + "\0extra"},
            {"LowerCaseLongPath": b"binary"},
            {"LowerCaseLongPath": _PATH, "lowercaselongpath": r"D:\other.exe"},
        ):
            with self.subTest(fields=fields):
                raw = hive({_KEY: fields, _ROOT + r"\good": {"LowerCaseLongPath": _PATH}})
                rows, warnings = self.parse(raw)
                self.assertTrue(warnings)
                self.assertEqual([row[2] for row in rows], [_ROOT + r"\good"])

    def test_unsupported_legacy_layout_and_corrupt_hives(self):
        for raw in (b"not a hive", hive({r"File\volume\reference": {"15": _PATH}}),
                    hive({_KEY: {"LowerCaseLongPath": _PATH}})[:4150]):
            with self.subTest(length=len(raw)):
                rows, warnings = self.parse(raw)
                self.assertEqual(rows, [])
                self.assertTrue(warnings)

    def test_key_and_value_limits_stop_before_excessive_enumeration(self):
        raw = hive({_KEY: {"LowerCaseLongPath": _PATH, "Size": 1},
                    _ROOT + r"\second": {"LowerCaseLongPath": _PATH}})
        with patch.object(amcache, "_MAX_KEYS", 1):
            rows, warnings = self.parse(raw)
            self.assertEqual(rows, [])
            self.assertTrue(warnings)
        with patch.object(amcache, "_MAX_VALUES", 1):
            rows, warnings = self.parse(raw)
            self.assertTrue(warnings)
            self.assertEqual([row[2] for row in rows], [_ROOT + r"\second"])

    def test_cancellation_and_database_errors_propagate(self):
        raw = hive({_KEY: {"LowerCaseLongPath": _PATH}})
        calls = 0

        def check():
            nonlocal calls
            calls += 1
            if calls == 2:
                raise InterruptedError("Cancelled")

        def fail(*args, **kwargs):
            raise ValueError("Destination failed")

        with self.assertRaisesRegex(InterruptedError, "Cancelled"):
            self.parse(raw, check=check)
        with self.assertRaisesRegex(ValueError, "Destination failed"):
            amcache.read(BytesIO(raw), fail, self.fail)
