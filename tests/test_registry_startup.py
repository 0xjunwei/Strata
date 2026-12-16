"""Synthetic, in-memory SOFTWARE and NTUSER.DAT registry observations."""
import unittest
from io import BytesIO
from struct import pack, pack_into, unpack
from types import SimpleNamespace
from unittest.mock import patch

from strata import registry_startup as startup, sample


RUN = r"Microsoft\Windows\CurrentVersion\Run"
SID = "S-1-5-21-100-200-300-1010"
PROFILE = "Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + SID


def hive(path, entries):
    """One active key chain with raw REGF value cells in one hive bin."""
    page = bytearray(4096)
    pack_into("<4sII", page, 0, b"hbin", 0, len(page))
    offset = 32

    def cell(payload):
        nonlocal offset
        start = offset
        size = sample.align(len(payload) + 4)
        pack_into("<i", page, start, -size)
        page[start + 4:start + 4 + len(payload)] = payload
        offset += size
        return start

    pointers = []
    for name, kind, data in entries:
        label = sample.wide(name)
        raw = sample.wide(data + "\0") if isinstance(data, str) else data
        pointers.append(cell(pack("<2sHIIIHH", b"vk", len(label), len(raw), cell(raw), kind, 0, 0) + label))
    values = cell(pack(f"<{len(pointers)}I", *pointers))
    child = None
    for name in reversed(["ROOT", *path.split("\\")]):
        key = bytearray(76)
        pack_into("<2sHQ", key, 0, b"nk", 32, sample.stamp("07:00:00"))
        if child is None:
            pack_into("<II", key, 36, len(pointers), values)
        else:
            pack_into("<I", key, 20, 1)
            pack_into("<I", key, 28, cell(pack("<2sHI", b"li", 1, child)))
        pack_into("<I", key, 48, 0xffffffff)
        pack_into("<H", key, 72, len(name))
        child = cell(key + name.encode("ascii"))
    pack_into("<i", page, offset, len(page) - offset)
    header = bytearray(4096)
    pack_into("<4sIIQ7I", header, 0, b"regf", 1, 1, sample.stamp("08:00:00"),
              1, 5, 0, 1, child, 4096, 1)
    checksum = 0
    for word in unpack("<127I", header[:508]):
        checksum ^= word
    pack_into("<I", header, 508, checksum)
    return BytesIO(header + page)


class RegistryStartupTests(unittest.TestCase):
    def parse(self, reader, stream, **kwargs):
        rows, warnings = [], []

        def emit(target, action, locator, details, time=None):
            rows.append((target, action, locator, details, time))

        reader(stream, emit, warnings.append, **kwargs)
        return rows, warnings

    def test_run_and_runonce_in_both_views_and_scopes(self):
        image = r"C:\Studio Tools\Renderer.exe"
        for scope, prefix, reader in (("User", "Software\\", startup.read_user),
                                      ("Machine", "", startup.read_machine)):
            for view in ("", "Wow6432Node\\"):
                for suffix in ("", "Once"):
                    location = prefix + view + RUN + suffix
                    with self.subTest(scope=scope, key=location):
                        stream = hive(location, [("Art Δ", 1, f'"{image}" --account private')])
                        rows, warnings = self.parse(reader, stream)
                        self.assertFalse(warnings)
                        (target, action, locator, details, time), = rows
                        self.assertEqual((target, action), (image, "Run" + suffix + " entry"))
                        self.assertEqual(locator, location + " / Art Δ")
                        self.assertEqual(details["Value name"], "Art Δ")
                        self.assertEqual(details["Scope"], scope)
                        self.assertEqual(details["Image path"], image)
                        self.assertEqual(details["Registry key"], location)
                        self.assertIn("2026-03-12T07:00:00", details["Key last write (UTC)"])
                        self.assertIsNone(time)
                        self.assertNotIn("private", str(rows))

    def test_unsupported_target_is_only_a_value_name(self):
        rows, warnings = self.parse(startup.read_machine, hive(RUN, [
            ("Optional helper", 2, "https://example.org/private?token=secret"),
        ]))
        self.assertFalse(warnings)
        (target, _, _, details, when), = rows
        self.assertEqual(target, "Optional helper")
        self.assertIsNone(when)
        self.assertNotIn("Image path", details)
        self.assertNotIn("private", str(rows))

    def test_malformed_data_does_not_hide_valid_siblings_or_leak_values(self):
        data = [("Binary", 3, "private"), ("Odd", 1, b"private"), ("Invalid", 1, b"\x00\xd8"),
                ("Hidden", 1, "Example.exe\0private"), ("private=secret", 2, "Bad.exe"),
                ("Valid", 2, r"C:\Studio\Example.exe private")]
        rows, warnings = self.parse(startup.read_machine, hive(RUN, data))
        self.assertEqual([row[0] for row in rows], [r"C:\Studio\Example.exe"])
        self.assertEqual(len(warnings), 5)
        self.assertNotIn("private", str((rows, warnings)))

    def test_profile_list_maps_sid_without_expanding_or_dating_the_profile(self):
        path = r"%SystemDrive%\Users\Zoë"
        rows, warnings = self.parse(startup.read_profiles, hive(PROFILE, [
            ("State", 4, b"\0\0\0\0"), ("PROFILEIMAGEPATH", 2, path), ("Extra", 1, "private"),
        ]))
        self.assertFalse(warnings)
        (target, action, locator, details, when), = rows
        self.assertEqual((target, action, locator), (path, "Profile mapping", PROFILE + " / ProfileImagePath"))
        self.assertEqual((details["Profile SID"], details["Profile path"]), (SID, path))
        self.assertEqual(details["Registry key"], PROFILE)
        self.assertIn("2026-03-12T07:00:00", details["Key last write (UTC)"])
        self.assertIsNone(when)
        self.assertNotIn("private", str(rows))

    def test_rejects_ambiguous_profiles_and_untrusted_paths(self):
        for value in ("relative", "https://example.org/private", r"C:\Users\..\private",
                      r"C:\Users\Name --secret private", "C:\\Users\\Name\0private"):
            with self.subTest(value=value):
                rows, warnings = self.parse(startup.read_profiles, hive(PROFILE, [("ProfileImagePath", 1, value)]))
                self.assertFalse(rows)
                self.assertTrue(warnings)
                self.assertNotIn("private", str(warnings))
        duplicate = [("ProfileImagePath", 1, r"C:\Users\A"), ("ProfileImagePath", 1, r"C:\Users\B")]
        self.assertFalse(self.parse(startup.read_profiles, hive(PROFILE, duplicate))[0])
        self.assertFalse(self.parse(startup.read_profiles, hive(PROFILE + ".bak", duplicate[:1]))[0])

    def test_optional_keys_and_other_hive_scope_are_quiet(self):
        for reader in (startup.read_machine, startup.read_user, startup.read_profiles):
            self.assertEqual(self.parse(reader, hive("Unrelated", [])), ([], []))
        self.assertEqual(self.parse(startup.read_user, hive(RUN, [("Sync", 1, "sync.exe")])), ([], []))

    def test_bad_hive_and_excessive_entry_count_are_reported(self):
        for reader in (startup.read_machine, startup.read_profiles):
            rows, warnings = self.parse(reader, BytesIO(b"regf" + bytes(508)))
            self.assertFalse(rows)
            self.assertTrue(warnings)
        entries = [("One", 1, "one.exe"), ("Two", 1, "two.exe")]
        with patch.object(startup, "MAX_VALUES", 1):
            rows, warnings = self.parse(startup.read_machine, hive(RUN, entries))
        self.assertFalse(rows)
        self.assertIn("limit", warnings[0])

    def test_declared_size_checked_before_data_read_and_cancellation_propagates(self):
        class Oversized:
            name = "Large"
            type = 1
            size = startup.MAX_DATA + 2

            @property
            def data(self):
                raise AssertionError("Oversized data must not be read")

        key = SimpleNamespace(values=lambda: iter([Oversized()]))
        registry = SimpleNamespace(open=lambda path: key)
        with patch.object(startup, "open_hive", return_value=registry), patch.object(startup, "timestamp", return_value=None):
            rows, warnings = self.parse(startup.read_machine, BytesIO())
            self.assertFalse(rows)
            self.assertTrue(warnings)
        calls = []

        def check():
            calls.append(1)
            if len(calls) == 3:
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.parse(startup.read_machine, hive(RUN, [("Sync", 1, "sync.exe")]), check=check)
