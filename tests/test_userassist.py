import codecs
import unittest
from io import BytesIO
from struct import pack, pack_into, unpack

from strata import sample, userassist


GROUP = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"


def activity(count=3, ticks=0):
    value = bytearray(72)
    pack_into("<III", value, 4, count, 2, 1400)
    pack_into("<Q", value, 60, ticks)
    return value


def hive(entries, dirty=False):
    """A real REGF page with UTF-16 ROT13 value names and a single Count key."""
    page = bytearray(4096)
    pack_into("<4sII", page, 0, b"hbin", 0, len(page))
    cursor = 32

    def cell(data):
        nonlocal cursor
        start = cursor
        size = sample.align(4 + len(data))
        pack_into("<i", page, start, -size)
        page[start + 4:start + 4 + len(data)] = data
        cursor += size
        return start

    pointers = []
    for name, data in entries:
        encoded = sample.wide(codecs.encode(name, "rot_13"))
        value = pack("<2sHIIIHH", b"vk", len(encoded), len(data), cell(data), 3, 0, 0)
        pointers.append(cell(value + encoded))
    values = cell(pack(f"<{len(pointers)}I", *pointers))
    child = None
    for name in reversed(["ROOT", *userassist.ROOT.split("\\"), GROUP, "Count"]):
        key = bytearray(76)
        pack_into("<2sHQ", key, 0, b"nk", 32, sample.stamp("07:00:00"))
        if child is None:
            pack_into("<II", key, 36, len(pointers), values)
        else:
            pack_into("<I", key, 20, 1)
            pack_into("<I", key, 28, cell(pack("<2sHI", b"li", 1, child)))
        pack_into("<I", key, 48, 0xffffffff)
        pack_into("<H", key, 72, len(name))
        child = cell(key + name.encode())
    pack_into("<i", page, cursor, len(page) - cursor)
    header = bytearray(4096)
    pack_into("<4sIIQ7I", header, 0, b"regf", 1 + dirty, 1, sample.stamp("08:00:00"),
              1, 5, 0, 1, child, 4096, 1)
    checksum = 0
    for word in unpack("<127I", header[:508]):
        checksum ^= word
    pack_into("<I", header, 508, checksum)
    return BytesIO(header + page)


class UserAssistTests(unittest.TestCase):
    def parse(self, stream, **kwargs):
        rows, warnings = [], []

        def emit(path, action, locator, details, time=None):
            rows.append((path, action, locator, details, time))

        userassist.read(stream, emit, warnings.append, **kwargs)
        return rows, warnings

    def test_per_value_time_rot13_and_metadata(self):
        target = r"\\server\share\Résumé 工具.exe"
        ticks = sample.stamp("09:05:07") + 1234567
        rows, warnings = self.parse(hive([(target, activity(ticks=ticks))]))
        self.assertFalse(warnings)
        (path, action, locator, details, time), = rows
        self.assertEqual(path, target)
        self.assertEqual(action, "UserAssist activity")
        self.assertIn(GROUP + r"\Count / " + codecs.encode(target, "rot_13"), locator)
        self.assertEqual(details["Recorded count"], 3)
        self.assertEqual(details["Focus count"], 2)
        self.assertEqual(details["Focus time (ms)"], 1400)
        self.assertEqual(time, "2026-03-12T09:05:07.1234567Z")

    def test_skip_control_and_empty_counts_without_inventing_dates(self):
        rows, warnings = self.parse(hive([
            ("UEME_CTLSESSION", bytes(1612)),
            ("UEME_CTLCUACount:ctor", activity()),
            ("Unseen", activity(0)),
            ("App.ID", activity(2)),
        ], dirty=True))
        self.assertEqual([(r[0], r[-1]) for r in rows], [("App.ID", None)])
        self.assertEqual(len(warnings), 1)
        self.assertIn("pending transactions", warnings[0])

    def test_invalid_time_and_unsupported_layout_do_not_hide_next_value(self):
        rows, warnings = self.parse(hive([
            ("Legacy", bytes(16)), ("Damaged", activity(ticks=2**64 - 1)),
            (r"C:\Tools\sample.exe", activity()),
        ]))
        self.assertEqual(len(warnings), 2)
        self.assertEqual([r[0] for r in rows], [r"C:\Tools\sample.exe"])

    def test_missing_key_and_invalid_hive(self):
        without_key = sample.hive("Example").replace(b"UserAssist", b"UnusedNode")
        rows, warnings = self.parse(BytesIO(without_key))
        self.assertFalse(rows)
        self.assertEqual(warnings, ["UserAssist key absent"])
        with self.assertRaisesRegex(ValueError, "REGF"):
            self.parse(BytesIO(b"plain text"))

    def test_cancellation_reaches_each_value(self):
        checks = 0

        def check():
            nonlocal checks
            checks += 1
            if checks == 4:
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.parse(hive([("One", activity()), ("Two", activity())]), check=check)
