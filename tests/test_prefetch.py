import io
import struct
import unittest

from strata import prefetch


def sample(version=30, metrics=296, count=11, runs=(116444736001234567,), paths=()):
    raw = bytearray(metrics)
    raw[16:34] = "Trial.exe".encode("utf-16-le")
    names = "".join(path + "\0" for path in paths).encode("utf-16-le")
    struct.pack_into("<I4sII", raw, 0, version, b"SCCA", 0, metrics + len(names))
    struct.pack_into("<I", raw, 76, 0x01020304)
    struct.pack_into("<I", raw, 84, metrics)
    struct.pack_into("<II", raw, 100, metrics, len(names))
    struct.pack_into("<I", raw, {152: 144, 240: 152, 296: 200, 304: 208}[metrics], count)
    for i, value in enumerate(runs):
        struct.pack_into("<Q", raw, (120 if version == 17 else 128) + 8 * i, value)
    return bytes(raw) + names


def compressed(raw):
    # A literal-only Huffman tree with one 8-bit code for each byte.
    words = bytearray(raw)
    words[::2], words[1::2] = words[1::2], words[::2]
    return b"MAM\x04" + struct.pack("<I", len(raw)) + b"\x88" * 128 + bytes(128) + words + bytes(2)


class PrefetchTests(unittest.TestCase):
    def parse(self, data, **options):
        self.warnings = []
        self.observations = []

        def emit(path, action, locator, meta, time=None):
            self.observations.append((path, action, locator, meta, time))

        source = io.BytesIO(data)
        prefetch.read(source, emit, self.warnings.append, **options)
        self.assertEqual(source.getvalue(), data)
        return self.observations

    def test_layouts_and_counts(self):
        for version, metrics in ((17, 152), (23, 240), (26, 304), (30, 304), (30, 296), (31, 296)):
            with self.subTest(version=version, metrics=metrics):
                row, = self.parse(sample(version, metrics), filename="TRIAL.EXE-01020304.pf")
                self.assertEqual(row[0:2], ("Trial.exe", "Prefetch run"))
                self.assertEqual(row[3]["Run count"], 11)
                self.assertEqual(row[3]["Version"], version)
                self.assertEqual(row[3]["Prefetch hash"], "01020304")
                self.assertEqual(row[4], "1970-01-01T00:00:00.1234567Z")
                self.assertEqual(self.warnings, [])

    def test_mam_slots_and_candidate(self):
        target = r"\VOLUME{demo}\Users\Example\TRIAL.EXE"
        data = compressed(sample(runs=(116444736010000000, 0, 116444736000000000),
                                 paths=(r"\Device\Other.exe", target, target)))
        first, second = self.parse(data)
        self.assertEqual(first[3]["Candidate executable path"], target)
        self.assertEqual(second[3]["Run slot"], 3)
        self.assertIn("144", second[2])
        self.assertEqual(second[4], "1970-01-01T00:00:00.0000000Z")
        self.assertEqual(self.warnings, [])

    def test_huffman_overlap_match_and_invalid_reference(self):
        def encode(symbols, length):
            # All 512 symbols have nine-bit codes. Symbol 256 repeats the
            # preceding byte three times, including overlapping source data.
            bits = "".join(f"{symbol:09b}" for symbol in symbols)
            bits += "0" * (-len(bits) % 16 + 16)
            words = b"".join(struct.pack("<H", int(bits[i:i + 16], 2)) for i in range(0, len(bits), 16))
            return b"MAM\x04" + struct.pack("<I", length) + b"\x99" * 256 + words

        raw = sample()
        packed = encode([*raw[:9], 256, *raw[12:]], len(raw))
        self.assertEqual(self.parse(packed)[0][3]["Executable"], "Trial.exe")
        with self.assertRaisesRegex(ValueError, "back-reference"):
            self.parse(encode([256, 0, 0], 296))

    def test_undated_and_ambiguous(self):
        row, = self.parse(sample(runs=(), paths=(r"\A\trial.exe", r"\B\trial.exe")))
        self.assertEqual(row[1], "Prefetch record")
        self.assertIsNone(row[4])
        self.assertNotIn("Candidate executable path", row[3])
        self.assertTrue(any("Multiple" in s for s in self.warnings))

    def test_bad_slot_and_suffix(self):
        row, = self.parse(sample(runs=(2**64 - 1, 116444736000000000)), filename="trial.exe-12345678.PF")
        self.assertEqual(row[3]["Run slot"], 2)
        self.assertEqual(row[3]["Filename hash suffix"], "12345678")
        self.assertEqual(len(self.warnings), 2)

    def test_limits_and_corruption(self):
        for data in (b"short", bytes(300), sample(99), compressed(sample())[:260],
                     b"MAM\x04\xff\xff\xff\xff", b"MAM\x01" + bytes(100), sample()[:197]):
            with self.assertRaises(ValueError):
                self.parse(data)
        raw = bytearray(sample())
        struct.pack_into("<II", raw, 100, 9999, 15)
        self.assertEqual(len(self.parse(bytes(raw))), 1)
        self.assertIn("section", self.warnings[0])

    def test_supported_and_cancellation(self):
        self.assertTrue(prefetch.supported("SOME.EXE-12345678.PF"))
        self.assertFalse(prefetch.supported("SOME.EXE-12345678.PF.bak"))

        def stop():
            raise RuntimeError("cancel import")

        with self.assertRaisesRegex(RuntimeError, "cancel import"):
            self.parse(sample(), check=stop)
