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

    def test_decoded_path_coordinates_and_repeated_spelling(self):
        prefix = "\\Device\\\U0001f4c1\\Other.exe"
        first = "\\Volume\\\U0001f680\\TRIAL.EXE"
        for version, metrics in ((17, 152), (23, 240), (26, 304), (30, 304), (30, 296), (31, 296)):
            raw = sample(version, metrics, runs=(), paths=(prefix, "", first, first.lower(), first))
            for data in (raw, compressed(raw)):
                row, = self.parse(data)
                meta = row[3]
                self.assertFalse(self.warnings)
                self.assertEqual(meta["Candidate executable path"], first)
                self.assertEqual(meta["Matching entries"], 3)
                self.assertTrue(prefetch.matches_candidate("Trial.exe", meta))
                self.assertFalse(prefetch.matches_candidate("Trial.exe", {**meta, "Path review": "Multiple paths"}))
                self.assertFalse(prefetch.matches_candidate("Trial.exe", {**meta, "Path bytes (UTF-16LE)": 12}))
                start, length = meta["Decoded path offset"], meta["Path bytes (UTF-16LE)"]
                self.assertEqual(start, metrics + len((prefix + "\0\0").encode("utf-16-le")))
                self.assertEqual(raw[start:start+length].decode("utf-16-le"), first)
                self.assertEqual(raw[start+length:start+length+2], b"\0\0")
                fields = prefetch.citation("Prefetch", meta)
                self.assertNotIn(first, str(fields))
                self.assertEqual(fields["Decoded path offset"], start)
                self.assertEqual(fields, prefetch.citation("Prefetch", fields))
                for key, value in (("Decoded path offset", 121), ("Decoded path offset", 20),
                                   ("Path bytes (UTF-16LE)", 65536), ("Path bytes (UTF-16LE)", length-1),
                                   ("Matching entries", True), ("Matching entries", prefetch.LIMIT),
                                   ("Path review", ["private"])):
                    citation = prefetch.citation("Prefetch", {**meta, key: value})
                    self.assertNotIn("Decoded path offset", citation)
                    self.assertEqual(citation["Run count"], 11)

    def test_unicode_near_matches_never_supply_a_path(self):
        for header, name in (("STRASSE.exe", "Straße.exe"), ("Key.exe", "\u212aey.exe")):
            for valid in (False, True):
                paths = ["\\Private\\" + name]
                if valid:
                    paths.append("\\Demo\\" + header)
                raw = bytearray(sample(paths=paths))
                raw[16:76] = header.encode("utf-16-le").ljust(60, b"\0")
                for data in (bytes(raw), compressed(raw)):
                    row, = self.parse(data)
                    self.assertNotIn("Private", str((self.warnings, row)))
                    if valid:
                        self.assertEqual(row[3]["Candidate executable path"], paths[-1])
                        self.assertEqual(row[3]["Matching entries"], 1)
                    else:
                        self.assertEqual(row[3]["Path review"], "Unicode mismatch")
                        self.assertNotIn("Candidate executable path", row[3])
                        self.assertEqual(len(self.warnings), 1)
        row, = self.parse(sample(paths=(r"\Straße\Trial.exe", r"\Strasse\Trial.exe")))
        self.assertEqual(row[3]["Path review"], "Multiple paths")
        self.assertNotIn("Decoded path offset", row[3])
        self.assertNotIn("Stra", str((row, self.warnings)))

    def test_invalid_path_sections_preserve_slot_independently(self):
        for prefix in ("x"*32768, "\U0001f680"*16384):
            row, = self.parse(sample(paths=("\\"+prefix+"\\Trial.exe", r"\Other\Trial.exe")))
            self.assertEqual(row[3]["Path review"], "Invalid filename section")
            self.assertNotIn("Candidate executable path", row[3])
        raw = sample(paths=(r"\Example\Trial.exe",))
        for offset, size, end in ((128, 12, b"\0\0"), (297, 6, b"\0\0"),
                                  (296, len(raw)-296, b"x\0"), (296, len(raw)-296, b"\0\xd8")):
            changed = bytearray(raw)
            struct.pack_into("<II", changed, 100, offset, size)
            changed[-2:] = end
            row, = self.parse(bytes(changed))
            self.assertEqual(row[3]["Path review"], "Invalid filename section")
            self.assertNotIn("Candidate executable path", row[3])
            self.assertEqual(row[4], "1970-01-01T00:00:00.1234567Z")
            self.assertEqual(len(self.warnings), 1)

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
        bad, row = self.parse(sample(runs=(2**64 - 1, 116444736000000000)), filename="trial.exe-12345678.PF")
        self.assertEqual(bad[1:3], ("Prefetch record", "SCCA run 1 · decoded offset 128"))
        self.assertEqual(bad[3]["FILETIME"], str(2**64-1))
        self.assertEqual(bad[3]["FILETIME status"], "Outside supported UTC range")
        self.assertIsNone(bad[4])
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

    def test_no_false_run_count_or_extra_placeholders(self):
        for version, metrics in ((17, 152), (23, 240), (26, 304), (30, 304), (30, 296), (31, 296)):
            with self.subTest(version=version, metrics=metrics):
                count, = self.parse(sample(version, metrics, runs=()))
                self.assertEqual(count[3]["FILETIME status"], "No populated run slots")
                self.assertNotIn("FILETIME", count[3])
                row, = self.parse(sample(version, metrics, count=0, runs=(2**64-1,)))
                self.assertEqual(row[1], "Prefetch record")
                self.assertIsNone(row[4])
                self.assertEqual(row[3]["Run count"], 0)
                self.assertEqual(row[3]["Decoded run count offset"], {152:144, 240:152, 304:208, 296:200}[metrics])
                self.assertEqual(row[3]["Decoded slot offset"], 120 if version == 17 else 128)
                self.assertIn(row[2], self.warnings[0])
                self.assertEqual(len(self.warnings), 1)

    def test_boundary_ticks_independent_slots_and_bounded_citations(self):
        last = 2650467743999999999
        rows = self.parse(compressed(sample(runs=(1, 0, last, last+1, 0, 0, 0, 2**64-1))))
        self.assertEqual([r[3]["Run slot"] for r in rows], [1, 3, 4, 8])
        self.assertEqual([r[4] for r in rows], ["1601-01-01T00:00:00.0000001Z",
                         "9999-12-31T23:59:59.9999999Z", None, None])
        self.assertEqual(len(self.warnings), 2)
        data = rows[-1][3]
        self.assertEqual(data["Decoded slot offset"], 184)
        fields = prefetch.citation("Prefetch", {**data, "Candidate executable path": "OMIT_PRIVATE"})
        self.assertNotIn("OMIT_PRIVATE", str(fields))
        self.assertEqual(fields["FILETIME"], str(2**64-1))
        self.assertEqual(fields["FILETIME status"], "Outside supported UTC range")
        self.assertEqual(fields["Format"], "MAM XPRESS Huffman")
        for key, value in (("FILETIME", str(2**64)), ("FILETIME", "0"), ("Run slot", True),
                           ("Version", []), ("Run count", -1), ("Run slot", 9), ("FILETIME", "OMIT_PRIVATE")):
            self.assertFalse(prefetch.citation("Prefetch", {**data, key: value}))
        self.assertFalse(prefetch.citation("Other", data))
