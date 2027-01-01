"""Hand-built Automatic Destinations records, including corrupt boundaries."""
import json
import struct
import unittest
from unittest.mock import patch

from strata import destlist


def stream(version, *records, pinned=0, count=None):
    count = len(records) if count is None else count
    return struct.pack("<III20x", version, count, pinned) + b"".join(records)


def entry(version=4, number=12, path=r"C:\Reports\Schedule.xlsx", *,
          extra=b"", host=b"REVIEW-PC", ticks=132223104000000007, pin=-1, score=2.5, count=8):
    raw = bytearray(112 if version == 1 else 128)
    # Each GUID has different ordered first bytes to detect endian or role errors.
    raw[8:72] = bytes(range(64))
    raw[72:88] = host.ljust(16, b"\0")
    struct.pack_into("<I4xfQi", raw, 88, number, score, ticks, pin)
    if version != 1:
        struct.pack_into("<i", raw, 116, count)
    encoded = path.encode("utf-16-le", "surrogatepass")
    raw.extend(struct.pack("<H", len(encoded) // 2))
    raw.extend(encoded)
    if version != 1:
        raw.extend(struct.pack("<I", len(extra)))
        raw.extend(extra)
    return bytes(raw)


class DestListTests(unittest.TestCase):
    def decode(self, raw):
        warnings = []
        rows = destlist.parse(raw, warnings.append)
        json.dumps(rows, allow_nan=False)
        return rows, " ".join(warnings)

    def test_v1_field_positions_and_full_precision(self):
        path = r"\\server\Team\Résumé📎.txt"
        first = entry(1, 42, path, pin=0)
        rows, warnings = self.decode(stream(1, first, entry(1, 3), pinned=1))
        self.assertFalse(warnings, warnings)
        self.assertEqual(list(rows), [42, 3])
        self.assertEqual(rows[42], {
            "DestList version": 1, "DestList entry": 42, "DestList offset": 32,
            "DestList path": path, "DestList host": "REVIEW-PC",
            "DestList volume droid": "03020100-0504-0706-0809-0a0b0c0d0e0f",
            "DestList file droid": "13121110-1514-1716-1819-1a1b1c1d1e1f",
            "DestList birth volume droid": "23222120-2524-2726-2829-2a2b2c2d2e2f",
            "DestList birth file droid": "33323130-3534-3736-3839-3a3b3c3d3e3f",
            "DestList score (raw float)": 2.5,
            "DestList last modified": "2020-01-01T00:00:00.0000007Z",
            "FILETIME basis": "Unsigned 100 ns ticks since 1601-01-01 00:00:00 UTC",
            "DestList FILETIME": "132223104000000007", "DestList FILETIME offset": 132,
            "DestList FILETIME status": "Converted to UTC",
            "DestList pin status": "Pinned", "DestList pin index": 0,
        })
        self.assertEqual(rows[3]["DestList offset"], 32 + len(first))
        self.assertEqual(rows[3]["DestList pin status"], "Unpinned")
        self.assertNotIn("DestList pin index", rows[3])

    def test_modern_stride_skips_property_store_and_preserves_namespaces(self):
        for version in (3, 4, 6):
            with self.subTest(version=version):
                namespace = "knownfolder:{00000000-0000-0000-0000-000000000001}"
                host = "HOST".encode("utf-16-le")
                # An entire apparent record inside the opaque bytes must be skipped.
                first = entry(version, 6, namespace, host=host, extra=entry(version, 31))
                rows, warnings = self.decode(stream(version, first, entry(version, 65)))
                self.assertFalse(warnings, warnings)
                self.assertEqual(list(rows), [6, 65])
                self.assertEqual(rows[6]["DestList host"], "HOST")
                self.assertEqual(rows[6]["DestList path"], namespace)
                self.assertEqual(rows[6]["DestList interaction count"], 8)
                self.assertEqual(rows[65]["DestList offset"], 32 + len(first))

    def test_unavailable_fields_are_omitted(self):
        for sentinel in (0, 2**64 - 1):
            raw = bytearray(entry(host=b"", ticks=sentinel))
            raw[8:72] = bytes(32) + b"\xff" * 32
            rows, warnings = self.decode(stream(4, raw))
            self.assertFalse(warnings, warnings)
            self.assertNotIn("DestList last modified", rows[12])
            self.assertNotIn("DestList host", rows[12])
            self.assertFalse(any(k.endswith("droid") for k in rows[12]))

    def test_invalid_metadata_does_not_supply_values(self):
        bad = entry(host=b"BAD\0HOST", score=float("nan"), count=-1, pin=-2, ticks=2**63)
        rows, warnings = self.decode(stream(4, bad))
        for name in ("score (raw float)", "interaction count", "last modified", "host", "pin status"):
            self.assertNotIn("DestList " + name, rows[12])
        for notice in ("score", "interaction count", "FILETIME", "host", "pin status"):
            self.assertIn(notice, warnings)

    def test_untrusted_paths_skipped_without_losing_later_framed_rows(self):
        bad = ("", "a\0b", "a\nb", "a\ud800b", "a\u202eb")
        records = [entry(number=i, path=path) for i, path in enumerate(bad, 1)]
        rows, warnings = self.decode(stream(4, *records, entry(number=10)))
        self.assertEqual(list(rows), [10])
        self.assertIn("invalid UTF-16 path", warnings)
        self.assertIn("unsafe path", warnings)

    def test_duplicate_id_never_pairs_even_with_a_damaged_later_row(self):
        for damaged in (entry(), entry(path="other"), entry(path=""), entry()[:92]):
            with self.subTest(length=len(damaged)):
                rows, warnings = self.decode(stream(4, entry(), entry(number=99), damaged))
                self.assertEqual(list(rows), [99])
                self.assertIn("duplicate entry", warnings)
        rows, warnings = self.decode(stream(4, entry(), entry(), entry(), entry(number=0)))
        self.assertEqual(rows, {})
        self.assertIn("zero entry number", warnings)

    def test_truncation_preserves_only_fully_framed_records(self):
        for version in (1, 3, 4, 6):
            first = entry(version, 9)
            second = entry(version, 11, extra=b"x" * 12)
            data = stream(version, first, second)
            for n in range(32, len(data)):
                rows, warnings = self.decode(data[:n])
                self.assertTrue(warnings, (version, n))
                self.assertEqual(list(rows), [] if n < 32 + len(first) else [9], (version, n))

    def test_invalid_sizes_do_not_resynchronize(self):
        for damaged in (entry()[:-4] + b"\xff" * 4, entry()[:128] + b"\xff\xff"):
            rows, warnings = self.decode(stream(4, damaged, entry(number=1)))
            self.assertEqual(rows, {})
            self.assertIn("truncated", warnings)

    def test_zero_or_short_count_never_indexes_stale_tail(self):
        for version in (1, 3, 4, 6):
            for count in (0, 1):
                raw = stream(version, entry(version, 7), entry(version, 12), count=count)
                rows, warnings = self.decode(raw)
                self.assertEqual(list(rows), [7] if count else [])
                self.assertIn("trailing bytes", warnings)

    def test_header_checks_and_resource_limits(self):
        self.assertEqual(self.decode(b""), ({}, ""))
        for raw, message in [(bytes(31), "header"), (stream(2, entry()), "version"),
                             (stream(7), "version"), (stream(1, count=2**32-1), "entries")]:
            rows, warnings = self.decode(raw)
            self.assertEqual(rows, {})
            self.assertIn(message, warnings)
        with patch.object(destlist, "LIMIT", 50):
            rows, warnings = self.decode(stream(4, entry()))
            self.assertEqual(rows, {})
            self.assertIn("limit", warnings)
        rows, warnings = self.decode(stream(1, entry(1), pinned=4))
        self.assertIn(12, rows)
        self.assertIn("pinned", warnings)
