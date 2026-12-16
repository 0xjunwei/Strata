import io
import unittest

from strata import pca


class PcaTests(unittest.TestCase):
    def collect(self, raw, **options):
        observations, warnings = [], []

        def emit(path, action, locator, details, *, time):
            self.assertEqual(action, "PCA application launch")
            observations.append((path, locator, details, time))

        pca.read(io.BytesIO(raw), emit, warnings.append, **options)
        return observations, warnings

    def test_full_paths_utc_and_byte_offsets(self):
        name = r"C:\Program Files\Zoë\测试.exe"
        first = f"{name}|2024-02-29 23:59:59.043\r\n".encode("utf-8-sig")
        last = r"\\server\share\tool.exe|2024-01-01 00:00:00.000".encode()
        rows, issues = self.collect(first + last)
        self.assertFalse(issues)
        self.assertEqual(rows[0][0:2], (name, "Line 1 · offset 0"))
        self.assertEqual(rows[0][2]["Recorded time (UTC)"], "2024-02-29 23:59:59.043")
        self.assertEqual(rows[0][3], "2024-02-29T23:59:59.0430000Z")
        self.assertEqual(rows[1][0:2], (r"\\server\share\tool.exe", f"Line 2 · offset {len(first)}"))
        self.assertEqual(rows[1][3], "2024-01-01T00:00:00.0000000Z")

    def test_malformed_lines_do_not_hide_later_observations(self):
        bad = (b"bad\xff\n"
               b"C:\\a.exe|2024-02-30 12:34:56.001\n"
               b"C:\\b.exe|2024-02-29 12:34:56.00\n"
               b"tool.exe|2024-02-29 12:34:56.001\n"
               b"C:\\x\0.exe|2024-02-29 12:34:56.001\n"
               b"C:\\z.exe|2024-02-29 12:34:56.001|unexpected\n")
        good = b"C:\\ok.exe|2024-02-29 12:34:56.001\n"
        rows, issues = self.collect(bad + good + good)
        self.assertEqual(len(issues), 6)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][1], f"Line 7 · offset {len(bad)}")
        self.assertNotEqual(rows[0][1], rows[1][1])
        self.assertEqual(self.collect(b""), ([], []))

    def test_oversized_line_skipped_as_one_and_cancellation_propagates(self):
        huge = b"x" * 400_000 + b"\n"
        good = b"D:\\setup.exe|2024-01-01 00:00:00.123\n"
        rows, issues = self.collect(huge + good)
        self.assertEqual(len(issues), 1)
        self.assertEqual(rows[0][1], f"Line 2 · offset {len(huge)}")

        def stop():
            raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.collect(good, check=stop)
