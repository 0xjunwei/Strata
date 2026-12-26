"""Synthetic Windows Firewall log rows and binary memory fragments."""
from hashlib import sha256
from io import BytesIO
import unittest
from unittest.mock import patch

from strata import firewall


TCP = (b"2026-05-04 12:34:56 ALLOW TCP 192.0.2.11 198.51.100.5 "
       b"43123 443 0 - 0 0 0 - - - SEND 1234\r\n")
UDP = (b"2026-05-04 00:02:00 DROP UDP 2001:db8::3 2001:db8::4 "
       b"53 65535 88 - - - - - - - RECEIVE\n")


class FirewallTests(unittest.TestCase):
    def read(self, data, **kwargs):
        self.rows = []
        self.warnings = []

        def emit(path, action, locator, details, *, time):
            self.rows.append((path, action, locator, details, time))

        stream = BytesIO(data)
        firewall.read(stream, emit, self.warnings.append, **kwargs)
        self.assertEqual(stream.getvalue(), data)
        return self.rows

    def test_unknown_offset_is_undated_and_provenance_is_byte_exact(self):
        prefix = b"\xffprivate\x00"
        (path, action, loc, meta, time), = self.read(prefix + TCP + b"private\xff")
        self.assertIsNone(time)
        self.assertEqual(path, "TCP 192.0.2.11:43123 → 198.51.100.5:443")
        self.assertEqual(action, "Firewall allow")
        self.assertEqual(meta["SourceIp"], "192.0.2.11")
        self.assertEqual(meta["SourcePort"], "43123")
        self.assertEqual(meta["DestinationIp"], "198.51.100.5")
        self.assertEqual(meta["DestinationPort"], "443")
        self.assertEqual(meta["Protocol"], "TCP")
        self.assertEqual(meta["Direction"], "SEND")
        self.assertEqual(meta["PID"], 1234)
        self.assertEqual(meta["Recorded time"], "2026-05-04 12:34:56")
        self.assertNotIn("UTC offset", meta)
        self.assertEqual(meta["Field count"], 18)
        self.assertEqual(meta["Line ending"], "CRLF")
        self.assertEqual(meta["Byte offset"], len(prefix))
        self.assertIn(str(len(prefix)), loc)
        self.assertEqual(meta["Record bytes"], len(TCP))
        self.assertEqual(meta["Record SHA-256"], sha256(TCP).hexdigest())
        self.assertNotIn("private", str(self.rows))
        self.assertFalse(self.warnings)

    def test_header_cannot_override_selected_offset(self):
        data = b"#Time Format: Local\r\n#Fields: date time action ...\r\n" + UDP
        (path, action, _, meta, time), = self.read(data, utc_offset="+05:45")
        self.assertEqual(action, "Firewall drop")
        self.assertEqual(path, "UDP [2001:db8::3]:53 → [2001:db8::4]:65535")
        self.assertEqual(meta["Direction"], "RECEIVE")
        self.assertEqual(meta["UTC offset"], "+05:45")
        self.assertEqual(meta["Field count"], 17)
        self.assertEqual(meta["Line ending"], "LF")
        self.assertNotIn("PID", meta)
        self.assertEqual(time, "2026-05-03T18:17:00.0000000Z")
        self.assertEqual(self.read(TCP, utc_offset="-14:00")[0][-1], "2026-05-05T02:34:56.0000000Z")
        self.assertEqual(self.read(data, utc_offset="+00:00")[0][-1], "2026-05-04T00:02:00.0000000Z")
        self.assertIsNone(self.read(data)[0][-1])

    def test_strict_fixed_offset(self):
        self.assertIsNone(firewall.validate_offset(None))
        self.assertEqual(firewall.validate_offset("-14:00"), -840)
        self.assertEqual(firewall.validate_offset("+14:00"), 840)
        self.assertEqual(firewall.validate_offset("-00:30"), -30)
        for value in (False, [], 0, 480, "", "Z", "05:30", "-05:60", "+1:00", "-14:01",
                      "+14:30", " UTC", "+12:00\n", "+00:00 ", "+１２:００", "-15:00"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.read(TCP, utc_offset=value)

    def test_invalid_and_ambiguous_fragments_are_excluded(self):
        bad = [b"private" + TCP, TCP[1:], TCP[:-2], TCP[:-2] + b" 77\r\n",
               TCP.replace(b"TCP", b"TCPv6"), TCP.replace(b"ALLOW", b"DENY"),
               TCP.replace(b"05-04", b"02-30"), TCP.replace(b"12:34", b"25:01"),
               TCP.replace(b"192.0.2.11", b"192.0.2.256"), TCP.replace(b"443", b"65536"),
               TCP.replace(b"443", b"-1"), TCP.replace(b"443", b"443;"),
               TCP.replace(b"1234", b"4294967296"), TCP.replace(b"1234", b"private"),
               TCP.replace(b"443 ", b"443  "), TCP.replace(b"1234", b"1234\x00"),
               TCP.replace(b"SEND", b"OUT"), TCP.replace(b" - 0 0", b" B 0 0"),
               UDP.replace(b"2001:db8::4", b"192.0.2.3"), UDP.replace(b"::3", b"::3%4"),
               UDP.replace(b" - - - ", b" 8 - - "), UDP.replace(b"88", b"-"),
               UDP.replace(b"\n", b"\r"), TCP.replace(b"SEND", b"x" * firewall.LIMIT)]
        for i, record in enumerate(bad):
            with self.subTest(index=i):
                self.assertFalse(self.read(record))
                self.assertNotIn("private", str(self.warnings))
        self.assertEqual(len(self.read(b"".join(bad[:2]) + TCP)), 1)

    def test_chunk_boundary_every_byte_and_distinct_repeated_rows(self):
        prefix = b"binary\x01\n"
        data = prefix + TCP + UDP + TCP
        expected = self.read(data, utc_offset="+08:00")
        self.assertEqual([r[3]["Byte offset"] for r in expected],
                         [len(prefix), len(prefix + TCP), len(prefix + TCP + UDP)])
        self.assertEqual(expected[0][3]["Record SHA-256"], expected[2][3]["Record SHA-256"])
        for size in range(1, len(data)+1):
            with self.subTest(size=size), patch.object(firewall, "CHUNK", size):
                self.assertEqual(self.read(data, utc_offset="+08:00"), expected)
                self.assertFalse(self.warnings)
        with patch.object(firewall, "CHUNK", 71):
            self.assertFalse(self.read(b"\xff" * 600 + TCP))
            self.assertEqual(len(self.read(b"\xff" * 600 + b"\n" + TCP)), 1)

    def test_flagged_tcp_and_absent_pid(self):
        dropped = TCP.replace(b"ALLOW", b"DROP").replace(b"0 - 0 0 0 ", b"60 SA 4294967295 9 64240 ")
        meta = self.read(dropped.replace(b"1234", b"-"))[0][3]
        self.assertNotIn("PID", meta)
        self.assertEqual(meta["Size field"], 60)
        self.assertEqual(meta["Field count"], 18)

    def test_legacy_tcp_and_newer_udp_shapes(self):
        legacy = TCP.replace(b" 1234", b"")
        udp = UDP.replace(b"RECEIVE\n", b"RECEIVE 768\r\n")
        first, second = self.read(legacy + udp)
        self.assertEqual(first[3]["Field count"], 17)
        self.assertNotIn("PID", first[3])
        self.assertEqual(second[3]["PID"], 768)
        self.assertEqual(second[3]["Field count"], 18)
        self.assertFalse(self.warnings)

    def test_reject_partial_row_without_losing_later_matches(self):
        prefix = b"X" * 702 + TCP + b"private\r\n"
        with patch.object(firewall, "CHUNK", 101):
            rows = self.read(prefix + UDP + b"\xff" * 800 + b"\n" + TCP[:-1])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][3]["Byte offset"], len(prefix))
        self.assertEqual(rows[0][1], "Firewall drop")

    def test_reads_and_cancellation_are_bounded(self):
        class Stream:
            count = 0

            def read(self, size):
                if not 0 < size <= firewall.CHUNK:
                    raise AssertionError
                self.count += 1
                return b"\x00" * size

        stream = Stream()

        def check():
            if stream.count == 2:
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            firewall.read(stream, self.fail, self.fail, check=check)
        self.assertEqual(stream.count, 2)
