import io
import unittest
from pathlib import PurePosixPath

from strata import zone


class ZoneTests(unittest.TestCase):
    def collect(self, raw, **options):
        observations, warnings = [], []

        def emit(path, action, locator, details, *, identity):
            self.assertEqual(action, "Zone identifier")
            observations.append((path, locator, details, identity))

        zone.read(io.BytesIO(raw), emit, warnings.append, target=r"\Transfers\Sample.pdf", **options)
        self.assertLessEqual(len(observations), 1)
        return observations, warnings

    def test_exported_labels_are_lexical(self):
        for suffix in (":Zone.Identifier", ":ZONE.identifier:$Data", ".zone.IDENTIFIER"):
            self.assertEqual(zone.exported_target("Host/DL/α.pdf" + suffix), r"Host\DL\α.pdf")
            self.assertEqual(zone.exported_target(r"C:\DL\α.pdf" + suffix), r"C:\DL\α.pdf")
            self.assertEqual(zone.exported_target("f" + suffix), "f")
        self.assertEqual(zone.exported_target(PurePosixPath("file.Zone.Identifier")), "file")
        for wrong in ("file.Zone.Identifier:$DATA", "file:Zone.Identifier.txt", "file.ZoneXIdentifier",
                      "file:Zone.Identifier:$INDEX_ALLOCATION", "f:s:Zone.Identifier", "dir/.Zone.Identifier",
                      ":Zone.Identifier", "Zone.Identifier", "..:Zone.Identifier", "dir/:Zone.Identifier",
                      "f\x00e.Zone.Identifier", "f\n:Zone.Identifier", "f:Zone.Identifier\n"):
            self.assertIsNone(zone.exported_target(wrong), wrong)

    def test_stream_identity_and_literal_fields(self):
        host = "https://cdn.example.test/tést.pdf?key=a=b&ref=%23#section;"
        referrer = r"C:\Downloads\Folder 1\alpha.zip"
        payload = (f" [ZoneTransfer] \r\nZoneId = 3 \r\nHOSTURL={host}\r\nReferrerUrl={referrer}\r\n"
                   "LastWriterPackageFamilyName=Example_123\r\nAppDefinedZoneId=0\r\nIgnored=field\r\n")
        context = {"Storage": "Resident"}
        for encoding in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                content = ("\ufeff" if encoding.startswith("utf-16") else "") + payload
                rows, warnings = self.collect(content.encode(encoding), identity="42:9",
                                              locator="FILE 42 · attribute 7", context=context)
                self.assertFalse(warnings)
                self.assertEqual(rows, [(r"\Transfers\Sample.pdf", "FILE 42 · attribute 7",
                                         {"Storage": "Resident", "ZoneId": 3, "Zone": "Internet",
                                          "HostUrl": host, "ReferrerUrl": referrer, "AppDefinedZoneId": 0,
                                          "LastWriterPackageFamilyName": "Example_123"}, "42:9")])
                self.assertEqual(context, {"Storage": "Resident"})

    def test_only_zone_transfer_has_authority(self):
        for number, label in enumerate(("Local machine", "Local intranet", "Trusted sites",
                                        "Internet", "Restricted sites")):
            rows, warnings = self.collect(f"[Other]\nZoneId=9\n[zonetransfer]\r;see next line\rZONEID={number}"
                                          "\n[More]\nHostUrl=other\nZoneId=8".encode())
            self.assertFalse(warnings)
            self.assertEqual(rows, [(r"\Transfers\Sample.pdf", "[ZoneTransfer]",
                                     {"Zone": label, "ZoneId": number}, None)])
        rows, warnings = self.collect(b"[ZoneTransfer]\nZoneId=1001")
        self.assertEqual(rows[0][2], {"Zone": "Unknown", "ZoneId": 1001})
        self.assertTrue(warnings)

    def test_ambiguous_optional_fields_never_compared(self):
        rows, warnings = self.collect(b"[ZoneTransfer]\nZoneId=3\nHostUrl=a\nhostURL=b\nHOSTURL=c\n"
                                      b"ReferrerUrl=https://a.exa\tmple.test\nAppDefinedZoneId=invalid")
        self.assertEqual(rows[0][2], {"Zone": "Internet", "ZoneId": 3})
        self.assertEqual(len(warnings), 3)
        self.assertNotIn("https", repr(warnings))

    def test_malformed_or_ambiguous_zone_never_emitted(self):
        prefix = b"[ZoneTransfer]\n"
        good = prefix + b"ZoneId=3\n"
        for bad in (b"", b"ZoneId=3", b"[Other]\nZoneId=3", prefix, prefix + b"AppDefinedZoneId=3",
                    good + b"zoneID=3", good + b"[ZONETRANSFER]\nZoneId=4", good + b"[ZoneTransfer",
                    good + b"\x00HostUrl=text", good + b"continuation", good + b"HostUrl=\xff",
                    good + "HostUrl=a\u202e".encode(), b"\xff\xfe" + b"X", good.decode().encode("utf-16-le"),
                    good + b"hostUrl=a\x0bZoneId=2"):
            with self.subTest(bad=bad):
                rows, warnings = self.collect(bad)
                self.assertFalse(rows)
                self.assertTrue(warnings)
        for number in ("", "３", "-1", "+3", "3.0", "3;3", "0X03", "4294967296", "3" * 6000):
            rows, warnings = self.collect(prefix + b"ZoneId=" + number.encode())
            self.assertFalse(rows)
            self.assertTrue(warnings)

    def test_no_prefix_recovery_beyond_limit(self):
        good = b"[ZoneTransfer]\nZoneId=3\n;".ljust(zone.LIMIT, b"x")
        self.assertTrue(self.collect(good)[0])
        raw = io.BytesIO(good + b"\nZoneId=4")
        warnings = []
        zone.read(raw, self.fail, warnings.append, target="file.pdf")
        self.assertEqual(raw.tell(), zone.LIMIT + 1)
        self.assertTrue(warnings)

    def test_short_read_does_not_hide_second_zone(self):
        class Fragmented(io.BytesIO):
            def read(self, size):
                return super().read(min(size, len(b"[ZoneTransfer]\nZoneId=3\n")))

        warnings = []
        zone.read(Fragmented(b"[ZoneTransfer]\nZoneId=3\n[ ZoneTransfer ]\nZoneId=2"),
                  self.fail, warnings.append, target="file.pdf")
        self.assertTrue(warnings)
