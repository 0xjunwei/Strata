"""Synthetic MS-SHLLINK ExtraData. No target path, URL or variable is resolved."""
from struct import pack, pack_into
import unittest
from uuid import UUID

from strata import link_extra


HEADER = b"L" * 97  # ExtraData does not require DWORD alignment.
END = bytes(4)
RAW = bytes.fromhex("78563412dabc01ef23456789abcdef01")
VOLUME = "12345678-bcda-ef01-2345-6789abcdef01"
FILE = "c3c07761-7979-4099-b3bb-eceaf50dc744"
ORIGINAL_VOLUME = "911652d2-307d-4113-a9b1-50a00735800a"
ORIGINAL_FILE = "3412a659-bb48-4f28-ba7b-56102345dcc6"
GUIDS = RAW + b"".join(UUID(g).bytes_le for g in (FILE, ORIGINAL_VOLUME, ORIGINAL_FILE))


def block(code, payload):
    return pack("<II", len(payload)+8, 0xa0000000 | code) + payload


def tracker(machine=b"WKS-03", ids=GUIDS):
    return block(3, pack("<II16s", 88, 0, machine) + ids)


def changed(raw, offset, value):
    data = bytearray(raw)
    pack_into("<I", data, offset, value)
    return bytes(data)


def environment(ansi=b"%APPDATA%\\file", wide=""):
    return block(1, pack("<260s520s", ansi, wide.encode("utf-16-le")))


class ExtraDataTests(unittest.TestCase):
    def parse(self, extra, end=END):
        meta, warnings = {}, []
        link_extra.parse(HEADER + extra + end, len(HEADER), meta, warnings.append)
        return meta, warnings

    def test_current_and_birth_droids_and_exact_locator(self):
        unknown = block(0x41, b"abc")
        data, issues = self.parse(unknown + tracker())
        self.assertFalse(issues)
        self.assertEqual(data, {
            "Tracker machine": "WKS-03", "Tracker offset": len(HEADER)+len(unknown),
            "Tracker volume ID": VOLUME, "Tracker file ID": FILE,
            "Birth volume ID": ORIGINAL_VOLUME, "Birth file ID": ORIGINAL_FILE,
        })

    def test_nil_identifiers_and_machine_padding_are_not_keys(self):
        data, issues = self.parse(tracker(b"\0unused", RAW + bytes(48)))
        self.assertEqual(data, {"Tracker volume ID": VOLUME, "Tracker offset": len(HEADER)})
        self.assertFalse(issues)
        data, _ = self.parse(tracker(b"PC\0unused", bytes(64)))
        self.assertEqual(data, {"Tracker machine": "PC", "Tracker offset": len(HEADER)})

    def test_duplicate_trackers_do_not_contribute_any_keys(self):
        for first in (tracker(), tracker(b"DIFFERENT"), changed(tracker(), 12, 42), block(3, b"")):
            with self.subTest(first=first[:16]):
                data, issues = self.parse(first + tracker() + environment())
                self.assertNotIn("Tracker file ID", data)
                self.assertNotIn("Tracker offset", data)
                self.assertEqual(data["Environment target"], r"%APPDATA%\file")
                self.assertTrue(any("Duplicate" in message for message in issues))

    def test_invalid_tracker_size_length_version_and_machine(self):
        for raw in (block(3, bytes(87)), block(3, bytes(89)), changed(tracker(), 8, 0x54),
                    changed(tracker(), 12, 1), tracker(b"X"*16), tracker(b"CONTROL\n"), tracker(b"\x81")):
            with self.subTest(header=raw[:32]):
                data, issues = self.parse(raw)
                self.assertFalse(data)
                self.assertTrue(issues)

    def test_terminal_stops_before_trailer_or_another_link(self):
        for size in range(4):
            raw = pack("<I", size) + tracker(b"OTHER")
            self.assertEqual(self.parse(raw), ({}, []))
            data, issues = self.parse(tracker() + raw)
            self.assertFalse(issues)
            self.assertEqual(data["Tracker machine"], "WKS-03")
        self.assertEqual(self.parse(block(0x42, tracker())), ({}, []))

    def test_no_unbounded_signature_scan_or_results_from_broken_chain(self):
        for tail in (b"\x14\x12", pack("<I", 7), pack("<I", 0xffffffff), tracker()[:-1],
                     block(0x42, b"")*link_extra.MAX_BLOCKS):
            with self.subTest(tail=tail[:16]):
                data, issues = self.parse(tracker() + tail, end=b"")
                self.assertFalse(data)
                self.assertTrue(issues)
        data, issues = self.parse(block(0x42, b"")*(link_extra.MAX_BLOCKS-1) + tracker())
        self.assertEqual(data["Tracker file ID"], FILE)
        self.assertFalse(issues)

    def test_missing_and_padded_legacy_sections(self):
        for count in (0, 1, 2, 3, 4, 1024):
            self.assertEqual(self.parse(bytes(count), end=b""), ({}, []))
        data, issues = self.parse(tracker(), end=b"")
        self.assertEqual(data["Tracker file ID"], FILE)
        self.assertTrue(any("terminal" in message for message in issues))

    def test_environment_prefers_literal_unicode_preserves_ansi(self):
        path = r"%USERPROFILE%\文\2026\📎.txt"
        data, issues = self.parse(environment(wide=path))
        self.assertFalse(issues)
        self.assertEqual(data, {"Environment target": path, "Environment target ANSI": r"%APPDATA%\file",
                                "Environment offset": len(HEADER)})
        data, issues = self.parse(environment(ansi=b"%ROOT%\\caf\xe9"))
        self.assertFalse(issues)
        self.assertEqual(data["Environment target"], r"%ROOT%\café")

    def test_malformed_or_repeated_environment_does_not_mask_separate_tracker(self):
        for raw in (environment(b""), environment(b"A"*260), environment(wide="X"*260),
                    environment(wide="bad\rpath"), environment() + environment(),
                    block(1, bytes(260) + b"\x00\xd8" + bytes(518))):
            data, issues = self.parse(raw + tracker())
            self.assertNotIn("Environment target", data)
            self.assertEqual(data["Tracker file ID"], FILE)
            self.assertTrue(issues)

    def test_folder_ids_keep_child_offsets_distinct_from_evidence_offsets(self):
        special = block(5, pack("<II", 0, 22))
        known = block(11, RAW + pack("<I", 42))
        data, issues = self.parse(special + known)
        self.assertEqual(data, {"Special folder ID": 0, "Special folder child offset": 22,
                                "Special folder offset": len(HEADER), "Known folder ID": VOLUME,
                                "Known folder child offset": 42, "Known folder offset": len(HEADER)+16})
        self.assertFalse(issues)
        self.assertFalse(self.parse(block(11, bytes(20)) + special * 2)[0])

    def test_invalid_start_does_not_mutate_existing_evidence(self):
        original = {"Link flags": "0x42"}
        for position in (-1, len(tracker())+1, None, 0.0, True):
            warnings = []
            link_extra.parse(tracker(), position, original, warnings.append)
            self.assertEqual(original, {"Link flags": "0x42"})
            self.assertTrue(warnings)
