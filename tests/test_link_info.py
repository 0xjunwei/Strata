"""Synthetic shell link LinkInfo records, including offsets from nested bases."""
import struct
import unittest

from strata import link_info, readers


def _ansi(value):
    return value.encode("cp1252", "replace") + b"\0"


def _wide(value):
    return value.encode("utf-16-le") + bytes(2)


def _volume(name, wide):
    value = _wide(name) if wide else _ansi(name)
    payload = struct.pack("<I", 20) + value if wide else value
    return struct.pack("<4I", 16+len(payload), 3, 0xa10b3, 20 if wide else 16) + payload


def _net(name, device, wide):
    start = 28 if wide else 20
    payload = _ansi(name)
    mapped = 0
    if device:
        mapped = start + len(payload)
        payload += _ansi(device)
    if wide:
        net_u = start + len(payload)
        payload += _wide(name)
        device_u = 0
        if device:
            device_u = start + len(payload)
            payload += _wide(device)
        payload = struct.pack("<II", net_u, device_u) + payload
    return struct.pack("<5I", 20+len(payload), 3 if device else 2, start, mapped, 0x00020000) + payload


def _info(local="", tail="", *, label="USB", share="", mapped="", wide=False):
    start = 36 if wide else 28
    body = bytearray()

    def put(data):
        offset = start + len(body)
        body.extend(data)
        return offset

    vol = put(_volume(label, wide)) if local else 0
    base = put(_ansi(local)) if local else 0
    net = put(_net(share, mapped, wide)) if share else 0
    suffix = put(_ansi(tail))
    local_u = put(_wide(local)) if wide and local else 0
    suffix_u = put(_wide(tail)) if wide else 0
    flags = (1 if local else 0) | (2 if share else 0)
    header = struct.pack("<7I", start+len(body), start, flags, vol, base, net, suffix)
    if wide:
        header += struct.pack("<II", local_u, suffix_u)
    return header + bytes(body)


def _get(blob, offset):
    return struct.unpack_from("<I", blob, offset)[0]


def _put(blob, offset, value):
    return blob[:offset] + struct.pack("<I", value) + blob[offset+4:]


class LinkInfoTests(unittest.TestCase):
    def read(self, info):
        meta = {"Other": 1}
        path, pos = link_info.parse(b"pad"+info+b"StringData", 3, meta, self.fail)
        self.assertEqual(pos, len(info)+3)
        self.assertEqual(meta["Other"], 1)
        return path, meta

    def bad(self, info):
        meta = {}
        with self.assertRaises(ValueError):
            link_info.parse(info, 0, meta, lambda _: None)
        self.assertFalse(meta)

    def test_local_ansi_and_metadata(self):
        path, data = self.read(_info(r"F:\Réseau", r"\invoice.pdf", label="Sauvegarde"))
        self.assertEqual(path, r"F:\Réseau\invoice.pdf")
        self.assertEqual(data["Path type"], "Local")
        self.assertEqual(data["Volume serial"], "000A10B3")
        self.assertEqual((data["Drive type"], data["Drive type code"]), ("Fixed", 3))
        self.assertEqual(data["Volume label"], "Sauvegarde")
        self.assertEqual(data["Local base path"], r"F:\Réseau")
        self.assertEqual(data["Common suffix"], r"\invoice.pdf")

    def test_unicode_preserves_differing_ansi(self):
        local, tail = "E:\\資料\\", "備忘.txt"
        path, data = self.read(_info(local, tail, wide=True, label="名札"))
        self.assertEqual(path, local + tail)
        self.assertEqual(data["Local base path (ANSI)"], "E:\\??\\")
        self.assertEqual(data["Common suffix (ANSI)"], "??.txt")
        self.assertEqual(data["Volume label"], "名札")

    def test_ansi_and_unicode_network_with_or_without_device(self):
        for wide in (False, True):
            share = r"\\files.invalid\資料" if wide else r"\\files.invalid\docs"
            for device in ("", "Y:"):
                with self.subTest(wide=wide, device=device):
                    path, data = self.read(_info(share=share, mapped=device, tail=r"\2026\Plan.pdf", wide=wide))
                    self.assertEqual(path, share+r"\2026\Plan.pdf")
                    self.assertEqual(data["Network path"], path)
                    self.assertEqual(data["Network share"], share)
                    self.assertEqual(data["Path type"], "Network")
                    self.assertEqual(data.get("Mapped drive", ""), device)
                    self.assertEqual(data["Network provider type"], "0x00020000")

    def test_linkinfo_both_paths_are_preserved(self):
        path, data = self.read(_info("R:\\", "report.csv", share=r"\\files.invalid\shared",
                                    mapped="R:", wide=True))
        self.assertEqual(path, r"R:\report.csv")
        self.assertEqual(data["Network path"], r"\\files.invalid\shared\report.csv")
        self.assertEqual(data["Mapped drive"], "R:")
        self.assertEqual(data["LinkInfo flags"], "0x3")

    def test_roots_no_synthetic_path_or_extra_separator(self):
        for info, expected in ((_info("C:\\"), "C:\\"), (_info(share=r"\\files.invalid\public"),
                                                       r"\\files.invalid\public")):
            with self.subTest(expected=expected):
                path, data = self.read(info)
                self.assertEqual(path, expected)
                self.assertEqual(readers.target_name(path), expected)
        empty, meta = self.read(_info(tail="x.txt"))
        self.assertEqual(empty, "")
        self.assertNotIn("Path type", meta)

    def test_volume_unicode_label_and_missing_label_compatibility(self):
        info = _info("X:\\", label="Data", wide=True)
        pos = _get(info, 12)
        for offset, value in ((0, 15), (0, 21), (0, len(info)), (12, 12), (16, 0), (16, 99999)):
            with self.subTest(offset=offset, value=value):
                self.bad(_put(info, pos + offset, value))
        old = _put(_put(info, pos, 16), pos + 12, 0)
        warnings, meta = [], {}
        link_info.parse(old, 0, meta, warnings.append)
        self.assertIn("no volume label", warnings[0])
        self.assertEqual(meta["Volume serial"], "000A10B3")

    def test_invalid_offsets_flags_and_required_terminators(self):
        info = _info(r"Q:\docs", "notes.txt", wide=True)
        for field, value in ((0, 0), (0, len(info)+1), (4, 32), (4, 0), (4, len(info)),
                             (8, 2), (12, 0), (16, 0), (16, _get(info, 12) + 12),
                             (20, 28), (24, 0), (24, _get(info, 16)+1),
                             (28, len(info)), (32, len(info)-1)):
            with self.subTest(field=field, value=value):
                self.bad(_put(info, field, value))
        self.bad(info[:-2]+b"xx"+bytes(50))  # A NUL outside LinkInfo cannot terminate its suffix.
        self.bad(_info("X:\\", "tail")[:-1] + b"x")
        self.bad(_info("D:\\", "x" * 32768))

    def test_network_nested_bounds_and_device_flags(self):
        info = _info(share=r"\\host.invalid\public", mapped="Z:", wide=True)
        pos = _get(info, 20)
        for field, value in ((0, 19), (0, 27), (0, len(info)), (4, 2), (8, 1), (8, 21), (8, 99999),
                             (12, 0), (12, 88888), (20, 2), (24, 0), (24, 99999)):
            with self.subTest(field=field, value=value):
                self.bad(_put(info, pos + field, value))
        short = _info(share=r"\\host.invalid\private", tail="report.csv")
        pos = _get(short, 20)
        self.bad(_put(short, pos, _get(short, pos)-1))

    def test_prefix_replacement_never_discards_base(self):
        for suffix in (r"\\other.invalid\file", r"E:\escape.txt", r"\Z:target", "//files.invalid/share"):
            with self.subTest(suffix=suffix):
                self.bad(_info(r"D:\base", suffix))

    def test_shared_terminal_nul_and_forward_compatible_header(self):
        info = _info(r"C:\café")
        info = _put(info, 24, _get(info, 24) - 1)
        self.assertEqual(self.read(info)[0], r"C:\café")
        info = _info(r"C:\café", wide=True)
        info = _put(_put(info[:36] + bytes(4) + info[36:], 0, len(info) + 4), 4, 40)
        for field in (12, 16, 24, 28, 32):
            info = _put(info, field, _get(info, field) + 4)
        self.assertEqual(self.read(info)[0], r"C:\café")

    def test_undefined_ansi_and_unknown_drive_are_visible_warnings(self):
        info = _info("V:\\", "data.txt")
        info = _put(info, _get(info, 12) + 4, 9).replace(b"data.", b"dat\x81.")
        meta, warnings = {}, []
        path, _ = link_info.parse(info, 0, meta, warnings.append)
        self.assertEqual(path, "V:\\dat\ufffd.txt")
        self.assertEqual(meta["Drive type code"], 9)
        self.assertEqual(meta["Drive type"], "Unknown")
        self.assertEqual(len(warnings), 2)

    def test_truncation_and_invalid_utf16_cannot_cross_boundaries(self):
        info = _info("D:\\", "notes.txt", wide=True)
        for n in range(len(info)):
            self.bad(info[:n])
        self.bad(info[:-4] + b"\x00\xd8\x00\x00")
        for pos in (-1, 2**32, None):
            with self.assertRaises(ValueError):
                link_info.parse(info, pos, {}, self.fail)
