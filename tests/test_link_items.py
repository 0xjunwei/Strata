"""Small synthetic ItemID chains. No target paths need to exist."""
import struct
import unittest
from uuid import UUID

from strata import link_items


ROOT = struct.pack("<HBB16s", 20, 0x1f, 0x50, UUID("20d04fe0-3aea-1069-a2d8-08002b30309d").bytes_le)
VOLUME = struct.pack("<HB20sH", 25, 0x2f, b"R:\\", 0)
PREFIX = ROOT + VOLUME
END = b"\0\0"


def entry(primary, long=None, *, version=9, folder=False, wide=False, reference=0, localized=None):
    kind = (0x31 if folder else 0x32) | (4 if wide else 0)
    data = bytearray(struct.pack("<HBBIIH", 0, kind, 0, 0, 0, 16 if folder else 32))
    data.extend((primary + "\0").encode("utf-16-le" if wide else "cp1252"))
    data.extend(bytes(len(data) % 2))
    if long is not None:
        block = bytearray(struct.pack("<HHIIIH", 0, version, 0xbeef0004, 0, 0, 0))
        if version >= 7:
            block.extend(struct.pack("<HQQ", 0, reference, 0))
        loc_field = len(block)
        block.extend(END)
        if version >= 8:
            block.extend(bytes(4))
        if version >= 9:
            block.extend(bytes(4))
        struct.pack_into("<H", block, 16, len(block))
        block.extend((long + "\0").encode("utf-16-le"))
        if localized:
            struct.pack_into("<H", block, loc_field, len(block))
            block.extend((localized + "\0").encode("utf-16-le" if version >= 7 else "cp1252"))
        block.extend(struct.pack("<H", len(data)))
        struct.pack_into("<H", block, 0, len(block))
        data.extend(block)
    struct.pack_into("<H", data, 0, len(data))
    return bytes(data)


class ItemTests(unittest.TestCase):
    def read(self, data, *, expected="", warning=False):
        meta, warnings = {"Other": "Retained"}, []
        self.assertEqual(link_items.parse(data, 78, meta, warnings.append), expected)
        self.assertEqual(meta["Other"], "Retained")
        self.assertEqual(len(warnings), int(warning), warnings)
        if expected:
            self.assertEqual(meta["IDList path"], expected)
        else:
            self.assertNotIn("IDList path", meta)
            self.assertNotIn("IDList NTFS reference", meta)
        return meta

    def test_unicode_across_versions_with_absolute_reference_offset(self):
        parent = entry("Café", folder=True)
        ref = (29 << 48) | (1 << 38) | 71
        for version in (3, 7, 8, 9):
            with self.subTest(version=version):
                child = entry("REPORT~1", "Report 月.xlsx", version=version, reference=ref,
                              localized="@display.dll,-11")
                data = PREFIX + parent + child + END
                meta = self.read(data, expected=r"R:\Café\Report 月.xlsx")
                self.assertEqual(meta["IDList items"], 4)
                self.assertEqual(meta["IDList offset"], 78)
                self.assertEqual(meta["IDList target offset"], 78 + len(PREFIX + parent))
                self.assertEqual(meta["IDList primary name"], "REPORT~1")
                if version == 3:
                    self.assertNotIn("IDList NTFS reference", meta)
                else:
                    self.assertEqual(meta["IDList NTFS reference"], f"{(1 << 38) + 71}:29")
                    offset = meta["IDList reference offset"] - 78
                    self.assertEqual(int.from_bytes(data[offset:offset + 8], "little"), ref)

    def test_plain_volume_and_wide_primary_without_expansion(self):
        self.read(PREFIX + END, expected="R:\\")
        data = PREFIX + entry("%USERPROFILE%", folder=True) + entry("件📄.txt", wide=True) + END
        self.read(data, expected=r"R:\%USERPROFILE%\件📄.txt")

    def test_no_parent_or_invalid_reference_leak(self):
        folder = entry("LOGS", "Logs", folder=True, reference=(8 << 48) + 50)
        for child in (entry("Notes"), *(entry("NOTES", "Notes", reference=ref)
                      for ref in (0, 100, (1 << 48) + 5, (1 << 64) - 1))):
            meta = self.read(PREFIX + folder + child + END, expected=r"R:\Logs\Notes")
            self.assertNotIn("IDList NTFS reference", meta)
            self.assertNotIn("IDList reference offset", meta)

    def test_unknown_namespaces_never_supply_partial_paths_or_warnings(self):
        leaf = entry("doc")
        unknown = b"\x04\x00\x71\x00"
        for chain in (b"", ROOT, VOLUME + leaf, unknown + VOLUME + leaf, PREFIX + unknown,
                      PREFIX + entry("a", folder=True) + unknown + leaf,
                      PREFIX + entry("archive.zip") + leaf, PREFIX + entry("A", "Long", version=10),
                      ROOT + VOLUME.replace(b"R:", b"1:") + leaf, ROOT[:-1] + b"!" + VOLUME + leaf):
            self.read(chain + END)

    def test_invalid_components_cannot_escape_or_replace_parent(self):
        for component in ("", ".", "..", "X:target", "p/q", "a\\b", "evil\rname", "\u202ename", "a" * 256):
            with self.subTest(component=component):
                self.read(PREFIX + entry("NAME", component) + END, warning=True)

    def test_bad_file_extension_bounds_never_fall_back_to_short_name(self):
        item = entry("SHORT", "Long name", reference=(2 << 48) + 99)
        start = item.index(b"\x04\x00\xef\xbe") - 4
        for index, value in ((start, 0xffff), (start, 8), (start + 16, 16), (start + 36, 65535),
                             (len(item) - 2, start + 2), (len(item) - 4, 1), (start + 46, 0xd801)):
            damaged = bytearray(item)
            struct.pack_into("<H", damaged, index, value)
            self.read(PREFIX + damaged + END, warning=True)

    def test_bounded_framing(self):
        for data in (b"", b"\0", b"\1\0", b"\xff\xff", PREFIX, PREFIX + END + END,
                     bytes(65536), b"\x03\x00\x30" * 513 + END,
                     PREFIX + b"\x03\0\x32" + END,
                     PREFIX + b"\x10\0\x32" + bytes(11) + b"AB" + END):
            self.read(data, warning=True)
