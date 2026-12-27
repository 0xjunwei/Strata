"""Exercise real CFB v3 mini-streams through Jump List and case import paths."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest

import olefile

from strata import case, readers, sample, timeline
from tests.test_destlist import entry, stream


NAME = "0123456789abcdef.automaticDestinations-ms"
PATH = r"C:\Reports\Schedule.xlsx"
TIME = "2020-01-01T00:00:00.0000007Z"


def compound(members):
    """Pack up to three entries in a single directory sector, with a mini FAT."""
    free, end, fat = 0xffffffff, 0xfffffffe, 0xfffffffd
    assert 1 <= len(members) <= 3
    header = bytearray(512)
    header[:8] = olefile.MAGIC
    struct.pack_into("<5H", header, 24, 62, 3, 0xfffe, 9, 6)
    struct.pack_into("<9I", header, 40, 0, 1, 1, 0, 4096, 2, 1, end, 0)
    struct.pack_into("<109I", header, 76, 0, *([free] * 108))

    directory = bytearray(512)
    mini_fat = []
    payload = bytearray()

    def item(index, name, kind, start, size, left=free, right=free, child=free, color=1):
        pos = index * 128
        label = sample.wide(name + "\0")
        directory[pos:pos+len(label)] = label
        struct.pack_into("<HBBIII", directory, pos+64, len(label), kind, color, left, right, child)
        struct.pack_into("<IQ", directory, pos+116, start, size)

    def store(index, name, raw, **links):
        assert 0 < len(raw) < 4096
        first = len(mini_fat)
        count = (len(raw) + 63) // 64
        mini_fat.extend(range(first+1, first+count))
        mini_fat.append(end)
        payload.extend(raw.ljust(count * 64, b"\0"))
        item(index, name, 2, first, len(raw), **links)

    names = sorted(members, key=lambda s: (len(s), s.upper()))
    root = 1 if len(names) == 1 else 2
    for i, name in enumerate(names, 1):
        links = {}
        if i == 2:
            links = {"left": 1, "right": 3 if len(names) == 3 else free}
        elif len(names) == 2:
            links = {"color": 0}
        if isinstance(members[name], dict):
            # One optional child stream for root-only pairing tests.
            assert len(names) == 2
            (child, raw), = members[name].items()
            item(i, name, 1, 0, 0, child=3, **links)
            store(3, child, raw)
        else:
            store(i, name, members[name], **links)
    item(0, "Root Entry", 5, 3, len(payload), child=root)
    sectors = (len(payload) + 511) // 512
    table = [fat, end, end, *range(4, 3 + sectors), end]

    def packed(values):
        return struct.pack("<128I", *values, *([free] * (128 - len(values))))

    return bytes(header + packed(table) + directory + packed(mini_fat) + payload.ljust(sectors * 512, b"\0"))


class AutomaticLinksTests(unittest.TestCase):
    def parse(self, members):
        rows, warnings = [], []

        def emit(path, action, locator, meta, **kwargs):
            rows.append((path, action, locator, meta, kwargs.get("time")))

        readers.jumps(BytesIO(compound(members)), emit, warnings.append, filename=NAME)
        return rows, warnings

    def test_cfb_minifat_fixture_reads_actual_stream_sizes(self):
        members = {"DestList": stream(4, entry(number=10), entry(number=11)),
                   "a": sample.link(PATH), "b": sample.link(r"C:\Reports\Notes.txt")}
        with olefile.OleFileIO(BytesIO(compound(members))) as ole:
            self.assertEqual({k: ole.openstream(k).read() for k in members}, members)

    def test_hex_number_and_equivalent_path_yield_one_timed_record(self):
        for version in (1, 3, 4, 6):
            with self.subTest(version=version):
                dest = stream(version, entry(version, 10, "c:/reports/SCHEDULE.xlsx"))
                rows, warnings = self.parse({"A": sample.link(PATH), "DestList": dest})
                self.assertEqual(warnings, [])
                (path, action, locator, meta, time), = rows
                self.assertEqual((path, action, time), (PATH, "Jump List reference", TIME))
                self.assertIn("OLE stream A", locator)
                self.assertEqual(meta["DestList entry"], 10)
                self.assertEqual(meta["DestList path match"], "Same")
                self.assertEqual(meta["DestList path"], "c:/reports/SCHEDULE.xlsx")
                self.assertEqual(meta["DestList last modified"], TIME)

    def test_unicode_lookalikes_do_not_transfer_the_index_timestamp(self):
        for left, right in (("K", "K"), ("İ", "i\u0307")):
            with self.subTest(left=left):
                path = PATH.replace("Reports", left)
                other = PATH.replace("Reports", right)
                dest = stream(4, entry(number=10, path=other))
                rows, warnings = self.parse({"A": sample.link(path), "DestList": dest})
                self.assertFalse(warnings)
                link, index = rows
                self.assertEqual((link[0], link[3]["DestList path match"], link[4]), (path, "Different", None))
                self.assertNotIn("Time source", link[3])
                self.assertEqual((index[0], index[1], index[4]), (other, "DestList reference", TIME))

    def test_different_paths_do_not_transfer_the_timestamp(self):
        other = r"C:\Elsewhere\Schedule.xlsx"
        rows, _ = self.parse({"a": sample.link(PATH), "DestList": stream(4, entry(number=10, path=other))})
        self.assertEqual(len(rows), 2)
        link, = [r for r in rows if r[1] == "Jump List reference"]
        dest, = [r for r in rows if r[1] == "DestList reference"]
        self.assertEqual((link[0], link[4]), (PATH, None))
        self.assertEqual(link[3]["DestList path match"], "Different")
        self.assertEqual((dest[0], dest[4]), (other, TIME))
        self.assertIn("DestList", dest[2])

    def test_unmatched_stream_and_unresolved_entry_remain_independent(self):
        rows, _ = self.parse({"10": sample.link(PATH), "DestList": stream(4, entry(number=10))})
        # Hexadecimal 10 is decimal 16, even when the target paths match.
        self.assertCountEqual([(r[1], r[4]) for r in rows],
                              [("Jump List reference", None), ("DestList reference", TIME)])

    def test_pairing_uses_hex_id_instead_of_directory_or_entry_order(self):
        other = r"C:\Reports\Notes.txt"
        dest = stream(4, entry(number=11, path=other, ticks=0), entry(number=10))
        rows, warnings = self.parse({"a": sample.link(PATH), "b": sample.link(other), "DestList": dest})
        self.assertFalse(warnings, warnings)
        self.assertCountEqual([(r[0], r[3]["DestList entry"], r[4]) for r in rows],
                              [(PATH, 10, TIME), (other, 11, None)])

    def test_bad_destlist_keeps_link_undated_even_when_target_times_exist(self):
        link = bytearray(sample.link(PATH))
        struct.pack_into("<3Q", link, 28, *[sample.stamp("12:30")] * 3)
        for raw in (stream(2, entry(number=10)), stream(4, entry(number=10))[:-1]):
            rows, warnings = self.parse({"a": bytes(link), "DestList": raw})
            self.assertTrue(warnings)
            (path, action, _, meta, time), = rows
            self.assertEqual((path, action, time), (PATH, "Jump List reference", None))
            self.assertNotIn("DestList last modified", meta)

    def test_unsupported_or_truncated_stream_does_not_lose_destlist(self):
        for bad in (b"Other content", readers.LINK[:14], readers.LINK + b"\x01"):
            with self.subTest(size=len(bad)):
                rows, warnings = self.parse({"a": bad, "DestList": stream(4, entry(number=10))})
                self.assertTrue(warnings)
                (path, action, _, _, time), = rows
                self.assertEqual((path, action, time), (PATH, "DestList reference", TIME))

    def test_missing_destlist_preserves_ordinary_stream_locator(self):
        rows, warnings = self.parse({"a": sample.link(PATH)})
        self.assertEqual(warnings, [])
        (path, action, locator, meta, time), = rows
        self.assertEqual((path, action, locator, time), (PATH, "Jump List reference", "OLE stream a", None))
        self.assertNotIn("DestList entry", meta)

    def test_aliases_duplicate_entries_and_nested_streams_never_silently_pair(self):
        named = stream(4, entry(number=10))
        for members in [
            {"a": sample.link(PATH), "0a": sample.link(PATH), "DestList": named},
            {"a": sample.link(PATH), "DestList": stream(4, entry(number=10), entry(number=10))},
            {"nested": {"a": sample.link(PATH)}, "DestList": named},
            {"a": sample.link(PATH), "nested": {"DestList": named}},
        ]:
            with self.subTest(names=list(members)):
                rows, _ = self.parse(members)
                self.assertTrue(rows)
                for _, action, _, meta, time in rows:
                    if action == "Jump List reference":
                        self.assertIsNone(time)
                        self.assertNotIn("DestList entry", meta)

    def test_real_case_and_filtered_timeline_preserve_source_and_orphan(self):
        source = compound({"a": sample.link(PATH), "DestList": stream(
            4, entry(number=10), entry(number=31, path=r"C:\Reports\Archive.txt", ticks=0))})
        root = Path(self.enterContext(TemporaryDirectory()))
        folder = root / "AutomaticDestinations"
        folder.mkdir()
        evidence = folder / NAME
        evidence.write_bytes(source)
        output = root / "index.sqlite"
        case.build(folder, output)
        self.assertEqual(evidence.read_bytes(), source)
        with closing(sqlite3.connect(output)) as db:
            data = json.loads(b"".join(timeline.export(db, {"activity": "shortcut"}, "json")))
            records = data["records"]
            self.assertEqual(len(records), 2)
            histogram = timeline.histogram(db, {"activity": "shortcut"})
            self.assertEqual((histogram["dated"], histogram["undated"]), (1, 1))
            cases = {r["action"]: r for r in records}
            self.assertEqual(cases["Jump List reference"]["time"], TIME)
            self.assertIsNone(cases["DestList reference"]["time"])
            self.assertEqual(cases["DestList reference"]["details"]["DestList entry"], 31)
            for record in records:
                self.assertEqual(record["sha256"], sha256(source).hexdigest())
                self.assertIn("DestList offset", record["details"])
