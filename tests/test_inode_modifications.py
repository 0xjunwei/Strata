"""Synthetic ext4 and lsof modification comparisons. No host timezone or live files."""
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import sqlite3
from struct import pack_into
from tempfile import TemporaryDirectory
import unittest

from strata import combined, investigation, notebook, report, timeline
from strata.manager import readonly
from tests.test_linux_inodes import FIRST, SECOND, SIZE, pair, sample

EXACT = b"2024-07-03 09:46:42.123456700Z"
LATER = b"2024-07-03 09:46:42.123456701Z"
OFFSET = b"2024-07-03 15:31:42.123456700+05:45"
SHORT = b"2024-07-03 09:46:42.1234567 UTC"
DIFFERENCE = "lsof minus ext4 (seconds)"


def descriptor(reading):
    return FIRST.replace(b",2025-04-02 01:02:03,-,", b","+reading+b",-,")


def seconds():
    data = sample.image()
    pack_into("<H", data, 4*sample.BLOCK + 10*256 + 128, 8)
    return data


def scan(paths, key="/auth.log"):
    return investigation.scan(paths, "linux-inodes", key)


class ModificationClocks(unittest.TestCase):
    def build(self, raw, image=sample.image):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        return pair(self.root, raw, image)

    def test_precision_sign_and_zone_without_inventing_missing_digits(self):
        for value, outcome, digits, delta in (
                (EXACT, "Same UTC", 9, "0.000000000"),
                (OFFSET, "Same UTC", 9, "0.000000000"),
                (LATER, "Different UTC", 9, "0.000000001"),
                (b"2024-07-03 09:46:42.123456699Z", "Different UTC", 9, "-0.000000001"),
                (b"2024-07-02 09:46:41.923456700Z", "Different UTC", 9, "-86400.200000000"),
                (b"2025-04-02 01:02:03.123456789Z", "Different UTC", 9, "23555721.000000089"),
                (SHORT, "Shared digits", 7, None),
                (b"2024-07-03 09:46:42.1234Z", "Shared digits", 4, None),
                (b"2024-07-03 09:46:42.1235Z", "Different UTC", 4, None),
                (b"2024-07-03 09:46:42Z", "Shared digits", 0, None)):
            with self.subTest(value=value):
                disk, fd = scan(self.build(descriptor(value)))["records"]
                self.assertIsNone(fd["time"])
                self.assertEqual(fd["details"]["Recorded inode modified"], value.decode())
                self.assertEqual(fd["details"]["Modified fraction digits"], digits)
                self.assertEqual(disk["details"]["Modified fraction digits"], 9)
                self.assertEqual(disk["details"]["Modified UTC"], "2024-07-03T09:46:42.123456700Z")
                for row, other in ((disk, fd), (fd, disk)):
                    d = row["details"]
                    self.assertEqual(d["Comparison"], "Size agrees")
                    self.assertEqual(d["Modification comparison"], outcome)
                    self.assertEqual(d[outcome+" (rows)"], 1)
                    self.assertEqual(d[outcome+" example"], f"{chr(65+other['case_index'])} · R{other['id']}")
                    self.assertEqual(d.get(DIFFERENCE), delta)

    def test_seconds_only_disk_and_empty_or_unusable_readings(self):
        cases = self.build(descriptor(EXACT)+descriptor(b"2024-07-03 09:46:41Z"), seconds)
        disk, high, low = scan(cases)["records"]
        self.assertEqual(disk["details"]["Modified fraction digits"], 0)
        self.assertEqual(disk["details"]["Modified UTC"], "2024-07-03T09:46:42Z")
        self.assertEqual(disk["details"]["Modification comparison"], "Mixed readings")
        self.assertEqual(high["details"]["Modification comparison"], "Shared digits")
        self.assertEqual(low["details"][DIFFERENCE], "-1")
        for raw in (b"-", b"", EXACT[:-1], b"2024-07-03 09:46:42.1234567000Z",
                    b"2024-07-03 09:46:42+02:80", b"OMIT_UNKNOWN_CLOCK"):
            with self.subTest(raw=raw):
                result = scan(self.build(descriptor(raw)))
                a, b = result["records"]
                self.assertEqual(result["cases"][1]["modified_unresolved"], 1)
                self.assertNotIn("Modified UTC", b["details"])
                self.assertNotIn("OMIT_UNKNOWN_CLOCK", str(result))
                for row in (a, b):
                    self.assertEqual(row["details"]["Modification comparison"], "Unresolved")
                    self.assertNotIn(DIFFERENCE, row["details"])
        result = scan(self.build(descriptor(EXACT), sample.clock_image))
        disk, fd = result["records"]
        self.assertEqual(disk["details"]["Modification issue"], "Invalid nanoseconds")
        self.assertEqual(result["cases"][0]["modified_unresolved"], 1)
        self.assertEqual(fd["details"]["Modification comparison"], "Unresolved")
        self.assertNotIn(DIFFERENCE, fd["details"])

    def test_only_compare_matching_paths_and_inodes_independent_of_size(self):
        raw = descriptor(EXACT)+descriptor(OFFSET)+descriptor(SHORT)+FIRST+SECOND
        raw += descriptor(LATER).replace(b","+SIZE+b"\r\n", b",42\r\n")
        cases = self.build(raw)
        disk, first, _, _, _, different, later = scan(cases)["records"]
        d = disk["details"]
        self.assertEqual((d["Rows compared"], d["Modification peers"]), (6, 5))
        self.assertEqual(d["Modification comparison"], "Mixed readings")
        self.assertEqual([d[k+" (rows)"] for k in ("Same UTC", "Shared digits", "Different UTC", "Unresolved")],
                         [2, 1, 1, 1])
        self.assertNotIn(DIFFERENCE, d)
        self.assertEqual(first["details"]["Modification comparison"], "Same UTC")
        self.assertEqual(different["details"]["Modification peers"], 0)
        self.assertEqual(later["details"]["Comparison"], "Size differs")
        self.assertEqual(later["details"][DIFFERENCE], "0.000000001")
        disk, alias, *fds = scan(cases[::-1], "11")["records"]
        self.assertEqual(alias["details"]["Modification peers"], 0)
        self.assertEqual(disk["details"]["Different UTC example"], f"A · R{fds[-1]['id']}")
        self.assertTrue(all(r["details"]["Modification peers"] == 1 for r in fds))

    def test_inconsistent_derivations_and_escaped_names_never_compare(self):
        cases = self.build(descriptor(EXACT))
        with closing(sqlite3.connect(cases[1])) as db, db:
            db.execute("UPDATE events SET details=replace(details, '42.123456700Z', '42.123456701Z')")
        result = scan(cases)
        self.assertEqual(result["cases"][1]["ambiguous"], 1)
        self.assertEqual(result["records"][0]["details"]["Modification peers"], 0)
        cases = self.build(descriptor(EXACT).replace(b"/auth.log", b"bytes /%FF.log"), sample.byte_name_image)
        self.assertTrue(all(r["details"]["Modification peers"] == 0 for r in scan(cases, "11")["records"]))

    def test_finding_and_export_preserve_distinct_roles(self):
        cases = self.build(descriptor(LATER))
        before = [p.read_bytes() for p in cases]
        result = scan(cases)
        disk, fd = result["records"]
        rows = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual([json.loads(r["details"]) for r in rows], [disk["details"], fd["details"]])
        notes = notebook.Notebook(self.root/"notes")
        for path, row in zip(cases, (disk, fd)):
            notes.save(path, row["id"], "Compare clocks")
            with closing(readonly(path)) as db:
                query = {"q": "/auth.log", "kind": row["kind"]}
                self.assertIn(row["id"], [r["id"] for r in timeline.page(db, query)["records"]])
        self.assertIn(LATER, report.render(notes.report(cases[1])))
        opts = {"scope": "findings", "time_scope": "undated"}
        page = combined.page(cases, opts, lambda _: notes)
        self.assertEqual([r["id"] for r in page["records"]], [fd["id"]])
        for fmt in ("json", "csv"):
            data = b"".join(combined.export(cases, opts, lambda _: notes, fmt, page["fingerprint"]))
            self.assertIn(LATER, data)
            self.assertIn(fd["sha256"].encode(), data)
            self.assertNotIn(disk["sha256"].encode(), data)
        self.assertEqual(before, [p.read_bytes() for p in cases])
