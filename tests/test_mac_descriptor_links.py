"""Synthetic APFS inode modes and mac.lsof labels. Never resolve a link."""
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import apfs, combined, investigation, notebook, report
from tests.test_apfs_links import attribute
from tests.test_mac_descriptors import HEADER, pair, volume

LINK = "/Tools/current"
CHILD = LINK + "/tool"
LABELS = HEADER + b"73,7,/Tools/current/tool\r\n73,9,/Tools/current\r\n74,3,/Tools/current/tool\r\n"


def build(root, raw=LABELS, name="current", **options):
    return pair(root, raw, directory="Tools", name=name, symbolic=True, payload=b"",
                attributes=[attribute(b"../OMIT_TARGET\0")], **options)


def scan(paths, key):
    return investigation.scan(paths, "macos-descriptors", key)


class DescriptorLinks(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_same_link_can_match_both_ways_once(self):
        disk, capture = build(self.root)
        result = scan([disk, capture], "73")
        exact, link, child = result["records"]
        stats = result["cases"][0]
        self.assertEqual((stats["direct"], stats["related"], stats["symlink_prefixes"]), (1, 0, 1))
        self.assertEqual(link["matches"], {"Recorded path": LINK, "Symlink prefix": LINK})
        self.assertEqual(link["details"]["Link basis"], "APFS inode mode only")
        offset = int(link["details"]["Mode byte offset"])
        self.assertEqual(disk.with_suffix(".raw").read_bytes()[offset:offset+2], (0o120777).to_bytes(2, "little"))
        self.assertEqual(link["details"]["Descriptor example below prefix"], "B · R1")
        self.assertEqual(exact["details"]["Exact symlink example"], f"A · R{link['id']}")
        self.assertEqual(exact["details"]["Comparison"], "Path only")
        self.assertNotIn("Symlink prefix rows", exact["details"])
        self.assertEqual(child["details"]["Symlink prefix example"], f"A · R{link['id']}")
        self.assertEqual(child["details"]["Comparison"], "No exact APFS entry")
        self.assertEqual(child["details"]["Distinct APFS citations"], 0)
        self.assertNotIn("Inode", child["details"])
        self.assertIsNone(child["time"])
        self.assertNotIn("OMIT_TARGET", str(result))
        self.assertEqual(len(scan([disk, capture], LINK)["records"]), 2)
        self.assertFalse(scan([disk], CHILD)["records"])
        self.assertFalse(scan([disk, capture], "75")["records"])

    def test_nested_names_copies_and_exact_file_on_a_different_volume(self):
        disk, capture = build(self.root, HEADER + b"0,1,/Tools/current/bin/x\r\n0,2,/Tools/current/bin/y\r\n")
        nested = volume(self.root, "nested", directory=LINK[1:], name="bin", symbolic=True, payload=b"")
        copy = self.root / "copy.sqlite"
        copy.write_bytes(nested.read_bytes())
        normal = volume(self.root, "normal", directory=LINK[1:]+"/bin", name="x")
        result = scan([disk, capture, nested, copy, normal], "0")
        parent, near, again, x, file, y = result["records"]
        self.assertEqual(parent["details"]["Distinct descriptor paths below prefix"], 2)
        self.assertEqual(near["details"]["Descriptor example below prefix"], "B · R1")
        self.assertEqual(again["case_index"], 3)
        self.assertEqual(x["details"]["Comparison"], "Path only")
        self.assertEqual(x["details"]["APFS rows"], 1)
        self.assertEqual(y["details"]["APFS rows"], 0)
        self.assertNotIn("Symlink prefix rows", file["details"])
        self.assertEqual(result["cases"][4]["direct"], 1)
        for row in (x, y):
            self.assertEqual(row["details"]["Symlink prefix rows"], 3)
            self.assertEqual(row["details"]["Symlink prefix example"], f"C · R{near['id']}")
        with patch.object(investigation, "LIMIT", 5), self.assertRaisesRegex(ValueError, "2,000"):
            scan([disk, capture, nested, copy, normal], "0")

    def test_only_complete_literal_components_and_valid_descriptor_paths(self):
        name = "Café_%"
        root = "/Tools/"+name
        labels = [root+"/a", root+"x/a", root.lower()+"/a", "/Tools/Cafe\u0301_%/a",
                  "/Tools/Café12/a", root+"//a", root+"/../a", root+" /a", root+"/b"]
        raw = HEADER + b"".join(f"73,{i},{p}\r\n".encode() for i, p in enumerate(labels))
        cases = build(self.root, raw, name)
        result = scan(cases, "73")
        self.assertEqual(result["cases"][1]["excluded_labels"], 2)
        link, *rows = result["records"]
        self.assertEqual(link["details"]["Distinct descriptor paths below prefix"], 2)
        self.assertEqual([r["path"] for r in rows if "Symlink prefix rows" in r["details"]], [labels[0], labels[-1]])
        for path in labels[:5]:
            self.assertEqual(len(scan(cases, path)["records"]), 2 if path == labels[0] else 1)

    def test_missing_inode_regular_file_and_bad_citation_do_not_supply_prefix(self):
        disk, capture = build(self.root)
        for target in (17, 99):
            other = volume(self.root, str(target), directory="Tools", name="current", target=target)
            child, = scan([capture, other], "74")["records"]
            self.assertEqual(child["details"]["Comparison"], "No APFS entry")
        with closing(sqlite3.connect(disk)) as db, db:
            db.execute("UPDATE events SET locator='bad' WHERE action=? AND path=?", (apfs.ENTRY, LINK))
        result = scan([capture, disk], CHILD)
        self.assertEqual(result["cases"][1]["ambiguous"], 1)
        self.assertEqual(len(result["records"]), 2)
        self.assertNotIn("Symlink prefix example", str(result))

    def test_bad_mode_width_and_truncated_inode_do_not_supply_link_type(self):
        disk, capture = build(self.root)
        with closing(sqlite3.connect(disk)) as db:
            raw, = db.execute("SELECT details FROM events WHERE action=? AND path=?", (apfs.ENTRY, LINK)).fetchone()
            size, = db.execute("SELECT bytes FROM sources WHERE kind=?", (apfs.KIND,)).fetchone()
            for change in ({"Mode": "0o320777"}, {"Inode byte offset": size-81}):
                db.execute("UPDATE events SET details=? WHERE action=? AND path=?",
                           (json.dumps({**json.loads(raw), **change}), apfs.ENTRY, LINK))
                db.commit()
                for key in ("73", CHILD):
                    result = scan([disk, capture], key)
                    self.assertEqual(result["cases"][0]["ambiguous"], 1)
                    self.assertFalse(any(r["kind"] == apfs.KIND for r in result["records"]))

    def test_path_filter_exports_and_findings_keep_independent_citations(self):
        cases = build(self.root, added=1720000000000000001)
        before = [p.read_bytes() for p in cases]
        result = scan(cases, CHILD)
        link, first, second = result["records"]
        self.assertEqual(link["matches"], {"Symlink prefix": LINK})
        self.assertEqual(link["details"]["Distinct descriptor paths below prefix"], 1)
        self.assertEqual((result["cases"][0]["direct"], result["cases"][0]["related"]), (0, 1))
        self.assertEqual(second["details"]["PID"], 74)
        self.assertEqual(link["time"], "2024-07-03T09:46:40.000000001Z")
        self.assertEqual(link["details"]["Directory time (raw)"], "1720000000000000001")
        csv_rows = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual([json.loads(row["details"]) for row in csv_rows], [r["details"] for r in result["records"]])
        notes = notebook.Notebook(self.root/"notes")
        for case, row in zip(cases, (link, first)):
            notes.save(case, row["id"], "Check volume and mount point")
            self.assertIn(row["locator"].encode(), report.render(notes.report(case)))
        for scope, expected in (("undated", first), ("dated", link)):
            query = {"scope": "findings", "time_scope": scope}
            page = combined.page(cases, query, lambda _: notes)
            self.assertEqual(len(page["records"]), 1)
            for fmt in ("csv", "json"):
                raw = b"".join(combined.export(cases, query, lambda _: notes, fmt, page["fingerprint"]))
                self.assertIn(expected["sha256"].encode(), raw)
                if fmt == "json":
                    self.assertEqual(json.loads(raw)["records"][0]["locator"], expected["locator"])
                else:
                    self.assertIn(expected["locator"].encode(), raw)
                self.assertNotIn(b"OMIT_TARGET", raw)
        self.assertEqual([p.read_bytes() for p in cases], before)
