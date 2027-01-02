"""Synthetic handles, reparse names and directory-prefix leads. No targets are opened."""
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, investigation, manager, notebook, report, sample, timeline, windows_handles
from tests.test_ntfs_links import build as disk, link, DIGEST, TARGET
from tests.test_windows_handles import build, DEVICE, HEADER, line

CHILD = r"\Mount\work\Report.txt"


def capture(root, *names):
    return build(root, HEADER + b"".join(line(73, hex(64+i*4), DEVICE+name) for i, name in enumerate(names)))


def pair(root):
    return disk(root, "disk", link(), link(7, name="Mount", mount=True)), capture(root, r"\Alias", CHILD)


def scan(paths, key="73"):
    return investigation.scan(paths, "windows-handles", key)


class HandleLinks(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_disjoint_roles_and_citations_in_both_case_orders(self):
        first, second = pair(self.root)
        original = [p.read_bytes() for p in (first, second)]
        for paths, a, b in (((first, second), "A", "B"), ((second, first), "B", "A")):
            result = scan(paths)
            folder, direct, file, child = result["records"]
            self.assertTrue(all(r["time"] is None for r in result["records"]))
            self.assertEqual(folder["matches"], {"Reparse directory prefix": r"\Mount"})
            self.assertEqual(folder["details"]["Comparison"], "Directory prefix only")
            self.assertEqual(folder["details"]["Entry type"], "Mount point / junction")
            self.assertEqual(folder["details"]["Handle example below prefix"], f"{b} · R{child['id']}")
            self.assertEqual(folder["locator"], "FILE 7 · offset 7168")
            self.assertEqual(child["details"]["Reparse prefix example"], f"{a} · R{folder['id']}")
            self.assertEqual(child["details"]["MFT rows"], 0)
            self.assertEqual(child["details"]["Comparison"], "No exact MFT candidate")
            self.assertEqual(direct["details"]["Comparison"], "Path only")
            self.assertEqual(direct["details"]["Exact reparse example"], f"{a} · R{file['id']}")
            self.assertEqual(file["details"]["Entry type"], "Symbolic link")
            self.assertEqual(file["details"]["Target SHA-256"], DIGEST)
            self.assertIn("$FN CreationTime", file["details"])
            self.assertEqual(file["reference"], "ntfs:6:3")
            self.assertNotIn("Target SHA-256", str(child))
            stats = result["cases"][folder["case_index"]]
            self.assertEqual([stats[k] for k in ("mft_names", "reparse_names", "reparse_prefixes",
                                                "direct", "related", "undated")], [1, 1, 1, 1, 1, 2])
            self.assertEqual(scan(paths, CHILD)["records"][0]["reference"], "ntfs:7:3")
        self.assertEqual(original, [p.read_bytes() for p in (first, second)])

    def test_no_recursive_search_or_prefix_leakage_across_sources(self):
        first = disk(self.root, "directory", link(mount=True, name="Mount"))
        second = disk(self.root, "ordinary", sample.file_record(6, "Mount", "10:00:01", directory=True),
                      sample.file_record(7, "Archive", "10:00:02"))
        other = disk(self.root, "alias", link(name="Mount"))
        memory = capture(self.root, CHILD, CHILD, r"\Mount\Other")
        paths = (first, second, other, memory)
        result = scan(paths)
        directory, *handles = result["records"]
        self.assertEqual(directory["case_index"], 0)
        self.assertEqual(directory["details"]["Distinct handle paths below prefix"], 2)
        self.assertEqual(len(handles), 3)
        self.assertTrue(all(r["case_index"] == 3 and r["details"]["Reparse prefix rows"] == 1 for r in handles))
        self.assertEqual(scan((first, second), CHILD)["records"], [])
        self.assertEqual(len(scan(paths, r"\Mount")["records"]), 3)

    def test_exact_and_prefix_once_with_mixed_candidates(self):
        a = disk(self.root, "one", link(name="Mount", mount=True))
        b = disk(self.root, "two", sample.file_record(6, "Mount", "09:01:02", directory=True))
        m = capture(self.root, r"\Mount", CHILD)
        result = scan([m, b, a])
        direct, normal, point, child = result["records"]
        self.assertEqual(direct["details"]["Comparison"], "Multiple MFT candidates")
        self.assertEqual(direct["details"]["Exact reparse rows"], 1)
        self.assertEqual(direct["details"]["MFT rows"], 2)
        self.assertNotIn("Reparse status", normal["details"])
        self.assertEqual(point["details"]["Distinct handle paths below prefix"], 1)
        self.assertEqual(point["matches"]["Reparse directory prefix"], r"\Mount")
        self.assertEqual(child["details"]["Reparse prefix example"], f"C · R{point['id']}")
        self.assertEqual(result["cases"][2]["related"], 0)
        self.assertEqual(result["cases"][2]["reparse_prefixes"], 1)

    def test_component_boundary_unicode_spacing_and_unresolved_target(self):
        d = disk(self.root, "links", link(directory=True, name="Café", flags=0))
        m = capture(self.root, "\\Café\\leaf", "\\Caféx\\leaf", "\\Café \\leaf", "\\café\\leaf", "\\Cafe\u0301\\leaf")
        result = scan([d, m])
        prefix, *handles = result["records"]
        self.assertEqual(prefix["details"]["Reparse status"], "Missing reparse flag")
        self.assertEqual(prefix["details"]["Entry type"], "Reparse point")
        self.assertNotIn("Target SHA-256", prefix["details"])
        self.assertEqual(len(handles), 5)
        self.assertEqual([r["details"]["Volume-relative path"] for r in handles
                          if "Reparse prefix rows" in r["details"]], ["\\Café\\leaf"])

    def test_many_ancestors_fall_back_to_the_same_bounded_review(self):
        # A long label must not expand to an unbounded list of candidate names.
        deep = r"\Mount" + r"\a"*1000
        self.assertEqual(windows_handles._lookup({deep}, [deep]), ({deep}, True))
        d, m = pair(self.root)
        with patch.object(windows_handles, "_lookup", side_effect=lambda names, _: (names, True)):
            fallback = scan([d, m])
        result = scan([d, m])
        self.assertEqual(fallback["records"], result["records"])
        self.assertEqual(fallback["cases"], result["cases"])

    def test_malformed_metadata_and_limits(self):
        d, m = pair(self.root)
        with patch.object(investigation, "LIMIT", 3), self.assertRaisesRegex(ValueError, "2,000"):
            scan([d, m])
        with closing(sqlite3.connect(d)) as db:
            original = db.execute("SELECT id,details FROM events").fetchall()
            for key, value in (("Reparse tag", "wrong"), ("Target SHA-256", "0"*64),
                               ("FILE reference", "6:4"), ("Name instance", -1)):
                db.execute("""UPDATE events SET details=json_set(details,?,?) WHERE name IN ('Mount','Alias')""",
                           ('$."'+key+'"', value))
                db.commit()
                result = scan([d, m])
                self.assertEqual(result["cases"][0]["ambiguous"], 2)
                self.assertEqual(len(result["records"]), 2)
                self.assertTrue(all(r["kind"] != "MFT" and r["details"]["MFT rows"] == 0 for r in result["records"]))
                db.executemany("UPDATE events SET details=? WHERE id=?", [(v,k) for k,v in original])

    def test_snapshot_pivot_findings_and_exports(self):
        d, m = pair(self.root)
        result = scan([d, m], CHILD)
        prefix, child = result["records"]
        book = notebook.Notebook(self.root/"notes")
        with closing(manager.readonly(d)) as db:
            row, = timeline.page(db, {"activity": "ntfs-links", "reference": "7:3"})["records"]
            self.assertEqual(row["id"], prefix["id"])
            self.assertEqual(row["sha256"], prefix["sha256"])
        book.save(d, prefix["id"], "Verify acquisition and spelling")
        self.assertIn(DIGEST.encode(), report.render(book.report(d)))
        preview = assistant.preview(d, book, dict(scope="findings", paths=True, details=True))
        self.assertNotIn(DIGEST, json.dumps(preview))
        for raw in (investigation.export_csv(result), json.dumps(result, ensure_ascii=False).encode()):
            for term in ("Reparse prefix example", "Reparse SHA-256", "Reparse value offset", DIGEST,
                         "CSV byte offset", prefix["sha256"], child["sha256"], prefix["locator"]):
                self.assertIn(term.encode(), raw)
            for term in ("Substitute name", "Archive", "Displayed", sample.wide(TARGET).hex(), "OMIT_CMD"):
                self.assertNotIn(term.encode(), raw)
        rows = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual([json.loads(r["details"]) for r in rows], [r["details"] for r in result["records"]])
