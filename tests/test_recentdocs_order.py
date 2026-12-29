"""Generated NTUSER.DAT and transaction logs. No Windows profile is accessed."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, notebook, readers, report, sample_registry, timeline
from strata.manager import readonly
from tests.test_registry_comparison import transaction


KEY = readers.RECENT


def entry(name):
    return (name + "\0").encode("utf-16-le") + b"OMIT_TRAILING_DATA"


def order(*numbers):
    return pack(f"<{len(numbers)+1}I", *numbers, 0xffffffff)


def read(values, **children):
    hive = sample_registry.hive({KEY: values, **{KEY + "\\" + k: v for k, v in children.items()}})
    rows, warnings = [], []
    readers.recent(io.BytesIO(hive), lambda *a: rows.append(a), warnings.append)
    return rows, warnings


class RecentDocsOrder(unittest.TestCase):
    def test_key_local_slots_not_hive_order_and_no_path_resolution(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError("Network lookup")):
            rows, warnings = read({"1": entry("later.txt"), "42": entry(r"\\files.example\docs\top.txt"),
                                   "MRUListEx": order(42, 1), "01": entry("other")},
                                  **{".txt": {"42": entry("second.txt"), "1": entry("first.txt"),
                                             "mrulistex": order(1, 42)}})
        self.assertFalse(warnings)
        self.assertEqual([r[3].get("MRU position") for r in rows], [1, 2, None, 1, 2])
        self.assertEqual([r[3].get("MRUListEx byte offset") for r in rows], [0, 4, None, 0, 4])
        self.assertEqual(rows[2][3]["MRU order"], "Not listed")
        self.assertEqual(rows[0][2], KEY + " / 42")
        self.assertEqual(rows[3][2], KEY + r"\.txt / 1")
        self.assertEqual(rows[3][3]["RecentDocs list"], r"RecentDocs\.txt")
        self.assertEqual(rows[3][3]["MRUListEx value"], "mrulistex")
        self.assertNotIn("OMIT_TRAILING_DATA", repr(rows))

    def test_broken_links_keep_the_original_slot(self):
        rows, warnings = read({"MRUListEx": order(8, 2, 5, 4294967294), "2": b"bad", "5": 1,
                               "4294967294": entry("last.txt")})
        self.assertEqual(len(rows), 1)
        details = rows[0][3]
        self.assertEqual(details["MRU missing values"], 1)
        self.assertEqual(details["MRU position"], 4)
        self.assertEqual(details["MRUListEx byte offset"], 12)
        for reason in ("missing", "Invalid RecentDocs string", "Unsupported RecentDocs type"):
            self.assertIn(reason, "\n".join(warnings))

    def test_absent_and_empty_order_are_distinct(self):
        for values, status in [({}, "No MRUListEx"), ({"MRUListEx": order()}, "Not listed")]:
            rows, warnings = read({"0": entry("kept"), **values})
            self.assertFalse(warnings)
            self.assertEqual(rows[0][3]["MRU order"], status)
            self.assertNotIn("MRU position", rows[0][3])

    def test_malformed_lists_do_not_suppress_intact_references_or_sibling_order(self):
        for raw in (0, "0", b"", b"abcd", order(0)[:-1], order(0, 0), order(0xffffffff, 0),
                    order(0) + b"junk", order(0, 0xffffffff)):
            with self.subTest(raw=raw):
                rows, warnings = read({"MRUListEx": raw, "0": entry("a.txt")},
                                      Folder={"0": entry("root"), "MRUListEx": order(0)})
                self.assertIn("MRUListEx", warnings[0])
                self.assertNotIn("MRU position", rows[0][3])
                self.assertEqual(rows[1][3]["MRU position"], 1)
        rows, warnings = read({"MRUListEx": order(0), "mrulistex": order(0), "0": entry("kept")})
        self.assertIn("Ambiguous", warnings[0])
        self.assertNotIn("MRU position", rows[0][3])

    def test_oversized_truncated_and_unreadable_lists(self):
        class BadList:
            name, type, size = "MRUListEx", 3, 8

            @property
            def data(self):
                if self.size > 4100:
                    raise AssertionError("Oversized list read")
                raise EOFError

        item = SimpleNamespace(name="0")
        for value, reason in [(BadList(), "Unreadable"),
                              (SimpleNamespace(name="MRUListEx", type=3, size=8, data=b"x"), "Truncated"),
                              (SimpleNamespace(name="MRUListEx", type=3, size=8, data=order(0)), "Ambiguous")]:
            values = [item, value] + ([item] if reason == "Ambiguous" else [])
            warnings = []
            rows, positions, info = readers._recent_order(SimpleNamespace(values=lambda: values), KEY, warnings.append)
            self.assertIn(reason, warnings[0])
            self.assertFalse(positions)
            self.assertEqual(list(rows), values)
        oversized = BadList()
        oversized.size = 4104
        warnings = []
        readers._recent_order(SimpleNamespace(values=lambda: [oversized]), KEY, warnings.append)
        self.assertIn("length", warnings[0])

    def test_lookup_budget_falls_back_to_streaming_in_hive_order(self):
        for names in (map(str, range(2050)), ["1", "x"*65536, "2"]):
            items = [SimpleNamespace(name=n) for n in names]
            warnings = []
            rows, positions, info = readers._recent_order(SimpleNamespace(values=lambda: items), KEY, warnings.append)
            self.assertEqual(list(rows), items)
            self.assertFalse(positions)
            self.assertIn("lookup limit", warnings[0])


class RecentDocsWorkflow(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "inputs"
        self.folder.mkdir()
        self.source = self.folder / "NTUSER.DAT"
        self.book = notebook.Notebook(self.root / "notes")

    @staticmethod
    def hive(slots):
        return sample_registry.hive({KEY: {"0": entry("review.txt"), "4": entry("example.txt"),
                                            "MRUListEx": order(*slots)}})

    def test_replay_compares_positions_by_locator(self):
        files = transaction("NTUSER.DAT", self.hive([0, 4]), self.hive([4, 0]))
        for name, raw in files.items():
            (self.folder / name).write_bytes(raw)
        path = self.root / "replay.sqlite"
        info = case.build(self.folder, path)
        source, = [s for s in info["sources"] if s["kind"] == "RecentDocs"]
        self.assertEqual(source["registry"]["comparison"]["changed"], 2)
        with closing(readonly(path)) as db:
            row, _ = timeline.page(db, {"kind": "RecentDocs"})["records"]
            self.assertEqual(row["locator"], KEY + " / 4")
            details = json.loads(row["details"])
            self.assertEqual(details["Main hive fields"], {"MRU position": 2, "MRUListEx byte offset": 4})
            self.assertEqual(details["Replayed fields"], {"MRU position": 1, "MRUListEx byte offset": 0})
            self.assertEqual(details["Registry view"], "Replayed")
            self.assertEqual(row["sha256"], sha256(files["NTUSER.DAT"]).hexdigest())
            self.assertIsNone(row["time"])

    def test_findings_and_exports_keep_independent_undated_ranks(self):
        paths = [self.root / f"test{i}.sqlite" for i in (1, 2)]
        filters = {"kind": "RecentDocs", "activity": "references", "q": "review.txt"}
        for i, path in enumerate(paths, 1):
            raw = self.hive([0, 4] if i == 1 else [4, 0])
            self.source.write_bytes(raw)
            info = case.build(self.folder, path)
            self.assertEqual(self.source.read_bytes(), raw)
            source, = [s for s in info["sources"] if s["kind"] == "RecentDocs"]
            self.assertEqual((source["n"], source["undated"]), (2, 2))
            self.assertNotIn(b"OMIT_TRAILING_DATA", path.read_bytes())
            with closing(readonly(path)) as db:
                row, = timeline.page(db, filters)["records"]
                self.assertIsNone(row["time"])
                self.assertEqual(row["sha256"], sha256(raw).hexdigest())
                self.assertEqual(json.loads(row["details"])["MRU position"], i)
                self.assertEqual(timeline.page(db, dict(filters, start="2000-01-01T00:00:00"))["total"], 0)
                self.assertEqual(timeline.page(db, {"activity": "launch"})["total"], 0)
                for fmt in ("json", "csv"):
                    self.assertIn(b"MRU position", b"".join(timeline.export(db, filters, fmt)))
            self.book.save(path, row["id"], "Verify list")
            html = report.render(self.book.report(path))
            self.assertIn(b"MRU position", html)
            self.assertIn(b"Verify list", html)
            masked = assistant.preview(path, self.book, dict(scope="timeline", filters={"kind": "RecentDocs"}))
            self.assertNotIn("review.txt", json.dumps(masked))
            preview = assistant.preview(path, self.book, dict(scope="findings", details=True))
            self.assertNotIn("review.txt", json.dumps(preview))
            self.assertEqual(preview["records"][0]["details"]["MRU position"], i)
            explicit = assistant.preview(path, self.book, dict(scope="record", id=row["id"], paths=True))
            self.assertEqual(explicit["records"][0]["path"], "review.txt")
        before = [p.read_bytes() for p in paths]
        for scope in ("events", "findings"):
            args = dict(filters, scope=scope)
            page = combined.page(paths, args, lambda _: self.book)
            self.assertEqual(len(page["records"]), 2)
            for fmt in ("json", "csv"):
                raw = b"".join(combined.export(paths, args, lambda _: self.book, fmt, page["fingerprint"]))
                self.assertEqual(b"Verify list" in raw, scope == "findings")
                rows = (json.loads(raw)["records"] if fmt == "json" else
                        list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))))
                self.assertEqual(len(rows), 2)
                for row in rows:
                    details = row["details"] if fmt == "json" else json.loads(row["details"])
                    self.assertEqual(details["MRU position"], int(row["case_index"]) + 1)
                    self.assertFalse(row["time"])
                    self.assertEqual(row["locator"], KEY + " / 0")
        self.assertEqual(before, [p.read_bytes() for p in paths])
