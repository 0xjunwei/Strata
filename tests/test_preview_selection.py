"""Local, synthetic projection tests. No provider or client is contacted."""
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import assistant, bridge, case, notebook, sample


class PreviewSelection(unittest.TestCase):
    def setUp(self):
        self.review = assistant.Assistant()
        self.page = {"scope": "Timeline selection from position 51", "matched": 159,
                     "records": [{"id": i, "kind": "Synthetic", "time": None, "path": "item-" + str(i)}
                                 for i in (10, 20, 30)], "coverage": [{"kind": "Excluded totals"}]}
        self.ticket = self.review.remember("one", self.page)["ticket"]

    def action(self, action, **args):
        return self.review.action("one", None, None, action, args)

    def test_only_positions_from_one_unexpired_page(self):
        for indexes in (False, 0, "0", [], {}, [False], [1.0], ["0"], [[]], [None], [-1],
                        [3], [0, 0], [1, 0], [10], list(range(76))):
            with self.subTest(indexes=indexes), self.assertRaises(ValueError):
                self.action("subset", ticket=self.ticket, indexes=indexes)
        args = {"ticket": self.ticket, "indexes": [0]}
        for bad in ({**args, "details": True}, {**args, "ticket": []}, {"indexes": [0]}, {}):
            with self.assertRaises(ValueError):
                self.action("subset", **bad)
        with self.assertRaisesRegex(ValueError, "expired"):
            self.review.action("two", None, None, "subset", args)
        with patch.object(assistant, "MAX_BYTES", 5), self.assertRaisesRegex(ValueError, "96 KiB"):
            self.action("subset", **args)
        deadline = self.review.selections[self.ticket][0]
        result = self.action("subset", **args)
        self.assertEqual(self.review.selections[result["ticket"]][0], deadline)
        with patch.object(assistant.time, "monotonic", return_value=deadline):
            with self.assertRaisesRegex(ValueError, "expired"):
                self.action("subset", ticket=result["ticket"], indexes=[0])
        self.assertFalse(self.review.selections)

    def test_retire_wider_preview_and_revoke_access(self):
        small = self.action("subset", ticket=self.ticket, indexes=[0, 2])
        one = self.action("subset", ticket=small["ticket"], indexes=[1])
        self.assertEqual(one["snapshot"]["records"], self.page["records"][2:])
        for stale in (self.ticket, small["ticket"]):
            with self.assertRaisesRegex(ValueError, "expired"):
                self.action("attach", ticket=stale, client="mcp", acknowledged=True)
        with self.assertRaisesRegex(ValueError, "retention"):
            self.action("attach", ticket=one["ticket"], client="mcp")
        token = self.action("attach", ticket=one["ticket"], client="mcp", acknowledged=True)["token"]
        with self.assertRaisesRegex(ValueError, "Disconnect"):
            self.action("subset", ticket=one["ticket"], indexes=[0])
        approved = self.review.access(token)
        summary = bridge._call("strata_summary", {}, approved)
        self.assertEqual((summary["matched"], summary["included"], summary["coverage"]), (1, 1, []))
        self.assertNotIn("51", summary["scope"])
        self.assertEqual(bridge._call("strata_search", {}, approved)["records"], self.page["records"][2:])
        with self.assertRaises(ValueError):
            bridge._call("strata_record", {"id": 10}, approved)
        self.action("disconnect")
        with self.assertRaises(PermissionError):
            self.review.access(token)
        with self.assertRaisesRegex(ValueError, "expired"):
            self.action("subset", ticket=one["ticket"], indexes=[0])

    def test_recompute_combined_labels_and_preserve_case_citations(self):
        rows = [dict(case=c, id=i, kind="Synthetic", time=None, host_group=h, source_group=s)
                for c, i, h, s in (("A", 1, "H1", "S1"), ("B", 1, "H1", "S2"),
                                    ("B", 2, "H2", "S1"), ("C", 1, "H2", "S2"))]
        page = dict(self.page, records=rows, combined={"first": 51, "more": True,
                    "limits": "Cite case and ID", "case_counts": {"A": 1, "B": 2, "C": 1}})
        ticket = self.review.remember("one", page)["ticket"]
        result = self.action("subset", ticket=ticket, indexes=[1, 2, 3])
        approved = result["snapshot"]
        self.assertEqual(approved["combined"], {"limits": "Cite case and ID", "case_counts": {"B": 2, "C": 1}})
        b, other, c = approved["records"]
        self.assertEqual((b["source_group"], c["source_group"], other["host_group"], c["host_group"]),
                         ("S1", "S1", "H1", "H1"))
        self.assertNotIn("host_group", b)
        self.assertNotIn("source_group", other)
        self.assertEqual(rows[1]["source_group"], "S2")
        self.assertEqual(bridge._call("strata_record", {"case": "C", "id": 1}, approved), c)
        for args in ({"id": 1}, {"case": "A", "id": 1}):
            with self.assertRaises(ValueError):
                bridge._call("strata_record", args, approved)
        with patch.object(assistant.providers, "complete") as complete:
            with self.assertRaisesRegex(ValueError, "local MCP"):
                self.action("ask", ticket=result["ticket"], acknowledged=True, question="Check records")
            complete.assert_not_called()
        again = self.action("subset", ticket=result["ticket"], indexes=[0, 1])
        self.assertNotIn("_group", json.dumps(again["snapshot"]))

    def test_real_projections_keep_only_selected_fields(self):
        with TemporaryDirectory() as folder, patch.object(assistant.providers, "complete") as complete:
            root = Path(folder)
            sample.generate(root / "inputs")
            path = root / "case.sqlite"
            case.build(root / "inputs", path, demo=True)
            book = notebook.Notebook(root)
            original = path.read_bytes()
            for scope in ("timeline", "findings"):
                args = {"scope": scope, "coverage": True, "citations": True}
                if scope == "timeline":
                    args["filters"] = {"kind": "USN Journal"}
                preview = self.review.action("one", path, book, "preview", args)
                rows = preview["snapshot"]["records"]
                self.assertGreaterEqual(len(rows), 2)
                if scope == "timeline":
                    for row in rows[:2]:
                        book.save(path, row["id"], "SYNTHETIC NOTE")
                self.assertTrue(preview["snapshot"]["coverage"])
                with patch.object(assistant, "readonly", side_effect=AssertionError):
                    result = self.action("subset", ticket=preview["ticket"], indexes=[1])
                self.assertEqual(result["snapshot"]["records"], [rows[1]])
                self.assertIn("locator", rows[1])
                self.assertEqual(len(rows[1]["sha256"]), 64)
                self.assertNotIn("details", rows[1])
                self.assertNotIn("SYNTHETIC NOTE", json.dumps(result))
                complete.assert_not_called()
                complete.return_value = "Synthetic answer"
                self.action("ask", ticket=result["ticket"], acknowledged=True, question="Check records")
                self.assertEqual(json.loads(complete.call_args.args[2])["evidence"], result["snapshot"])
                complete.reset_mock()
            self.assertEqual(path.read_bytes(), original)
