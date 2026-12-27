"""Local approved preview through the stateless MCP bridge. No provider calls."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, bridge, case, notebook, sample_apfs, sample_ext4, sample_tasks
from tests.test_bridge import request


class ScopedTriage(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.app = assistant.Assistant()
        self.notes = notebook.Notebook(self.folder / "notes")

    def _link(self, source, **selection):
        db = self.folder / (source.name + ".sqlite")
        if not db.exists():
            case.build(source, db)
        self.app.action("local", db, self.notes, "disconnect", {})
        result = self.app.action("local", db, self.notes, "preview", dict(scope="timeline", **selection))
        approved = {"ticket": result["ticket"], "acknowledged": True, "client": "mcp"}
        return self.app.action("local", db, self.notes, "attach", approved)["token"]

    def _search(self, token, **args):
        payload = request("tools/call", name="strata_search", arguments=args)
        with patch.object(assistant, "readonly", side_effect=AssertionError("Reopened case")):
            status, body = bridge.dispatch(payload, self.app.access(token, called=True))
        self.assertEqual(status, 200)
        self.assertFalse(body["result"]["isError"])
        return json.loads(body["result"]["content"][0]["text"])

    def test_disk_citations_and_hidden_filters(self):
        for sample, inode in ((sample_ext4, "11"), (sample_apfs, "17")):
            with self.subTest(inode=inode):
                path = self.folder / (sample.__name__ + ".raw")
                path.write_bytes(sample.image())
                link = self._link(path)
                hidden = self._search(link, citations=True)["records"]
                self.assertTrue(all("sha256" not in r and "locator" not in r for r in hidden))
                self.assertEqual(self._search(link, inode=inode)["total"], 0)
                cite = self._link(path, citations=True)
                with self.assertRaises(PermissionError):
                    self.app.access(link)
                cited = self._search(cite, citations=True)["records"]
                self.assertTrue(all(len(r["sha256"]) == 64 and r["locator"] for r in cited))
                self.assertTrue(all("source" not in r and "details" not in r for r in self.app.access(cite)["records"]))
                self.assertEqual(self._search(cite, inode=inode)["total"], 0)
                focused = self._link(path, details=True, filters={"kind": cited[0]["kind"]})
                self.assertTrue(self._search(focused, inode=inode)["total"])
                self.assertEqual(self._search(focused, inode="1000")["total"], 0)

    def test_memory_pid_remains_within_approved_details(self):
        for folder in sample_tasks.folders(self.folder):
            link = self._link(folder, citations=True)
            self.assertEqual(self._search(link, memory_pid=73)["total"], 0)
            allowed = self._link(folder, details=True)
            self.assertEqual(self._search(allowed, memory_pid=73)["total"], 1)
            self.assertEqual(self._search(allowed, memory_pid=81)["total"], 0)
            with patch("strata.assistant.time.monotonic", return_value=self.app.active["deadline"]):
                with self.assertRaises(PermissionError):
                    self.app.access(allowed)
