"""Recent case settings apply to a single manager launch."""
import io
import json
import sqlite3
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from strata import __main__ as cli
from strata import case, library
from strata.manager import Manager


class RecentLimitTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.history = self.root / ".recent.json"
        self.path = self.root / "Example.sqlite"
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(case.SCHEMA + case.SOURCE_TOTALS + """
                INSERT INTO info VALUES ('Example', 0);
                CREATE TABLE files (entity TEXT, name TEXT, last TEXT);
            """)

    def manager(self, **kwargs):
        manager = Manager(self.root, **kwargs)
        self.addCleanup(manager.close)
        return manager

    def entries(self, count):
        return [dict(path=str(self.root / f"{i}.sqlite"), title=f"Case {i}") for i in range(count)]

    def test_default_limit_caps_new_entries_and_preserves_order(self):
        manager = self.manager()
        entries = self.entries(14)
        for entry in reversed(entries):
            manager._remember(Path(entry["path"]), entry["title"])
        self.assertEqual(manager.recent(), entries[:12])
        self.assertEqual(json.loads(self.history.read_text()), entries[:12])

    def test_larger_limit_keeps_existing_cases_and_loads_library_cards(self):
        older = self.entries(23)
        self.history.write_text(json.dumps(older))
        manager = self.manager(recent_limit=24)
        manager.register(self.path)
        manager.register(self.path)
        recent = manager.state()["recent"]
        self.assertEqual(recent[1:], older)
        cards = library.inventory(self.root, recent)
        self.assertEqual(len(cards), 24)
        self.assertEqual(cards[0]["status"], "ready")
        self.assertEqual([c["path"] for c in cards], [c["path"] for c in recent])

    def test_smaller_view_and_forget_preserve_hidden_history(self):
        entries = self.entries(24)
        self.history.write_text(json.dumps(entries))
        before = self.history.read_bytes()
        manager = self.manager()
        self.assertEqual(manager.state()["recent"], entries[:12])
        self.assertEqual(self.history.read_bytes(), before)
        manager.action("forget", {"path": entries[2]["path"]})
        self.assertEqual(self.manager(recent_limit=24).recent(), entries[:2] + entries[3:])

    def test_zero_never_accesses_history_even_when_opening_or_forgetting(self):
        self.history.write_text(json.dumps(self.entries(3)))
        before = self.history.read_bytes()
        manager = self.manager(recent_limit=0)
        with patch.object(manager, "history_file", MagicMock(spec=Path)) as history:
            self.assertEqual(manager.state()["recent"], [])
            opened = manager.action("open", {"path": str(self.path)})
            self.assertIn("view/", opened["url"])
            self.assertEqual(manager.action("forget", {"path": str(self.path)})["recent"], [])
            self.assertFalse(history.mock_calls)
        self.assertEqual(self.history.read_bytes(), before)
        self.assertEqual(self.manager().recent(), self.entries(3))

    def test_manager_and_inventory_limits(self):
        for value in (-1, 51, 1.5, "12", False, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.manager(recent_limit=value)
        entries = self.entries(52)
        self.history.write_text(json.dumps(entries))
        self.assertEqual(self.manager(recent_limit=50).recent(), entries[:50])
        self.assertEqual(len(library.inventory(self.root, entries)), 50)

    def test_oversized_or_corrupt_list_stays_untouched(self):
        for raw in (b"{", b" " * (128 * 1024 + 1)):
            self.history.write_bytes(raw)
            manager = self.manager(recent_limit=50)
            manager.register(self.path)
            self.assertEqual(manager.recent(), [])
            self.assertTrue(manager.notice)
            self.assertEqual(self.history.read_bytes(), raw)

    def test_command_line_applies_limit_and_rejects_invalid_input(self):
        for number in (None, 0, 24, 50, -1, 51, "invalid"):
            args = ["strata", "gui", "--no-browser", "--library", str(self.root)]
            if number is not None:
                args.extend(["--recent-limit", str(number)])
            with self.subTest(number=number), patch("sys.argv", args), \
                    patch.object(cli, "server", return_value=(MagicMock(), "local")) as server, \
                    redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                if number in (-1, 51, "invalid"):
                    with self.assertRaises(SystemExit) as error:
                        cli.main()
                    self.assertEqual(error.exception.code, 2)
                    server.assert_not_called()
                else:
                    cli.main()
                    manager = server.call_args.kwargs["manager"]
                    self.assertEqual(manager.recent_limit, 12 if number is None else number)
                    self.assertEqual(manager.library, self.root)
