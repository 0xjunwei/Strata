"""History import choices and local evidence changes between inspect and create."""
import io
import json
import threading
import unittest
from contextlib import closing, nullcontext, redirect_stderr, redirect_stdout
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit

from strata import case
from strata.__main__ import main
from strata.manager import Manager
from strata.web import server
from tests.test_download_import import history
from tests.test_images import ntfs


class HistoryControls(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "evidence"
        self.folder.mkdir()
        self.database = self.folder / "History"
        history(self.database)
        self.wal = self.folder / "History-WAL"
        self.wal.write_bytes(b"test log")
        self.journal = self.folder / "HISTORY-journal"
        self.manager = Manager(self.root / "library")
        self.addCleanup(self.manager.close)
        self.build = self.enterContext(patch.object(case, "build", return_value={
            "sources": [], "kinds": [], "path_counts": {}}))
        self.enterContext(patch.object(self.manager, "register", return_value="view/test/"))

    def options(self):
        data = self.manager.inspect(str(self.folder), "folder")
        return dict(key=data["key"], title="Browser", directory=str(self.manager.library))

    def outcome(self, state):
        self.manager.worker.join(5)
        self.assertFalse(self.manager.worker.is_alive())
        job = self.manager.state()["job"]
        self.assertEqual(job["state"], state, job["message"])
        return job["message"]

    def test_inspect_counts_only_regular_adjacent_inputs(self):
        self.journal.mkdir()
        orphan = self.folder / "other"
        orphan.mkdir()
        (orphan / "History-journal").write_bytes(b"orphan")
        (self.folder / "History-shm").write_bytes(b"shared memory")
        data = self.manager.inspect(str(self.folder), "folder")
        self.assertEqual((data["count"], data["history_mains"], data["history_sidecars"]), (1, 1, 1))
        self.assertEqual(data["history_journals"], 0)
        self.journal.rmdir()
        self.journal.write_bytes(b"test journal")
        data = self.manager.inspect(str(self.folder), "folder")
        self.assertEqual((data["history_sidecars"], data["history_journals"]), (2, 1))
        self.database.unlink()
        with self.assertRaisesRegex(ValueError, "No supported"):
            self.manager.inspect(str(self.folder), "folder")

    def test_sidecar_symlink_does_not_count(self):
        try:
            self.journal.symlink_to(self.wal)
        except OSError:
            self.skipTest("Symlinks unavailable")
        data = self.manager.inspect(str(self.folder), "folder")
        self.assertEqual(data["history_sidecars"], 1)

    def test_recovery_requires_same_adjacent_files_as_inspection(self):
        for mode, change in (
            ("wal", lambda: self.wal.write_bytes(b"changed WAL")),
            ("wal", self.wal.unlink),
            ("wal", lambda: self.journal.write_bytes(b"new journal")),
            ("both", lambda: self.journal.write_bytes(b"changed journal")),
            ("both", self.journal.unlink),
            ("both", lambda: self.wal.write_bytes(b"new WAL")),
        ):
            options = self.options()
            change()
            self.manager.action("create", dict(options, history_mode=mode))
            self.assertIn("History files changed", self.outcome("failed"))
        self.build.assert_not_called()
        self.manager.action("create", dict(options, history_mode="main"))
        self.outcome("done")
        self.assertEqual(self.build.call_args.kwargs["history_mode"], "main")

    def test_duplicate_main_or_wal_requires_new_inspection(self):
        for name in ("HISTORY", "history-wal"):
            options = self.options()
            peer = self.folder / name
            if peer.exists():
                # A case-insensitive filesystem cannot create a second distinct
                # entry. Simulate its directory listing with two names for the
                # same inode, as with hard links on a case-sensitive volume.
                aliases = [*self.folder.iterdir(), peer]
                listing = patch.object(Path, "iterdir", return_value=aliases)
            else:
                peer.write_bytes(self.database.read_bytes())
                listing = nullcontext()
            with listing:
                self.manager.action("create", options)
                self.assertIn("History files changed", self.outcome("failed"))
        self.build.assert_not_called()

    def test_changing_main_still_fails_in_main_mode(self):
        options = self.options()
        self.database.write_bytes(b"another file")
        self.manager.action("create", dict(options, history_mode="main"))
        self.assertIn("changed", self.outcome("failed"))
        self.build.assert_not_called()

    def test_mode_is_per_import_and_independent_of_registry(self):
        options = self.options()
        for mode in ("both", "main", "wal", None):
            payload = {} if mode is None else dict(history_mode=mode)
            self.manager.action("create", dict(options, registry_replay=False, **payload))
            self.outcome("done")
            self.assertEqual(self.build.call_args.kwargs["history_mode"], mode or "wal")
            self.assertIs(self.build.call_args.kwargs["registry_replay"], False)
        image = self.root / "test.dd"
        image.write_bytes(ntfs())
        source = self.manager.inspect(str(image), "image")
        self.manager.action("create", dict(options, key=source["key"], volume=1, history_mode="both"))
        self.outcome("done")
        self.assertEqual(self.build.call_args.kwargs["history_mode"], "both")
        self.assertEqual(self.build.call_args.kwargs["volume"], 1)

    def test_invalid_json_choice_does_not_start_a_worker(self):
        options = self.options()
        for mode in (None, True, 0, {}, [], "all", "Wal", "main "):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "history_mode"):
                self.manager.action("create", dict(options, history_mode=mode))
        self.assertIsNone(self.manager.worker)
        self.assertFalse(self.manager.library.exists())
        self.build.assert_not_called()

    def test_cli_history_mode(self):
        base = ["strata", "ingest", str(self.folder), str(self.root / "case.sqlite")]
        for mode in (None, "wal", "both", "main"):
            args = base if mode is None else [*base, "--history-mode", mode]
            with patch("sys.argv", args), redirect_stdout(io.StringIO()):
                main()
            self.assertEqual(self.build.call_args.kwargs["history_mode"], mode or "wal")
        with patch("sys.argv", [*base, "--history-mode", "auto"]), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                main()
        self.assertEqual(error.exception.code, 2)
        self.assertEqual(self.build.call_count, 4)

    def test_create_endpoint_accepts_a_valid_mode_only(self):
        try:
            http, url = server(manager=self.manager)
        except PermissionError as error:
            self.skipTest(f"Loopback bind denied: {error}")
        self.addCleanup(http.server_close)
        thread = threading.Thread(target=http.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(http.shutdown)
        options = self.options()
        headers = {"Content-Type": "application/json", "X-STRATA": "1"}
        for mode, status in ((True, 400), ("both", 200)):
            with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as client:
                body = json.dumps(dict(options, history_mode=mode))
                client.request("POST", urlsplit(url).path + "api/create", body, headers)
                response = client.getresponse()
                self.assertEqual(response.status, status, response.read()[:200])
        self.outcome("done")
        self.build.assert_called_once()
        self.assertEqual(self.build.call_args.kwargs["history_mode"], "both")
