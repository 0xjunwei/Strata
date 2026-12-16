"""Check the Registry replay choice at the manager and command-line boundaries."""
import io
import json
import threading
import unittest
from contextlib import closing, redirect_stdout
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit

from strata import case, memory, sample_registry
from strata.__main__ import main
from strata.manager import Manager
from strata.web import server
from tests.test_images import ntfs


class RegistryImportControls(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.manager = Manager(self.root / "cases")
        self.addCleanup(self.manager.close)
        self.folder = self.root / "evidence"
        self.folder.mkdir()
        (self.folder / "NTUSER.DAT").write_bytes(sample_registry.ntuser())
        (self.folder / "NTUSER.DAT.LOG1").write_bytes(b"first log")
        (self.folder / "ntuser.dat.log2").write_bytes(b"second log")
        self.image = self.root / "sample.raw"
        self.image.write_bytes(ntfs())
        self.build = self.enterContext(patch.object(case, "build", return_value={
            "sources": [], "kinds": [], "path_counts": {}}))
        self.enterContext(patch.object(self.manager, "register", return_value="view/example/"))

    def folder_options(self):
        inspected = self.manager.inspect(str(self.folder), "folder")
        return dict(key=inspected["key"], title="Review", directory=str(self.manager.library))

    def completed(self, expected):
        self.manager.worker.join(5)
        self.assertFalse(self.manager.worker.is_alive())
        job = self.manager.state()["job"]
        self.assertEqual(job["state"], "done", job["message"])
        self.assertIs(self.build.call_args.kwargs["registry_replay"], expected)

    def test_folder_counts_one_hive_and_ignores_standalone_logs(self):
        (self.folder / "SOFTWARE.LOG1").write_bytes(b"orphan log")
        inspected = self.manager.inspect(str(self.folder), "folder")
        self.assertEqual((inspected["count"], inspected["registry_logs"]), (1, 2))
        (self.folder / "NTUSER.DAT").unlink()
        with self.assertRaisesRegex(ValueError, "No supported"):
            self.manager.inspect(str(self.folder), "folder")

    def test_changes_to_adjacent_logs_require_reinspection_only_for_replay(self):
        log = self.folder / "NTUSER.DAT.LOG1"
        for update in (lambda: log.write_bytes(b"changed log"), log.unlink, lambda: log.write_bytes(b"added log")):
            options = self.folder_options()
            update()
            self.manager.action("create", options)
            self.manager.worker.join(5)
            job = self.manager.state()["job"]
            self.assertEqual(job["state"], "failed")
            self.assertIn("Registry logs changed", job["message"])
        self.build.assert_not_called()
        self.manager.action("create", dict(options, registry_replay=False))
        self.completed(False)

    def test_boolean_choice_applies_to_one_import_and_older_clients_default_on(self):
        options = self.folder_options()
        for extra, expected in (({"registry_replay": False}, False), ({}, True), ({"registry_replay": True}, True)):
            with self.subTest(extra=extra):
                self.manager.action("create", dict(options, **extra))
                self.completed(expected)
                self.assertEqual(self.build.call_args.args[0], self.folder)
        self.assertEqual(self.build.call_count, 3)

    def test_reject_non_boolean_json_before_starting_a_worker(self):
        options = self.folder_options()
        for value in (None, 0, 1, "true", "false", [], {}):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "registry_replay"):
                self.manager.action("create", dict(options, registry_replay=value))
        self.assertIsNone(self.manager.worker)
        self.assertFalse(self.manager.library.exists())
        self.build.assert_not_called()

    def test_image_can_include_memory_and_skip_replay(self):
        folder = self.root / "memory"
        folder.mkdir()
        (folder / "ws-pslist.csv").write_bytes(memory.sample())
        key = self.manager.inspect(str(self.image), "image")["key"]
        exports = self.manager.inspect_memory(key, str(folder))
        self.manager.start(key, "Disk", str(self.manager.library), 1, exports["memory_key"],
                           list(exports["files"]), registry_replay=False)
        self.completed(False)
        self.assertEqual(self.build.call_args.args[0], self.image)
        options = self.build.call_args.kwargs
        self.assertEqual(options["volume"], 1)
        self.assertEqual(options["memory_dir"], folder)
        self.assertEqual(options["memory_files"], ["ws-pslist.csv"])

    def test_ingest_cli_defaults_on_and_supports_opt_out(self):
        for source in (self.folder, self.image):
            for flags, expected in (([], True), (["--no-registry-replay"], False)):
                args = ["strata", "ingest", str(source), str(self.root / "case.sqlite"), *flags]
                with self.subTest(args=args), patch("sys.argv", args), redirect_stdout(io.StringIO()):
                    main()
                    self.assertIs(self.build.call_args.kwargs["registry_replay"], expected)

    def test_create_endpoint_passes_json_boolean_and_rejects_text(self):
        try:
            http, url = server(manager=self.manager)
        except PermissionError as error:
            self.skipTest(f"Loopback bind denied: {error}")
        self.addCleanup(http.server_close)
        thread = threading.Thread(target=http.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(http.shutdown)
        headers = {"Content-Type": "application/json", "X-STRATA": "1"}
        options = self.folder_options()
        for value, expected in (("false", 400), (False, 200)):
            body = json.dumps(dict(options, registry_replay=value))
            with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as client:
                client.request("POST", urlsplit(url).path + "api/create", body, headers)
                response = client.getresponse()
                self.assertEqual(response.status, expected, response.read()[:200])
        self.completed(False)
        self.build.assert_called_once()
