"""Synthetic directory entry accounting, separate from parser and timeline results."""
import csv
import hashlib
import io
import json
import os
import sqlite3
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import __main__, case, folder_coverage, manager, notebook, report, timeline
from strata.sample_unix import CLOCK_PAIR, put


def mixed(root):
    put(root, "etc/hostname", b"node.example\r\n")
    put(root, "var/log/wtmp", CLOCK_PAIR)
    put(root, "etc/cron.d/watch", b"@reboot River OMIT_COMMAND\n")
    # Names test discovery only. The stubs are not valid native records.
    for path in ("var/log/journal/OMIT_NAME.journal", ".fseventsd/0000000000000001",
                 "private/var/db/diagnostics/Persist/0000000000000001.tracev3"):
        put(root, path, b"OMIT_CONTENT\x00\xff")


class FolderCoverage(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.folder = root / "evidence"
        self.dest = root / "review.sqlite"
        self.gui = manager.Manager(root)
        self.addCleanup(self.gui.close)

    def test_import_review_and_exports(self):
        mixed(self.folder)
        inspected = self.gui.inspect(str(self.folder), "folder")
        counts = inspected["folder_coverage"]
        self.assertEqual(counts, dict(folder_coverage.start(), entries=6, primary=3, unrecognized=3,
                                      journal=1, fsevents=1, tracev3=1))
        self.assertIn("3 unrecognized", " ".join(inspected["warnings"]))
        self.assertNotIn("OMIT_", json.dumps(inspected))
        self.gui.start(inspected["key"], "review", str(self.root))
        self.gui.worker.join(8)
        job = self.gui.state()["job"]
        self.assertEqual(job["state"], "done", job.get("message"))
        self.assertEqual((job["outside"], job["pruned"], job["issues"]), (3, 0, 0))
        with closing(manager.readonly(self.dest)) as db:
            self.assertEqual(case.summary(db)["folder_coverage"], counts)
            self.assertEqual(json.loads(folder_coverage.export(db, "json")), counts)
            row, = csv.DictReader(io.StringIO(folder_coverage.export(db, "csv").decode()))
            self.assertEqual({k: int(v) for k, v in row.items()}, counts)
            export = json.loads(b"".join(timeline.export(db, {"kind": "Linux hostname"}, "json")))
            self.assertEqual(export["case"]["folder_coverage"], counts)
            digest = hashlib.sha256(b"node.example\r\n").hexdigest()
            self.assertIn(digest, [s["sha256"] for s in export["case"]["sources"]])
            record = db.execute("SELECT id FROM events LIMIT 1").fetchone()[0]
        notes = notebook.Notebook(self.root)
        notes.save(self.dest, record, "Follow up")
        data = notes.report(self.dest)
        self.assertEqual(data["case"]["folder_coverage"], counts)
        html = report.render(data).decode()
        self.assertIn("3 unrecognized", html)
        self.assertIn("Follow up", html)
        self.assertNotIn("OMIT_", html)
        self.assertNotIn(b"OMIT_", self.dest.read_bytes())
        self.assertEqual((self.folder / "var/log/journal/OMIT_NAME.journal").read_bytes(), b"OMIT_CONTENT\x00\xff")

    def test_companions_pruned_and_unpaired(self):
        for path in ("History", "History-wal", "History-journal", "SYSTEM", "system.LOG1",
                     "$Recycle.Bin/$I123456", "$Recycle.Bin/$R123456", "$Recycle.Bin/$R987654",
                     "$Recycle.Bin/$R000000/excluded.evtx", "other/History-journal",
                     "other/SOFTWARE.LOG2", "other/History", "other/test.txt"):
            put(self.folder, path, b"unrelated")
        counts = folder_coverage.start()
        selected = case.collect(self.folder, counts=counts)
        self.assertEqual(len(selected), 3)
        self.assertEqual(counts, dict(folder_coverage.start(), entries=12, primary=3, companions=4,
                                      unrecognized=4, orphan=2, other=2, skipped=1, pruned_dirs=1))
        summary = case.build(self.folder, self.dest, history_mode="main", registry_replay=False)
        self.assertEqual(summary["folder_coverage"], counts)
        self.assertGreater(len(summary["sources"]), counts["primary"])
        self.assertTrue(any(s["issues"] for s in summary["sources"]))

    def test_no_supported_inputs_and_large_directory(self):
        for number in range(258):
            put(self.folder, f"OMIT_NAME{number}.JOURNAL~", b"")
        for run in (lambda: self.gui.inspect(str(self.folder), "folder"),
                    lambda: case.build(self.folder, self.dest)):
            with self.assertRaisesRegex(ValueError, "258 unrecognized") as caught:
                run()
            self.assertNotIn("OMIT_NAME", str(caught.exception))
            self.assertLess(len(str(caught.exception)), 600)
        self.assertFalse(self.dest.exists())

    def test_links_and_special_files(self):
        mixed(self.folder)
        try:
            (self.folder / "linked").symlink_to(self.folder, target_is_directory=True)
            (self.folder / "link.evtx").symlink_to(self.root / "absent")
        except OSError:
            self.skipTest("Symlinks unavailable")
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.folder / "pipe.evtx")
        counts = case.build(self.folder, self.dest)["folder_coverage"]
        self.assertEqual(counts["primary"], 3)
        self.assertEqual(counts["skipped"], 1 + hasattr(os, "mkfifo"))
        self.assertEqual(counts["pruned_dirs"], 1)

    def test_added_primary_requires_another_inspection(self):
        mixed(self.folder)
        inspected = self.gui.inspect(str(self.folder), "folder")
        put(self.folder, "extra.evtx", b"")
        self.gui.start(inspected["key"], "review", str(self.root))
        self.gui.worker.join(8)
        job = self.gui.state()["job"]
        self.assertEqual(job["state"], "failed")
        self.assertIn("changed after inspection", job["message"])
        self.assertFalse(self.dest.exists())

    def test_cli_and_missing_or_corrupt_counts(self):
        mixed(self.folder)
        args = ["strata", "ingest", str(self.folder), str(self.dest)]
        output = io.StringIO()
        with patch("sys.argv", args), redirect_stdout(output):
            __main__.main()
        self.assertIn("3 unrecognized", output.getvalue())
        self.assertNotIn("OMIT_", output.getvalue())
        with closing(sqlite3.connect(self.dest)) as db:
            for statement in ("UPDATE folder_coverage SET journal=0", "UPDATE folder_coverage SET entries=99",
                              "UPDATE folder_coverage SET pruned_dirs=-1", "UPDATE folder_coverage SET other='OMIT_'",
                              "INSERT INTO folder_coverage SELECT * FROM folder_coverage", "DELETE FROM folder_coverage"):
                db.execute(statement)
                self.assertEqual(case.summary(db)["folder_notes"], [folder_coverage.UNAVAILABLE])
                with self.assertRaises(ValueError):
                    folder_coverage.export(db, "json")
                db.rollback()
            db.execute("DROP TABLE folder_coverage")
            self.assertNotIn("folder_coverage", case.summary(db))
            self.assertNotIn("folder_notes", case.summary(db))
