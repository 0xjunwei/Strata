"""Three independent generated disk and memory selections through reporting."""
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, memory, notebook, sample_apfs, sample_ext4, sample_tasks, unix_artifacts
from tests.test_images import mbr, ntfs


class PlatformWorkflow(unittest.TestCase):
    def test_import_verify_review_and_export(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        notes = notebook.Notebook(root / "library")
        fixtures = [
            ("windows", ntfs(), memory.sample(), "Shortcuts"),
            ("linux", sample_ext4.image(), sample_tasks.LINUX, unix_artifacts.AUTH),
            ("mac", sample_apfs.image(), sample_tasks.MAC, unix_artifacts.LAUNCH),
        ]
        paths = []
        digests = []
        for system, volume, tasks, _ in fixtures:
            disk = root / (system + ".raw")
            disk.write_bytes(mbr(volume))
            before = sha256(disk.read_bytes()).hexdigest()
            exports = root / (system + "-exports")
            exports.mkdir()
            task_csv = exports / (system + ".pslist.PsList.csv")
            task_csv.write_bytes(tasks)
            out = root / (system + ".sqlite")
            summary = case.build(disk, out, volume=1, memory_dir=exports, memory_files=[task_csv.name])
            self.assertEqual(summary["image"]["offset"], 4096)
            self.assertEqual(summary["image"]["parts"][0]["sha256"], before)
            self.assertEqual(sha256(disk.read_bytes()).hexdigest(), before)
            self.assertEqual(task_csv.read_bytes(), tasks)
            paths.append(out)
            digests.append(sha256(out.read_bytes()).hexdigest())

        def book(_):
            return notes

        tasks = combined.page(paths, {"kind": case.MEMORY}, book)["records"]
        self.assertEqual([row["case_index"] for row in tasks], [1, 0, 2])
        self.assertIsNone(tasks[-1]["time"])
        for row in tasks:
            index = row["case_index"]
            system, _, raw, disk_kind = fixtures[index]
            self.assertEqual(row["sha256"], sha256(raw).hexdigest())
            self.assertEqual(row["locator"], "CSV row 2")
            observation, = combined.page(paths, {"kind": disk_kind}, book)["records"]
            self.assertEqual(observation["case_index"], index)
            for item in (row, observation):
                self.assertTrue(item["locator"])
                self.assertEqual(len(item["sha256"]), 64)
                notes.save(paths[index], item["id"], "Verify " + system + " source")
            selection = assistant.preview(paths[index], notes, {"scope": "findings", "citations": True})
            self.assertEqual(len(selection["records"]), 2)
            self.assertNotIn("Verify ", json.dumps(selection))
            self.assertTrue(all("locator" in entry and "details" not in entry for entry in selection["records"]))

        query = {"scope": "findings"}
        report = combined.page(paths, query, book)
        self.assertEqual(len(report["records"]), 6)
        expected = {(r["case_index"], r["id"], r["sha256"], r["locator"], r["note"]) for r in report["records"]}
        for fmt in ("csv", "json"):
            content = b"".join(combined.export(paths, query, book, fmt, report["fingerprint"]))
            self.assertNotIn(b"OMIT_", content)
            rows = (json.loads(content)["records"] if fmt == "json" else
                    csv.DictReader(io.StringIO(content.decode("utf-8-sig"))))
            actual = {(int(r["case_index"]), int(r["id"]), r["sha256"], r["locator"], r["note"]) for r in rows}
            self.assertEqual(actual, expected)
        self.assertEqual([sha256(p.read_bytes()).hexdigest() for p in paths], digests)
