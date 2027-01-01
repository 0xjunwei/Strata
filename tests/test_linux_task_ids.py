"""Linux pslist role comparisons on synthetic CSVs only."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, investigation, manager, notebook, sample_tasks, timeline

HEADER, ROW = sample_tasks.LINUX.split(b"\r\n", 1)
HEADER += b"\r\n"
FIRST = ROW.replace(b"123456 UTC", b"123456789 UTC")
SAME = ROW.replace(b",81,", b",82,").replace(b"1001,1002,0,0", b"1001,1002,1001,1002").replace(
    b"03.123456 UTC", b"04.123456 UTC")
PARTIAL = ROW.replace(b",81,", b",83,").replace(b"1001,1002,0,0", b"0,-,42,4294967295").replace(
    b".123456 UTC", b"")
GROUP = ROW.replace(b"1001,1002,0,0", b"99,1002,99,0").replace(b"03.123456 UTC", b"05.123456 UTC")
MISSING = ROW.replace(b"1001,1002,0,0", b"unreadable,0,0,0").replace(b"2025-04-02 01:02:03.123456 UTC", b"-")
A = HEADER + FIRST + SAME + PARTIAL
B = HEADER + GROUP + MISSING


def pair(root):
    paths = []
    for label, name, raw in (("one", "linux.pslist.csv", A), ("two", "test-linux.pslist.PsList.csv", B)):
        folder = root / label
        folder.mkdir()
        (folder / name).write_bytes(raw)
        if label == "two":
            (folder / "mac.pslist.csv").write_bytes(sample_tasks.MAC)
        path = folder.with_suffix(".sqlite")
        case.build(folder, path, title=label)
        paths.append(path)
    return paths


class LinuxTaskIds(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = pair(self.root)
        self.db = self.enterContext(closing(manager.readonly(self.paths[0])))
        self.notes = notebook.Notebook(self.root / "notes")

    def book(self, _):
        return self.notes

    def scan(self, key="", **bounds):
        return investigation.scan(self.paths, "linux-task-ids", key, **bounds)

    def test_roles_do_not_join_across_threads_or_sources(self):
        report = self.scan()
        self.assertEqual(len(report["records"]), 5)
        self.assertNotIn("OMIT_", str(report))
        self.assertIn("Task creation", report["limits"])
        self.assertEqual([(c["user_differences"], c["group_differences"], c["incomplete_tasks"], c["undated"])
                          for c in report["cases"]], [(2, 1, 1, 1), (0, 1, 1, 1)])
        first, same, group, partial, missing = report["records"]
        self.assertEqual(first["time"], "2025-04-02T01:02:03.123456789Z")
        self.assertEqual(first["sha256"], sha256(A).hexdigest())
        self.assertEqual(first["locator"], "CSV row 2")
        self.assertEqual(first["matches"], {"User ID comparison": "Different", "Group ID comparison": "Different"})
        self.assertEqual(first["path"], group["path"])
        self.assertNotEqual(first["case_index"], group["case_index"])
        self.assertEqual(group["matches"], {"User ID comparison": "Same", "Group ID comparison": "Different"})
        self.assertEqual(same["details"]["TID"], "82")
        self.assertEqual(same["details"]["CSV byte offset"], str(len(HEADER)+len(FIRST)))
        self.assertEqual(partial["details"]["Group ID comparison"], "Incomplete")
        self.assertEqual(partial["details"]["EGID"], "4294967295")
        self.assertEqual(partial["details"]["Creation time status"], "Zone unspecified")
        self.assertNotIn("UID", missing["details"])
        self.assertEqual(missing["details"]["EUID"], "0")
        self.assertIsNone(missing["time"])
        self.assertEqual(self.scan("different", start="2025-04-02T01:02:04")["records"][0]["case_index"], 1)

    def test_timeline_parity_coverage_and_exact_roles(self):
        for value, total in (("different", 3), ("incomplete", 2), ("same", 1), ("EUID 0", 2),
                             ("uid 0000", 1), ("euid 42", 1), ("EGID 0", 3), ("gid 0", 1),
                             ("UID 501", 0), ("UID 73", 0), ("EGID 81", 0)):
            with self.subTest(value=value):
                query = {"task_ids": value}
                combined_rows = combined.page(self.paths, query, self.book)["records"]
                records = self.scan(value)["records"]
                self.assertEqual(len(records), total)
                self.assertEqual([(r["case_index"], r["id"]) for r in records],
                                 [(r["case_index"], r["id"]) for r in combined_rows])
                self.assertEqual(timeline.page(self.db, query)["total"], sum(not r["case_index"] for r in records))
        filters = dict(task_ids="different", pid="73")
        hist = timeline.histogram(self.db, filters)
        self.assertEqual((hist["dated"], hist["undated"]), (1, 1))
        self.assertEqual(timeline.page(self.db, dict(filters, uid="0", time_scope="undated"))["total"], 1)
        self.assertEqual(timeline.page(self.db, dict(task_ids="EUID 0", uid="0"))["total"], 0)
        self.assertEqual(timeline.page(self.db, dict(filters, memory_clock="unresolved"))["total"], 1)
        self.assertEqual(timeline.page(self.db, dict(task_ids="different", pid="81"))["total"], 0)
        for value in ("0", "UID -1", "EUID 4294967295", "TID 81", "GID ４２", "UID 1 ", "UID 0 OR 1"):
            with self.assertRaises(ValueError):
                self.scan(value)
            with self.assertRaises(ValueError):
                timeline.page(self.db, dict(task_ids=value))
        for value in ("", 1, None, [], True):
            with self.assertRaises(ValueError):
                timeline.page(self.db, dict(task_ids=value))

    def test_findings_citations_masks_and_exports(self):
        before = [sha256(path.read_bytes()).digest() for path in self.paths]
        query = dict(task_ids="EUID 0")
        for item in combined.page(self.paths, query, self.book)["records"]:
            self.notes.save(self.paths[item["case_index"]], item["id"], "Review effective ID")
        self.notes.save(self.paths[0], 2, "EXCLUDED_NOTE")
        findings = dict(query, scope="findings")
        page = combined.page(self.paths, findings, self.book)
        self.assertIn("user namespace", page["limits"])
        for fmt in ("csv", "json"):
            body = b"".join(combined.export(self.paths, findings, self.book, fmt, page["fingerprint"]))
            self.assertEqual(body.count(b"Review effective ID"), 2)
            for blob in (body, b"".join(timeline.export(self.db, query, fmt))):
                for raw in (b"CSV row 2", b"EUID", sha256(A).hexdigest().encode(), b"03.123456789 UTC",
                            b"0xffffab1000001111", b"CSV byte offset"):
                    self.assertIn(raw, blob)
                self.assertNotIn(b"OMIT_", blob)
                self.assertNotIn(b"EXCLUDED_NOTE", blob)
        result = self.scan("EUID 0")
        rows = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual([json.loads(r["matches"]) for r in rows], [{"EUID": "0"}]*2)
        self.assertEqual(json.loads(rows[0]["details"]), result["records"][0]["details"])
        preview = assistant.preview(self.paths[0], self.notes, {"scope": "timeline", "filters": query})
        self.assertEqual(preview["matched"], 1)
        self.assertNotIn("worker/2:0", str(preview))
        self.assertNotIn("task_ids", assistant.PLAN_FIELDS)
        self.assertEqual(before, [sha256(path.read_bytes()).digest() for path in self.paths])

    def test_inconsistent_metadata_skipped_and_comparisons_recomputed(self):
        path = self.paths[0]
        with closing(sqlite3.connect(path)) as db:
            raw, = db.execute("SELECT details FROM events WHERE id=1").fetchone()
            fields = json.loads(raw)
            for change in ({"EUID": True}, {"UID": "1001"}, {"GID": -1}, {"EGID": 2**32},
                           {"Platform": "macOS"}, {"CSV method": "lsof"}, {"PID": 74}, {"TID": 82},
                           {"CSV byte offset": str(len(A))}, {"CSV first line": 3}, {"Created (UTC)": None},
                           {"Recorded creation": "2025-04-01 01:02:03 UTC"}, {"Capture SHA-256": "x"},
                           {"extra": "x"*262144}, None):
                bad = json.dumps({**fields, **change}) if change else raw[:-1]+',"UID":1001}'
                db.execute("UPDATE events SET details=? WHERE id=1", (bad,))
                db.commit()
                self.assertEqual(timeline.page(self.db, {"task_ids": "different"})["total"], 1)
                report = self.scan()
                self.assertEqual(report["cases"][0]["ambiguous"], 1)
                self.assertEqual(len(report["records"]), 4)
            fields.update({"User ID comparison": "Same", "Args": "OMIT_ARGS", "Capture SHA-256": "b"*64,
                           "Mode": "Offline", "Plugin": "linux.pslist.PsList", "Plugin version": "1.2",
                           "Volatility version": "2.3"})
            db.execute("UPDATE events SET details=? WHERE id=1", (json.dumps(fields),))
            db.commit()
        row = self.scan("different")["records"][0]
        self.assertEqual(row["details"]["User ID comparison"], "Different")
        self.assertEqual(row["details"]["Capture SHA-256"], "b"*64)
        self.assertNotIn("OMIT_", str(row))
