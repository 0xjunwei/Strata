"""Discover task definitions in extracted directories and three synthetic image formats."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import case, sample
from tests.test_images import ewf_part, mbr, ntfs
from tests.test_vmdk import descriptor


BASE = "Windows/System32/Tasks"
TARGETS = {r"\Daily report": r"C:\Tools\report.exe",
           r"\Northwind\Daily report": r"C:\Program Files\Northwind\review.exe"}


def definition(name, executable):
    xml = f'''<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" version="1.2">
  <RegistrationInfo><URI>{name}</URI></RegistrationInfo>
  <Actions><Exec><Command>{executable}</Command></Exec></Actions>
</Task>'''
    return b"\xff\xfe" + xml.encode("utf-16le")


def task_disk():
    volume = bytearray(ntfs())

    def record(index, name, parent=5, *, sector=None, size=0, active=True):
        block = sample.file_record(index, name, "12:00", seq=1, parent=parent, directory=sector is None)
        if not active:
            struct.pack_into("<H", block, 22, 0)
        if sector is not None:
            clusters = (size + 511) // 512
            attr = struct.pack("<IIBBHHHQQHHIQQQ", 128, 72, 1, 0, 0, 0, 2,
                               0, clusters - 1, 64, 0, 0, clusters * 512, size, size)
            attr += bytes([0x11, clusters, sector]) + bytes(5)
            used, = struct.unpack_from("<I", block, 24)
            block[used - 8:used - 8 + len(attr)] = attr
            struct.pack_into("<I", block, used - 8 + len(attr), 0xffffffff)
            struct.pack_into("<I", block, 24, used + len(attr))
        start = 4096 + index * 1024
        volume[start:start + 1024] = block

    record(0, "$MFT", sector=8, size=16 * 1024)
    record(1, "Windows")
    record(2, "System32", 1)
    record(3, "Tasks", 2)
    record(4, "Northwind", 3)
    record(6, "TasksBackup", 2)
    record(7, "Downloads")
    record(8, "Tasks", 7)
    # Give every decoy a readable XML stream so erroneous discovery cannot pass silently.
    for index, (parent, task, sector, active) in enumerate([
        (3, r"\Daily report", 48, True),
        (4, r"\Northwind\Daily report", 55, True),
        (4, r"\Northwind\Deleted", 68, False),
        (6, r"\Backup", 72, True),
        (8, r"\Downloaded", 76, True),
    ], 9):
        data = definition(task, TARGETS.get(task, r"C:\Tools\other.exe"))
        record(index, task.rsplit("\\", 1)[1], parent, sector=sector, size=len(data), active=active)
        volume[sector * 512:sector * 512 + len(data)] = data
    return mbr(bytes(volume))


class TaskImportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_distinguish_same_task_path_in_two_windows_directories(self):
        from strata import tasks
        evidence = self.root / "input"
        for prefix, program in (("", r"C:\Tools\new.exe"), ("Windows.old", r"C:\Tools\previous.exe")):
            folder = evidence / prefix / BASE
            folder.mkdir(parents=True)
            (folder / "Daily report").write_bytes(definition(r"\Daily report", program))
        out = self.root / "both.sqlite"
        case.build(evidence, out)
        with closing(sqlite3.connect(out)) as db:
            group, = tasks.page(db, {"q": "previous.exe"})["items"]
            self.assertEqual(group["xml"], 2)
            records = tasks.page(db, {"task": group["key"]})["records"]
            self.assertEqual({row["artifact_path"]: row["executable"] for row in records}, {
                BASE + "/Daily report": r"C:\Tools\new.exe",
                "Windows.old/" + BASE + "/Daily report": r"C:\Tools\previous.exe",
            })

    def check_tasks(self, source, label, *, image=False):
        out = self.root / (label + ".sqlite")
        info = case.build(source, out)
        tasks = [s for s in info["sources"] if s["kind"] == case.TASK_XML]
        self.assertEqual(len(tasks), len(TARGETS), tasks)
        with closing(sqlite3.connect(out)) as db:
            rows = db.execute("""SELECT e.path,e.action,e.time,e.locator,e.details,s.path
                                 FROM events e JOIN sources s ON s.id=e.source_id
                                 WHERE s.kind=?""", (case.TASK_XML,)).fetchall()
            if image:
                state, = db.execute("""SELECT json_extract(details, '$."In use"') FROM events
                                       WHERE action='File record snapshot' AND name='Deleted'""").fetchone()
                self.assertEqual(state, 0)
        self.assertCountEqual([row[0] for row in rows], TARGETS)
        for name, action, when, locator, raw, path in rows:
            expected = "\\" + BASE.replace("/", "\\") + name if image else BASE + name.replace("\\", "/")
            self.assertEqual(path, expected)
            src, = [s for s in tasks if s["path"] == path]
            payload = definition(name, TARGETS[name])
            self.assertEqual((src["bytes"], src["sha256"]), (len(payload), sha256(payload).hexdigest()))
            self.assertEqual((src["n"], src["issues"]), (1, 0), src)
            self.assertEqual((action, when), ("Scheduled task definition", None))
            self.assertTrue(locator)
            details = json.loads(raw)
            self.assertEqual(details["Task name"], name)
            self.assertEqual(details["Executables"], [TARGETS[name]])
        return info["image"]

    def test_task_directories_allow_ascii_case_but_not_lookalike_characters(self):
        # Test the stored spelling independently of host filesystem normalization.
        self.assertEqual(case.identify(Path("WINDOWS/system32/TaSkS/Review")), case.TASK_XML)
        for folder in ("Windowſ/System32/Tasks", "Windows/Syſtem32/Tasks", "Windows/System32/TasKs"):
            with self.subTest(folder=folder):
                self.assertIsNone(case.identify(Path(folder) / "Review"))

    def test_extracted_paths_are_relative_to_the_task_directory(self):
        folder = self.root / "evidence"
        for name, target in TARGETS.items():
            file = folder / BASE / name.lstrip("\\").replace("\\", "/")
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(definition(name, target))
        for decoy in ("Downloads/Tasks/Copy", "Windows/System32/TasksBackup/Copy", "Downloads/Copy.xml"):
            file = folder / decoy
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(definition(r"\Copy", r"C:\Tools\copy.exe"))
        self.assertIsNone(self.check_tasks(folder, "extracted"))

    def test_conflicting_uri_filter_keeps_the_declared_name_in_both_exports(self):
        import csv
        import io
        from strata import tasks

        folder = self.root / "input"
        location = folder / BASE
        location.mkdir(parents=True)
        (location / "K").write_bytes(definition("\\K", r"C:\Tools\review.exe"))
        (location / "Other").write_bytes(definition("\\Other", r"C:\Tools\other.exe"))
        index = self.root / "compare.sqlite"
        case.build(folder, index)
        with closing(sqlite3.connect(index)) as db:
            filters = {"scope": "difference"}
            group, = tasks.page(db, filters)["items"]
            self.assertEqual((group["name"], group["starts"]), ("\\K", 0))
            row, = json.loads(b"".join(tasks.export(db, filters, "json")))["records"]
            table = b"".join(tasks.export(db, filters, "csv")).decode("utf-8-sig")
            item, = csv.DictReader(io.StringIO(table))
            self.assertEqual(row["details"], json.loads(item["details"]))
            self.assertEqual(row["details"]["Declared URI"], "\\K")
            self.assertTrue(row["details"]["URI mismatch"])
            self.assertIsNone(row["time"])

    def test_extracted_links_are_skipped(self):
        folder = self.root / "evidence"
        tasks = folder / BASE
        tasks.mkdir(parents=True)
        outside = self.root / "elsewhere"
        outside.mkdir()
        target = outside / "Other"
        target.write_bytes(definition(r"\Other", r"C:\Tools\other.exe"))
        try:
            (tasks / "Linked").symlink_to(target)
            (tasks / "Folder").symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("This environment cannot create symbolic links")
        self.assertEqual(case.collect(folder), [])

    def test_selected_subfolder_preserves_task_name_even_for_a_hive_basename(self):
        folder = self.root / "WINDOWS" / "System32" / "tasks" / "Northwind"
        folder.mkdir(parents=True)
        name = r"\Northwind\SYSTEM"
        (folder / "SYSTEM").write_bytes(definition(name, r"C:\Tools\report.exe"))
        out = self.root / "subfolder.sqlite"
        result = case.build(folder, out)
        source, = result["sources"]
        self.assertEqual((source["kind"], source["path"], source["n"]), (case.TASK_XML, "SYSTEM", 1))
        with closing(sqlite3.connect(out)) as db:
            event, = db.execute("SELECT path,action FROM events").fetchall()
            self.assertEqual(event, (name, "Scheduled task definition"))

    def test_malformed_definition_preserves_its_source_and_valid_sibling(self):
        folder = self.root / "evidence"
        tasks = folder / BASE
        tasks.mkdir(parents=True)
        bad = b"<Task><Actions>"
        (tasks / "Broken").write_bytes(bad)
        (tasks / "Daily report").write_bytes(definition(r"\Daily report", TARGETS[r"\Daily report"]))
        result = case.build(folder, self.root / "partial.sqlite")
        sources = {s["path"]: s for s in result["sources"] if s["kind"] == case.TASK_XML}
        self.assertEqual(sources[BASE + "/Daily report"]["n"], 1)
        broken = sources[BASE + "/Broken"]
        self.assertGreater(broken["issues"], 0)
        self.assertEqual((broken["sha256"], broken["n"]), (sha256(bad).hexdigest(), 0))

    def test_images_require_live_task_paths_and_cite_all_parts(self):
        disk = task_disk()
        # Split inside the nested task's nonresident UTF-16 stream.
        boundary = 32768
        files = {"volume.dd": disk,
                 "volume.E01": ewf_part(1, disk[:boundary], len(disk), False),
                 "volume.E02": ewf_part(2, disk[boundary:], len(disk), True),
                 "volume.vmdk": descriptor(f'RW {len(disk)//512} FLAT "volume-flat.vmdk" 0'),
                 "volume-flat.vmdk": disk}
        for name, data in files.items():
            (self.root / name).write_bytes(data)
        for kind, names in [("Raw", ["volume.dd"]), ("E01", ["volume.E01", "volume.E02"]),
                            ("VMDK", ["volume.vmdk", "volume-flat.vmdk"])]:
            with self.subTest(kind=kind):
                image = self.check_tasks(self.root / names[0], kind, image=True)
                self.assertEqual((image["format"], image["offset"]), (kind, 4096))
                self.assertCountEqual([(part["name"], part["sha256"]) for part in image["parts"]],
                                      [(name, sha256(files[name]).hexdigest()) for name in names])
