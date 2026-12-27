"""Task names, configuration fields and host-scoped event relationships."""
from contextlib import closing
from io import BytesIO
import json
import ntpath
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from strata import case, evtx, indicators, notebook, observables, relationships, sample_registry
from strata.relationship_keys import extract


NAME = r"\Review\Daily.exe"
GUID = "{67A1234F-0FD4-4500-AEEC-E597EA902A32}"
CACHE = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache"
TREE = CACHE + r"\Tree" + NAME
ENTRY = CACHE + "\\Tasks\\" + GUID
IMAGE = r"C:\Review tools\Chart.exe"
SCRIPT = r"%SystemRoot%\Review\Note.js"
XML = fr"""<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <RegistrationInfo><URI>\Other\Name.exe</URI></RegistrationInfo>
    <Actions>
      <Exec><Command>{IMAGE}</Command><Arguments>C:\Skip.exe</Arguments></Exec>
      <Exec><Command>{SCRIPT}</Command></Exec>
      <Exec><Command>"{IMAGE}"</Command></Exec>
    </Actions>
</Task>""".encode()


def build(path):
    software = sample_registry.hive({TREE: {"Id": GUID}, ENTRY: {"Path": NAME, "Hash": b"a" * 32}})
    other = sample_registry.hive({ENTRY: {"Hash": b"b" * 32}})
    with closing(sqlite3.connect(path)) as db:
        db.executescript(case.SCHEMA)
        db.execute("INSERT INTO info VALUES ('Task links',0)")
        case.build_paths(db)
        case.ingest(db, case.TASK_XML, "Windows/System32/Tasks/Review/Daily.exe", lambda: BytesIO(XML))
        case.ingest(db, case.TASK_CACHE, "SOFTWARE", lambda: BytesIO(software))
        case.ingest(db, case.TASK_CACHE, "Other/SOFTWARE", lambda: BytesIO(other))
        sid = db.execute("INSERT INTO sources(kind,path) VALUES (?,?)", (case.EVENTS, "demo.evtx")).lastrowid
        for number, host in enumerate(("PC1", "PC2", "-"), 1):
            event = evtx.compact(dict(provider="Microsoft-Windows-TaskScheduler", event_id=200,
                                      channel="Microsoft-Windows-TaskScheduler/Operational",
                                      record_id=number, computer=host,
                                      time="2026-04-12T12:11:30.0000000Z",
                                      data={"TaskName": NAME.upper(), "ActionName": IMAGE,
                                            "TaskInstanceId": GUID}))
            name = ntpath.basename(event["path"])
            db.execute("""INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details)
                          VALUES (?,?,?,?,?,?,?,?,?)""",
                       (sid, f"event:{number}", name, name.casefold(), event["path"], event["action"],
                        event["time"], event["locator"], json.dumps(event["meta"])))
        db.create_function("fold", 1, str.casefold)
        db.executescript(case.INDEXES)
        return notebook.records(db, [i for i, in db.execute("SELECT id FROM events")])


class TaskPivotsTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "synthetic.sqlite"
        self.rows = build(self.path)
        self.definition, = [r for r in self.rows if r["kind"] == case.TASK_XML]
        self.tree, = [r for r in self.rows if r["details"].get("Registry key") == TREE]
        self.entry, = [r for r in self.rows if r["source"] == "SOFTWARE"
                       and r["details"].get("Registry key") == ENTRY]
        self.orphan, = [r for r in self.rows if r["source"] == "Other/SOFTWARE"]
        self.events = [r for r in self.rows if r["kind"] == case.EVENTS]

    def review(self, *steps):
        return relationships.PathReview((self.path,), (relationships._stamp(self.path),), steps, "fixture")

    def hits(self, row, kind, value=None):
        key, = [k for k in extract(row, kind) if value is None or k.value == value]
        review = self.review((0, row["id"], None))
        result = relationships._scan(review, key, 0, progress=lambda *_: None, stopped=lambda: False)
        return {hit[1] for hit in result[1]}

    def test_name_links_in_either_direction_do_not_merge_event_hosts(self):
        first, other, unknown = self.events
        self.assertEqual(self.hits(self.definition, "task"),
                         {r["id"] for r in (*self.events, self.tree, self.entry)})
        for event in self.events:
            self.assertEqual(self.hits(event, "task"),
                             {r["id"] for r in (self.definition, self.tree, self.entry)})
        for a, b in ((first, self.definition), (self.tree, first), (self.definition, self.entry)):
            index = next(i for i, k in enumerate(extract(a)) if k.kind == "task")
            link, = self.review((0, a["id"], None), (0, b["id"], index)).read()[0]["links"]
            self.assertEqual(link["scope"], "")
            self.assertIn("task name", link["caution"])
            with self.assertRaises(ValueError):
                relationships._permitted(extract(a)[index], 0, 1)
        index = next(i for i, k in enumerate(extract(first)) if k.kind == "task")
        for event in (other, unknown):
            with self.assertRaises(ValueError):
                self.review((0, first["id"], None), (0, event["id"], index)).read()

    def test_two_missing_computer_names_cannot_link_events_or_bypass_follow(self):
        first, _, unknown = self.events
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE events SET details=json_remove(details, '$.Computer') WHERE id=?", (first["id"],))
        review = self.review((0, unknown["id"], None))
        index, key = next((i, k) for i, k in enumerate(review.read()[1]) if k.kind == "task")
        result = relationships._scan(review, key, 0, progress=lambda *_: None, stopped=lambda: False)
        page = relationships._page(review, result, {"role": "TaskName"})
        self.assertEqual((page["missing_host"], page["other_host"], page["total"]), (2, 0, 0))
        self.assertEqual(page["all"], 3)  # XML and TaskCache comparisons remain available.
        with self.assertRaisesRegex(ValueError, "scope"):
            self.review((0, unknown["id"], None), (0, first["id"], index)).read()

    def test_task_guid_and_key_stay_local_to_the_hive(self):
        self.assertEqual(self.hits(self.tree, "task_guid"), {self.entry["id"]})
        self.assertEqual(self.hits(self.entry, "task_guid"), {self.tree["id"]})
        self.assertFalse(self.hits(self.orphan, "task_guid"))
        self.assertFalse(self.hits(self.entry, "registry"))
        self.assertFalse(extract(self.orphan, {"task", "process", "filename", "path", "sha256"}))
        self.assertFalse(extract(self.events[0], "task_guid"))
        self.assertFalse(extract(dict(self.tree, entity="unknown"), "task_guid"))
        key, = extract(self.tree, "task_guid")
        self.assertFalse(key.portable)
        self.assertEqual(key.key, GUID.strip("{}").lower())
        self.assertEqual(key.fields, ("Task GUID",))

    def test_indicator_uses_logical_name_and_executable_fields_only(self):
        wanted = observables.parse("\n".join([
            "task,Review/Daily.exe", "path," + IMAGE, "filename,Chart.exe", "path," + SCRIPT,
            "registry,HKLM\\SOFTWARE\\" + TREE, "registry,HKLM\\SYSTEM\\" + TREE,
            r"task,\Other\Name.exe", "filename,Daily.exe", "path," + NAME, "filename,Skip.exe",
            "filename," + GUID, "61" * 32,
        ]))
        result, = indicators.scan([self.path], wanted)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [6, 4, 4, 1, 1, 0, 0, 0, 0, 0, 0, 0])
        task, image = result["results"][:2]
        self.assertEqual(task["by_source"], {case.TASK_XML: 1, case.TASK_CACHE: 2, case.EVENTS: 3})
        self.assertEqual(task["undated"], 3)
        self.assertEqual(image["by_field"], {"Executables": 1, "ActionName": 3})
        self.assertIn("TaskCache", " ".join(result["warnings"]))
        self.assertNotIn("Skip.exe", json.dumps(result))

    def test_only_valid_program_tokens_become_file_keys(self):
        ids = {r["id"] for r in self.events}
        self.assertEqual(self.hits(self.definition, "path", IMAGE), ids)
        self.assertEqual(self.hits(self.definition, "filename", "Chart.exe"), ids)
        self.assertEqual(self.hits(self.events[0], "path"), ids - {self.events[0]["id"]} | {self.definition["id"]})
        for bad in (None, IMAGE, [IMAGE] * 33, [None, 1, [], {}, f"{IMAGE} -option", "https://example.org/review.exe"]):
            row = dict(kind=case.TASK_XML, path=NAME, name="Daily.exe", details={"Executables": bad})
            self.assertEqual(extract(row), [])
