"""Synthetic task correlations across independent sources and legacy cases."""
import csv
import io
import json
import sqlite3
import unittest

from strata import case, tasks


NAME = r"\Office\Résumé"
OTHER = r"\Office\Other"
GUID = "{9C784FDB-22E2-4123-A651-DCA7FED451C1}"
SECOND = "{CA408376-198B-412B-A3A6-81BE516A21F9}"
SCHEDULER = "Microsoft-Windows-TaskScheduler"
SECURITY = "Microsoft-Windows-Security-Auditing"
TIME = "2026-04-11T10:45:19.2223334Z"


class TaskQueryTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('Synthetic task review', 1)")
        self.sources = {}

    def observe(self, kind, action, details, artifact, when=None):
        if artifact not in self.sources:
            self.sources[artifact] = self.db.execute(
                "INSERT INTO sources(kind,path,sha256) VALUES (?,?,?)",
                (kind, artifact, "d" * 64)).lastrowid
        # A display path must never substitute for a missing task name.
        return self.db.execute(
            "INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details) "
            "VALUES (?,?,?,?,?,?,?,?,?)", (self.sources[artifact], "fixture", "label", "label",
                                           r"\Display\Label", action, when, "synthetic", json.dumps(details))
        ).lastrowid

    def cache(self, tree, name=NAME, guid=GUID, hive="SOFTWARE"):
        details = {"Task GUID": guid, "Key last write (UTC)": TIME}
        if name is not None:
            details["Task name"] = name
        action = "TaskCache tree entry" if tree else "TaskCache task entry"
        return self.observe(case.TASK_CACHE, action, details, hive)

    def xml(self, name, **extra):
        return self.observe(case.TASK_XML, "Scheduled task definition",
                            {"Task name": name, **extra}, "Tasks" + name)

    def event(self, name=NAME, host="PC-1", *, code=100, action="Task started", provider=SCHEDULER, **extra):
        data = {"Provider": provider, "Event ID": code, "TaskName": name, "Computer": host, **extra}
        return self.observe(case.EVENTS, action, data, provider + ".evtx", TIME)

    def review(self, **filters):
        return tasks.page(self.db, filters)

    def exported(self, **filters):
        return json.loads(b"".join(tasks.export(self.db, filters, "json")))["records"]

    def test_placeholder_instance_and_invalid_event_name(self):
        placeholder = "{00000000-0000-0000-0000-000000000000}"
        self.event(InstanceId=placeholder)
        self.event(name=r"\Folder\*:*")
        tasks.build_index(self.db)
        self.assertEqual(self.review()["coverage"]["omitted"], 1)
        record, = self.review(task=NAME)["records"]
        self.assertIsNone(record["instance"])
        with self.assertRaises(ValueError):
            self.review(task=NAME, host="PC-1", instance=placeholder)

    def test_guid_with_different_paths_in_one_hive_preserves_both_names(self):
        self.cache(True)
        self.cache(False, OTHER, GUID.strip("{}").lower())
        self.cache(True, OTHER, SECOND)
        self.cache(False, OTHER, SECOND)
        tasks.build_index(self.db)
        items = self.review(scope="difference")["items"]
        self.assertEqual({row["name"]: row["n"] for row in items}, {NAME: 1, OTHER: 3})
        self.assertTrue(all(row["shared_guid"] and row["unpaired"] for row in items))
        self.assertEqual(self.review(scope="unpaired")["total"], 2)
        self.assertEqual(len(self.exported(scope="difference")), 4)

    def test_same_name_different_ids_in_a_single_hive(self):
        self.cache(True)
        self.cache(False, NAME.upper(), SECOND)
        tasks.build_index(self.db)
        item, = self.review(scope="difference")["items"]
        self.assertEqual((item["tree"], item["cache"], item["shared_guid"], item["unpaired"]),
                         (1, 1, 0, 1))

    def test_guid_only_key_stays_separate_from_tree_name(self):
        self.cache(True)
        orphan = self.cache(False, None, GUID.lower())
        tasks.build_index(self.db)
        items = self.review(scope="unpaired")["items"]
        self.assertEqual(len(items), 2)
        unnamed, = [item for item in items if item["unnamed"]]
        self.assertEqual(unnamed["key"], "guid:" + GUID.casefold())
        row, = self.review(task=unnamed["key"])["records"]
        self.assertEqual((row["id"], row["guid"], row["name"]), (orphan, GUID, None))
        self.assertEqual(self.review(task=NAME)["total"], 1)

    def test_two_hives_cannot_supply_each_others_missing_keys(self):
        self.cache(True, hive="one/SOFTWARE")
        self.cache(False, NAME.upper(), GUID.lower(), "two/SOFTWARE")
        self.cache(True, OTHER, GUID, "three/SOFTWARE")
        self.cache(False, OTHER, GUID, "three/SOFTWARE")
        tasks.build_index(self.db)
        missing, = self.review(scope="unpaired")["items"]
        self.assertEqual((missing["key"], missing["n"], missing["shared_guid"]), (NAME.casefold(), 2, 0))
        self.assertEqual({r["artifact_path"] for r in self.exported(scope="unpaired")},
                         {"one/SOFTWARE", "two/SOFTWARE"})
        self.assertEqual(self.review(scope="difference")["total"], 0)

    def test_uri_difference_is_a_property_of_the_file_location(self):
        row = self.xml(NAME, **{"Declared URI": OTHER, "URI mismatch": True})
        self.xml(OTHER, **{"Declared URI": OTHER})
        tasks.build_index(self.db)
        item, = self.review(scope="difference")["items"]
        self.assertEqual((item["name"], item["uri_mismatch"]), (NAME, 1))
        report, = self.exported(scope="difference")
        self.assertEqual((report["id"], report["name"], report["details"]["Declared URI"]),
                         (row, NAME, OTHER))
        data = b"".join(tasks.export(self.db, {"scope": "difference"}, "csv"))
        exported, = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
        self.assertEqual((int(exported["id"]), exported["name"]), (row, NAME))

    def test_placeholder_host_retained_without_instance_link_in_old_index(self):
        self.event(host="UNKNOWN", InstanceId=GUID)
        self.event(host="unknown", InstanceId=GUID)
        tasks.build_index(self.db)
        self.db.execute("UPDATE task_coverage SET index_format=3")
        self.db.execute("UPDATE task_index SET host_key='unknown'")
        self.db.execute("UPDATE task_groups SET hosts=1")
        self.db.execute("PRAGMA query_only=ON")
        page = self.review(task=NAME)
        self.assertEqual(page["group"]["hosts"], 0)
        self.assertEqual({r["host"] for r in page["records"]}, {"UNKNOWN", "unknown"})
        self.assertTrue(all(r["host_warning"] for r in page["records"]))
        self.assertEqual(page["records"], self.exported(task=NAME))
        with self.assertRaises(ValueError):
            self.review(task=NAME, host="unknown", instance=GUID)

    def test_task_instances_require_the_same_host_name_and_instance(self):
        start = self.event(InstanceId=GUID.strip("{}").lower())
        finish = self.event(NAME.upper(), "pc-1", code=201, action="Task action completed",
                            TaskInstanceId=GUID, ResultCode=0)
        self.event(host="PC-2", InstanceId=GUID)
        self.event(host=None, InstanceId=GUID)
        self.event(InstanceId=SECOND)
        self.event(OTHER, InstanceId=GUID)
        self.event(code=4698, action="Scheduled task created", provider=SECURITY, InstanceId=GUID)
        tasks.build_index(self.db)
        item, = self.review(scope="multiple_hosts")["items"]
        self.assertEqual((item["hosts"], item["events"], item["starts"]), (2, 6, 4))
        filters = dict(task=NAME.lower(), host="Pc-1", instance=GUID.lower())
        rows = self.review(**filters)["records"]
        self.assertEqual({r["id"] for r in rows}, {start, finish})
        self.assertEqual({r["instance"] for r in rows}, {GUID})
        self.assertEqual(next(r["result"] for r in rows if r["id"] == finish), "0")
        self.assertEqual(self.exported(**filters), rows)
        for broken in (dict(host="PC-1"), dict(instance=GUID), dict(host="PC-1", instance="bad")):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                self.review(task=NAME, **broken)

    def test_unsupported_events_and_bad_names_do_not_use_the_display_path(self):
        invalid = (None, "", "\\", "relative", "/Folder/Task", r"\Office\\Bad",
                   r"\Office\..\Bad", "\\Bad\nEntry", "\\Office\\", 123)
        for name in invalid:
            self.event(name)
        self.event(provider="Another scheduler")
        self.event(provider=SECURITY)
        self.event(code=102)
        self.event(OTHER, provider=SCHEDULER.lower())
        tasks.build_index(self.db)
        review = self.review()
        self.assertEqual(review["coverage"]["omitted"], len(invalid) + 3)
        self.assertEqual((review["total"], review["observations"]), (1, 1))
        self.assertEqual(review["items"][0]["name"], OTHER)

    def test_explicit_channel_conflicts_removed_from_legacy_groups_read_only(self):
        legacy = self.event()
        sched = self.event(Channel=SCHEDULER + "/Operational")
        audit = self.event(code=4698, action="Scheduled task created", provider=SECURITY, Channel="Security")
        bad = self.event(Channel="Security")
        self.event(code=4698, action="Scheduled task created", provider=SECURITY, Channel="System")
        tasks.build_index(self.db)
        self.assertEqual(self.review()["coverage"]["omitted"], 2)
        # Simulate a pre-validation index with a stale group count.
        self.db.execute("UPDATE task_coverage SET index_format=2, omitted=0")
        self.db.execute("UPDATE task_groups SET n=5")
        self.db.execute("PRAGMA query_only=ON")
        before = list(self.db.iterdump())
        self.assertEqual(self.review()["observations"], 3)
        self.assertEqual({r["id"] for r in self.exported(task=NAME)}, {legacy, sched, audit})
        self.assertTrue(self.db.execute("SELECT 1 FROM events WHERE id=?", (bad,)).fetchone())
        self.assertEqual(before, list(self.db.iterdump()))

    def test_search_exports_the_whole_matching_group_across_pages(self):
        group = {self.xml(NAME, Executables=[r"C:\Apps\Ledger.exe"]),
                 self.cache(True), self.cache(False, NAME.upper())}
        for i in range(tasks.PAGE_SIZE + 1):
            group.add(self.event(**{"Record ID": i}))
        self.event(OTHER)
        tasks.build_index(self.db)
        query = "c:/apps/LEDGER.exe"
        result = self.review(q=query)
        self.assertEqual((result["total"], result["observations"]), (1, len(group)))
        self.assertFalse(result["items"][0]["unpaired"])
        self.assertEqual({r["id"] for r in self.exported(q=query, offset=1)}, group)
        first = self.review(task=NAME)["records"]
        second = self.review(task=NAME, offset=tasks.PAGE_SIZE)["records"]
        self.assertEqual(len(first), tasks.PAGE_SIZE)
        self.assertEqual({r["id"] for r in first + second}, group)

    def test_old_case_remains_read_only_during_queries_and_export(self):
        event = self.event(provider=SECURITY, code=4698, action="Scheduled task created",
                           SubjectUserName="Robin", SubjectDomainName="NW")
        self.db.commit()
        self.db.execute("PRAGMA query_only=ON")
        before = self.db.total_changes
        item, = self.review(scope="events_only")["items"]
        self.assertEqual((item["key"], item["starts"]), (NAME.casefold(), 0))
        row, = self.exported(task=item["key"])
        self.assertEqual((row["id"], row["identity"]), (event, r"NW\Robin"))
        self.assertEqual(self.db.total_changes, before)
        self.assertFalse(self.db.execute(
            "SELECT name FROM sqlite_master WHERE name GLOB 'task_*'").fetchall())
