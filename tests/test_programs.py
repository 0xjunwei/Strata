"""Synthetic observation and citation checks for the Programs index."""
import csv
import io
import json
import ntpath
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, programs
from strata.manager import readonly


SYSMON = {"Provider": "Microsoft-Windows-Sysmon", "Event ID": 1}
SECURITY = {"Provider": "Microsoft-Windows-Security-Auditing", "Event ID": 4688}
SECOND = "2026-04-01T10:11:12"
FIRST = SECOND + ".0000000Z"
LAST = SECOND + ".9999999Z"


class ProgramsTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('Synthetic observations', 1)")
        self.inputs = {}

    def observe(self, kind, action, path, details, when=FIRST, *, artifact=None, locator="record"):
        source = (kind, artifact or kind)
        if source not in self.inputs:
            self.inputs[source] = self.db.execute(
                "INSERT INTO sources(kind,path,sha256) VALUES (?,?,?)", (*source, "b" * 64)
            ).lastrowid
        raw = details if isinstance(details, str) else json.dumps(details)
        return self.db.execute(
            "INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details) "
            "VALUES (?,?,?,?,?,?,?,?,?)", (self.inputs[source], "fixture", ntpath.basename(path),
                                             ntpath.basename(path).casefold(), path, action, when, locator, raw)
        ).lastrowid

    def process(self, data, **kwargs):
        return self.observe(case.EVENTS, "Process created", "fallback.exe", data, **kwargs)

    def test_shared_name_preserves_hosts_paths_and_distinct_observations(self):
        first = r"C:\One\Résumé.exe"
        other = r"D:\Two\RÉSUMÉ.EXE"
        key = "résumé.exe"
        for host, path in (("DESK1", first), ("DESK2", first), ("DESK1", other)):
            self.process({**SYSMON, "Computer": host, "Image": path, "ProcessId": 12})
        self.observe(case.PREFETCH, "Prefetch run", key, {"Candidate executable path": first})
        programs.build_index(self.db)
        item, = programs.page(self.db, {})["items"]
        self.assertEqual((item["key"], item["n"], item["paths"], item["bare"]), (key, 4, 2, 1))
        self.assertEqual(item["sources"], {"Sysmon": 3, "Prefetch": 1})
        result = programs.page(self.db, {"program": key.upper(), "location": first})
        self.assertEqual([r["host"] for r in result["records"]], ["DESK1", "DESK2"])
        self.assertEqual({r["path"]: r["n"] for r in result["locations"]}, {first: 2, other: 1, key: 1})
        self.assertEqual(programs.page(self.db, {"q": "c:/ONE/"})["observations"], 2)
        self.assertEqual(programs.page(self.db, {"q": "desk2"})["observations"], 1)
        self.assertEqual(programs.page(self.db, {"program": key, "location": first.lower()})["total"], 0)

    def test_distinct_names_survive_filtering_and_earlier_indexes(self):
        names = ["ß.exe", "SS.exe", "K.exe", "K.exe"]
        for name in names:
            self.process({**SYSMON, "Image": name})
        programs.build_index(self.db)

        def check():
            self.assertEqual(programs.page(self.db, {})["total"], len(names))
            for name in names:
                self.assertEqual(programs.page(self.db, {"q": name})["observations"], 1)
                record, = programs.page(self.db, {"program": name})["records"]
                self.assertEqual(record["name"], name)
                report = json.loads(b"".join(programs.export(self.db, {"program": name}, "json")))
                self.assertEqual([r["name"] for r in report["records"]], [name])

        check()
        self.db.execute("ALTER TABLE program_coverage DROP COLUMN channel_conflicts")
        self.db.executemany("UPDATE program_index SET key=? WHERE name=?", [(n.casefold(), n) for n in names])
        self.db.execute("PRAGMA query_only=ON")
        check()

    def test_channel_conflicts_are_counted_without_promoting_process_records(self):
        for provider in (SYSMON, SECURITY):
            self.process({**provider, "Channel": "Application", "Image": "app.exe", "NewProcessName": "app.exe"})
        self.observe(case.EVENTS, "Task process created", "app.exe", {
            "Provider": "Microsoft-Windows-TaskScheduler", "Channel": "Security",
            "Event ID": 129, "Category": "Task", "Path": "app.exe"})
        event = self.process({**SYSMON, "Image": "app.exe", "UtcTime": LAST, "Record ID": 2**63,
                              "CommandLine": "private"})
        programs.build_index(self.db)
        detail = programs.page(self.db, {"program": "app.exe"})
        self.assertEqual((detail["omitted"], detail["channel_conflicts"]), (3, 3))
        row, = detail["records"]
        self.assertEqual((row["id"], row["time"], row["locator"], row["sha256"]), (event, FIRST, "record", "b" * 64))
        self.assertEqual(row["event"]["Sysmon UtcTime"], LAST)
        self.assertEqual(row["event"]["Record ID"], str(2**63))
        self.assertNotIn("private", json.dumps(row))
        self.assertEqual(json.loads(b"".join(programs.export(self.db, {}, "json")))["channel_conflicts"], 3)

    def test_identifiers_and_environment_context_are_labelled(self):
        package = "Northwind.Widget_0123456789abc"
        sid = "S-1-5-21-32-42-53-1003"
        self.observe(case.BAM, "DAM activity", package, {
            "Target type": "Identifier", "User SID": sid, "Registry view": "Partial replay"})
        self.observe(case.USERASSIST, "UserAssist activity", "Northwind.Widget!Start", {},
                     artifact="Users/Robin/NTUSER.DAT")
        self.observe(case.USERASSIST, "UserAssist activity", "Microsoft.Widget.exe", {})
        self.observe(case.MEMORY, "Memory session context", "widget.exe", {"User name": "Robin", "PID": 0})
        programs.build_index(self.db)
        items = {r["key"]: r for r in programs.page(self.db, {})["items"]}
        for key in (package.lower(), "northwind.widget!start"):
            item = items[key]
            self.assertEqual((item["identifiers"], item["bare"], item["paths"]), (1, 0, 0))
        self.assertEqual(items["microsoft.widget.exe"]["bare"], 1)
        dam, = programs.page(self.db, {"program": package, "q": sid})["records"]
        self.assertEqual((dam["role"], dam["identity"], dam["view"]), ("SID", sid, "Partial replay"))
        shell, = programs.page(self.db, {"program": "northwind.widget!start"})["records"]
        self.assertIsNone(shell["identity"])
        self.assertEqual(shell["artifact_path"], "Users/Robin/NTUSER.DAT")
        session, = programs.page(self.db, {"program": "widget.exe"})["records"]
        self.assertEqual((session["role"], session["identity"], session["pid"]), ("Environment", "Robin", "0"))

    def test_memory_citation_preserves_both_clocks_and_lifetime_warning(self):
        clocks = {"Recorded creation": "2025-11-02 01:30:00 UTC", "Recorded exit": "2025-11-02 01:00:00 UTC",
                  "Lifetime warning": "Exit precedes creation in UTC", "Offset (V)": "0x10"}
        self.observe(case.MEMORY, "Memory process observed", "widget.exe", dict(clocks, PID=7, Other="private"))
        programs.build_index(self.db)
        args = {"program": "widget.exe"}
        row, = programs.page(self.db, args)["records"]
        self.assertEqual(row["event"], clocks)
        self.assertIn(clocks["Lifetime warning"], row["meaning"])
        for fmt in ("json", "csv"):
            data = b"".join(programs.export(self.db, args, fmt))
            for value in clocks.values():
                self.assertIn(value.encode(), data)

    def test_service_targets_have_distinct_roles_and_one_citation(self):
        targets = {"Image path": r"C:\Tools\host.exe", "Service DLL": r"D:\Apps\worker.dll"}
        event = self.observe(case.SERVICES, "Service configuration snapshot", targets["Image path"],
                             {**targets, "Account": "LocalSystem", "Service name": "ExampleService",
                              "Control set": "ControlSet001", "Start mode": "Manual"}, when=None, locator="service key")
        programs.build_index(self.db)
        self.assertEqual(programs.page(self.db, {})["total"], 2)
        for role, path in targets.items():
            row, = programs.page(self.db, {"program": ntpath.basename(path)})["records"]
            self.assertEqual((row["id"], row["program"], row["target_role"]), (event, path, role))
            self.assertEqual((row["identity"], row["category"], row["time"]),
                             ("LocalSystem", "Configuration", None))
            self.assertEqual(row["service"]["Service name"], "ExampleService")
            self.assertEqual(row["service"]["Account"], row["identity"])
            self.assertEqual(row["service"]["Start mode"], "Manual")
            self.assertIn("Configuration only", row["service"]["Interpretation"])
        data = json.loads(b"".join(programs.export(self.db, {}, "json")))["records"]
        csv_data = b"".join(programs.export(self.db, {}, "csv")).decode("utf-8-sig")
        for rows in (data, list(csv.DictReader(io.StringIO(csv_data)))):
            self.assertEqual(len(rows), 2)
            self.assertEqual({r["target_role"]: r["program"] for r in rows}, targets)
            self.assertEqual({(int(r["id"]), r["locator"], r["sha256"]) for r in rows},
                             {(event, "service key", "b" * 64)})

    def test_task_targets_keep_configured_positions_and_original_citation(self):
        task = r"\Reports\Morning"
        guid = "{9C784FDB-22E2-4123-A651-DCA7FED451C1}"
        event = self.observe(case.TASK_XML, "Scheduled task definition", task, {
            "Task name": task, "Principal": r"LAB\Robin", "Actions": ["Exec", "ComHandler", "Exec"],
            "Executables": [r"C:\Tool\report.exe", r"D:\Tool\report.exe"],
            "Executable action numbers": [1, 3], "COM class IDs": [guid]}, locator="Task")
        self.observe(case.TASK_XML, "Scheduled task definition", r"\Old\task.exe",
                     {"Actions": ["ComHandler"], "COM class IDs": [guid]})
        programs.build_index(self.db)
        group, = programs.page(self.db, {})["items"]
        self.assertEqual((group["key"], group["n"], group["paths"]), ("report.exe", 2, 2))
        records = json.loads(b"".join(programs.export(self.db, {"source": "Task XML"}, "json")))["records"]
        self.assertEqual([r["target_role"] for r in records], ["Task action 1", "Task action 3"])
        for r in records:
            self.assertEqual((r["id"], r["time"], r["category"]), (event, None, "Configuration"))
            self.assertEqual((r["identity"], r["role"]), (r"LAB\Robin", "Configured principal"))
            self.assertEqual(r["details"]["Task name"], task)

    def test_only_service_dll_present(self):
        self.observe(case.SERVICES, "Service configuration snapshot", "Example",
                     {"Service DLL": r"C:\Windows\worker.dll"})
        programs.build_index(self.db)
        result = programs.page(self.db, {"q": "worker.dll"})
        self.assertEqual((result["observations"], result["omitted"]), (1, 0))

    def test_coverage_keeps_family_warnings_separate_from_source_observations(self):
        self.observe(case.BAM, "BAM activity", r"\Device\HarddiskVolume3\A.exe", {})
        self.observe(case.BAM, "BAM activity", r"\Device\HarddiskVolume3\B.exe", {})
        self.db.execute("UPDATE sources SET issues=2")
        self.db.execute("CREATE TABLE registry_recovery(source_id INTEGER PRIMARY KEY, report TEXT)")
        self.db.execute("INSERT INTO registry_recovery SELECT id,? FROM sources",
                        (json.dumps({"state": "partial"}),))
        programs.build_index(self.db)
        page = programs.page(self.db, {"source": "DAM"})
        self.assertEqual(page["observations"], 0)
        totals = {r["source"]: r for r in page["coverage"]}
        self.assertEqual((totals["BAM"]["n"], totals["DAM"]["n"]), (2, 0))
        for source in ("BAM", "DAM"):
            item = totals[source]
            self.assertEqual((item["inputs"], item["issues"], item["partial"]), (1, 2, 1))

    def test_process_attribution_uses_the_right_role_and_new_pid(self):
        image = r"C:\Apps\inspect.exe"
        event = {**SECURITY, "NewProcessName": image, "NewProcessId": "0x20", "ProcessId": "0x10",
                 "SubjectUserName": "A", "SubjectDomainName": "ORG", "TargetUserSid": "S-1-0-0"}
        self.process(event)
        self.process({**event, "TargetUserName": "B", "TargetDomainName": "ORG", "TargetUserSid": "S-1-5-18"})
        self.process({**event, "TargetUserName": "user@example.org", "TargetDomainName": "ORG"})
        self.process({**SYSMON, "Image": image, "ProcessId": 20, "User": r"ORG\C",
                      "ParentImage": "parent.exe", "ParentUser": r"ORG\D"})
        programs.build_index(self.db)
        self.assertEqual(programs.page(self.db, {})["total"], 1)
        rows = programs.page(self.db, {"program": "inspect.exe"})["records"]
        self.assertEqual([(r["role"], r["identity"], r["pid"]) for r in rows], [
            ("Creator", r"ORG\A", "0x20"), ("Target", r"ORG\B", "0x20"),
            ("Target", "user@example.org", "0x20"), ("Process user", r"ORG\C", "20")])

    def test_missing_or_malformed_images_do_not_promote_parent_or_fallback(self):
        bad = ["{", "[]", {**SYSMON, "ParentImage": "parent.exe"},
               {**SECURITY, "ProcessName": "creator.exe", "Image": "wrong.exe"},
               {**SYSMON, "Event ID": 7, "Image": "loader.exe", "ImageLoaded": "module.dll"},
               {**SECURITY, "Provider": "unrelated", "NewProcessName": "false.exe"},
               *({**SYSMON, "Image": v} for v in ("-", None, 123, "C:\\", "a\0b", "a\nb"))]
        for data in bad:
            self.process(data)
        self.observe(case.EVENTS, "Image loaded", "item.dll", {**SYSMON, "Image": "app.exe"})
        self.observe(case.MEMORY, "Memory network endpoint", "app.exe", {"Process": "app.exe"})
        programs.build_index(self.db)
        summary = programs.page(self.db, {})
        self.assertEqual(summary["items"], [])
        self.assertEqual(summary["omitted"], len(bad))

    def test_configuration_inventory_and_prefetch_without_slots_are_undated(self):
        path = r"C:\Tools\agent.exe"
        self.observe(case.SERVICES, "Service configuration snapshot", "Label",
                     {"Service DLL": path, "Account": "LocalSystem", "Key last write (UTC)": FIRST})
        self.observe(case.AMCACHE, "Amcache file inventory", path,
                     {"Amcache SHA-1": "a" * 40, "Key last write (UTC)": FIRST})
        self.observe(case.PREFETCH, "Prefetch record", "agent.exe", {"Run count": 4}, None)
        programs.build_index(self.db)
        item, = programs.page(self.db, {})["items"]
        self.assertIsNone(item["latest"])
        self.assertEqual(programs.page(self.db, {"end": SECOND})["total"], 0)
        service, inventory, trace = programs.page(self.db, {"program": "agent.exe"})["records"]
        self.assertEqual((service["program"], service["role"]), (path, "Configured account"))
        self.assertEqual(inventory["category"], "Inventory")
        self.assertEqual(programs.page(self.db, {"q": "A" * 40})["observations"], 1)
        self.assertIn("without", trace["meaning"])

    def test_legacy_case_remains_byte_identical_after_review_and_export(self):
        self.process({**SYSMON, "Image": r"C:\Apps\Widget.exe"})
        self.db.commit()
        path = Path(self.enterContext(TemporaryDirectory())) / "legacy.sqlite"
        with closing(sqlite3.connect(path)) as db:
            self.db.backup(db)
        before = path.read_bytes()
        programs.build_index(self.db)
        with closing(readonly(path)) as legacy:
            for args in ({}, {"q": "widget"}, {"program": "Widget.exe"}):
                self.assertEqual(programs.page(legacy, args), programs.page(self.db, args))
            self.assertEqual(b"".join(programs.export(legacy, {}, "csv")),
                             b"".join(programs.export(self.db, {}, "csv")))
            self.assertIsNone(legacy.execute("SELECT 1 FROM sqlite_master WHERE name='program_index'").fetchone())
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_detail_pagination_and_exports_order_ties_across_batches(self):
        early, late = [], []
        for n in range(2 * programs.PAGE_SIZE + 3):
            when = FIRST if n % 2 else LAST
            row = self.process({**SYSMON, "Image": r"C:\Bin\widget.exe", "Record ID": n},
                               when=when, locator=f"record {n}")
            (early if n % 2 else late).append(row)
        undated = self.observe(case.AMCACHE, "Amcache file inventory", r"C:\Bin\widget.exe", {}, None)
        programs.build_index(self.db)
        args = {"program": "widget.exe"}
        expected = late + early + [undated]
        seen = []
        for offset in range(0, len(expected), programs.PAGE_SIZE):
            page = programs.page(self.db, dict(args, offset=offset))
            self.assertEqual(page["total"], len(expected))
            seen.extend(r["id"] for r in page["records"])
        self.assertEqual(seen, expected)
        args.update(start=SECOND, end=SECOND, offset=programs.PAGE_SIZE)
        exported = json.loads(b"".join(programs.export(self.db, args, "json")))["records"]
        self.assertEqual([r["id"] for r in exported], expected[:-1])
        self.assertTrue(all(r["locator"] == f"record {r['details']['Record ID']}" for r in exported))
        rows = csv.DictReader(io.StringIO(b"".join(programs.export(self.db, args, "csv")).decode("utf-8-sig")))
        self.assertEqual([int(r["id"]) for r in rows], expected[:-1])

    def test_csv_protects_untrusted_cells_and_json_keeps_exact_values(self):
        self.process({**SYSMON, "Image": "=2+3.exe", "Computer": "+host", "User": " -user"},
                     locator="@record", artifact="\tlog.evtx")
        programs.build_index(self.db)
        original, = json.loads(b"".join(programs.export(self.db, {}, "json")))["records"]
        encoded = b"".join(programs.export(self.db, {}, "csv")).decode("utf-8-sig")
        csv_row, = csv.DictReader(io.StringIO(encoded))
        for field, value in (("program", "=2+3.exe"), ("host", "+host"), ("identity", " -user"),
                             ("locator", "@record"), ("artifact_path", "\tlog.evtx")):
            self.assertEqual(original[field], value)
            self.assertEqual(csv_row[field], "'" + value)
