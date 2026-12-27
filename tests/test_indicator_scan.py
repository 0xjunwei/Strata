"""Exercise exact indicator searches against synthetic, indexed STRATA cases."""
import json
import ntpath
import os
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, indicator_report, indicators, sample
from strata.observables import parse


FIRST = "2026-01-31T10:12:34.1234567Z"
LAST = "2026-01-31T11:12:34.1234567Z"
ARTIFACT = "ba" * 32
CONTENT = "ca" * 32


class IndicatorScanTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def indexed(self, title, sources):
        """Build the production schema and indexes with controlled event metadata."""
        path = self.root / (title + ".sqlite")
        with closing(sqlite3.connect(path)) as db:
            db.executescript(case.SCHEMA)
            db.execute("INSERT INTO info VALUES (?, 0)", (title,))
            case.build_paths(db)
            for sid, (kind, rows) in enumerate(sources.items(), 1):
                db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES(?,?,?,?)",
                           (sid, kind, f"artifact-{sid}", ARTIFACT))
                for i, (target, when, metadata) in enumerate(rows, 1):
                    name = ntpath.basename(target)
                    cursor = db.execute("""
                        INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details)
                        VALUES (?,?,?,?,?,?,?,?,?)
                    """, (sid, f"{kind}:{i}", name, name.casefold(), target, "Observation", when,
                          f"Row {i}", json.dumps(metadata)))
                    if kind == "MFT":
                        db.execute("INSERT INTO historical VALUES (?,?,?,?)",
                                   (cursor.lastrowid, "\\Docs\\" + name, "snapshot", ""))
            db.create_function("fold", 1, str.casefold, deterministic=True)
            db.executescript(case.INDEXES)
        return path

    def test_recorded_filename_and_path_padding_cannot_create_links(self):
        from strata import notebook, relationship_keys, relationships

        name = "Two  spaces.txt"
        padded = [" " + name, name + " ", name + "\u2007", "\u00a0" + name]
        path = self.indexed("Names", {
            "USN Journal": [(value, FIRST, {}) for value in [name, *padded]],
            "Recycle Bin": [("C:\\Docs\\" + value, LAST, {}) for value in [name, *padded]],
        })
        result, = indicators.scan([path], parse("filename," + name + "\npath,C:\\Docs\\" + name))["cases"]
        by_name, by_path = result["results"]
        self.assertEqual([s["id"] for s in by_name["samples"]], [1, 6])
        self.assertEqual([s["id"] for s in by_path["samples"]], [6])
        with closing(sqlite3.connect(path)) as db:
            rows = notebook.records(db, range(1, 11))
        for row in rows:
            self.assertEqual(row["name"], [name, *padded][(row["id"] - 1) % 5])
            self.assertEqual(bool(relationship_keys.extract(row, "filename")), row["id"] in (1, 6))
        explorer = relationships.Explorer()
        state = explorer.action("review", path, dict(action="open", id=1))
        field = next(i for i, key in enumerate(state["keys"]) if key["kind"] == "filename")
        with self.assertRaisesRegex(ValueError, "do not share"):
            explorer.action("review", path, dict(action="follow", reviewed=state["reviewed"],
                                                 field=field, target=0, id=8))

    def test_srum_account_requires_unique_user_field_on_network_interval(self):
        from strata import srum

        sid = "S-1-5-18"
        path = self.indexed("Intervals", {case.SRUM: [("app", FIRST, {"UserID": sid})] * 3})
        with closing(sqlite3.connect(path)) as db:
            db.execute("UPDATE events SET action=? WHERE id<3", (srum.ACTION,))
            raw = '{"UserID":"S-1-5-19","UserID":"S-1-5-18"}'
            db.execute("UPDATE events SET details=? WHERE id=2", (raw,))
            db.commit()
        result, = indicators.scan([path], parse("account," + sid))["cases"]
        self.assertEqual(result["results"][0]["count"], 1)
        self.assertTrue(any("SRUM" in warning and "ambiguous" in warning for warning in result["warnings"]))

    def test_padded_process_image_is_omitted_without_erasing_independent_roles(self):
        from strata import sample_evtx, timeline
        from tests.test_evtx_visibility import GUID_A, GUID_B, SYSMON

        folder = self.root / "events"
        folder.mkdir()
        fields = [("SourceProcessId", "71"), ("TargetProcessId", "82"), ("SourceUser", "Ada"),
                  ("SourceProcessGuid", GUID_A), ("TargetProcessGUID", GUID_B.strip("{}").replace("-", "")),
                  ("TargetImage", " " + r"C:\Tools\editor.exe"), ("TargetUser", "Ben"), ("CallTrace", "private")]
        raw = sample_evtx.generate([(1, 10, fields, FIRST)], provider=SYSMON, channel=SYSMON + "/Operational")
        source = folder / (SYSMON + "%4Operational.evtx")
        source.write_bytes(raw)
        path = self.root / "pair.sqlite"
        case.build(folder, path)
        self.assertEqual(source.read_bytes(), raw)
        with closing(sqlite3.connect(path)) as db:
            for query in ({"principal": "Ada"}, {"principal": "Ben"}, {"pid": "71"}, {"pid": "82"}):
                row, = timeline.page(db, query)["records"]
                details = json.loads(row["details"])
                self.assertEqual(details["Sysmon fields omitted"], "TargetImage")
                self.assertNotIn("TargetImage", details)
                self.assertNotIn("private", row["details"])
                self.assertEqual(details["TargetProcessGuid"], fields[4][1])
        results = indicators.scan([path], parse("filename,editor.exe\naccount,Ada"))
        image, account = results["cases"][0]["results"]
        self.assertEqual((image["count"], account["count"]), (0, 1))
        self.assertEqual(account["samples"][0]["event"]["Sysmon fields omitted"], "TargetImage")

    def test_sysmon_source_and_target_users_match_once_and_keep_separate_citations(self):
        from strata import notebook, relationship_keys, relationships, timeline
        from tests.test_evtx_visibility import GUID_A, GUID_B, SYSMON

        source, target = r"EXAMPLE\Ada", r"EXAMPLE\Ben"
        pair = {"Provider": SYSMON, "Category": "Sysmon", "Event ID": 10, "Computer": "example.invalid",
                "SourceProcessGuid": GUID_A, "TargetProcessGuid": GUID_B, "GrantedAccess": "0x1000",
                "SourceUser": source, "TargetUser": target, "SourceProcessId": 7, "TargetProcessId": 9,
                "CallTrace": "private", "User": "unsupported"}
        same = dict(pair, TargetUser=source, **{"Event ID": 8})
        omitted = dict(pair, **{"Sysmon fields omitted": "SourceUser, SourceProcessGuid, private"})
        path = self.indexed("Pairs", {case.EVENTS: [("Pair", FIRST, pair), ("Same", LAST, same),
                                                     ("Omitted", LAST, omitted)]})
        report = indicators.scan([path], parse("account," + source + "\naccount," + target))
        users = report["cases"][0]["results"]
        self.assertEqual([u["count"] for u in users], [2, 2])
        with closing(sqlite3.connect(path)) as db:
            for account, expected in [(source, {1, 2}), (target, {1, 3}), ("Ada", {1, 2}), ("unsupported", set())]:
                page = timeline.page(db, dict(principal=account))
                self.assertEqual({r["id"] for r in page["records"]}, expected)
            row, = notebook.records(db, [3])
            self.assertEqual([k.fields for k in relationship_keys.extract(row, {"process"})],
                             [("TargetProcessGuid",)])
            citation = relationships._ref(row, "A")["event"]
            self.assertNotIn("SourceUser", citation)
            self.assertEqual(citation["TargetUser"], target)
        self.assertNotIn("GrantedAccess", users[0]["samples"][1]["event"])
        for output in (indicator_report.render(report), json.dumps(report)):
            for value in (GUID_A, GUID_B, "SourceProcessId", "TargetProcessId", "0x1000", "PID can be reused"):
                self.assertIn(value, output)
            self.assertNotIn("private", output)
            self.assertNotIn("unsupported", output)

    def test_defender_roles_agree_in_timeline_indicators_and_relationships(self):
        from strata import defender, notebook, relationship_keys, timeline

        fields = {"Category": "Defender", "Provider": defender.PROVIDER, "Channel": defender.CHANNEL}
        action = {"Event ID": 1117, "Detection User": "Detect", "Remediation User": r"LAB\Operator"}
        restore = {"Event ID": 1009, "User": "Member", "Domain": "LAB", "SID": "S-1-5-19",
                   "Security_UserID": "S-1-5-18", "Remediation User": "excluded"}
        path = self.indexed("Roles", {case.EVENTS: [("Action", FIRST, {**fields, **action}),
                                                    ("Restore", LAST, {**fields, **restore})]})
        checks = [(r"LAB\Operator", 1, "Remediation User"), ("Detect", 1, "Detection User"),
                  (r"LAB\Member", 2, "Domain + User"), ("S-1-5-19", 2, "SID"),
                  ("S-1-5-18", 2, "Security_UserID")]
        result, = indicators.scan([path], parse("\n".join("account,"+value for value, _, _ in checks)))["cases"]
        with closing(sqlite3.connect(path)) as db:
            for hit, (value, eid, field) in zip(result["results"], checks, strict=True):
                sample, = hit["samples"]
                self.assertEqual((sample["id"], sample["field"]), (eid, field))
                item, = timeline.page(db, {"principal": value})["records"]
                self.assertEqual(item["id"], eid)
                row, = notebook.records(db, [eid])
                self.assertTrue(any(field in k.fields for k in relationship_keys.extract(row)))
            self.assertEqual(timeline.page(db, {"principal": "excluded"})["total"], 0)
        self.assertNotIn("excluded", json.dumps(result))

    def test_service_key_and_account_padding_do_not_create_matches(self):
        from strata import notebook, relationship_keys

        names = ["Example  Service", "Example  Service ", " Example  Service"]
        path = self.indexed("Names", {
            case.SERVICES: [(n, None, {"Service name": n, "Account": n}) for n in names],
            case.EVENTS: [(n, FIRST, {"Category": "Service", "Computer": "client.invalid",
                                      "ServiceName": n, "ServiceAccount": n}) for n in names],
        })
        result, = indicators.scan([path], parse("service, Example  Service \naccount, Example  Service "))["cases"]
        for hit in result["results"]:
            self.assertCountEqual([s["id"] for s in hit["samples"]], [1, 4])
        with closing(sqlite3.connect(path)) as db:
            for row in notebook.records(db, range(1, 7)):
                for kind in ("service", "account"):
                    self.assertEqual(bool(relationship_keys.extract(row, kind)), row["id"] in (1, 4))

    def test_service_configuration_citations_keep_both_hash_scopes(self):
        from hashlib import sha256
        from strata import relationship_report, relationships, sample_registry

        main, log = sample_registry.pending_service()
        source = self.root / "Inputs"
        source.mkdir()
        (source / "SYSTEM").write_bytes(main)
        (source / "SYSTEM.LOG1").write_bytes(log)
        path = self.root / "Review.sqlite"
        case.build(source, path)
        result = indicators.scan([path], parse("service,ExampleService"))
        sample, = result["cases"][0]["results"][0]["samples"]
        self.assertIsNone(sample["time"])
        self.assertEqual(sample["sha256"], sha256(main).hexdigest())
        config = sample["service"]
        self.assertEqual(config["Start mode"], "Automatic")
        self.assertEqual(config["Registry view"], "Replayed")
        self.assertEqual(config["Hive comparison"], "Fields differ")
        self.assertEqual(config["Applied Registry logs"][0]["sha256"], sha256(log).hexdigest())
        explorer = relationships.Explorer()
        state = explorer.action("review", path, dict(action="open", id=sample["id"]))
        report = explorer.report("review", state["reviewed"])
        self.assertEqual(report["records"][0]["service"], config)
        for html in (relationship_report.render(report), indicator_report.render(result)):
            for item in ("Main hive SHA-256", sample["sha256"], "Configuration only", config["Control set"],
                         "Key last write (UTC)", config["Key last write (UTC)"], config["Recovered hive SHA-256"],
                         "Log SHA-256", sha256(log).hexdigest(), "SYSTEM.LOG1", "Fields differ"):
                self.assertIn(item, html)

    def test_partial_service_replay_retains_gap_and_applied_order(self):
        from tests import registry_logs

        source = self.root / "Partial"
        source.mkdir()
        for name, data in registry_logs.files(secondary=59).items():
            (source / name).write_bytes(data)
        path = self.root / "Partial.sqlite"
        case.build(source, path)
        result = indicators.scan([path], parse("service,ExampleService"))
        sample, = result["cases"][0]["results"][0]["samples"]
        config = sample["service"]
        self.assertEqual(config["Registry view"], "Partial replay")
        self.assertIn("1 sequence after", config["Registry recovery note"])
        self.assertEqual([log["name"] for log in config["Applied Registry logs"]], ["SYSTEM.LOG2", "SYSTEM.LOG1"])
        html = indicator_report.render(result)
        self.assertIn(config["Registry recovery note"], html)
        self.assertLess(html.index("SYSTEM.LOG2"), html.index("SYSTEM.LOG1"))

    def test_service_citations_bound_legacy_fields_and_flag_incomplete_replay(self):
        from strata import report, review

        details = {"Service name": ["excluded"], "Account": "excluded/other", "Start value": True,
                   "Registry view": "Partial replay", "Registry recovery note": "excluded",
                   "Service type": "excluded", "Control set": "excluded", "Image path": "excluded",
                   "Applied Registry logs": [{"name": "excluded"}], "Main hive fields": {"Account": "excluded"},
                   "Key last write FILETIME": str(2**64-1), "Key last write FILETIME status": "Outside supported UTC range"}
        config = report.service_configuration(case.SERVICES, details)
        self.assertNotIn("excluded", json.dumps(config))
        legacy = report.service_configuration(case.SERVICES, {})
        self.assertEqual(legacy["Registry view"], "No replay recorded")
        self.assertIn("Replay warning", config)
        self.assertEqual(config["Key last write FILETIME"], str(2**64-1))
        with self.assertRaises(ValueError):
            review.record_details(case.SERVICES, '{"Start value":2,"Start value":4}')

    def test_access_citations_distinguish_failed_target_and_requester(self):
        fields = {"Category": "Logon", "Provider": "Microsoft-Windows-Security-Auditing", "Event ID": 4625,
                  "SubjectLogonId": "0X000A", "SubjectUserName": "Operator", "TargetUserName": "Example",
                  "TargetLogonId": "0xFFFF", "Status": "0xc000006d", "SubStatus": "private"}
        conflict = dict(fields, **{"Logon fields omitted": "SubjectLogonId, untrusted"})
        path = self.indexed("Logons", {case.EVENTS: [("Failure", FIRST, fields), ("Failure", LAST, conflict)]})
        result = indicators.scan([path], parse("account,Example"))
        first, second = result["cases"][0]["results"][0]["samples"]
        self.assertEqual(first["event"]["SubjectLogonId"], fields["SubjectLogonId"])
        self.assertNotIn("SubjectLogonId", second["event"])
        for output in (indicator_report.render(result), json.dumps(result)):
            for text in ("requesting session", "Operator", "0xc000006d", "0X000A"):
                self.assertIn(text, output)
            for text in ("0xFFFF", "untrusted", "private"):
                self.assertNotIn(text, output)

    def test_service_accounts_keep_installer_and_configuration_roles(self):
        service = {"Category": "Service", "ServiceName": "Archive", "Channel": "Security",
                   "Event ID": 4697, "Provider": "Microsoft-Windows-Security-Auditing",
                   "SubjectUserName": "Example", "SubjectLogonId": "0X000A",
                   "ServiceAccount": "Operator", "Service executable": "excluded-argument"}
        conflict = dict(service, **{"Service fields omitted": "SubjectLogonId, untrusted"})
        path = self.indexed("Services", {case.EVENTS: [("Archive", FIRST, service), ("Archive", LAST, conflict)]})
        result = indicators.scan([path], parse("service,Archive"))
        first, second = result["cases"][0]["results"][0]["samples"]
        for key in ("SubjectUserName", "SubjectLogonId", "ServiceAccount"):
            self.assertEqual(first["event"][key], service[key])
        self.assertNotIn("SubjectLogonId", second["event"])
        self.assertIn("SubjectLogonId", second["event"]["Service fields omitted"])
        for output in (indicator_report.render(result), json.dumps(result)):
            self.assertIn("configured service account", output)
            self.assertIn("0X000A", output)
            self.assertNotIn("untrusted", output)
            self.assertNotIn("excluded-argument", output)

    def test_exact_content_hash_and_name_overlap(self):
        path = self.indexed("Files", {"MFT": [
            ("Travel.PDF", None, {"File SHA-256": CONTENT.upper()}),
            ("Travel.pdf.bak", FIRST, {"File SHA-256": CONTENT}),
            ("TRAVEL.pdf", LAST, {}),
            ("MyTravel.pdf", FIRST, {}),
        ]})
        original = path.read_bytes()
        items = parse("travel.pdf\n" + CONTENT + "\n" + ARTIFACT + "\n" + r"\DOCS\TRAVEL.pdf")
        result, = indicators.scan([path], items)["cases"]
        name, digest, artifact, full = result["results"]
        self.assertEqual([name["count"], digest["count"], artifact["count"], full["count"]], [2, 2, 0, 2])
        self.assertEqual(result["candidates"], 3)
        self.assertEqual({s["id"] for s in digest["samples"]}, {1, 2})
        self.assertEqual({s["id"] for s in full["samples"]}, {1, 3})
        self.assertTrue(all(s["sha256"] == ARTIFACT for s in digest["samples"]))
        self.assertEqual(artifact["samples"], [])
        self.assertIn("Source artifact digests", " ".join(result["warnings"]))
        self.assertEqual(path.read_bytes(), original)

    def test_real_historical_names_around_parent_rename(self):
        path = self.root / "Demo.sqlite"
        sample.generate(self.root / "input")
        case.build(self.root / "input", path, demo=True)
        items = parse("\n".join([
            r"\pLanning\BUDGET draft.xlsx", "/Planning/Budget Q1.xlsx",
            r"\FINANCE\budget q1.xlsx", r"\Finance\Budget draft.xlsx",
            r"D:\Finance\Budget Q1.xlsx",
        ]))
        result, = indicators.scan([path], items)["cases"]
        old, new, moved, stale, wrong_drive = result["results"]
        self.assertEqual([r["count"] for r in result["results"]], [3, 1, 3, 0, 0])
        self.assertEqual(old["by_source"], {"USN Journal": 3})
        self.assertEqual(new["samples"][0]["path"], r"\Planning\Budget Q1.xlsx")
        self.assertEqual(moved["by_source"], {"USN Journal": 2, "MFT": 1})
        self.assertEqual(moved["undated"], 1)
        self.assertIsNone(stale["first"])
        self.assertIsNone(wrong_drive["last"])

    def test_repeated_fields_count_one_record_per_indicator(self):
        ip = "192.0.2.71"
        image = r"C:\Tools\Report.exe"
        details = {"Category": "Sysmon", "Record ID": 701, "Protocol": "TCP",
                   "SourceIp": ip, "SourcePort": 443, "DestinationIp": "::ffff:" + ip,
                   "DestinationPort": "443", "SourceHostname": "files.Example.org.",
                   "DestinationHostname": "files.example.org", "User": r"EXAMPLE\Casey",
                   "TargetDomainName": "example", "TargetUserName": "casey",
                   "Image": image, "ParentImage": image.lower(),
                   "Hash": "SHA256=" + CONTENT, "Hashes": "SHA256=" + CONTENT.upper()}
        browser = {"Current path": image, "URL [0]": "https://FILES.example.org/download",
                   "Tab URL": "https://files.example.org/", "Browser SHA-256": CONTENT}
        other = {"Category": "Sysmon", "Protocol": "UDP", "DestinationIp": ip,
                 "DestinationPort": 443, "Image": image + ".old",
                 "DestinationHostname": "sub.files.example.org",
                 "CommandLine": "Report.exe " + CONTENT}
        path = self.indexed("Multiple", {
            case.EVENTS: [(image, FIRST, details), (image, LAST, other)],
            case.BROWSER: [(image, LAST, browser)],
        })
        items = parse("\n".join([ip, ip + ":443", "report.EXE", "C:/Tools/Report.EXE",
                                 CONTENT, "domain,FILES.example.org", r"example\casey",
                                 "domain,example.org", ip + ":80"]))
        result, = indicators.scan([path], items)["cases"]
        self.assertEqual(result["total"], 3)
        self.assertEqual([r["count"] for r in result["results"]], [2, 1, 2, 2, 2, 2, 1, 0, 0])
        for hit in result["results"]:
            self.assertEqual(len({s["id"] for s in hit["samples"]}), hit["count"])
        tcp, = result["results"][1]["samples"]
        self.assertEqual((tcp["record"], tcp["source"], tcp["locator"]), ("701", "artifact-1", "Row 1"))
        self.assertEqual(result["results"][4]["by_source"], {case.BROWSER: 1, case.EVENTS: 1})

    def test_task_reports_cite_only_roles_for_the_recorded_scheduler_event(self):
        from tests.test_task_activity import GUID, NAME, QUEUED

        fields = {"Category": "Task", "Provider": "Microsoft-Windows-TaskScheduler", "Event ID": 324,
                  "TaskName": NAME, "QueuedTaskInstanceId": QUEUED.lower(), "RunningTaskInstanceId": GUID,
                  "InstanceId": "private", "Execution_ProcessID": 123, "EnginePID": 456, "ResultCode": 7}
        missing = dict(fields, **{"Task fields omitted": "RunningTaskInstanceId, private"})
        path = self.indexed("Tasks", {case.EVENTS: [(NAME, FIRST, fields), (NAME, LAST, missing)]})
        report = indicators.scan([path], parse("task," + NAME))
        first, second = report["cases"][0]["results"][0]["samples"]
        self.assertEqual(first["event"]["QueuedTaskInstanceId"], QUEUED.lower())
        self.assertEqual(first["event"]["RunningTaskInstanceId"], GUID)
        self.assertNotIn("RunningTaskInstanceId", second["event"])
        self.assertEqual(second["event"]["Task fields omitted"], "RunningTaskInstanceId")
        for output in (indicator_report.render(report), json.dumps(report)):
            for text in (GUID, QUEUED.lower(), "A queue event cannot establish a new start"):
                self.assertIn(text, output)
            for text in ("private", "Execution_ProcessID", "EnginePID", "ResultCode"):
                self.assertNotIn(text, output)

    def test_category_and_endpoint_context(self):
        task, service = r"\Reports\Daily", "Archive"
        events = [(task, FIRST, {"Category": "Task", "TaskName": task}),
                  (service, None, {"Category": "Service", "ServiceName": service}),
                  (service, LAST, {"Category": "Kerberos", "ServiceName": service, "TaskName": task})]
        memory = {"Protocol": "TCPv6", "Local address": "2001:db8::1", "Local port": 8080,
                  "Foreign address": "2001:db8::2", "Foreign port": 443}
        path = self.indexed("Typed", {case.EVENTS: events, case.MEMORY: [("Network", None, memory)]})
        items = parse("\n".join(["task,reports/daily", "service,ARCHIVE", "filename,Archive",
                                 "[2001:db8::1]:8080", "[2001:db8::1]:443", "[2001:db8::2]:443"]))
        result, = indicators.scan([path], items)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [1, 1, 0, 1, 0, 1])
        self.assertEqual(result["results"][-1]["by_source"], {case.MEMORY: 1})
        self.assertEqual(result["results"][-1]["undated"], 1)
        for index in (3, 5):
            sample, = result["results"][index]["samples"]
            self.assertEqual(sample["memory"], memory)
            self.assertNotIn("Direction", sample["memory"])

    def test_unresolved_ntfs_path_never_matches_as_a_confirmed_location(self):
        path = self.indexed("Partial", {"MFT": [("note.txt", None, {})]})
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE historical SET status='partial'")
        result, = indicators.scan([path], parse("note.txt\n" + r"\Docs\note.txt"))["cases"]
        name, full = result["results"]
        self.assertEqual([name["count"], full["count"]], [1, 0])
        self.assertEqual(name["samples"][0]["path"], "note.txt")

    def test_full_counts_dates_and_bounded_examples_represent_later_sources(self):
        size = indicators.LIMIT + 9
        rows = [(r"C:\Docs\PLAN.txt", LAST, {}) for _ in range(size)]
        rows[-1] = (r"D:\Other\Plan.txt", FIRST, {})
        path = self.indexed("Full", {"Shortcuts": rows, "MFT": [("Plan.txt", None, {})]})
        report = indicators.scan([path], parse("plan.txt"))
        result, = report["cases"]
        hit, = result["results"]
        self.assertEqual(hit["count"], size + 1)
        self.assertEqual(hit["by_source"], {"Shortcuts": size, "MFT": 1})
        self.assertEqual((hit["first"], hit["last"], hit["undated"]), (FIRST, LAST, 1))
        self.assertEqual(len(hit["samples"]), report["limit"])
        self.assertEqual(len({s["id"] for s in hit["samples"]}), indicators.LIMIT)
        self.assertEqual({s["kind"] for s in hit["samples"]}, {"Shortcuts", "MFT"})
        for event in hit["samples"]:
            self.assertTrue(event["source"] and event["locator"] and event["field"])

    def test_separate_coverage_legacy_fallback_and_no_hit(self):
        a = self.indexed("First", {"MFT": [("Note.txt", None, {})], "USN Journal": []})
        b = self.indexed("Second", {"Shortcuts": [(r"C:\memo.txt", FIRST, {})]})
        with closing(sqlite3.connect(b)) as db:
            db.executescript("DROP TABLE source_totals; DROP TABLE historical; UPDATE sources SET issues=2;")
        items = parse("Type,Observable,Label\nfilename,NOTE.txt,Review\npath,\\Docs\\Note.txt,\nip,192.0.2.1,")
        updates = []
        report = indicators.scan([a, b], items, progress=lambda *args: updates.append(args))
        self.assertEqual({args[0] for args in updates}, {1, 2})
        self.assertEqual(report["indicators"][0], dict(kind="filename", value="NOTE.txt", label="Review"))
        first, second = report["cases"]
        self.assertEqual((first["title"], second["title"]), ("First", "Second"))
        self.assertEqual(first["coverage"], {"MFT": 1, "USN Journal": 0})
        self.assertEqual(second["coverage"], {"Shortcuts": 1})
        self.assertEqual((first["total"], second["total"]), (1, 1))
        self.assertEqual([r["count"] for r in first["results"]], [1, 1, 0])
        self.assertEqual([r["count"] for r in second["results"]], [0, 0, 0])
        self.assertEqual(first["results"][0]["undated"], 1)
        self.assertIsNone(first["results"][0]["first"])
        warnings = " ".join(second["warnings"])
        for text in ("2 source issues", "no historical path index", "No Windows events or memory"):
            self.assertIn(text, warnings)

    def test_cancelled_scan_does_not_return_a_partial_result(self):
        path = self.indexed("Cancel", {"Shortcuts": [(r"C:\Demo.txt", FIRST, {})] * 3000})
        items = parse("Demo.txt")
        cancel = False

        def progress(number, phase, rows):
            nonlocal cancel
            if rows:
                cancel = True

        with self.assertRaises(indicators.Cancelled):
            indicators.scan([path], items, progress=progress, stopped=lambda: cancel)
        self.assertTrue(cancel)
        with self.assertRaises(indicators.Cancelled):
            indicators.scan([path], items, stopped=lambda: True)

    def test_rejects_same_case_sidecars_and_changed_case(self):
        path = self.indexed("Closed", {"MFT": [("note.txt", None, {})]})
        items = parse("note.txt")
        with self.assertRaisesRegex(ValueError, "different"):
            indicators.scan([path, path], items)
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(path) + suffix)
            sidecar.touch()
            with self.assertRaisesRegex(ValueError, "sidecar"):
                indicators.scan([path], items)
            sidecar.unlink()
        initial = path.stat()

        def change_time(*args):
            os.utime(path, ns=(initial.st_atime_ns, initial.st_mtime_ns + 5_000_000_000))

        with self.assertRaisesRegex(ValueError, "changed"):
            indicators.scan([path], items, progress=change_time)
