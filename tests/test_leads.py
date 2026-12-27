"""Independent event fixtures. Cases need no preloaded indicators or threat families."""
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from strata import case, evtx, lead_report, leads, jobs

GUID = "51ae49f3-dfc3-48a3-b9ff-b440d84ab6bd"


def event(second, code=11, name="", **changes):
    attrs = dict(Provider="Microsoft-Windows-Sysmon", Computer="engineering-07", ProcessGuid=GUID,
                 ProcessId=91, Image=r"D:\Projects\dist\assemble.exe", Initiated="true")
    attrs["Event ID"] = code
    if name:
        attrs["TargetFilename"] = "D:\\Exports\\" + name
    attrs.update(changes)
    return (f"2026-06-12T18:{second//60:02}:{second%60:02}.0000000Z", evtx.SYSMON[code][1], attrs)


def burst():
    return [event(0, 1), event(2, 3), event(3, name="alpha.rtf"), event(4, name="draft.png"),
            event(5, name="omega.tmp"), event(9, name="delivery.cab")]


class LeadTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(tmp) / "project.sqlite"

    def create(self, rows):
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(case.SCHEMA)
            db.create_function("fold", 1, str.casefold)
            db.execute("INSERT INTO info VALUES (?,0)", ("<script>fake()</script>",))
            db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (1,?,?,?)",
                       (case.EVENTS, "fixture.evtx", "ad"*32))
            for i, (ts, action, attrs) in enumerate(rows, 1):
                attrs["Record ID"] = i + 10
                db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (i, 1, "group", "tool.exe", "tool.exe", attrs["Image"], action,
                            ts, f"EVTX record {i + 10}", json.dumps(attrs)))
            case.build_paths(db)
            db.executescript(case.INDEXES)
            db.commit()

    def test_unrelated_program_outputs_are_reviewable_not_a_malware_verdict(self):
        self.create(burst())
        before = self.path.read_bytes()
        report = leads.scan(self.path)
        self.assertEqual(before, self.path.read_bytes())
        row, = [x for x in report["leads"] if x["rule"] == "writes-before-archive"]
        self.assertEqual(row["records"][0]["id"], 6)
        self.assertEqual({r["id"] for r in row["records"]}, set(range(1, 7)))
        self.assertTrue(all(r["sha256"] == "ad"*32 for r in row["records"]))
        self.assertIn("Backup", row["limit"])
        rendered = lead_report.render(report)
        self.assertNotIn("<script>", rendered)
        self.assertIn("EVTX record 16", rendered)
        self.assertIn("ad"*32, rendered)
        self.assertTrue(any("Older case" in s for s in report["warnings"]))

    def test_process_and_archive_limits_reach_both_reports(self):
        from tests.test_lead_access import IP

        rows = burst()
        rows[1][2].update(Protocol="tcp", DestinationIp=IP, DestinationPort=6124)
        self.create(rows)
        with patch("strata.boots._Starts.has_undated", return_value=True):
            report = leads.scan(self.path)
        for rule in ("writes-before-archive", "process-tcp"):
            lead, = [row for row in report["leads"] if row["rule"] == rule]
            self.assertIn("undated startup", lead["limit"])
            self.assertIn(lead["limit"], lead_report.render(report))

    def test_winrm_lead_cites_logon_and_parent_roles_without_arguments(self):
        from tests.test_lead_access import CHILD, HOST, LOGON, PROVIDER

        stamp, _, auth = event(0)
        auth.update(LOGON, Computer=HOST, Provider="Microsoft-Windows-Security-Auditing",
                    **{"Event ID": 4624})
        rows = [(stamp, evtx.SECURITY[4624][1], auth)]
        for second, data in ((1, PROVIDER), (61, CHILD)):
            rows.append(event(second, 1, Computer=HOST, CommandLine="excluded-argument",
                              ParentCommandLine="excluded-parent", **data))
        self.create(rows)
        report = leads.scan(self.path)
        lead, = [row for row in report["leads"] if row["rule"] == "winrm-logon"]
        login, start, child = lead["records"]
        self.assertEqual(login["logon_fields"], LOGON)
        self.assertEqual(start["logon_fields"], {k: PROVIDER[k] for k in ("User", "LogonId")})
        for key in ("ParentProcessId", "ParentProcessGuid", "ParentImage"):
            self.assertEqual(child["process_roles"][key], CHILD[key])
        html = lead_report.render(report)
        for output in (html, json.dumps(report)):
            self.assertNotIn("excluded-", output)
            for key in ("TargetLogonId", "ParentProcessGuid", "ProcessId"):
                self.assertIn(key, output)
            self.assertIn(PROVIDER["ProcessGuid"], output)

    def test_task_instance_roles_and_exclusion_count_in_report(self):
        from uuid import UUID

        other = str(UUID(int=256))
        rows = []
        for second, (code, fields) in enumerate((
                (200, dict(TaskInstanceId=GUID)), (140, {}),
                (100, dict(InstanceId="{" + GUID.upper() + "}")),
                (200, dict(TaskInstanceId=GUID)),
                (200, dict(TaskInstanceId=other, ActionName='"tool.exe" --excluded')))):
            stamp, _, data = event(second)
            data.update(Provider="Microsoft-Windows-TaskScheduler", Category="Task",
                        TaskName=r"\Reports", **{"Event ID": code}, **fields)
            rows.append((stamp, evtx.SCHEDULER_EVENTS[code][0], data))
        self.create(rows)
        report = leads.scan(self.path)
        lead, = [row for row in report["leads"] if row["rule"] == "task-change"]
        self.assertEqual([r["id"] for r in lead["records"]], [2, 3, 5])
        self.assertIn("Excluded 1 action start", lead["limit"])
        self.assertEqual(lead["records"][1]["task_fields"], {"InstanceId": "{" + GUID.upper() + "}"})
        self.assertEqual(lead["records"][2]["task_fields"],
                         {"TaskInstanceId": other, "ActionName": "tool.exe"})
        html = lead_report.render(report)
        for value in (GUID.upper(), other, "Excluded 1 action start"):
            self.assertIn(value, html)
        self.assertNotIn("--excluded", html)

    def test_tied_archive_observations_share_only_strictly_earlier_context(self):
        from tests.test_connections import REMOTE

        rows = burst()
        rows[1][2].update(Protocol="Tcp", DestinationPort=443, DestinationIp=REMOTE)
        rows[5:5] = [event(9, 3), event(9, name="draft.png"), event(9, name="delivery.zip")]
        self.create(rows)
        report = leads.scan(self.path)
        groups = [row for row in report["leads"] if row["rule"] == "writes-before-archive"]
        self.assertEqual([g["records"][0]["id"] for g in groups], [8, 9])
        for group in groups:
            self.assertEqual({r["id"] for r in group["records"][1:]}, {1, 2, 3, 4, 5})
            flow, = [r for r in group["records"] if r["event_id"] == 3]
            for field in ("ProcessId", "ProcessGuid", "Image", "Initiated", "DestinationIp", "DestinationPort"):
                self.assertEqual(flow["process_roles"][field], rows[1][2][field])
        html = lead_report.render(report)
        self.assertIn("DestinationPort", html)
        self.assertIn(GUID, html)

    def test_network_citations_never_restore_omitted_endpoints_or_commands(self):
        _, _, data = event(1, 3, CommandLine="excluded", DestinationPort=443, SourcePort="991",
                           **{"Network fields omitted": "DestinationPort, excluded"})
        fields = evtx.process_citation(data)
        self.assertNotIn("DestinationPort", fields)
        self.assertEqual(fields["Network fields omitted"], "DestinationPort")
        self.assertEqual(fields["SourcePort"], "991")
        self.assertNotIn("excluded", json.dumps(fields))

    def test_outbound_leads_require_the_same_unambiguous_flag(self):
        from tests.test_connections import REMOTE

        for i, (fields, outbound) in enumerate((
                (dict(Initiated=True), True), (dict(Initiated=False), False),
                (dict(Initiated=" true "), False), (dict(Initiated="1", Initiated_1="0"), False),
                ({"Initiated": 1, "Network fields omitted": "Initiated"}, False))):
            with self.subTest(variant=i):
                rows = burst()
                rows[1][2].update(Protocol="tcp", DestinationPort=443, DestinationIp=REMOTE, **fields)
                self.path = self.path.with_name(f"direction{i}.sqlite")
                self.create(rows)
                report = leads.scan(self.path)
                groups = {lead["rule"]: lead for lead in report["leads"]}
                self.assertEqual("process-tcp" in groups, outbound)
                archive = groups["writes-before-archive"]
                self.assertEqual("outbound" in archive["summary"], outbound)
                self.assertEqual(any(r["id"] == 2 for r in archive["records"]), outbound)
                if outbound:
                    flow, = [r for r in archive["records"] if r["id"] == 2]
                    self.assertIs(flow["process_roles"]["Initiated"], True)

    def test_archive_does_not_trim_paths_to_make_a_match(self):
        for i, (index, field) in enumerate(((-1, "TargetFilename"), (2, "TargetFilename"), (3, "Image"))):
            rows = burst()
            rows[index][2][field] += " "
            self.path = self.path.with_name(f"padded{i}.sqlite")
            self.create(rows)
            with self.subTest(field=field, index=index):
                self.assertNotIn("writes-before-archive", [r["rule"] for r in leads.scan(self.path)["leads"]])

    def test_case_expansion_does_not_merge_archive_directories(self):
        rows = burst()
        for _, _, details in rows:
            if "TargetFilename" in details:
                name = details["TargetFilename"]
                details["TargetFilename"] = name.replace("Exports", "Maß" if name.endswith(".cab") else "Mass")
        self.create(rows)
        self.assertFalse(any(row["rule"] == "writes-before-archive" for row in leads.scan(self.path)["leads"]))

    def test_archive_requires_consistent_process_boundaries_on_both_clocks(self):
        from tests.test_lead_process import B

        variants = [
            event(1, 5, ProcessId=None),
            event(1, 1, ProcessId=None),
            event(10, 1, Image=""),
            (None, *event(1, 5)[1:]),
            event(12, 1, ProcessGuid=B, UtcTime="2026-06-12 18:00:00"),
            event(12, 5, ProcessGuid=B, UtcTime="2026-06-12 18:00:00"),
        ]
        original = self.path
        for n, boundary in enumerate(variants):
            with self.subTest(variant=n):
                self.path = original.with_name(f"boundary{n}.sqlite")
                rows = burst()
                rows[0][2]["UtcTime"] = "2026-06-12 18:00:00"
                self.create(rows + [boundary])
                self.assertFalse(any(row["rule"] == "writes-before-archive"
                                     for row in leads.scan(self.path)["leads"]))

    def test_false_joins(self):
        initial = burst()
        variants = [
            initial[0:4] + [event(5, name="alpha.rtf"), initial[-1]],
            initial[:-1]+[event(360, name="export.zip")],
            initial + [event(7, 5)], initial + [event(1, 1)],
            initial[:-1]+[event(6, name="export.unknown")],
            initial[:-1]+[event(5, name="export.zip")],
        ]
        for patch_attrs in (dict(Computer="engineering-08"), dict(ProcessGuid="0"*32), dict(ProcessId=92),
                            dict(Provider="Other provider"), dict(Image=r"C:\Other\assemble.exe"),
                            dict(TargetFilename=r"D:\Unrelated\delivery.7z")):
            variants.append(initial[:-1]+[event(10, name="delivery.7z", **patch_attrs)])
        for n, rows in enumerate(variants):
            with self.subTest(variant=n):
                self.path = self.path.with_name(f"variant{n}.sqlite")
                self.create(rows)
                result = leads.scan(self.path)
                self.assertNotIn("writes-before-archive", [l["rule"] for l in result["leads"]])

    def test_process_access_needs_a_complete_unambiguous_target_image(self):
        target = r"C:\Windows\System32\lsass.exe"
        self.create([event(1, 10, TargetImage=" " + target), event(2, 10, TargetImage=target + " "),
                     event(3, 10, TargetImage=target, **{"Sysmon fields omitted": "TargetImage"}),
                     event(4, 10, TargetImage=target, GrantedAccess="0x1000", CallTrace="private")])
        report = leads.scan(self.path)
        lead, = [item for item in report["leads"] if item["rule"] == "security-process-access"]
        record, = lead["records"]
        self.assertEqual(record["id"], 4)
        self.assertEqual(record["process_roles"], {"TargetImage": target, "GrantedAccess": "0x1000"})
        self.assertIn("cannot establish", lead["limit"])
        self.assertNotIn("private", lead_report.render(report))

    def test_sysmon_grouping_and_bounds(self):
        self.create([event(i, 8, SourceImage=r"C:\Lab\helper.exe", TargetImage=r"C:\Lab\canvas.exe")
                     for i in range(18)] + [event(23, 10, TargetImage=r"C:\Lab\canvas.exe"),
                                            event(24, 25)])
        data = leads.scan(self.path)
        row, = [r for r in data["leads"] if r["rule"] == "create-remote-thread"]
        self.assertEqual(len(row["records"]), 12)
        self.assertEqual(row["records"][-1]["id"], 18)
        self.assertIn("18 Sysmon", row["summary"])
        counts = {r["code"]: r["count"] for r in data["telemetry"] if r["provider"] == "Sysmon"}
        self.assertEqual((counts[8], counts[10], counts[25], counts[1]), (18, 1, 1, 0))
        self.assertNotIn("security-process-access", [r["rule"] for r in data["leads"]])

    def test_group_limits_cannot_hide_other_rules_or_skip_warning(self):
        self.create(burst())

        def common(db, emit, check):
            for _ in range(100):
                emit("frequent", "Common", "Observed", "Verify", [1])
            emit("rare", "Uncommon", "Observed", "Verify", [2])

        def over_limit(db, emit, check):
            emit("unfinished", "Partial", "Observed", "Verify", [3])
            raise leads.CoverageLimit("Source too large.")

        with patch.object(leads, "_detectors", return_value=[("Core", common), ("Excess", over_limit)]):
            report = leads.scan(self.path)
            self.assertEqual(report["total"], 101)
            self.assertEqual(len(report["leads"]), leads.GROUP_LIMIT)
            self.assertEqual({l["rule"] for l in report["leads"]}, {"frequent", "rare"})
            self.assertTrue(report["groups"][1]["skipped"])
            self.assertTrue(any("Excess skipped" in s for s in report["warnings"]))

    def test_cancel_cannot_publish_partial_report(self):
        started, proceed = threading.Event(), threading.Event()

        def wait(*, progress, stopped):
            started.set()
            proceed.wait(3)
            return {"partial": True}

        reviews = jobs.Searches()
        job = reviews.start("one", wait)["job"]
        self.assertTrue(started.wait(2))
        with self.assertRaises(ValueError):
            reviews.start("two", wait)
        self.assertEqual(reviews.action("one", job, "cancel")["status"], "cancelling")
        proceed.set()
        for _ in range(300):
            data = reviews.action("one", job, "status")
            if data["status"] == "cancelled":
                break
            time.sleep(.01)
        self.assertEqual(data["status"], "cancelled")
        self.assertIsNone(data["result"])
        with self.assertRaises(ValueError):
            reviews.report("one", job)
