"""Offline registry matches from synthetic REGF hives and Windows event records."""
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


SERVICE = r"ControlSet002\Services\ReviewAgent"
RUN = r"Microsoft\Windows\CurrentVersion\Run"
USER_RUN = "Software\\" + RUN
PROFILE = "Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + sample_registry.SID
DLL = r"%SystemRoot%\System32\ReviewLib.dll"
IMAGE = r"C:\Example Files\Review.exe"


def case_file(path):
    system = sample_registry.hive({
        "Select": {"Current": 2},
        SERVICE: {"Start": 3, "ImagePath": f'"{IMAGE}" omitted-argument', "ObjectName": r"ORG\Operator"},
        SERVICE + r"\Parameters": {"ServiceDll": DLL},
        r"ControlSet002\Services\OnlyName.exe": {"Type": 16},
    })
    software = sample_registry.hive({
        PROFILE: {"ProfileImagePath": r"%SystemDrive%\Users\ProfileFolder"},
        RUN: {"NoImage.exe": "unparsed omitted-argument"},
    })
    users = sample_registry.hive({USER_RUN: {"One": r"C:\Tools\one.exe", "Two": r"C:\Tools\two.exe"}})
    with closing(sqlite3.connect(path)) as db:
        db.executescript(case.SCHEMA)
        db.execute("INSERT INTO info VALUES ('Registry links', 0)")
        case.build_paths(db)
        for kind, source, data in ((case.SERVICES, "SYSTEM", system), (case.PROFILES, "SOFTWARE", software),
                                   (case.STARTUP, "SOFTWARE", software),
                                   (case.STARTUP, r"Users\A\NTUSER.DAT", users),
                                   (case.STARTUP, r"Users\B\NTUSER.DAT", users)):
            case.ingest(db, kind, source, lambda: BytesIO(data))
        events = db.execute("INSERT INTO sources(kind,path) VALUES (?,?)", (case.EVENTS, "demo.evtx")).lastrowid
        records = [
            ("PC1", "Service Control Manager", 7045, {"ServiceName": "REVIEWAGENT"}),
            ("PC2", "Service Control Manager", 7045, {"ServiceName": "ReviewAgent"}),
            ("PC1", "Microsoft-Windows-Security-Auditing", 4624,
             {"TargetUserName": "operator", "TargetDomainName": "org", "TargetUserSid": sample_registry.SID}),
            ("PC1", "Microsoft-Windows-Security-Auditing", 4769, {"ServiceName": "ReviewAgent"}),
        ]
        for number, (host, provider, code, data) in enumerate(records, 1):
            obs = evtx.compact(dict(provider=provider, event_id=code, channel="Example", computer=host,
                                    record_id=number, time="2026-02-16T12:11:30.0000000Z", data=data))
            name = ntpath.basename(obs["path"])
            db.execute("""INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details)
                          VALUES (?,?,?,?,?,?,?,?,?)""",
                       (events, f"event:{number}", name, name.casefold(), obs["path"], obs["action"],
                        obs["time"], obs["locator"], json.dumps(obs["meta"])))
        db.create_function("fold", 1, str.casefold)
        db.executescript(case.INDEXES)
        return notebook.records(db, [e for e, in db.execute("SELECT id FROM events")])


class RegistryLinksTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "links.sqlite"
        self.rows = case_file(self.path)

    def find(self, field, value):
        return next(r for r in self.rows if r["details"].get(field) == value)

    def matches(self, row, kind, canonical=None):
        review = relationships.PathReview((self.path,), (relationships._stamp(self.path),),
                                          ((0, row["id"], None),), "fixture")
        key, = [item for item in extract(row, kind) if canonical is None or item.key == canonical]
        result = relationships._scan(review, key, 0, progress=lambda *_: None, stopped=lambda: False)
        return relationships._page(review, result, {})

    def test_exact_service_name_for_events_without_merging_event_hosts(self):
        service = self.find("Service name", "ReviewAgent")
        first = self.find("Record ID", 1)
        second = self.find("Record ID", 2)
        hits = self.matches(service, "service")
        self.assertEqual({r["id"] for r in hits["rows"]}, {first["id"], second["id"]})
        self.assertEqual(hits["roles"], {"ServiceName": 2})
        reverse = self.matches(first, "service")
        self.assertEqual([r["id"] for r in reverse["rows"]], [service["id"]])
        self.assertEqual(reverse["roles"], {"Service name": 1})
        self.assertEqual(reverse["undated"], 1)
        for a, b in ((first, service), (service, first)):
            idx = next(i for i, k in enumerate(extract(a)) if k.kind == "service")
            review = relationships.PathReview((self.path,), (relationships._stamp(self.path),),
                                              ((0, a["id"], None), (0, b["id"], idx)), "fixture")
            link, = review.read()[0]["links"]
            self.assertEqual(link["scope"], "")
            self.assertIn("service name", link["caution"])
            with self.assertRaises(ValueError):
                relationships._permitted(extract(a)[idx], 0, 1)

    def test_registry_indicator_counts_and_undated_configuration(self):
        entries = observables.parse("\n".join([
            "service,reviewagent", r"account,ORG\Operator", "filename,review.exe", "path," + DLL,
            r"path,C:\Windows\System32\ReviewLib.dll", "filename,NoImage.exe", "filename,OnlyName.exe",
            r"registry,HKEY_LOCAL_MACHINE\SYSTEM\ControlSet002\Services\ReviewAgent",
            r"registry,HKLM\SYSTEM\CurrentControlSet\Services\ReviewAgent",
        ]))
        result, = indicators.scan([self.path], entries)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [3, 2, 1, 1, 0, 0, 0, 1, 0])
        self.assertEqual(result["results"][0]["by_source"], {case.EVENTS: 2, case.SERVICES: 1})
        self.assertEqual(result["results"][0]["undated"], 1)
        self.assertEqual(result["results"][2]["by_field"], {"Image path": 1})
        self.assertEqual(result["results"][3]["by_field"], {"Service DLL": 1})
        self.assertIn("configuration", " ".join(result["warnings"]))
        self.assertNotIn("omitted-argument", json.dumps(result))

    def test_shared_hkcu_spelling_does_not_join_distinct_user_hives(self):
        source = self.find("Value name", "One")
        key, = extract(source, "registry")
        self.assertFalse(key.portable)
        hits = self.matches(source, "registry")
        self.assertEqual(hits["total"], 1)
        self.assertEqual(hits["rows"][0]["source"], source["source"])
        items = observables.parse("registry,HKCU\\" + USER_RUN + "\nregistry,HKLM\\Software\\" + RUN)
        self.assertEqual(observables.parse("HKEY_CURRENT_USER\\" + USER_RUN + "\nHKLM\\Software\\" + RUN),
                         [dict(items[0], value="HKEY_CURRENT_USER\\" + USER_RUN), items[1]])
        result, = indicators.scan([self.path], items)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [4, 1])
        self.assertFalse(extract(dict(source, entity="unknown"), "registry"))

    def test_exact_sid_and_configured_account_without_inferring_a_login(self):
        profile = self.find("Profile SID", sample_registry.SID)
        service = self.find("Service name", "ReviewAgent")
        logon = self.find("Record ID", 3)
        self.assertEqual({k.kind for k in extract(profile)}, {"path", "sid", "registry"})
        self.assertEqual(extract(profile, "path")[0].key, r"%systemdrive%\users\profilefolder")
        self.assertIn("account use", extract(profile, "sid")[0].caution)
        for start, end, kind in ((profile, logon, "sid"), (logon, profile, "sid"),
                                 (service, logon, "account"), (logon, service, "account")):
            hits = self.matches(start, kind, r"org\operator" if kind == "account" else None)
            self.assertEqual([r["id"] for r in hits["rows"]], [end["id"]])
        self.assertIsNone(profile["time"])
        self.assertIsNone(service["time"])
        self.assertNotIn("omitted-argument", repr(extract(service)))
        self.assertIn("execution", extract(service, "filename")[0].caution)

    def test_unexpanded_or_relative_paths_are_not_silently_rebased(self):
        row = dict(kind=case.SERVICES, name="Label", path="Label",
                   details={"Image path": r"system32\drivers\probe.sys", "Account": r".\Operator"})
        self.assertEqual(extract(row, "filename")[0].key, "probe.sys")
        self.assertFalse(extract(row, "path"))
        self.assertFalse(extract(row, "account")[0].portable)
        for target in (r"\??\D:\Tools\Demo.exe", r"\\?\D:\Tools\Demo.exe", r"%ProgramFiles(x86)%\Demo.exe"):
            row["details"]["Image path"] = target
            key, = extract(row, "path")
            self.assertEqual(key.key, target.casefold())
            self.assertEqual(observables.parse(target)[0]["key"], key.key)
        for bad in (r"\??\foo", r"\\?\D:\Too?s\Demo.exe", r"%Root%\..\Demo.exe"):
            with self.assertRaises(ValueError):
                observables.key("path", bad)
        for bad in ("", r"HKLM", r"HKCU\..\X", r"HKLM\\X", r"HKU\Example", r"HKCU\*\Run"):
            with self.assertRaises(ValueError):
                observables.key("registry", bad)
