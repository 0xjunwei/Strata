"""Synthetic key extraction tests, including the normal notebook projection."""
from dataclasses import FrozenInstanceError
import json
import sqlite3
import unittest

from strata import case, evtx, notebook, relationships
from strata.relationship_keys import Key, extract


GUID = "c10950bf-73c4-48f8-98d0-a59d8b79e024"
BRACED = "{" + GUID.upper() + "}"
SECOND = "00000000-0000-0000-0000-000000000002"
SID = "S-1-5-21-321-123-456-1234"
HASH = "Dd02" * 16


def event(**fields):
    data = {"Computer": "Station.Lab.Example.", "Provider": "Microsoft-Windows-Sysmon"}
    data.update(fields)
    return dict(kind=case.EVENTS, details=data, name="label", path="label")


def ntfs(**changes):
    row = dict(kind="USN Journal", name="Demo.txt", path="Demo.txt", entity="ntfs:138:6",
               path_status="reconstructed", historical_path=r"\Shared\Demo.txt", details={})
    return dict(row, **changes)


class RelationshipKeyTests(unittest.TestCase):
    def test_failures_can_only_link_an_unambiguous_requesting_session(self):
        for code in (4625, "4625"):
            row = event(Provider="Microsoft-Windows-Security-Auditing", SubjectLogonId="0x59",
                        TargetLogonId=10, TargetLinkedLogonId=11, LogonId=12, **{"Event ID": code})
            key, = extract(row, {"session"})
            self.assertEqual((key.key, key.fields), ("89", ("SubjectLogonId",)))
            row["details"]["Logon fields omitted"] = "SubjectLogonId"
            self.assertEqual(extract(row, {"session"}), [])
        self.assertFalse(extract(event(Correlation_ActivityID=" " + GUID), {"activity"}))

    def test_group_guid_roles_and_preserve_original_spelling(self):
        row = event(ProcessGuid=BRACED, ParentProcessGuid=SECOND, SourceProcessGuid=GUID.replace("-", ""),
                    TargetProcessGuid=GUID, ProcessId=15)
        keys = extract(row, {"process"})
        self.assertEqual({q.key for q in keys}, {GUID, SECOND})
        item = next(q for q in keys if q.key == GUID)
        self.assertIsInstance(item, Key)
        self.assertEqual(item.scope, "station.lab.example")
        self.assertEqual(item.fields, ("ProcessGuid", "SourceProcessGuid", "TargetProcessGuid"))
        self.assertEqual(item.value, BRACED)
        self.assertFalse(item.portable)
        with self.assertRaises(FrozenInstanceError):
            item.value = "changed"

    def test_sysmon_process_references_must_be_valid_and_have_a_host(self):
        for bad in ("", 1, "0" * 32, "{" + GUID, "host " + GUID, GUID + "\n", GUID.replace("-", "+")):
            self.assertFalse(extract(event(ProcessGuid=bad, ProcessId=999), {"process"}))
        self.assertFalse(extract(event(Provider="DifferentProvider", ProcessGuid=GUID), {"process"}))
        for bad in ("", ".", "unknown", "-", "host/other", None, "host\n", 12345):
            row = event(Computer=bad, TargetProcessGuid=GUID, LogonId=123, Correlation_ActivityID=SECOND)
            self.assertFalse(extract(row, {"process", "session", "activity"}))
        self.assertEqual(extract(dict(kind=case.MEMORY, details=event(ProcessGuid=GUID)["details"])), [])

    def test_actual_sysmon_source_and_target_are_distinct_roles(self):
        record = evtx.compact(dict(provider="Microsoft-Windows-Sysmon", channel="Demo", event_id=10,
                                   time=None, record_id=7, computer="WS1",
                                   data=dict(SourceProcessGUID=BRACED, TargetProcessGUID=SECOND,
                                             SourceProcessId=1800, TargetProcessId=1900)))
        pairs = extract(dict(kind=case.EVENTS, details=record["meta"]), {"process"})
        self.assertEqual({k.key: k.fields for k in pairs},
                         {GUID: ("SourceProcessGuid",), SECOND: ("TargetProcessGuid",)})

    def test_logon_numbers_are_scoped_and_do_not_use_rdp_session_or_pid(self):
        row = event(SubjectLogonId=42, TargetLogonId="0X002a", TargetLinkedLogonId="00042",
                    LogonId="0xffffffffffffffff", SessionID=17, ProcessId=7)
        ids = {k.key: k for k in extract(row, {"session"})}
        self.assertEqual(set(ids), {"42", str(2**64 - 1)})
        item = ids["42"]
        self.assertEqual(item.fields, ("SubjectLogonId", "TargetLinkedLogonId", "TargetLogonId"))
        self.assertFalse(item.portable)
        self.assertIn("reboot", item.caution)
        self.assertEqual(item.scope, "station.lab.example")
        self.assertNotEqual(item.scope, extract(event(Computer="Station", LogonId=42), {"session"})[0].scope)
        for bad in (0, True, 10.0, "0x000", "-1", "0x-1", "4 2", "42.0", 2**64, "0x1" + "0" * 16):
            self.assertFalse(extract(event(LogonId=bad, SessionID=42), {"session"}))

    def test_activity_id_is_distinct_from_process_and_logon_guids(self):
        row = event(ProcessGuid=BRACED, Correlation_ActivityID=GUID, LogonGuid=SECOND)
        result = extract(row, {"activity", "process"})
        self.assertEqual({(k.kind, k.key) for k in result}, {("activity", GUID), ("process", GUID)})
        self.assertTrue(all(k.scope == "station.lab.example" and not k.portable for k in result))
        self.assertFalse(extract(event(Correlation_ActivityID="0"*32, ActivityID=GUID), {"activity"}))

    def test_ntfs_uses_whole_reference_and_never_a_parent_or_filename(self):
        item, = extract(ntfs(details={"Parent reference": "42:5"}), {"ntfs"})
        self.assertEqual((item.key, item.scope, item.fields, item.portable), ("138:6", "", ("entity",), False))
        self.assertNotEqual(item.key, extract(ntfs(entity="ntfs:138:7"), {"ntfs"})[0].key)
        for bad in ("ntfs:138", "ntfs:138:0", "ntfs:1:65536", f"ntfs:{2**48}:1", "138:6", "", None):
            self.assertFalse(extract(ntfs(entity=bad), {"ntfs", "path"}))
        self.assertFalse(extract(ntfs(kind="Shortcuts"), {"ntfs"}))
        name, = extract(ntfs(), {"filename"})
        self.assertTrue(name.portable)
        self.assertIn("Different files", name.caution)

    def test_partial_or_mismatched_history_never_yields_an_ntfs_path(self):
        for bad in (r"\Other\Case.txt", r"C:\Shared\Demo.txt", r"\\host\Shared\Demo.txt",
                    r"\Shared\..\Demo.txt", r"\Shared\\Demo.txt", "Demo.txt", None, {"path": "Demo.txt"}):
            self.assertFalse(extract(ntfs(historical_path=bad), {"path"}))
        for status in ("unresolved", "partial", None):
            self.assertFalse(extract(ntfs(path_status=status, path=r"C:\Demo.txt"), {"path"}))
        key, = extract(ntfs(), {"path"})
        self.assertEqual(key.key, r"\shared\demo.txt")
        self.assertIn("drive", key.caution)

    def test_record_projection_never_promotes_a_source_digest(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(case.SCHEMA)
        case.build_paths(db)
        db.execute("INSERT INTO sources VALUES(1,'MFT','snapshot',100,?,0,'[]')", ("f" * 64,))
        db.execute("""INSERT INTO events(id,source_id,entity,name,folded,path,action,details)
                      VALUES(12,1,'ntfs:58:3','Report.bin','report.bin','Report.bin','File record snapshot',?)""",
                   (json.dumps({"File SHA-256": HASH}),))
        db.execute("INSERT INTO historical VALUES(12,?,'snapshot','')", (r"\Review\Report.bin",))
        row, = notebook.records(db, [12])
        self.assertEqual({q.kind: q.key for q in extract(row)},
                         {"ntfs": "58:3", "filename": "report.bin", "path": r"\review\report.bin",
                          "sha256": HASH.lower()})
        self.assertFalse(extract(dict(row, details={}), {"sha256"}))

    def test_sids_are_separate_from_names_for_full_and_filtered_queries(self):
        row = event(TargetUserSid=SID, Security_UserID=SID.lower(), TargetUserName="S-Analyst",
                    TargetDomainName="LAB")
        principal, = extract(row, {"sid"})
        self.assertEqual(principal.key, SID.lower())
        self.assertEqual(principal.fields, ("Security_UserID", "TargetUserSid"))
        self.assertTrue(principal.portable)
        self.assertEqual({k.key for k in extract(row, {"account"})}, {"s-analyst", r"lab\s-analyst"})
        for bad in ("S-1-0-0", "S-1-5-4294967296", "S-2-5-18", "S-1-5", "S-1-5-" + "5-" * 15 + "1"):
            self.assertFalse(extract(event(SubjectUserSid=bad), {"account", "sid"}))
        srum = dict(kind=case.SRUM, details={"UserID": SID})
        self.assertEqual(extract(srum, {"sid"})[0].key, principal.key)

    def test_endpoint_and_host_keys_use_the_same_normalizers_as_ioc_search(self):
        row = event(Protocol="TCP", SourceIp="::ffff:192.0.2.7", SourcePort="00443",
                    DestinationIp="192.0.2.7", DestinationPort=443, QueryName="WWW.Demo.Example.")
        result = {k.kind: k for k in extract(row, {"ip", "tcp"})}
        self.assertEqual(result["ip"].key, "192.0.2.7")
        self.assertEqual(result["tcp"].key, "192.0.2.7:443")
        self.assertTrue(all(len(k.fields) == 2 and k.portable and not k.scope for k in result.values()))
        self.assertIn("www.demo.example", [k.key for k in extract(row, {"domain"})])

    def test_task_comparison_does_not_trim_recorded_names(self):
        for name in ("\\Folder\\Daily ", " Daily"):
            self.assertFalse(extract(event(Category="Task", TaskName=name), {"task"}))

    def test_task_and_service_names_are_local_to_the_recorded_computer(self):
        for kind, raw, canonical in (("task", "Reports/Daily", r"\reports\daily"), ("service", "Agent", "agent")):
            data = {"Category": kind.title(), kind.title() + "Name": raw}
            key, = extract(event(**data), {kind})
            self.assertEqual((key.key, key.scope, key.portable), (canonical, "station.lab.example", False))
            unknown, = extract(event(**data, Computer="-"), {kind})
            invalid, = extract(event(**data, Computer="invalid host"), {kind})
            self.assertEqual(unknown.scope, "")
            self.assertFalse(relationships._same(unknown, invalid))
            self.assertFalse(relationships._same(key, unknown))
        self.assertFalse(extract(event(Category="Logon", ServiceName="Agent"), {"service"}))

    def test_deterministic_roles_and_no_client_or_free_text_keys(self):
        d = {"URL [1]": "https://HOST.demo.example/path?token=secret", "Referrer": "https://host.demo.example/",
             "Browser SHA-256": HASH, "CommandLine": "secret", "Password": "secret"}
        row = dict(kind=case.BROWSER, path=r"C:\Review\test.txt", name="test.txt", details=d,
                   keys=[dict(kind="account", value="secret")], sha256="f"*64)
        keys = extract(row)
        self.assertEqual(keys, extract(dict(row, details=dict(reversed(d.items())))))
        self.assertNotIn("secret", repr(keys))
        self.assertEqual(extract(row, set()), [])
        for k in keys:
            self.assertTrue(k.label and k.caution and k.value and k.fields)
            self.assertEqual(extract(row, {k.kind}), [item for item in keys if item.kind == k.kind])
            self.assertEqual(extract(row, k.kind), extract(row, {k.kind}))
        self.assertEqual(extract(row, "not-a-field"), [])

    def test_event_aliases_and_unstructured_values_do_not_create_pivots(self):
        row = event(Computer="", ProcessId=823, TargetProcessId=941, CommandLine="hidden",
                    TaskContent="hidden", Password="hidden", Description=GUID, SHA256=HASH)
        self.assertEqual(extract(row), [])
        account = dict(kind=case.MEMORY, details={"User name": "LAB/Casey"})
        self.assertEqual(extract(account, "account")[0].key, r"lab\casey")
        value = event(Provider="Microsoft-Windows-Security-Auditing", TargetUserName="S-22-Agent")
        self.assertEqual(extract(value, "account")[0].key, "s-22-agent")
