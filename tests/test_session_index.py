"""Exercise case-level logon grouping with compact events and exact event times."""
from contextlib import closing
import csv
import io
import json
import sqlite3
import unittest
from unittest.mock import patch

from strata import case, evtx, sessions


SECURITY = "Microsoft-Windows-Security-Auditing"
MAX_ID = 2**64 - 1


def stamp(tick):
    return f"2026-04-07T01:02:03.{tick:07d}Z" if tick is not None else None


class SessionIndexTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('Review', 1)")
        for key, path in enumerate(("Security.evtx", "System.evtx", "Sysmon.evtx"), 1):
            self.db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES(?,?,?,?)",
                            (key, case.EVENTS, path, str(key) * 64))

    def add(self, key, code, tick, host="NODE", *, record=None, **fields):
        source, provider, channel = 1, SECURITY, "Security"
        if code in (12, 13):
            source, provider, channel = 2, "Microsoft-Windows-Kernel-General", "System"
        elif code == 6005:
            source, provider, channel = 2, "EventLog", "System"
        elif code == 1:
            source, provider, channel = 3, "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational"
        row = evtx.compact(dict(provider=provider, channel=channel, computer=host, time=stamp(tick),
                                event_id=code, record_id=record or 1000 + key, data=fields))
        self.assertIsNotNone(row)
        self.db.execute("""INSERT INTO events(id,source_id,time,action,locator,path,details)
                           VALUES(?,?,?,?,?,?,?)""",
                        (key, source, row["time"], row["action"], row["locator"], row["path"],
                         json.dumps(row["meta"])))

    def page(self, **filters):
        return sessions.page(self.db, filters)

    def export(self, fmt, **filters):
        raw = b"".join(sessions.export(self.db, filters, fmt))
        if fmt == "json":
            return json.loads(raw)["records"]
        return list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))

    def test_startup_separates_reused_ids_at_100_ns_on_the_same_computer(self):
        # Case order, kernel StartTime and event creation time deliberately disagree.
        self.add(1, 4634, 104, TargetLogonId="0xab")
        self.add(2, 4624, 100, "node", TargetLogonId="171")
        self.add(3, 12, 102, StartTime=stamp(95))
        self.add(4, 4608, 99, "Node")
        self.add(5, 4672, 101, SubjectLogonId="0X00AB")
        self.add(6, 4624, 103, TargetLogonId=171)
        self.add(7, 6005, 101)
        self.add(8, 4624, 100, "NODE.lab", TargetLogonId="171")
        self.add(9, 4634, 104, "node.lab", TargetLogonId="0xab")
        sessions.build_index(self.db)
        self.assertEqual(self.page()["total"], 3)
        earlier, = self.page(anchor=5)["records"]
        later, = self.page(anchor=1)["records"]
        self.assertEqual((earlier["boot_id"], later["boot_id"]), (4, 3))
        self.assertEqual((earlier["luid"], later["luid"]), ("0xab", "0xab"))
        self.assertEqual((earlier["first"], earlier["last"]), (stamp(100), stamp(101)))
        self.assertEqual((later["start"], later["end"]), (stamp(103), stamp(104)))
        self.assertEqual(self.page(computer="NoDe", scope="no_end")["records"], [earlier])
        self.assertEqual(self.page(computer="NODE", scope="ended")["records"], [later])
        other, = self.page(computer="node.LAB")["records"]
        self.assertEqual((other["observations"], other["starts"], other["ends"]), (2, 1, 1))
        self.assertIsNone(other["boot_id"])
        self.assertEqual(self.page(anchor=3)["total"], 0)

    def test_undated_startup_marks_only_affected_multi_record_groups_for_review(self):
        for n, host in enumerate(("NODE", "NODE.lab")):
            self.add(2*n+1, 4624, 10, host, TargetLogonId=14)
            self.add(2*n+2, 4634, 12, host, TargetLogonId=14)
        self.add(5, 4608, None, "node")
        self.add(6, 4624, 11, TargetLogonId=15)
        sessions.build_index(self.db)
        group, = self.page(scope="review")["records"]
        self.assertIn("undated startup", " ".join(group["problems"]))
        self.assertEqual((group["start_id"], group["end_id"]), (1, 2))
        self.assertEqual(self.page(scope="ended")["records"][0]["computer"], "NODE.lab")
        self.assertEqual(self.page(scope="no_end")["records"][0]["first_id"], 6)
        self.assertEqual(self.export("json", scope="review"), [group])
        for row in self.export("csv", group=group["id"]):
            self.assertIn("undated startup", row["group_problems"])
            self.assertEqual(row["group_state"], "review")

    def test_legacy_session_startup_check_uses_read_only_source(self):
        self.add(1, 4624, 10, TargetLogonId=14)
        self.add(2, 4634, 12, TargetLogonId=14)
        self.add(3, 12, None)
        with patch("strata.boots._Starts.has_undated", return_value=False):
            sessions.build_index(self.db)
        self.db.execute("ALTER TABLE session_coverage RENAME COLUMN startup_policy TO legacy")
        self.db.execute("PRAGMA query_only=ON")
        group, = self.page(anchor=1)["records"]
        self.assertEqual(group["state"], "review")
        self.assertEqual(self.export("json", scope="review"), [group])
        self.assertIn("undated startup", self.export("csv", scope="review")[0]["problems"])
        self.assertEqual(self.db.execute("SELECT state FROM session_groups").fetchone(), ("ended",))

    def test_tied_startup_records_partition_without_inventing_a_unique_citation(self):
        self.add(1, 4624, 10, TargetLogonId="14")
        self.add(2, 12, 11)
        self.add(3, 4608, 11, "node")
        self.add(4, 4634, 12, TargetLogonId="14")
        self.add(5, 4624, 10, "NODE.", TargetLogonId="14")
        self.add(6, 4634, 12, "NODE.", TargetLogonId="14")
        sessions.build_index(self.db)
        before, = self.page(computer="NODE", scope="no_end")["records"]
        after, = self.page(computer="NODE", scope="no_start")["records"]
        self.assertNotEqual(before["id"], after["id"])
        self.assertIsNone(after["boot_id"])
        self.assertEqual(self.page(computer="NODE.", scope="ended")["total"], 1)

    def test_logoff_request_and_disconnect_are_not_logon_end_evidence(self):
        self.add(1, 4608, 10)
        self.add(2, 4624, 11, TargetLogonId="0xc", TargetUserName="Ari", LogonType="10")
        self.add(3, 4779, 12, AccountName="Ari", LogonID="12")
        self.add(4, 4778, 13, AccountName="Ari", LogonID="12")
        self.add(5, 4647, 14, TargetLogonId="0xc", TargetUserName="Ari")
        self.add(6, 4625, 15, TargetLogonId="12", TargetUserName="Ari", SubjectLogonId="12")
        self.add(7, 4634, 16, TargetLogonId="13", LogonType="3")
        sessions.build_index(self.db)
        self.assertEqual(self.page()["total"], 2)
        self.assertEqual(self.page(anchor=6)["records"], [])
        group, = self.page(scope="no_end", logon_type="10")["records"]
        self.assertEqual((group["starts"], group["ends"], group["observations"]), (1, 0, 4))
        self.assertIsNone(group["end"])
        self.assertEqual((group["reconnects"], group["disconnects"]), (1, 1))
        self.assertEqual(self.page(anchor=5)["records"], [group])
        self.assertEqual(self.page(scope="ended")["total"], 0)
        orphan, = self.page(scope="no_start")["records"]
        self.assertIsNone(orphan["start"])
        self.assertEqual((orphan["ends"], orphan["end"]), (1, stamp(16)))

    def test_identity_omissions_follow_the_recorded_role(self):
        self.add(1, 4624, 1, TargetLogonId=1, TargetUserName="Ari")
        self.add(2, 4672, 2, SubjectLogonId=1, SubjectUserSid="S-1-5-18", SubjectUserSid_1="S-1-5-19")
        self.add(3, 4647, 3, TargetLogonId=1, TargetDomainName="LAB", TargetDomainName_1="OTHER")
        self.add(4, 4624, 4, TargetLogonId=2, TargetUserName="Ari", ElevatedToken="Yes", ElevatedToken_1="No")
        self.add(5, 4647, 5, TargetLogonId=2, TargetUserName="Ari", SubjectUserName="Jay", SubjectUserName_1="Robin")
        sessions.build_index(self.db)
        review, = self.page(scope="review")["records"]
        self.assertFalse(review["account"])
        self.assertIsNone(review["end"])
        observations = self.export("csv", group=review["id"])
        self.assertEqual([r["omitted_logon_fields"] for r in observations], ["", "SubjectUserSid", "TargetDomainName"])
        self.assertTrue(all(r["account_warning"] for r in observations[1:]))
        other, = self.page(scope="no_end")["records"]
        self.assertEqual(other["account"], "Ari")
        observations = self.export("json", group=other["id"])
        self.assertFalse(any(r["account_warning"] for r in observations))
        self.assertEqual(observations[0]["omitted_logon_fields"], "ElevatedToken")

    def test_station_domains_must_agree_before_resolving_an_account(self):
        for index, code in enumerate((4778, 4779)):
            key = 3 * index + 1
            luid = str(index + 1)
            self.add(key, 4624, 1, TargetLogonId=luid, TargetUserName="Ari", TargetDomainName="LAB")
            self.add(key + 1, code, 2, LogonID=luid, AccountName=("Ari@LAB" if index else r"LAB\Ari"),
                     AccountDomain="OTHER")
            self.add(key + 2, 4634, 3, TargetLogonId=luid)
        self.add(7, 4778, 4, LogonID="3", AccountName=r"LAB\Ari", AccountDomain="lab")
        self.add(8, 4779, 5, LogonID="3", AccountName=r"LAB\Ari")
        sessions.build_index(self.db)
        groups = self.page(scope="review")["records"]
        self.assertEqual(len(groups), 2)
        self.assertEqual(self.page(q="other")["records"], groups)
        self.assertEqual(self.page(scope="ended")["total"], 0)
        for item in groups:
            self.assertFalse(item["account"])
            self.assertIn("separate domain", " ".join(item["problems"]))
            detail = self.page(group=item["id"])["records"][1]
            self.assertIn(detail["account_name"], ("Ari@LAB", r"LAB\Ari"))
            self.assertEqual(detail["account_domain"], "OTHER")
            self.assertIn("separate domain", detail["account_warning"])
            self.assertEqual(detail, self.export("json", group=item["id"])[1])
            row = self.export("csv", group=item["id"])[1]
            for field in ("account_domain", "account_name", "account_warning", "locator", "sha256"):
                self.assertEqual(row[field], detail[field])
        valid, = self.page(scope="no_start")["records"]
        self.assertEqual(valid["account"], r"LAB\Ari")

    def test_duplicate_station_account_cannot_be_filled_from_logon(self):
        self.add(1, 4624, 1, TargetLogonId=3, TargetUserName="Ari")
        self.add(2, 4779, 2, LogonID=3, AccountName="Ari", AccountName_1="OTHER")
        self.add(3, 4634, 3, TargetLogonId=3)
        sessions.build_index(self.db)
        group, = self.page(scope="review")["records"]
        self.assertFalse(group["account"])
        row = self.export("csv", group=group["id"])[1]
        self.assertEqual(row["omitted_logon_fields"], "AccountName")
        self.assertFalse(row["account_name"])
        self.assertIn("ambiguous", row["account_warning"])
        self.assertEqual(self.page(q="OTHER")["total"], 0)

    def test_station_account_padding_preserves_the_source_and_requires_review(self):
        for i, (code, name, domain) in enumerate(((4778, " Ari", "LAB"), (4779, "Ari", "LAB "),
                                                  (4778, "Ari  Lee", "LAB"))):
            key = 3 * i + 1
            self.add(key, 4624, 1, TargetLogonId=key, TargetUserName=name.strip(), TargetDomainName="LAB")
            self.add(key + 1, code, 2, LogonID=key, AccountName=name, AccountDomain=domain)
            self.add(key + 2, 4634, 3, TargetLogonId=key)
        sessions.build_index(self.db)
        clean, = self.page(scope="ended")["records"]
        self.assertEqual(clean["account"], r"LAB\Ari  Lee")
        self.assertEqual(self.page(scope="review")["total"], 2)
        for anchor, field, value in ((2, "account_name", " Ari"), (5, "account_domain", "LAB ")):
            group, = self.page(anchor=anchor)["records"]
            self.assertEqual(group["state"], "review")
            self.assertFalse(group["account"])
            detail = self.page(group=group["id"])["records"][1]
            self.assertEqual(detail[field], value)
            self.assertFalse(detail["account"])
            self.assertIn("whitespace", detail["account_warning"])
            self.assertEqual(self.export("json", group=group["id"])[1], detail)
            self.assertEqual(self.export("csv", group=group["id"])[1][field], value)

    def test_station_padding_rechecked_without_rewriting_previous_account_policy(self):
        self.add(1, 4624, 1, TargetLogonId=3, TargetUserName="Ari")
        self.add(2, 4778, 2, LogonID=3, AccountName="Ari", AccountDomain="LAB ")
        self.add(3, 4634, 3, TargetLogonId=3)
        with patch.object(sessions, "_account_warning", return_value=""):
            sessions.build_index(self.db)
        self.db.execute("UPDATE session_coverage SET account_policy=1")
        self.db.execute("PRAGMA query_only=ON")
        group, = self.page(anchor=2)["records"]
        self.assertEqual(group["state"], "review")
        self.assertEqual(self.export("json", group=group["id"])[1]["account_domain"], "LAB ")
        self.assertEqual(self.db.execute("SELECT state FROM session_groups").fetchone(), ("ended",))

    def test_station_domain_rechecked_in_memory_for_older_index(self):
        self.add(1, 4624, 1, TargetLogonId=3, TargetUserName="Ari")
        self.add(2, 4778, 2, LogonID=3, AccountName=r"LAB\Ari", AccountDomain="OTHER")
        self.add(3, 4634, 3, TargetLogonId=3)
        with patch.object(sessions, "_account_warning", return_value=""):
            sessions.build_index(self.db)
        self.db.execute("ALTER TABLE session_coverage RENAME COLUMN account_policy TO legacy")
        self.db.execute("PRAGMA query_only=ON")
        group, = self.page(anchor=2)["records"]
        self.assertEqual(group["state"], "review")
        self.assertEqual(self.export("json", q="OTHER"), [group])
        self.assertEqual(self.export("csv", group=group["id"])[1]["group_state"], "review")
        self.assertEqual(self.db.execute("SELECT state FROM session_groups").fetchone(), ("ended",))

    def test_process_creator_and_target_have_distinct_citations_for_one_event(self):
        self.add(1, 4608, 10)
        self.add(2, 4624, 11, TargetLogonId="0x20", TargetUserName="River")
        self.add(3, 4624, 12, TargetLogonId="0x30", TargetUserName="Wren")
        self.add(4, 4688, 13, record=MAX_ID, SubjectLogonId="32", TargetLogonId="48",
                 SubjectUserName="River", TargetUserName="Wren", NewProcessName=r"C:\Lab\one.exe")
        self.add(5, 4688, 14, SubjectLogonId="32", TargetLogonId="0x20")
        self.add(6, 1, 15, LogonId="0x30", Image=r"C:\Lab\two.exe", ProcessId="321")
        sessions.build_index(self.db)
        groups = {g["luid"]: g for g in self.page(anchor="4")["records"]}
        self.assertEqual(set(groups), {"0x20", "0x30"})
        self.assertEqual(self.page(anchor=5)["records"], [groups["0x20"]])
        self.assertEqual(self.page(anchor=6)["records"], [groups["0x30"]])
        for luid, role, field in (("0x20", "Creator", "SubjectLogonId"), ("0x30", "Target", "TargetLogonId")):
            group = groups[luid]
            self.assertEqual((group["processes"], group["observations"]), (2, 3))
            detail = self.page(group=str(group["id"]))
            self.assertEqual(detail["group"], group)
            row, = [r for r in detail["records"] if r["id"] == 4]
            self.assertEqual((row["luid"], row["role"], row["field"]), (luid, role, field))
            self.assertEqual((row["event_id"], row["record_id"], row["time"]), (4688, str(MAX_ID), stamp(13)))
            self.assertEqual((row["provider"], row["channel"]), (SECURITY, "Security"))
            self.assertEqual((row["source"], row["sha256"]), ("Security.evtx", "1" * 64))

    def test_reused_logon_and_conflicting_sids_require_review(self):
        self.add(1, 4608, 1)
        self.add(2, 4624, 2, TargetLogonId="10", TargetUserName="Dev")
        self.add(3, 4624, 3, TargetLogonId="0xa", TargetUserName="Dev")
        self.add(4, 4624, 4, TargetLogonId="20", TargetUserName="Lee", TargetUserSid="S-1-5-21-1-2-3-1001")
        self.add(5, 4672, 5, SubjectLogonId="20", SubjectUserName="Lee", SubjectUserSid="S-1-5-21-1-2-3-1002")
        self.add(6, 4624, 6, TargetLogonId="30", TargetUserName="Sol")
        sessions.build_index(self.db)
        flagged = {g["luid"]: g for g in self.page(scope="review")["records"]}
        self.assertEqual(set(flagged), {"0xa", "0x14"})
        self.assertEqual(flagged["0xa"]["starts"], 2)
        self.assertIsNone(flagged["0xa"]["start"])
        self.assertEqual(flagged["0x14"]["privileges"], 1)
        self.assertFalse(flagged["0x14"]["sid"])
        self.assertEqual(self.page(anchor=3)["records"], [flagged["0xa"]])
        self.assertEqual(self.page(anchor=5)["records"], [flagged["0x14"]])
        self.assertEqual(self.page(scope="no_end")["total"], 1)

    def test_unusable_host_is_searchable_without_a_shared_session(self):
        for i, host in enumerate(("@node", "UNKNOWN", "pc..example")):
            self.add(3*i+1, 4608, 1, host)
            self.add(3*i+2, 4624, 2, host, TargetLogonId=13)
            self.add(3*i+3, 4634, 3, host.lower(), TargetLogonId=13)
        sessions.build_index(self.db)
        page = self.page(scope="review")
        self.assertEqual(page["coverage"]["unplaced"], 6)
        self.assertEqual(page["counts"]["ended"], 0)
        self.assertEqual(page["total"], 6)
        for group in page["records"]:
            self.assertEqual(group["observations"], 1)
            self.assertIsNone(group["boot_id"])
            self.assertIn("computer name", " ".join(group["problems"]))
            self.assertNotIn("startup marker", " ".join(group["problems"]))
        exported = self.export("csv", computer="@node")
        self.assertEqual([r["computer"] for r in exported], ["'@node", "'@node"])
        self.assertEqual(self.export("json", q="unknown"), self.page(computer="UNKNOWN")["records"])

    def test_legacy_placeholder_group_rechecked_without_writing(self):
        self.add(1, 4624, 1, "unknown", TargetLogonId=13)
        self.add(2, 4634, 2, "UNKNOWN", TargetLogonId=13)
        self.add(3, 4624, 1, TargetLogonId=13)
        self.add(4, 4634, 2, TargetLogonId=13)
        # Reproduce the old literal-name lookup at all three grouping steps.
        # Only the fixture builder uses the legacy behavior.
        def legacy_key(host, *, exact=False):
            return sessions.computer_key(host)

        with (patch("strata.boots.correlation_computer_key", legacy_key),
              patch("strata.sessions.correlation_computer_key", legacy_key),
              patch("strata.session_groups.correlation_computer_key", legacy_key)):
            sessions.build_index(self.db)
        self.db.execute("ALTER TABLE session_coverage RENAME COLUMN host_policy TO legacy")
        self.db.execute("PRAGMA query_only=ON")
        self.assertEqual(self.db.execute("SELECT count(*) FROM session_groups WHERE state='ended'").fetchone(), (2,))
        page = self.page()
        self.assertEqual((page["counts"]["ended"], page["counts"]["review"]), (1, 2))
        self.assertEqual(page["records"], self.export("json"))
        for key in (1, 2):
            item, = self.page(anchor=key)["records"]
            detail, = self.page(group=item["id"])["records"]
            self.assertEqual(detail["id"], key)
            self.assertEqual(self.export("json", group=item["id"]), [detail])
            self.assertEqual(self.export("csv", group=item["id"])[0]["group_state"], "review")
        self.assertEqual(self.db.execute("SELECT count(*) FROM session_groups").fetchone(), (2,))

    def test_unknown_host_missing_time_and_startup_ties_are_isolated(self):
        self.add(1, 4608, 10)
        self.add(2, 4624, 11, TargetLogonId="13")
        self.add(3, 4634, 15, TargetLogonId="13")
        self.add(4, 4624, 12, "", TargetLogonId="13")
        self.add(5, 4634, 13, "", TargetLogonId="13")
        self.add(6, 4672, None, SubjectLogonId="13")
        self.add(7, 4688, 10, SubjectLogonId="13")
        sessions.build_index(self.db)
        good, = self.page(scope="ended")["records"]
        self.assertEqual((good["start"], good["end"]), (stamp(11), stamp(15)))
        self.assertEqual(good["observations"], 2)
        partial = self.page(scope="review")["records"]
        self.assertEqual(len(partial), 4)
        for row in partial:
            self.assertEqual(row["observations"], 1)
            self.assertTrue(row["problems"])
        self.assertEqual({self.page(anchor=i)["records"][0]["id"] for i in range(4, 8)},
                         {row["id"] for row in partial})

    def test_no_fallback_to_other_ids_or_sources_when_target_is_missing(self):
        self.add(1, 4608, 1)
        self.add(2, 4624, 2, TargetLogonId=str(MAX_ID))
        self.add(3, 4634, 3, TargetLogonId="0xffffffffffffffff")
        self.add(4, 4624, 4, SubjectLogonId="42", TargetLinkedLogonId="42")
        self.add(5, 4672, 5, TargetLogonId="42")
        self.add(6, 4778, 6, LogonID="12", LogonId="34")
        self.add(7, 4624, 7, TargetLogonId="42")
        self.db.execute("UPDATE sources SET kind=? WHERE id=3", ("Other",))
        self.db.execute("UPDATE events SET source_id=3 WHERE id=7")
        for key, value in enumerate(("0", "0x0", "-1", str(MAX_ID + 1), "1e4", "1.0", "0x", True), 8):
            self.add(key, 4624, key, TargetLogonId=value)
        sessions.build_index(self.db)
        only, = self.page()["records"]
        self.assertEqual((only["luid"], only["observations"]), ("0xffffffffffffffff", 2))
        for key in range(4, 16):
            with self.subTest(anchor=key):
                self.assertEqual(self.page(anchor=key)["records"], [])

    def test_legacy_case_needs_reimport_and_does_not_guess_from_event_rows(self):
        self.add(1, 4624, 2, TargetLogonId="42")
        legacy = self.page()
        self.assertEqual(legacy["total"], 0)
        self.assertIn("reimport", " ".join(legacy["notices"]).lower())
        self.assertEqual(self.export("json"), [])
        self.assertEqual(self.export("csv"), [])

    def test_cancelled_indexing_propagates_to_case_builder(self):
        self.add(1, 4608, 1)
        self.add(2, 4624, 2, TargetLogonId="42")

        def stop():
            raise case.ImportCancelled()

        with self.assertRaises(case.ImportCancelled):
            sessions.build_index(self.db, check=stop)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_cancel_mid_group_releases_cursor_before_dropping_staging_table(self):
        self.add(1, 4608, 1)
        for key in range(2, 352):
            self.add(key, 4672, key, SubjectLogonId="42")

        def stop_during_group():
            if self.db.execute("SELECT 1 FROM sqlite_master WHERE name='session_rows'").fetchone():
                count, = self.db.execute("SELECT COUNT(*) FROM session_rows").fetchone()
                if 0 < count < 350:
                    raise case.ImportCancelled()

        with self.assertRaises(case.ImportCancelled):
            sessions.build_index(self.db, check=stop_during_group)
        self.assertIsNone(self.db.execute("SELECT 1 FROM sqlite_temp_master WHERE name='session_work'").fetchone())

    def test_size_limit_withholds_even_complete_looking_early_groups(self):
        self.add(1, 4624, 1, TargetLogonId="12")
        self.add(2, 4634, 2, TargetLogonId="12")
        self.add(3, 4624, 3, TargetLogonId="13")
        with patch.object(sessions, "MAX_EVENTS", 2):
            sessions.build_index(self.db)
        result = self.page()
        self.assertTrue(result["coverage"]["limited"])
        self.assertEqual(result["coverage"]["events"], 3)
        self.assertEqual(result["coverage"]["observations"], 0)
        self.assertTrue(result["notices"])
        self.assertEqual(result["records"], [])
        self.assertEqual(self.export("json", anchor=1), [])
        self.assertEqual(self.export("csv", scope="ended"), [])

    def test_invalid_queries_rejected_before_review_or_export(self):
        self.add(1, 4608, 1)
        self.add(2, 4624, 2, TargetLogonId="42")
        sessions.build_index(self.db)
        group = self.page()["records"][0]["id"]
        for args in ({"anchor": 9999}, {"group": group + 9999}, {"anchor": 0}, {"group": "-2"},
                     {"group": group, "anchor": 2}, {"anchor": 2, "computer": "NODE"},
                     {"anchor": 2, "logon_type": "3"}, {"group": group, "scope": "all"},
                     {"group": group, "q": "node"}, {"offset": -1}, {"offset": "0.5"},
                     {"logon_type": "-3"}, {"logon_type": "10 or 1"}, {"scope": "invalid"},
                     {"q": "a\0b"}, {"computer": ["NODE"]}, {"unknown": "yes"}):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    self.page(**args)
                for fmt in ("json", "csv"):
                    with self.assertRaises(ValueError):
                        self.export(fmt, **args)

    def test_literal_search_and_full_paginated_group_and_detail_exports(self):
        self.db.execute("UPDATE sources SET path='  +Security.evtx' WHERE id=1")
        self.add(1, 4608, 1, "-node")
        size = 125
        # Tied timestamps exercise the secondary sort key of each view.
        for i in range(size):
            self.add(i + 2, 4624, 2, "-node", TargetLogonId=100 + i, TargetUserName=f"TEST_{i}")
            self.add(i + 2 + size, 4672, 3, "-node", SubjectLogonId=100)
        sessions.build_index(self.db)
        self.assertEqual(self.page(q="%")["total"], 0)
        self.assertEqual(self.page(q="t_12")["total"], 6)
        self.assertEqual(self.page(q="T_")["total"], size)
        self.assertEqual(self.page(q="T_0")["total"], 1)
        group, = self.page(anchor=2)["records"]
        for filters, count, key, raw in (({"computer": "-node"}, size, "computer", "-node"),
                                         ({"group": group["id"]}, size + 1, "source", "  +Security.evtx")):
            with self.subTest(filters=filters):
                first = self.page(**filters)
                self.assertEqual(first["total"], count)
                self.assertLess(len(first["records"]), count)
                rows = []
                while len(rows) < count:
                    page = self.page(offset=len(rows), **filters)["records"]
                    self.assertTrue(page)
                    rows.extend(page)
                self.assertEqual(len({r["id"] for r in rows}), count)
                self.assertEqual(self.page(offset=count, **filters)["records"], [])
                self.assertEqual(self.export("json", offset=count, **filters), rows)
                csv_rows = self.export("csv", offset=count, **filters)
                self.assertEqual([int(r["id"]) for r in csv_rows], [r["id"] for r in rows])
                self.assertEqual({r[key] for r in rows}, {raw})
                self.assertEqual({r[key] for r in csv_rows}, {"'" + raw})
