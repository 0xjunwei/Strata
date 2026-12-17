"""Synthetic Windows logon observations, independent of source parsing."""
import unittest

from strata.session_groups import merge_account, summarize


SID = "S-1-5-21-1-2-3-900"
ACCOUNT = r"LAB\River"


def row(number, kind, **changes):
    data = dict(id=number, kind=kind, time=f"2026-05-06T10:00:00.{number:07d}Z",
                computer="desk.example", luid="0x4e", role="", account="", sid="", address="",
                logon_type="", conflict=0, unplaced=False, boot_id=None)
    data.update(changes)
    return data


class SessionGroupTests(unittest.TestCase):
    def test_observations_keep_their_roles_and_all_seven_digits(self):
        rows = [
            row(1, "logon", account="River", sid=SID, address="192.0.2.15", logon_type="10"),
            row(2, "privilege", account=ACCOUNT, sid=SID.lower()),
            row(3, "process", computer="DESK.EXAMPLE", account=r"lab\river"),
            row(4, "disconnect", address="192.0.2.42"),
            row(5, "reconnect", address="192.0.2.31"),
            row(6, "logoff", account=ACCOUNT),
            row(7, "end", logon_type="010", account="RIVER"),
        ]
        self.assertEqual(summarize(iter(rows)), dict(
            computer="desk.example", luid="0x4e", account=ACCOUNT, sid=SID, logon_type="10",
            address="192.0.2.15", state="ended", first=rows[0]["time"], last=rows[-1]["time"],
            start=rows[0]["time"], end=rows[-1]["time"], observations=7, processes=1,
            privileges=1, reconnects=1, disconnects=1, starts=1, ends=1, problems=[],
            boot_id=None, first_id=1, start_id=1, end_id=7))

    def test_qualified_and_short_accounts_preserve_the_richer_recorded_spelling(self):
        for qualified in (ACCOUNT, "river@lab.test"):
            self.assertEqual(merge_account(qualified, "RIVER"), qualified)
            self.assertEqual(merge_account("River", qualified), qualified)
        self.assertEqual(merge_account("", ""), "")
        self.assertEqual(merge_account(ACCOUNT, ""), ACCOUNT)
        for other in (r"LOGS\River", r"LAB\Robin", "River@lab.example"):
            self.assertIsNone(merge_account(ACCOUNT, other))
            self.assertIsNone(merge_account(other, ACCOUNT))

    def test_short_and_dns_domain_forms_need_the_same_sid_on_every_row(self):
        dns = r"Lab.Example\RIVER"
        rows = [row(1, "privilege", sid=SID, account=dns.lower()),
                row(2, "logon", sid=SID, account=dns),
                row(3, "process", sid=SID, account=ACCOUNT),
                row(4, "end", sid=SID, account=r"lab\river")]
        original = [dict(item) for item in rows]
        result = summarize(iter(rows))
        self.assertEqual((result["state"], result["account"], result["sid"]), ("ended", dns, SID))
        self.assertIn("same SID", " ".join(result["problems"]))
        self.assertEqual(rows, original)
        self.assertIsNone(merge_account(ACCOUNT, dns))
        self.assertEqual(summarize([row(1, "process", account=ACCOUNT, sid=SID),
                                    row(2, "end", account=dns, sid=SID)])["state"], "no_start")

    def test_one_matching_sid_or_shared_domain_prefix_does_not_resolve_conflicts(self):
        dns = r"LAB.EXAMPLE\River"
        for account, sid in (
            (ACCOUNT, ""),
            (ACCOUNT, "S-1-5-21-1-2-3-901"),
            (ACCOUNT, SID.lower()),
            (r"LAB.EXAMPLE\Robin", SID),
            (r"OTHER\River", SID),
            (r"LAB.EXAMPLE.COM\River", SID),
            (r"LABX.EXAMPLE\River", SID),
            ("", SID),
        ):
            with self.subTest(account=account, sid=sid):
                result = summarize([row(1, "logon", account=dns, sid=SID),
                                    row(2, "privilege", account=ACCOUNT, sid=SID),
                                    row(3, "process", account=account, sid=sid),
                                    row(4, "end", account=dns, sid=SID)])
                self.assertEqual((result["state"], result["account"]), ("review", ""))
        for a, b, sid in (
            (ACCOUNT, dns, ""),
            (ACCOUNT, dns, "S-1-0-0"),
            (ACCOUNT, dns, "not-a-sid"),
            (ACCOUNT, r"LABX.EXAMPLE\River", SID),
            (ACCOUNT, r"LAB..EXAMPLE\River", SID),
            (ACCOUNT, r"LAB.EXAMPLE\Robin", SID),
            (dns, r"LAB.OTHER\River", SID),
        ):
            with self.subTest(a=a, b=b, sid=sid):
                result = summarize([row(1, "logon", account=a, sid=sid),
                                    row(2, "end", account=b, sid=sid)])
                self.assertEqual((result["state"], result["account"]), ("review", ""))

    def test_disagreements_are_sticky_and_each_field_is_checked_independently(self):
        for field, initial, different in (
            ("account", ACCOUNT, r"OTHER\River"),
            ("sid", SID, "S-1-5-21-1-2-3-901"),
            ("logon_type", "3", "10"),
        ):
            with self.subTest(field=field):
                identity = dict(account=ACCOUNT, sid=SID, logon_type="3")
                result = summarize([row(1, "logon", **identity),
                                    row(2, "end", **{field: different})])
                self.assertEqual(result["state"], "review")
                self.assertEqual(result[field], "")
                for known in identity.keys() - {field}:
                    self.assertEqual(result[known], identity[known])
                self.assertTrue(result["problems"])
                if field != "logon_type":
                    result = summarize([row(1, "logon", **identity),
                                        row(2, "process", **{field: different}),
                                        row(3, "process", **{field: initial}), row(4, "end")])
                    self.assertEqual(result["state"], "review")
                    self.assertEqual(result[field], "")
        conflict = summarize([row(1, "logon"), row(2, "process", conflict=1), row(3, "end")])
        self.assertEqual(conflict["state"], "review")
        self.assertIn("creator", " ".join(conflict["problems"]))

    def test_4647_and_other_activity_never_supply_session_endpoints(self):
        result = summarize([row(1, "logon"), row(2, "logoff"), row(3, "disconnect")])
        self.assertEqual((result["state"], result["end"], result["end_id"]), ("no_end", None, None))
        self.assertIn("4647", " ".join(result["problems"]))
        for kind in ("process", "reconnect", "privilege", "logoff", "end"):
            with self.subTest(kind=kind):
                data = summarize([row(4, kind, address="192.0.2.3", boot_id=11)])
                self.assertEqual((data["state"], data["address"], data["boot_id"]), ("no_start", "", 11))
                self.assertEqual((data["start"], data["start_id"]), (None, None))
                self.assertEqual(data["end_id"], 4 if kind == "end" else None)

    def test_do_not_pick_a_winner_among_duplicate_starts_or_ends(self):
        a = row(1, "logon", address="192.0.2.5")
        b = row(4, "end")
        for rows, start, end in (
            ([a, row(2, "logon", time=a["time"]), b], None, 4),
            ([a, row(3, "end"), b], 1, None),
            ([a, row(2, "logon"), row(3, "end"), b], None, None),
        ):
            result = summarize(rows)
            self.assertEqual(result["state"], "review")
            self.assertEqual((result["start_id"], result["end_id"]), (start, end))
            self.assertEqual((result["start"], result["end"]), (a["time"] if start else None,
                                                                 b["time"] if end else None))
            self.assertEqual(result["address"], a["address"] if start else "")
            self.assertEqual(result["starts"] + result["ends"], len(rows))

    def test_clock_order_and_missing_context(self):
        start, end = row(2, "logon"), row(3, "end")
        early = row(1, "privilege")
        result = summarize([early, start, end])
        self.assertEqual((result["state"], result["first_id"], result["start_id"]), ("ended", 1, 2))
        self.assertIn("4672", " ".join(result["problems"]))
        for rows in (
            [start, row(3, "end", time=start["time"])],
            [row(1, "end"), start],
            [early, row(1, "process"), start, end],
            [start, end, row(4, "privilege")],
            [row(1, "logon", unplaced=True)],
            [row(1, "process", unplaced=True, time=None)],
            [row(1, "end", unplaced=True, computer="")],
        ):
            with self.subTest(rows=rows):
                result = summarize(rows)
                self.assertEqual(result["state"], "review")
                self.assertTrue(result["problems"])
                self.assertEqual(result["observations"], len(rows))

    def test_contract_errors_never_merge_different_boot_partitions(self):
        with self.assertRaises(ValueError):
            summarize(iter(()))
        for other in (row(2, "end", computer="desk"), row(2, "end", boot_id=7),
                      row(2, "end", luid="0x6"), row(2, "unknown"), row(0, "end")):
            with self.assertRaises(ValueError):
                summarize([row(1, "logon"), other])

    def test_large_single_pass_stream_has_bounded_conflict_reporting(self):
        result = summarize(row(i, "process", account=f"Account-{i}") for i in range(10_000))
        self.assertEqual((result["observations"], result["processes"]), (10_000, 10_000))
        self.assertEqual((result["account"], result["state"]), ("", "review"))
        self.assertLessEqual(len(result["problems"]), 3)
