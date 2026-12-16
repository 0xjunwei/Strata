"""Per-log Computer counts include decoded events outside the timeline."""
from contextlib import closing
from io import BytesIO
import sqlite3
import unittest
from unittest.mock import patch

from strata import case, log_coverage, sample_evtx


FIRST = "2026-02-03T04:05:06.0000001Z"
LAST = "2026-02-03T04:05:06.9999999Z"


def event(computer, record=1, when=FIRST, code=1):
    return dict(provider="Provider", event_id=code, computer=computer, record_id=record, time=when)


class HostTallyTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.executescript(case.SCHEMA)

    def rows(self, source=1):
        return {name: data for name, *data in self.db.execute(
            "SELECT computer,decoded,indexed,first,last,min_record,max_record "
            "FROM log_computers WHERE source_id=?", (source,))}

    def test_raw_log_counts_unselected_events_and_keeps_sources_separate(self):
        logs = [
            [(9, 4624, [("TargetUserName", "Example")], LAST),
             (10, 65000, [("Message", "do not store this")], FIRST)],
            [(28, 65000, [], FIRST)],
        ]
        for number, entries in enumerate(logs, 1):
            raw = sample_evtx.generate(entries)
            case.ingest(self.db, case.EVENTS, f"copy{number}.evtx", lambda: BytesIO(raw))
        self.assertEqual(self.rows(), {"demo.invalid": [2, 1, FIRST, LAST, "9", "10"]})
        self.assertEqual(self.rows(2), {"demo.invalid": [1, 0, FIRST, FIRST, "28", "28"]})
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone(), (1,))
        self.assertNotIn("do not store this", "\n".join(self.db.iterdump()))

    def test_first_spelling_ascii_case_only_and_literal_suffixes(self):
        hosts = ["Pc-1", "pC-1", "pc-1.invalid", "pc-1.invalid.", "Straße", "STRAßE", "STRASSE", "x" * 255]
        tally = log_coverage.Tally()
        for name in hosts:
            self.assertTrue(log_coverage.valid_computer(name))
            tally(event(name), None)
        tally.save(self.db, 1, {"decoded": len(hosts)})
        self.assertEqual({k: v[0] for k, v in self.rows().items()}, {
            "Pc-1": 2, "pc-1.invalid": 1, "pc-1.invalid.": 1, "Straße": 2, "STRASSE": 1, "x" * 255: 1})
        self.assertEqual(log_coverage.computer_key("PC.Éxample."), "pc.Éxample.")

    def test_unsupported_names_and_missing_computer_share_one_bucket(self):
        invalid = (None, 123, [], "", "-", " host", "host ", "a b", "a\tb", "a\nb", "a\0b",
                   "a\u00a0b", "a\ud800", "x" * 256)
        tally = log_coverage.Tally()
        for name in invalid:
            self.assertFalse(log_coverage.valid_computer(name))
            self.assertEqual(log_coverage.computer_key(name), "")
            tally(event(name), "Selected")
        missing = event(None, 9, LAST)
        del missing["computer"]
        tally(missing, None)
        tally.save(self.db, 1, {"decoded": len(invalid) + 1})
        self.assertEqual(self.rows(), {"": [len(invalid) + 1, len(invalid), FIRST, LAST, "1", "9"]})

    def test_record_extrema_are_numeric_unsigned_ids_stored_as_text(self):
        tally = log_coverage.Tally()
        for record in (10, 2**64 - 1, 9, 2**63):
            tally(event("One", record, None), None)
        for record in (None, -1, 0, True, 2**64):
            tally(event("Two", record, LAST), "Selected")
        tally.save(self.db, 1, {"decoded": 9})
        self.assertEqual(self.rows()["One"], [4, 0, None, None, "9", str(2**64 - 1)])
        self.assertEqual(self.rows()["Two"], [5, 5, LAST, LAST, None, None])

    def test_unknown_and_provider_overflow_do_not_reduce_the_computer_limit(self):
        tally = log_coverage.Tally()
        tally(event("-", 2), None)
        with patch.object(log_coverage, "MAX_GROUPS", 1):
            for i in range(1024):
                tally(event(f"PC{i}", 10 + i, code=2), "Selected")
            tally(event("Excess", 2000, LAST, 2), "Selected")
            tally(event("pc0", 99, LAST, 2), None)
        tally.save(self.db, 1, {"decoded": 1027})
        rows = self.rows()
        self.assertEqual(len(rows), 1025)
        self.assertNotIn("Excess", rows)
        self.assertEqual(rows[""], [2, 1, FIRST, LAST, "2", "2000"])
        self.assertEqual(rows["PC0"], [2, 1, FIRST, LAST, "10", "99"])
        self.assertEqual(sum(r[0] for r in rows.values()), 1027)
        self.assertEqual(sum(r[1] for r in rows.values()), 1025)
        self.assertEqual(self.db.execute("SELECT unclassified,unclassified_indexed FROM log_ranges").fetchone(),
                         (1026, 1025))

    def test_empty_and_manual_tallies(self):
        log_coverage.Tally().save(self.db, 1, {})
        self.assertEqual(self.rows(1), {})
        tally = log_coverage.Tally()
        tally.add("Provider", 100, FIRST, 3, "Selected")
        tally.save(self.db, 2, {"decoded": 1})
        self.assertEqual(self.rows(2), {"": [1, 1, FIRST, FIRST, "3", "3"]})
        self.assertEqual(self.db.execute("SELECT event_id,decoded,indexed FROM log_counts").fetchone(),
                         (100, 1, 1))
