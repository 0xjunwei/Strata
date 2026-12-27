"""Per-log decoded totals, retained rows and historical case compatibility."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import case, evtx, log_coverage, sample_evtx
from strata.manager import readonly


FIRST = "2026-03-12T08:00:00.0000001Z"
LAST = "2026-03-12T08:00:00.9999999Z"


class LogCoverageTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.executescript(case.SCHEMA)
        self.db.execute("INSERT INTO info VALUES ('Synthetic coverage',0)")

    def source(self, label="Example.evtx"):
        return self.db.execute("INSERT INTO sources(kind,path,sha256) VALUES (?,?,?)",
                               (case.EVENTS, label, "a" * 64)).lastrowid

    def legacy_row(self, source, details, when=FIRST, action="Historical action"):
        self.db.execute("INSERT INTO events(source_id,action,time,details) VALUES (?,?,?,?)",
                        (source, action, when, details if isinstance(details, str) else json.dumps(details)))

    def test_legacy_cases_never_infer_decoded_id_counts_or_write_a_new_index(self):
        sid = self.source()
        self.db.executescript("""
            CREATE TABLE parser_info(version TEXT);
            INSERT INTO parser_info VALUES ('0.11.1');
        """)
        self.legacy_row(sid, {"Provider": "HistoricalProvider", "Event ID": 64000, "Record ID": 9})
        root = Path(self.enterContext(TemporaryDirectory()))
        for has_range in (False, True):
            with self.subTest(has_range=has_range):
                if has_range:
                    self.db.execute("""CREATE TABLE log_ranges(source_id INTEGER PRIMARY KEY,
                                       decoded INTEGER, earliest TEXT, latest TEXT)""")
                    self.db.execute("INSERT INTO log_ranges VALUES (?,?,?,?)", (sid, 19, FIRST, LAST))
                self.db.commit()
                path = root / f"legacy-{has_range}.sqlite"
                with closing(sqlite3.connect(path)) as dest:
                    self.db.backup(dest)
                initial = sha256(path.read_bytes()).digest()
                with closing(readonly(path)) as db:
                    args = {"log_source": sid}
                    data = log_coverage.page(db, args)
                    self.assertEqual(data["mode"], "indexed_only")
                    self.assertEqual(data["source"]["import_version"], "0.11.1")
                    self.assertEqual(data["source"]["decoded"], 19 if has_range else None)
                    self.assertEqual(data["source"]["indexed"], 1)
                    row, = data["records"]
                    self.assertEqual((row["action"], row["indexed"]), ("Historical action", 1))
                    self.assertIsNone(row["decoded"])
                    self.assertIsNone(row["omitted"])
                    self.assertEqual(log_coverage.page(db, dict(args, scope="omitted"))["records"], [])
                    report = json.loads(b"".join(log_coverage.export(db, args, "json")))
                    self.assertEqual(report["records"], [row])
                    self.assertEqual(db.total_changes, 0)
                    self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='log_counts'").fetchone())
                self.assertEqual(sha256(path.read_bytes()).digest(), initial)

    def test_legacy_malformed_json_and_untyped_metadata_never_create_false_groups(self):
        sid = self.source()
        self.legacy_row(sid, "{invalid")
        self.legacy_row(sid, {"Provider": "Example", "Event ID": True})
        self.legacy_row(sid, {"Provider": ["Example"], "Event ID": 1})
        self.legacy_row(sid, {"Provider": "Known", "Event ID": 12}, '["invalid time"]')
        self.legacy_row(sid, {"Provider": "Known", "Event ID": 12}, FIRST)
        data = log_coverage.page(self.db, {"log_source": sid})
        self.assertEqual(data["source"]["unclassified"], 3)
        self.assertEqual(data["source"]["indexed"], 5)
        row, = data["records"]
        self.assertEqual((row["provider"], row["event_id"], row["indexed"]), ("Known", 12, 2))
        self.assertEqual((row["first"], row["last"]), (FIRST, FIRST))

    def test_casefolding_keeps_distinct_providers_and_readable_record_numbers(self):
        sid = self.source()
        tally = log_coverage.Tally()
        tally.add("Straße", 0, LAST, 2**64 - 1, None)
        tally.add("STRASSE", 0, FIRST, 8, None)
        tally.add("Other", 0, FIRST, 2**64, None)
        tally.add("Straße", 65535, FIRST, 0, None)
        tally.save(self.db, sid, {"decoded": 4, "first": FIRST, "last": LAST})
        data = log_coverage.page(self.db, {"log_source": sid, "event_id": "0", "q": "STRASSE"})
        self.assertEqual((data["groups"], data["total"]), (3, 1))
        row, = data["records"]
        self.assertEqual((row["provider"], row["decoded"], row["omitted"]), ("Straße", 2, 2))
        self.assertEqual((row["first"], row["last"]), (FIRST, LAST))
        self.assertEqual(row["sample_record_id"], str(2**64 - 1))
        by_id = log_coverage.page(self.db, {"log_source": sid, "sort": "id"})["records"]
        self.assertEqual([(r["provider"], r["event_id"]) for r in by_id],
                         [("Other", 0), ("Straße", 0), ("Straße", 65535)])
        self.assertIsNone(by_id[0]["sample_record_id"])
        self.assertIsNone(by_id[2]["sample_record_id"])

    def test_legacy_oversize_details_are_unclassified_without_exposing_the_payload(self):
        sid = self.source()
        self.legacy_row(sid, {"Provider": "TooLarge", "Event ID": 2, "Description": "a" * 262144})
        self.legacy_row(sid, ["not", "an", "object"])
        report = json.loads(b"".join(log_coverage.export(self.db, {"log_source": sid}, "json")))
        self.assertEqual(report["records"], [])
        self.assertEqual((report["source"]["unclassified"], report["source"]["indexed"]), (2, 2))
        self.assertNotIn("TooLarge", json.dumps(report))

    def test_invalid_metadata_and_group_overflow_stay_in_source_totals(self):
        sid = self.source()
        invalid = [(p, 2) for p in (None, [], "", " ", "\t", "x\0y", "x" * 257, "\ud800")]
        invalid += [("Known", c) for c in (None, False, 0.0, "2", -1, 65536, 2**80)]
        tally = log_coverage.Tally()
        with patch.object(log_coverage, "MAX_GROUPS", 1):
            for provider, code in invalid:
                tally.add(provider, code, FIRST, 1, None)
            tally.add("Known", 2, FIRST, 2, "Recorded")
            tally.add("Overflow", 3, LAST, 3, "Another action")
            tally.add("Overflow", 4, LAST, 4, None)
            tally.add("KNOWN", 2, LAST, 5, "Recorded")
            tally.save(self.db, sid, {"decoded": len(invalid) + 4, "first": FIRST, "last": LAST})
            data = log_coverage.page(self.db, {"log_source": sid})
        row, = data["records"]
        src = data["source"]
        self.assertEqual((row["action"], row["indexed"], row["decoded"]), ("Recorded", 2, 2))
        self.assertEqual((src["unclassified"], src["indexed"]), (len(invalid) + 2, 3))
        self.assertEqual(src["decoded"], row["decoded"] + src["unclassified"])

    def test_real_log_omissions_exclude_payloads_and_reconcile_with_retained_actions(self):
        raw = sample_evtx.generate([
            (1, 4688, [("NewProcessName", r"C:\Tools\example.exe"), ("CommandLine", "private-argument")], LAST),
            (2, 63000, [("Image", "unselected-payload")], FIRST),
            (3, 4688, [("NewProcessName", r"C:\Tools\other.exe")], FIRST),
        ])
        sid = case.ingest(self.db, case.EVENTS, "Security.evtx", lambda: io.BytesIO(raw))
        args = {"log_source": sid}
        data = log_coverage.page(self.db, args)
        self.assertEqual(data["mode"], "decoded")
        self.assertEqual((data["source"]["decoded"], data["source"]["indexed"]), (3, 2))
        skipped, kept = data["records"]
        self.assertEqual((skipped["event_id"], skipped["action"], skipped["omitted"]), (63000, None, 1))
        action, count = self.db.execute("SELECT action,count(*) FROM events GROUP BY action").fetchone()
        self.assertEqual((kept["action"], kept["indexed"]), (action, count))
        for item in data["records"]:
            self.assertEqual(item["decoded"], item["omitted"] + item["indexed"])
        for fmt in ("csv", "json"):
            output = b"".join(log_coverage.export(self.db, args, fmt))
            for payload in (b"unselected-payload", b"private-argument", b"example.exe"):
                self.assertNotIn(payload, output)
        self.assertNotIn("unselected-payload", "\n".join(self.db.iterdump()))

    def test_spreadsheet_formulas_are_protected_only_in_csv(self):
        sid = self.source("@Example.evtx")
        self.legacy_row(sid, {"Provider": "  =1+2", "Event ID": 12}, action="-1+2")
        args = {"log_source": sid}
        raw = b"".join(log_coverage.export(self.db, args, "csv")).decode("utf-8-sig")
        row, = csv.DictReader(io.StringIO(raw))
        self.assertEqual((row["source"], row["provider"], row["action"]),
                         ("'@Example.evtx", "'  =1+2", "'-1+2"))
        self.assertEqual((row["decoded"], row["omitted"]), ("", ""))
        report = json.loads(b"".join(log_coverage.export(self.db, args, "json")))
        self.assertEqual(report["source"]["path"], "@Example.evtx")
        self.assertEqual(report["records"][0]["provider"], "  =1+2")
        self.assertEqual(report["records"][0]["action"], "-1+2")

    def test_omissions_are_counted_once_and_retained_warnings_follow_filtered_rows(self):
        fields = ((4624, "ElevatedToken"), (4672, "SubjectUserName"),
                  (4647, "TargetUserName"), (4778, "AccountDomain"))
        records = [(i, code, [(key, "private"), (key, "other")], FIRST)
                   for i, (code, key) in enumerate(fields * 2, 1)]
        raw = sample_evtx.generate(records)
        sid = case.ingest(self.db, case.EVENTS, "Security.evtx", lambda: io.BytesIO(raw))
        args = {"log_source": sid, "event_id": "4672"}
        data = log_coverage.page(self.db, args)
        src = data["source"]
        self.assertEqual(src["issues"], len(records))
        self.assertEqual(len(src["warnings"]), case.MAX_WARNINGS)
        for message, (number, code, values, _) in zip(src["warnings"], records):
            self.assertIn(f"EVTX record {number} · event {code}", message)
            self.assertIn(values[0][0], message)
            self.assertNotIn("private", message)
        raw = b"".join(log_coverage.export(self.db, args, "csv")).decode("utf-8-sig")
        row, = csv.DictReader(io.StringIO(raw))
        self.assertEqual(row["event_id"], args["event_id"])
        self.assertEqual(int(row["issues"]), len(records))
        self.assertEqual(json.loads(row["warnings"]), src["warnings"])
        empty = dict(args, event_id="0")
        report = json.loads(b"".join(log_coverage.export(self.db, empty, "json")))
        self.assertEqual(report["records"], [])
        self.assertEqual(report["source"], src)
        self.assertEqual(report["filters"], empty)

    def test_unbounded_warnings_are_not_amplified_in_csv(self):
        sid = self.source()
        args = {"log_source": sid}
        self.legacy_row(sid, {"Provider": "HistoricalProvider", "Event ID": 12})
        warnings = ["warning"] * (case.MAX_WARNINGS + 1)
        self.db.execute("UPDATE sources SET warnings=?", (json.dumps(warnings),))
        with self.assertRaisesRegex(ValueError, "JSON"):
            log_coverage.export(self.db, args, "csv")
        report = json.loads(b"".join(log_coverage.export(self.db, args, "json")))
        self.assertEqual(report["source"]["warnings"], warnings)

    def test_empty_decoded_log_and_unreadable_input_are_distinct(self):
        header = sample_evtx.generate()[:evtx.HEADER]
        clean = case.ingest(self.db, case.EVENTS, "Empty.evtx", lambda: io.BytesIO(header))
        broken = case.ingest(self.db, case.EVENTS, "Broken.evtx", lambda: io.BytesIO(b"invalid"))
        empty = log_coverage.page(self.db, {"log_source": clean})
        missing = log_coverage.page(self.db, {"log_source": broken})
        self.assertEqual((empty["total"], missing["total"]), (0, 0))
        self.assertEqual((empty["mode"], empty["source"]["decoded"]), ("decoded", 0))
        self.assertEqual(empty["source"]["issues"], 0)
        self.assertIsNone(missing["source"]["decoded"])
        self.assertGreater(missing["source"]["issues"], 0)

    def test_inconsistent_or_nonnumeric_counts_cannot_be_reused(self):
        sid = case.ingest(self.db, case.EVENTS, "Security.evtx", lambda: io.BytesIO(sample_evtx.generate()))
        for field, value in (("omitted", -1), ("decoded", 3), ("indexed", "<tag>")):
            with self.subTest(field=field):
                self.db.execute(f"UPDATE log_counts SET {field}=?", (value,))
                with self.assertRaises(ValueError):
                    log_coverage.page(self.db, {"log_source": sid})
                self.db.execute("UPDATE log_counts SET omitted=0,decoded=1,indexed=1")

    def test_changed_log_discards_only_its_rows_and_tallies(self):
        raw = sample_evtx.generate()
        stable = case.ingest(self.db, case.EVENTS, "Stable.evtx", lambda: io.BytesIO(raw))
        path = Path(self.enterContext(TemporaryDirectory())) / "Changing.evtx"
        path.write_bytes(raw)

        def mutate_after_decoding(*args, **kwargs):
            evtx.read(*args, **kwargs)
            with path.open("ab") as stream:
                stream.write(b"\0")

        with patch.dict(case.READERS, {case.EVENTS: mutate_after_decoding}):
            sid = case.ingest(self.db, case.EVENTS, path.name, lambda: path.open("rb"), local=True)
        for table in ("events", "log_counts", "log_ranges"):
            self.assertEqual(self.db.execute(f"SELECT source_id FROM {table}").fetchall(), [(stable,)])
        data = log_coverage.page(self.db, {"log_source": sid})
        self.assertIsNone(data["source"]["decoded"])
        self.assertEqual(data["records"], [])
        self.assertIn("Input changed", " ".join(data["source"]["warnings"]))
