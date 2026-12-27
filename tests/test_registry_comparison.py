"""Compare main and replayed reader observations through the persisted case."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from struct import unpack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import case, sample, sample_registry as reg
from tests import registry_logs as logs


SERVICES = "ControlSet001\\Services\\"
DIFF_KEYS = {"Hive comparison", "Main hive fields", "Replayed fields"}


def transaction(name, before, after):
    return {name: logs._header(before, name, 61, 60) + before[512:],
            name + ".LOG2": logs._log(name, before, after, 60)}


def services(entries, clock="09:00"):
    keys = {"Select": {"Current": 1}}
    for name, mode in entries.items():
        keys[SERVICES + name] = {"ImagePath": logs.ORIGINAL, "Start": mode, "Type": 16}
    return reg.hive(keys, timestamp=sample.stamp(clock))


class RegistryComparisonTests(unittest.TestCase):
    def test_recentdocs_keeps_one_tick_key_change_without_dating_the_reference(self):
        def recent(ticks):
            return reg.hive({case.readers.RECENT: {"0": ("early.txt\0").encode("utf-16-le")}},
                            timestamp=ticks)

        ticks = sample.stamp("09:01") + 1
        result = self.build(transaction("NTUSER.DAT", recent(ticks), recent(ticks + 1)))
        report, [(_, time, details)] = result["RecentDocs", "NTUSER.DAT"]
        self.assertIsNone(time)
        self.assertEqual(report["comparison"]["key_time_only"], 1)
        self.assertEqual(details["Hive comparison"], "Key timestamp differs")
        self.assertEqual(details["Key last write FILETIME"], str(ticks + 1))
        self.assertEqual(details["Key last write (shared)"], "2026-03-12T09:01:00.0000002Z")
        self.assertEqual(details["Main hive fields"]["Key last write (shared)"], "2026-03-12T09:01:00.0000001Z")
        self.assertEqual(details["Main hive fields"]["Key last write FILETIME"], str(ticks))

    def test_unrepresentable_key_clock_keeps_recentdocs_rows(self):
        values = {str(i): (target + "\0").encode("utf-16-le") for i, target in enumerate(("early.txt", "later.txt"))}
        for ticks in (0, 2**64-1):
            hive = reg.hive({case.readers.RECENT: values}, timestamp=ticks)
            _, rows = self.build({"NTUSER.DAT": hive})["RecentDocs", "NTUSER.DAT"]
            self.assertEqual(len(rows), len(values))
            for _, time, details in rows:
                self.assertIsNone(time)
                self.assertIsNone(details["Key last write (shared)"])
                self.assertEqual(details["Key last write FILETIME"], str(ticks))
                if ticks:
                    self.assertIn("outside", details["Key last write FILETIME status"].lower())

    def test_recentdocs_keeps_drive_and_unc_roots_and_compares_later_values(self):
        def recent(last):
            targets = ["C:\\", "\\\\files\\projects\\", last]
            return reg.hive({case.readers.RECENT: {
                str(i): (path + "\0").encode("utf-16-le") for i, path in enumerate(targets)}})
        result = self.build(transaction("NTUSER.DAT", recent("early.txt"), recent("later.txt")))
        report, rows = result["RecentDocs", "NTUSER.DAT"]
        self.assertEqual(len(rows), 3)
        self.assertEqual(report["comparison"]["unchanged"], 2)
        self.assertEqual(report["comparison"]["changed"], 1)
        self.assertEqual(rows[-1][-1]["Main hive fields"], {"Target": "early.txt"})

    def test_recentdocs_bad_item_preserves_following_record_without_claiming_complete_comparison(self):
        def recent(last):
            return reg.hive({case.readers.RECENT: {"0": b"\x00\xd8\0\0", "1": b"\\\0\0\0",
                                                   "2": (last + "\0").encode("utf-16-le")}})
        result = self.build(transaction("NTUSER.DAT", recent("early.txt"), recent("later.txt")))
        report, rows = result["RecentDocs", "NTUSER.DAT"]
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0][0].endswith(" / 2"))
        self.assertEqual(report["comparison"]["state"], "unavailable")
        self.assertNotIn("Hive comparison", rows[0][2])

    def build(self, files, *, replay=True):
        root = Path(self.enterContext(TemporaryDirectory()))
        folder = root / "evidence"
        folder.mkdir()
        for name, data in files.items():
            (folder / name).write_bytes(data)
        output = root / "test.sqlite"
        case.build(folder, output, registry_replay=replay)
        results = {}
        with closing(sqlite3.connect(output)) as db:
            for source in case.summary(db)["sources"]:
                rows = db.execute("SELECT locator,time,details FROM events WHERE source_id=?", (source["id"],))
                results[source["kind"], source["path"]] = (
                    source["registry"], [(key, time, json.loads(meta)) for key, time, meta in rows])
        return results

    def test_invalid_key_times_cannot_compare_as_unchanged(self):
        def startup(ticks):
            return reg.hive({reg.RUN: {"Example": reg.EXAMPLE}}, timestamp=ticks)

        invalid = 2**64 - 2
        for before, after in [(invalid+1, invalid), (sample.stamp("09:01"), invalid),
                              (invalid, sample.stamp("09:01"))]:
            with self.subTest(before=before, after=after):
                files = transaction("SOFTWARE", startup(before), startup(after))
                report, [(_, time, details)] = self.build(files)[case.STARTUP, "SOFTWARE"]
                self.assertIsNone(time)
                self.assertEqual(report["comparison"]["state"], "unavailable")
                self.assertFalse(DIFF_KEYS.intersection(details))
                if after == invalid:
                    self.assertEqual(details["Key last write FILETIME"], str(after))
                    self.assertIn("outside", details["Key last write FILETIME status"].lower())
                    self.assertIsNone(details["Key last write (UTC)"])
                else:
                    self.assertTrue(details["Key last write (UTC)"])
                    self.assertNotIn("Key last write FILETIME status", details)

    def test_comparison_is_specific_to_each_reader(self):
        files = {k: v for name in logs.NAMES for k, v in logs.files(name).items()}
        results = self.build(files)
        for kind, hive in [(case.SERVICES, "SYSTEM"), (case.STARTUP, "SOFTWARE"),
                           (case.STARTUP, "NTUSER.DAT")]:
            report, [(_, time, details)] = results[kind, hive]
            self.assertEqual(report["comparison"]["changed"], 1)
            self.assertIsNone(time)
            self.assertEqual(details["Hive comparison"], "Fields differ")
            self.assertEqual(details["Main hive fields"]["Image path"], logs.ORIGINAL)
            self.assertEqual(details["Replayed fields"]["Image path"], logs.RECOVERED)
            self.assertNotIn("Key last write (UTC)", details["Main hive fields"])
            self.assertEqual(details["Registry view"], "Replayed")
            self.assertEqual(details["Recovered hive SHA-256"], report["derived_sha256"])
        _, [(_, _, profile)] = results[case.PROFILES, "SOFTWARE"]
        self.assertEqual(profile["Main hive fields"]["Profile path"], r"C:\Users\Casey")
        self.assertEqual(profile["Replayed fields"]["Profile path"], r"C:\Users\Robin")
        _, [(_, _, recent)] = results["RecentDocs", "NTUSER.DAT"]
        self.assertEqual(recent["Main hive fields"], {"Target": "example.exe"})
        self.assertEqual(recent["Replayed fields"], {"Target": "current.exe"})
        # UserAssist includes the encoded target in its locator. These are distinct records.
        report, [(_, _, activity)] = results[case.USERASSIST, "NTUSER.DAT"]
        self.assertEqual(report["comparison"]["replay_only"], 1)
        self.assertEqual(report["comparison"]["main_only"], 1)
        self.assertEqual(activity["Hive comparison"], "Replay only")

    def test_match_exact_locators_even_when_all_program_paths_are_identical(self):
        before = services({"Updated": 2, "Same": 2, "Name": 2})
        after = services({"Updated": 3, "Same": 2, "name": 2})
        report, rows = self.build(transaction("SYSTEM", before, after))[case.SERVICES, "SYSTEM"]
        self.assertEqual(report["comparison"], {
            "state": "compared", "unchanged": 1, "changed": 1, "key_time_only": 0,
            "main_only": 1, "replay_only": 1, "main_only_locators": [SERVICES + "Name"]})
        records = {locator: details for locator, _, details in rows}
        self.assertEqual(set(records), {SERVICES + s for s in ("Updated", "Same", "name")})
        changed = records[SERVICES + "Updated"]
        self.assertEqual(changed["Main hive fields"], {"Start mode": "Automatic", "Start value": 2})
        self.assertEqual(changed["Replayed fields"], {"Start mode": "Manual", "Start value": 3})
        self.assertFalse(DIFF_KEYS.intersection(records[SERVICES + "Same"]))
        added = records[SERVICES + "name"]
        self.assertEqual(added["Hive comparison"], "Replay only")
        self.assertEqual(DIFF_KEYS.intersection(added), {"Hive comparison"})

    def test_key_time_change_is_distinct_and_does_not_date_the_observation(self):
        before = services({"Shared": 2}, "09:01")
        after = services({"Shared": 2}, "10:05")
        report, [(_, time, details)] = self.build(transaction("SYSTEM", before, after))[case.SERVICES, "SYSTEM"]
        self.assertIsNone(time)
        self.assertEqual(report["comparison"]["key_time_only"], 1)
        self.assertEqual(report["comparison"]["changed"], 0)
        self.assertEqual(details["Hive comparison"], "Key timestamp differs")
        for side, clock in (("Main hive fields", "09:01"), ("Replayed fields", "10:05")):
            self.assertEqual(details[side], {"Key last write (UTC)": f"2026-03-12T{clock}:00.0000000Z"})

    def test_cap_examples_without_truncating_main_only_count(self):
        entries = {f"Item{i:02d}": logs.ORIGINAL for i in range(25)}
        before = reg.hive({reg.RUN: entries})
        after = reg.hive({reg.RUN: {"New": logs.ORIGINAL}})
        report, rows = self.build(transaction("SOFTWARE", before, after))[case.STARTUP, "SOFTWARE"]
        comparison = report["comparison"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(comparison["main_only"], 25)
        examples = set(comparison["main_only_locators"])
        self.assertEqual(len(examples), 20)
        self.assertLessEqual(examples, {reg.RUN + " / " + k for k in entries})

    def test_malformed_main_run_value_does_not_disable_profile_comparison(self):
        profile = {"ProfileImagePath": r"C:\Users\Casey"}
        before = reg.hive({reg.PROFILE: profile, reg.RUN: {"Monitor": bytes(4)}})
        after = reg.hive({reg.PROFILE: profile, reg.RUN: {"Monitor": logs.RECOVERED}})
        results = self.build(transaction("SOFTWARE", before, after))
        startup, [(_, _, details)] = results[case.STARTUP, "SOFTWARE"]
        self.assertEqual(startup["comparison"]["state"], "unavailable")
        self.assertEqual(details["Image path"], logs.RECOVERED)
        self.assertFalse(DIFF_KEYS.intersection(details))
        profiles, _ = results[case.PROFILES, "SOFTWARE"]
        self.assertEqual(profiles["comparison"]["state"], "compared")
        self.assertEqual(profiles["comparison"]["unchanged"], 1)

    def test_late_reader_failures_discard_all_pending_differences(self):
        real = case.READERS[case.SERVICES]

        def reader(stream, emit, warn, **options):
            stream.seek(4)
            first, second = unpack("<II", stream.read(8))
            stream.seek(0)
            real(stream, emit, warn, **options)
            if (first != second) == fail_main:
                if fault == "duplicate":
                    stream.seek(0)
                    real(stream, emit, warn, **options)
                elif fault == "warning":
                    warn("Hive has pending transactions. LOG files were not replayed. Additional damage.")
                else:
                    raise ValueError("Truncated reader output")

        with patch.dict(case.READERS, {case.SERVICES: reader}):
            for fail_main in (True, False):
                for fault in ("duplicate", "warning", "exception"):
                    with self.subTest(main=fail_main, fault=fault):
                        report, rows = self.build(logs.files())[case.SERVICES, "SYSTEM"]
                        comparison = report["comparison"]
                        self.assertEqual(comparison["state"], "unavailable")
                        self.assertTrue(comparison["reason"])
                        self.assertNotIn("changed", comparison)
                        self.assertTrue(rows)
                        for _, _, details in rows:
                            self.assertEqual(details["Image path"], logs.RECOVERED)
                            self.assertFalse(DIFF_KEYS.intersection(details))

    def test_main_only_views_omit_comparison(self):
        for files, replay in [({"SYSTEM": reg.system()}, True), (logs.files(), False),
                              ({"SYSTEM": logs.system()[0]}, True)]:
            report, [(_, _, details)] = self.build(files, replay=replay)[case.SERVICES, "SYSTEM"]
            self.assertNotIn("comparison", report)
            self.assertFalse(DIFF_KEYS.intersection(details))
