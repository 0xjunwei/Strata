"""Synthetic metadata only. No examples contain the contents of staged files."""
from datetime import datetime, timedelta, timezone
import json
import ntpath
import sqlite3
import unittest

from strata import case, lead_staging
from strata.leads import CoverageLimit


def stamp(seconds):
    start = datetime(2026, 5, 18, 12, 5, 8, 123456, tzinfo=timezone.utc)
    return (start + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")


class StagingTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(case.SCHEMA)
        case.build_paths(self.db)
        self.db.create_function("fold", 1, str.casefold)
        self.db.executescript(case.INDEXES)
        self.db.executemany("INSERT INTO sources(id,kind) VALUES (?,?)",
                            enumerate(("MFT", "USN Journal", case.SRUM, case.EVENTS), 1))
        self.ids = set()

    def add(self, source, path, action, when, details, ref=None, status=None):
        name = ntpath.basename(path)
        row = self.db.execute("""INSERT INTO events(source_id,entity,name,folded,path,action,time,details)
                                 VALUES (?,?,?,?,?,?,?,?)""",
                              (source, ref or f"ntfs:{len(self.ids)+20}:1", name, name.casefold(),
                               name if status else path, action, when, json.dumps(details)))
        self.ids.add(row.lastrowid)
        if status:
            self.db.execute("INSERT INTO historical VALUES (?,?,?,?)", (row.lastrowid, path, status, ""))
        return row.lastrowid

    def journal(self, path, seconds=0, action="File created", status="reconstructed", ref=None, attrs="0x20"):
        return self.add(2, path, action, stamp(seconds), {"Attributes": attrs}, ref, status)

    def snapshot(self, path, ref=None, directory=False):
        return self.add(1, path, "File record snapshot", None,
                        {"Directory": directory, "In use": True, "$SI CreationTime": stamp(0)}, ref, "snapshot")

    def traffic(self, seconds, sent=31_000_512, received=16_000, source=3):
        return self.add(source, r"\Device\HarddiskVolume7\Tools\client.exe", "Network usage interval",
                        stamp(seconds), {"Bytes sent": sent, "Bytes received": received})

    def detect(self, check=lambda: None):
        results = {}

        def emit(rule, title, summary, limit, ids):
            self.assertTrue(title and summary and limit)
            self.assertLessEqual(len(ids), 12)
            self.assertTrue(set(ids) <= self.ids)
            self.assertNotIn(ids[0], results)
            results[ids[0]] = (rule, summary, limit, ids)

        self.db.execute("PRAGMA query_only=ON")
        lead_staging.detect(self.db, emit, check)
        return results

    def test_creation_beats_accumulated_reasons_and_snapshot(self):
        path = r"\Review\North\Media\Directory\NTDS.dit"
        self.snapshot(path, "ntfs:54:2")
        self.journal(path, 1, "File created + Data extended + Close", ref="ntfs:54:2")
        first = self.journal(path, ref="ntfs:54:2")
        self.traffic(55, 11_000_000)
        peak = self.traffic(300)
        results = self.detect()
        self.assertEqual(set(results), {first, peak})
        rule, summary, _, ids = results[first]
        self.assertEqual(rule, "sensitive-staging")
        self.assertEqual(ids, [first])
        self.assertIn(path, summary)
        rule, summary, limit, ids = results[peak]
        self.assertEqual((rule, ids), ("staging-network", [peak, first]))
        for fact in (stamp(0), stamp(300), "31,000,512", "16,000", "client.exe"):
            self.assertIn(fact, summary)
        self.assertIn("cannot identify", limit)

    def test_timed_renames_use_the_new_path_not_the_original_creation(self):
        ref = "ntfs:91:3"
        path = r"\Team\Scratch\lsass.exe.1420.dmp"
        self.snapshot(path, ref)
        self.journal(r"\Review\Old\lsass.exe.1420.dmp", 10, "Rename · old name", ref=ref)
        rename = self.journal(path, 10, "Rename · new name", "snapshot", ref=ref)
        self.traffic(5)
        results = self.detect()
        self.assertEqual(list(results), [rename])
        self.assertIn("snapshot parent", results[rename][1])

    def test_no_network_inference_from_an_mft_creation_timestamp(self):
        observed = self.snapshot(r"\Windows\Temp\Project\ntds.dit")
        self.traffic(70)
        result = self.detect()
        self.assertEqual(list(result), [observed])
        self.assertIn("MFT snapshot", result[observed][1])
        self.assertNotIn(stamp(0), result[observed][1])

    def test_ignore_system_files_crash_reporting_partial_paths_and_generic_names(self):
        for path in (r"\Windows\NTDS\ntds.dit", r"\Windows\WinSxS\Service\ntds.dit",
                     r"\Windows\System32\ntds.dit", r"\ProgramData\Microsoft\Windows\WER\Queue\lsass.dmp",
                     r"\Users\Robin\AppData\Local\CrashDumps\lsass.exe.7788.dmp",
                     r"\Users\Robin\Desktop\report.bak", r"\Docs\credentials.txt", r"\Docs\report.dmp",
                     r"\Docs\credentials_activity.log", r"\Docs\ntds.dit.log", r"\Docs\my-lsass.dmp",
                     r"\\server\share\ntds.dit", r"\Docs\..\ntds.dit"):
            self.journal(path)
        self.snapshot(r"\Docs\lsass.dmp", directory=True)
        self.journal(r"\Docs\lsass.dmp", attrs="0x10")
        self.journal(r"\Docs\lsass.dmp", action="File deleted")
        self.journal(r"\Docs\ntds.dit", status="partial")
        self.journal(r"\Docs\ntds.dit", status="unresolved")
        self.traffic(1)
        self.assertFalse(self.detect())

    def test_network_observation_must_be_later_large_send_dominant_and_in_window(self):
        primary = self.journal(r"\Collection\lsass.exe.1356.mdmp")
        for seconds in (-1, 0, 3601):
            self.traffic(seconds)
        self.traffic(500, sent=10 * 1024**2 - 1)
        self.traffic(610, received=100_000_000)
        self.traffic(655, source=4)
        self.traffic(670, sent=1 << 64)
        self.traffic(700, sent="20000000")
        self.traffic(710, received=True)
        self.assertEqual(list(self.detect()), [primary])

    def test_one_network_row_never_repeats_across_places(self):
        early = self.journal(r"\Team\Temp\ntds.dit")
        later = self.journal(r"\Team\Temp\lsass.2376.dmp", 300)
        end = self.traffic(3900, sent=10 * 1024**2)
        result = self.detect()
        self.assertEqual(set(result), {early, later, end})
        self.assertEqual(result[end][3], [end, later])

    def test_tied_latest_placements_keep_direct_leads_without_network_assignment(self):
        early = self.journal(r"\Team\Temp\ntds.dit")
        first = self.journal(r"\Team\Temp\lsass.2376.dmp", 300)
        second = self.journal(r"\Team\Temp\lsass.dmp", 300)
        self.db.execute("UPDATE events SET time=? WHERE id=?", (stamp(300)[:-1] + "+00:00", second))
        before = self.traffic(299)
        self.traffic(301)
        result = self.detect()
        self.assertEqual(set(result), {early, first, second, before})
        self.assertEqual(result[before][3], [before, early])
        self.assertNotIn("SRUM", result[early][2])
        for key in first, second:
            self.assertEqual(result[key][3], [key])
            self.assertIn("No placement was selected", result[key][2])

    def test_windows_names_do_not_expand_or_fold_lookalikes_into_ascii(self):
        self.journal(r"\Work\Straße\SAM")
        self.journal(r"\Work\Strasse\SYSTEM", 1)
        self.journal(r"\Work\lsaſs.dmp", 2)
        first = self.journal(r"\Work\Straße\ntds.dit", 3, ref="ntfs:54:2")
        second = self.journal(r"\Work\Strasse\ntds.dit", 4, ref="ntfs:54:2")
        network = self.traffic(5)
        result = self.detect()
        self.assertEqual(set(result), {first, second, network})
        self.assertEqual(result[network][3], [network, second])

    def test_equal_maxima_cite_a_bounded_time_ordered_sample_and_preserve_counts(self):
        from strata import lead_report, leads

        self.db.execute("INSERT INTO info VALUES ('Test', 1)")
        first = self.journal(r"\Work\SAM")
        second = self.journal(r"\Work\SYSTEM", 1)
        maximum = (1 << 64) - 1
        self.traffic(2, sent=maximum-1)
        peaks = [self.traffic(i, sent=maximum) for i in range(20, 8, -1)]
        data = leads._collect(self.db, lambda *args: None, lambda: None)
        lead, = [r for r in data["leads"] if r["rule"] == "staging-network"]
        self.assertIn("12 SRUM rows tied", lead["summary"])
        self.assertIn("10 of 12", lead["limit"])
        self.assertEqual([r["id"] for r in lead["records"]], peaks[::-1][:10] + [second, first])
        self.assertEqual(lead["records"][0]["srum_fields"]["Bytes sent"], str(maximum))
        self.assertIn(str(maximum), lead_report.render(data))

    def test_duplicate_counters_do_not_supply_an_interval(self):
        placement = self.journal(r"\Work\ntds.dit")
        network = self.traffic(2)
        raw = self.db.execute("SELECT details FROM events WHERE id=?", (network,)).fetchone()[0]
        self.db.execute("UPDATE events SET details=? WHERE id=?", ('{"Bytes received":99999999,' + raw[1:], network))
        self.assertEqual(list(self.detect()), [placement])

    def test_srum_source_alone_cannot_establish_network_activity(self):
        stage = self.journal(r"\Team\Temp\ntds.dit")
        other = self.traffic(1)
        self.db.execute("UPDATE events SET action='' WHERE id=?", (other,))
        self.assertEqual(list(self.detect()), [stage])

    def test_strict_order_and_cutoff_keep_the_seventh_timestamp_digit(self):
        stage = self.journal(r"\Lab\lsass.dmp")
        just_after = self.traffic(0)
        just_outside = self.traffic(3600, sent=55_000_000)
        for eid, seconds in ((just_after, 0), (just_outside, 3600)):
            self.db.execute("UPDATE events SET time=? WHERE id=?", (stamp(seconds)[:-2] + "1Z", eid))
        result = self.detect()
        self.assertEqual(set(result), {stage, just_after})

    def test_pairs_require_same_directory_and_dated_placements(self):
        folder = r"\Users\Robin\Desktop\audit"
        first = self.journal(folder + r"\SAM", 120)
        second = self.journal(folder.upper() + r"\SYSTEM", 420)
        self.journal(r"\Docs\SECURITY", 400)
        self.journal(r"\Docs\SYSTEM", 701)
        self.journal(r"\Docs2\System", 401)
        self.journal(r"\Docs\SYSTEM", 401, attrs="0x10")
        self.journal(r"\Windows\System32\config\SAM", 2)
        self.journal(r"\Windows\System32\config\SYSTEM", 3)
        self.snapshot(r"\Archive\SYSTEM")
        self.snapshot(r"\Archive\SECURITY")
        result = self.detect()
        self.assertEqual(list(result), [second])
        self.assertEqual(result[second][3], [second, first])

    def test_second_pair_order_and_network_evidence(self):
        first = self.journal(r"\Audit\System")
        second = self.journal(r"\Audit\Security", 2)
        traffic = self.traffic(55)
        result = self.detect()
        self.assertEqual(set(result), {second, traffic})
        self.assertEqual(result[traffic][3], [traffic, second, first])

    def test_cancellation_and_no_hidden_result_truncation(self):
        for n in range(300):
            self.journal(fr"\Work\Archive{n}\NTDS.dit", n)
        calls = 0

        def stop():
            nonlocal calls
            calls += 1
            if calls == 6:
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.detect(stop)
        self.assertEqual(len(self.detect()), 300)

    def test_capacity_limit_is_reported_instead_of_returning_partial_results(self):
        for pid in range(130):
            self.journal(fr"\Work\LSASS.exe.{pid}.dmp")
        with self.assertRaises(CoverageLimit):
            self.detect()

    def test_no_path_index_is_not_a_positive(self):
        self.journal(r"\Users\Robin\Work\ntds.dit")
        self.db.execute("DROP TABLE historical")
        self.assertEqual(self.detect(), {})
