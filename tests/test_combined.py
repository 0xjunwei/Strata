"""Cross-case timeline tests. No original or acquired evidence is used."""
import csv
import io
import json
import os
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import case, combined, combined_counts, notebook, sample, timeline
from strata.manager import readonly


class CombinedTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = [self.root / f"case # {i}.sqlite" for i in (1, 2)]
        self.notes = notebook.Notebook(self.root / "library")
        for path in self.paths:
            self.create(path)

    def create(self, path):
        with closing(sqlite3.connect(path)) as db:
            db.executescript(case.SCHEMA)
            db.execute("INSERT INTO info VALUES ('Shared title', 0)")
            db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (1,'USN Journal',?,?)",
                       (path.stem + ".bin", "a" * 64))
            db.execute("CREATE INDEX chronology ON events(time IS NULL,time,id)")
            db.commit()

    def add(self, i, times, target="data.txt", details=None):
        with closing(sqlite3.connect(self.paths[i])) as db:
            db.executemany(
                """INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details)
                   VALUES (1,'ntfs:5:3',?,?,?,'File created',?,?,?)""",
                ((target, target.casefold(), target, t, "offset " + str(j), json.dumps(details or {}))
                 for j, t in enumerate(times)))
            db.commit()

    def book(self, path):
        self.assertIn(path, self.paths)
        return self.notes

    def review(self, **args):
        return combined.page(self.paths, args, self.book)

    def rows(self, **args):
        return self.review(**args)["records"]

    def export(self, fmt, result, **args):
        return b"".join(combined.export(self.paths, args, self.book, fmt, result["fingerprint"]))

    def test_investigation_follows_renames_only_within_case_and_sequence(self):
        from strata import investigation

        self.add(0, [None])
        self.add(0, [None], "other")
        self.add(0, [None], "reused")
        self.add(1, [None], "other")
        with closing(sqlite3.connect(self.paths[0])) as db:
            db.execute("UPDATE events SET entity='ntfs:5:4' WHERE id=3")
            db.execute("UPDATE events SET action='Rename · old name' WHERE id=2")
            db.commit()
        before = [p.read_bytes() for p in self.paths]
        report = investigation.scan(self.paths, "filename", "DATA.txt")
        first, second = report["cases"]
        self.assertEqual((first["direct"], first["related"], first["undated"]), (1, 1, 2))
        self.assertEqual(first["stages"], {"Write": 1, "Rename": 1})
        self.assertEqual(second["related"], 0)
        csv_rows = list(csv.DictReader(io.StringIO(investigation.export_csv(report).decode("utf-8-sig"))))
        self.assertEqual([r["path"] for r in csv_rows], ["data.txt", "other"])
        self.assertEqual([p.read_bytes() for p in self.paths], before)
        with self.assertRaises(ValueError):
            investigation.scan(self.paths * 2, "filename", "data.txt")

    def test_investigation_process_roles(self):
        from strata import investigation

        for i, field in enumerate(("Image", "ParentImage")):
            self.add(i, [None], details={field: "a.exe", "Event ID": 1, "Provider": "Microsoft-Windows-Sysmon"})
            with closing(sqlite3.connect(self.paths[i])) as db:
                db.execute("UPDATE sources SET kind=?", (case.EVENTS,))
                db.commit()
        report = investigation.scan(self.paths, "filename", "a.exe")
        self.assertEqual([r["stages"] for r in report["records"]], [["Process start"], []])
        self.assertEqual([r["case_index"] for r in report["records"]], [0, 1])

    def test_srum_user_sid_and_ambiguous_details_across_views(self):
        from strata import srum

        sid = "S-1-5-18"
        details = {"UserID": sid, "Bytes sent": 2**64-1, "Bytes received": 0}
        stamp = "2031-02-03T13:14:15.9999999Z"
        raw = '{"UserID":"S-1-5-19",' + json.dumps(details)[1:]
        for i, path in enumerate(self.paths):
            self.add(i, [stamp] * 4, details=details)
            with closing(sqlite3.connect(path)) as db:
                db.execute("UPDATE sources SET kind=?", (case.SRUM,))
                db.execute("UPDATE events SET action=?", (srum.ACTION,))
                db.execute("UPDATE events SET details=? WHERE id=2", (raw,))
                other = {"UserID": "Domain\\" + sid, "User": sid, "IpAddress": "::1"}
                db.execute("UPDATE events SET details=? WHERE id=3", (json.dumps(other),))
                db.execute("UPDATE events SET action=? WHERE id=4", ("Other " + srum.ACTION,))
                db.commit()
                args = {"principal": sid.lower(), "activity": "network"}
                self.assertEqual(timeline.histogram(db, args)["dated"], 1)
                self.assertEqual(timeline.histogram(db, {"activity": "network"})["dated"], 3)
                self.assertEqual(timeline.page(db, {"ip": other["IpAddress"]})["total"], 0)
                row, = timeline.page(db, args)["records"]
                self.assertEqual(json.loads(row["details"]), details)
                record, = notebook.records(db, [2])
                self.assertNotIn("UserID", record["details"])
                self.assertEqual(record["details"]["Indexed metadata (raw)"], raw)
            self.notes.save(path, 2, "Check the source")
        self.assertEqual([r["id"] for r in self.rows(**args)], [1, 1])
        review = self.review(scope="findings")
        rows = json.loads(self.export("json", review, scope="findings"))["records"]
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row["details"], record["details"])
            self.assertIn("duplicate", row["details"]["SRUM metadata status"])
        data = self.export("csv", review, scope="findings").decode("utf-8-sig")
        self.assertEqual([json.loads(r["details"]) for r in csv.DictReader(io.StringIO(data))],
                         [record["details"]] * 2)

    def test_exact_ticks_local_ids_and_undated_ties(self):
        base = "2031-02-03T13:14:15"
        earlier, later = base + ".9999998Z", base + ".9999999Z"
        self.add(0, [None, later, earlier, earlier, None])
        self.add(1, [later, earlier, None])
        observed = self.rows()
        self.assertEqual([(r["case_index"], r["id"]) for r in observed],
                         [(0, 3), (0, 4), (1, 2), (0, 2), (1, 1), (0, 1), (0, 5), (1, 3)])
        self.assertEqual([r["time"] for r in observed], [earlier]*3 + [later]*2 + [None]*3)
        self.assertEqual(self.rows(start=base, end=base), observed[:5])
        self.assertEqual(self.rows(start="2031-02-03T13:14:16"), [])
        self.assertTrue(all(r["case_title"] == "Shared title" for r in observed))
        self.assertTrue(all(r["historical_path"] is None for r in observed))

    def test_compare_exact_clocks_after_filtering_and_merging(self):
        before = "1969-12-31T23:59:59.999999999Z"
        epoch = "1970-01-01T00:00:00.0000000Z"
        after = "1970-01-01T00:00:00.000000001Z"
        self.add(0, [before, after, None], details={"Time basis": "Unix UTC", "Path": "OMIT"})
        self.add(1, [epoch], details={"Provider": "Microsoft-Windows-Sysmon", "Computer": "TEST",
                                      "Event creation FILETIME": "116444736000000000",
                                      "Event creation SystemTime": epoch, "UtcTime": "1969-12-31 23:59:54",
                                      "CommandLine": "OMIT"})
        with closing(sqlite3.connect(self.paths[1])) as db:
            db.execute("UPDATE sources SET kind=?", (case.EVENTS,))
            db.commit()
        result = self.review()
        self.assertEqual([r["time"] for r in result["records"]], [before, epoch, after, None])
        self.assertEqual([c["unix_ns"] for c in result["clocks"]], ["-1", "0", "1", None])
        self.assertNotIn("OMIT", json.dumps(result["clocks"]))
        fields = result["clocks"][1]["fields"]
        self.assertEqual(fields["Event creation FILETIME"], "116444736000000000")
        self.assertEqual(fields["Event creation SystemTime"], epoch)
        self.assertEqual(fields["Sysmon UtcTime (separate)"], "1969-12-31 23:59:54")
        self.assertEqual(self.review(kind=case.EVENTS)["clocks"], [result["clocks"][1]])
        self.assertNotIn("clocks", json.loads(self.export("json", result)))

    def test_comparison_keeps_both_fold_candidates_and_no_private_fields(self):
        from strata import assistant
        from tests.test_transcript_zones import CANDIDATES, FILENAME, ZONE, transitions

        folder = self.root / "transcripts"
        folder.mkdir()
        (folder / FILENAME).write_bytes(transitions())
        self.paths = [self.root / "zone.sqlite", self.root / "fixed.sqlite"]
        case.build(folder, self.paths[0], transcript_zone=ZONE)
        case.build(folder, self.paths[1], transcript_offset="+05:45")
        original = [p.read_bytes() for p in self.paths]
        for path in self.paths:
            self.notes.save(path, 5, "OMIT analyst note")
        result = self.review(scope="findings")
        self.assertEqual([(r["case_index"], r["id"]) for r in result["records"]], [(1, 5), (0, 5)])
        fixed, fold = result["clocks"]
        self.assertEqual(fixed["fields"]["UTC offset"], "+05:45")
        self.assertIsNotNone(fixed["unix_ns"])
        self.assertIsNone(fold["unix_ns"])
        self.assertEqual(fold["fields"]["IANA zone"], ZONE)
        for i, candidate in enumerate(CANDIDATES, 1):
            self.assertEqual(fold["fields"][f"UTC candidate {i}"],
                             "{UTC} (offset {UTC offset})".format(**candidate))
        self.assertEqual(self.review(scope="findings", time_scope="undated")["clocks"], [fold])
        for marker in ("PID", "Username", "DO-NOT-RETAIN", "OMIT"):
            self.assertNotIn(marker, json.dumps(result["clocks"]))
        args = {"filters": {"scope": "findings", "reviewed": result["fingerprint"], "offset": 0},
                "peers": ["other"], "rows": [[1, 5], [0, 5]]}
        preview = json.dumps(assistant.combined_preview(self.paths, self.book, args))
        for marker in ("unix_ns", "UTC candidate", "TEST-WS", ZONE, "OMIT"):
            self.assertNotIn(marker, preview)
        self.assertEqual([p.read_bytes() for p in self.paths], original)

    def test_comparison_hash_scope_and_untrusted_clock_metadata(self):
        def project(kind, raw):
            return combined._clock({"kind": kind, "details": raw, "time": None})

        for raw in ('{"Time basis":"first","Time basis":"second"}', "[]", " " * 65537 + "{}"):
            self.assertEqual(list(project(case.MEMORY, raw)["fields"]), ["Clock metadata"])
        view = project(case.VISITS, json.dumps({"History view SHA-256": "a" * 64, "History sidecar SHA-256": "x",
                                               "Visit time (raw)": 2**63+1, "URL": "OMIT"}))
        self.assertEqual(view["hash_scope"], "Main database SHA-256")
        self.assertEqual(view["fields"], {"History view SHA-256": "a" * 64, "Visit time (raw)": str(2**63+1)})
        self.assertEqual(project(case.SERVICES, "{}")["hash_scope"], "Main hive SHA-256")
        self.assertEqual(project(case.ZONE, "{}")["hash_scope"], "Zone.Identifier stream SHA-256")

    def counts(self, **args):
        page = self.review(**args)
        query = dict(args, reviewed=page["fingerprint"])
        data = combined_counts.review(self.paths, query, self.book)
        # Verify each one-based position against the full, post-filter timeline.
        records = json.loads(self.export("json", page, **args))["records"]
        self.assertEqual(data["total"], len(records))
        for index, item in enumerate(data["cases"]):
            hits = [(n, r) for n, r in enumerate(records, 1) if r["case_index"] == index]
            dated = [(n, r) for n, r in hits if r["time"]]
            missing = [(n, r) for n, r in hits if not r["time"]]
            self.assertEqual((item["total"], item["dated"], item["undated"]), (len(hits), len(dated), len(missing)))
            for field, points in (("first", dated[:1]), ("last", dated[-1:]), ("first_undated", missing[:1])):
                if not points:
                    self.assertIsNone(item[field])
                    continue
                (position, row), = points
                self.assertEqual(item[field], dict(position=position, time=row["time"], record_id=str(row["id"]),
                                                   source_id=row["source_id"], sha256=combined._digest(row["sha256"])))
        return data, dict(query, counted=data["fingerprint"])

    def test_count_positions_across_pages_with_ties_and_undated_rows(self):
        self.paths.append(self.root / "empty.sqlite")
        self.create(self.paths[-1])
        stamp = "2031-01-05T00:00:00.0000000Z"
        self.add(0, [stamp] * (timeline.PAGE_SIZE+2) + [None, None], target="OMIT_QUERY")
        self.add(1, [stamp, "2031-01-05T00:00:00.000000001Z", None], target="OMIT_QUERY")
        self.add(2, [stamp])
        with closing(sqlite3.connect(self.paths[1])) as db, db:
            db.execute("CREATE INDEX chronology_ns ON events(time IS NULL,rtrim(time,'Z'),id)")
        before = [p.read_bytes() for p in self.paths]
        with patch.object(self.notes, "list", side_effect=AssertionError):
            data, args = self.counts(q="OMIT_QUERY")
            a, b, c = data["cases"]
            self.assertEqual(b["first"]["position"], timeline.PAGE_SIZE+3)
            self.assertEqual(b["last"]["time"], "2031-01-05T00:00:00.000000001Z")
            self.assertEqual(a["first_undated"]["position"], timeline.PAGE_SIZE+5)
            self.assertEqual(c["total"], 0)
            self.assertEqual(data["filter_fields"], ["q"])
            with patch.object(timeline, "review_rows", side_effect=AssertionError):
                raw = combined_counts.export(self.paths, args, self.book, "json")
                csv_raw = combined_counts.export(self.paths, args, self.book, "csv")
            self.assertEqual(json.loads(raw), data)
            table = list(csv.DictReader(io.StringIO(csv_raw.decode("utf-8-sig"))))
            self.assertEqual([r["case"] for r in table], list("ABC"))
            self.assertEqual(table[1]["first_position"], str(b["first"]["position"]))
            self.assertEqual(table[1]["first_undated_record_id"], "3")
            self.assertEqual(table[2]["first_source_id"], "")
            for marker in ("OMIT_QUERY", "Shared title", "case #", self.root.name):
                self.assertNotIn(marker.encode(), raw+csv_raw)
            self.counts(time_scope="undated")
            self.counts(start="2031-01-05T00:00", end="2031-01-05T00:00")
            self.assertEqual(self.counts(q="no matches")[0]["total"], 0)
        self.assertEqual(before, [p.read_bytes() for p in self.paths])

    def test_counts_follow_source_overlap_and_saved_findings(self):
        self.add(0, [None, None, None])
        self.add(1, [None])
        with closing(sqlite3.connect(self.paths[0])) as db, db:
            for key, digest in ((2, "b"*64), (3, "OMIT_BROKEN")):
                db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (?,'USN Journal','OMIT_PATH',?)",
                           (key, digest))
                db.execute("UPDATE events SET source_id=? WHERE id=?", (key, key))
        self.assertEqual(self.counts(source_match="mark")[0]["total"], 4)
        self.assertEqual(self.counts(source_match="shared")[0]["total"], 2)
        self.notes.save(self.paths[0], 2, "OMIT_NOTE")
        self.notes.save(self.paths[1], 1, "OMIT_OTHER")
        self.assertEqual(self.counts(scope="findings", source_match="shared")[0]["total"], 0)
        self.notes.save(self.paths[0], 1, "OMIT_NOTE")
        data, args = self.counts(scope="findings", source_match="shared")
        self.assertEqual(data["total"], 2)
        for fmt in ("csv", "json"):
            self.assertNotIn(b"OMIT", combined_counts.export(self.paths, args, self.book, fmt))
        self.notes.save(self.paths[0], 1, "OMIT_EDIT")
        with self.assertRaises(ValueError):
            combined_counts.export(self.paths, args, self.book, "json")

    def test_counts_reject_out_of_order_mixed_precision_without_precise_index(self):
        self.add(0, ["2031-01-05T00:00:00.0000000Z", "2031-01-05T00:00:00.000000001Z"])
        with self.assertRaisesRegex(ValueError, "Inconsistent timeline order"):
            self.review()
        with patch.object(timeline, "PAGE_SIZE", 1):
            context, *_ = combined._selection(self.paths, {}, self.book)
            with self.assertRaisesRegex(ValueError, "Inconsistent timeline order"):
                combined_counts.review(self.paths, {"reviewed": context["fingerprint"]}, self.book)

    def test_counts_require_stable_selection_and_complete_valid_stream(self):
        stamp = "2031-01-05T00:00:00.0000001Z"
        self.add(0, [stamp])
        data, args = self.counts()
        for bad in ({}, dict(args, counted="x"), dict(args, offset="75"), dict(args, reviewed="x"),
                    dict(args, start="2030-01-01T00:00"), dict(args, extra="value")):
            with self.assertRaises(ValueError):
                combined_counts.export(self.paths, bad, self.book, "csv")
        with self.assertRaises(ValueError):
            combined_counts.export(self.paths[::-1], args, self.book, "json")
        self.add(1, [stamp])
        with self.assertRaises(ValueError):
            combined_counts.export(self.paths, args, self.book, "json")
        self.add(0, [stamp]*(timeline.PAGE_SIZE+1)+["bad clock"])
        first = self.review()
        with self.assertRaisesRegex(ValueError, "Invalid UTC"):
            combined_counts.review(self.paths, {"reviewed": first["fingerprint"]}, self.book)

    def test_counts_keep_large_identifiers_exact_without_projecting_payloads(self):
        self.add(0, [None])
        with closing(sqlite3.connect(self.paths[0])) as db, db:
            db.execute("UPDATE events SET id=?,source_id=?,details=x'FF'", (2**53+1, 2**53+3))
            db.execute("UPDATE sources SET id=?,sha256='=OMIT'", (2**53+3,))
        with patch.object(timeline, "review_rows", side_effect=AssertionError):
            context, *_ = combined._selection(self.paths, {}, self.book)
            counts = combined_counts.review(self.paths, {"reviewed": context["fingerprint"]}, self.book)
        point = counts["cases"][0]["first_undated"]
        self.assertEqual((point["record_id"], point["source_id"]), (str(2**53+1), str(2**53+3)))
        self.assertIsNone(point["sha256"])

    def test_paging_after_merge_exports_all_rows(self):
        n = timeline.PAGE_SIZE
        self.add(0, ["2031-01-05T00:00:00.0000000Z"] * (n+1), details={"x": "Z" * 1024})
        self.add(1, [None] * (n-1))
        first = self.review()
        self.assertTrue(first["more"])
        self.assertEqual(len(first["records"]), n)
        second = self.review(offset=str(n), reviewed=first["fingerprint"])
        self.assertFalse(second["more"])
        self.assertEqual(second["fingerprint"], first["fingerprint"])
        self.assertEqual(self.rows(offset=2*n), [])
        expected = first["records"] + second["records"]
        self.assertEqual([(r["case_index"], r["id"]) for r in expected],
                         [(0, i+1) for i in range(n+1)] + [(1, i+1) for i in range(n-1)])
        actual = json.loads(self.export("json", second, offset=n))
        self.assertNotIn(str(self.root), json.dumps(actual))
        self.assertEqual(actual["fingerprint"], first["fingerprint"])
        self.assertEqual(actual["records"], [dict(r, details=json.loads(r["details"])) for r in expected])
        self.assertTrue(all(r["sha256"] == "a"*64 for r in actual["records"]))
        csv_rows = self.export("csv", second, offset=n).decode("utf-8-sig")
        self.assertEqual(list(csv.DictReader(io.StringIO(csv_rows))),
                         [{k: "" if v is None else str(v) for k, v in r.items()} for r in expected])

    def test_source_overlap_across_pages_and_in_both_exports(self):
        from strata import assistant

        size = timeline.PAGE_SIZE
        stamp = "2031-01-05T00:00:00.0000001Z"
        self.add(0, [stamp] * (size+1))
        self.add(1, [None], target="other.txt")
        with closing(sqlite3.connect(self.paths[1])) as db, db:
            db.execute("UPDATE sources SET sha256=?", ("A"*64,))
        before = [p.read_bytes() for p in self.paths]
        page = self.review(source_match="mark")
        self.assertEqual(page["source_match"]["checked"], size+2)
        self.assertEqual(page["source_match"]["shared_hashes"], 1)
        self.assertEqual(page["source_match"]["shared_records"], size+2)
        self.assertEqual(page["source_match"]["unavailable"], 0)
        self.assertTrue(all(r["source_hash_peer_indexes"] == [1] for r in page["records"]))
        self.assertTrue(all(r["source_hash_status"] == "Shared" for r in page["records"]))
        self.assertTrue(page["more"])
        args = {"source_match": "mark", "reviewed": page["fingerprint"], "offset": size}
        second = self.review(**args)
        self.assertFalse(second["more"])
        self.assertEqual([r["source_hash_peer_indexes"] for r in second["records"]], [[1], [0]])
        # A peer on the next page does not widen the opt-in MCP preview.
        args["offset"] = 0
        preview = assistant.combined_preview(self.paths, self.book, {
            "peers": ["B"], "filters": args, "rows": [[r["case_index"], r["id"]] for r in page["records"]]})
        for term in ("source_hash", "source_group", "other.txt", "a"*64, "Shared title"):
            self.assertNotIn(term, json.dumps(preview))
        actual = json.loads(self.export("json", second, source_match="mark", offset=size))
        self.assertEqual(actual["source_match"], page["source_match"])
        self.assertEqual(len(actual["records"]), size+2)
        self.assertEqual(actual["records"][-1]["sha256"], "A"*64)
        self.assertNotIn(str(self.root), json.dumps(actual))
        csv_rows = self.export("csv", second, source_match="mark", offset=size).decode("utf-8-sig")
        rows = list(csv.DictReader(io.StringIO(csv_rows)))
        self.assertEqual([json.loads(r["source_hash_peer_indexes"]) for r in rows], [[1]]*(size+1)+[[0]])
        self.assertEqual([p.read_bytes() for p in self.paths], before)

    def test_source_overlap_applies_all_filters_and_notes_before_comparing(self):
        self.add(0, [None, "2031-01-01T00:00:01.0000000Z"], details={"label": "red"})
        self.add(1, [None], target="blue.txt", details={"label": "blue"})
        both = self.review(source_match="shared")
        self.assertEqual(len(both["records"]), 3)
        self.assertEqual(len(self.rows(source_match="shared", time_scope="undated")), 2)
        for filters in ({"q":"data.txt"}, {"detail":"red"}, {"time_scope":"dated"}, {"start":"2031-01-01T00:00:00"}):
            marked = self.review(source_match="mark", **filters)
            self.assertTrue(marked["records"])
            self.assertTrue(all(r["source_hash_status"] == "No other case match" and
                                not r["source_hash_peer_indexes"] for r in marked["records"]))
            self.assertEqual(self.rows(source_match="shared", **filters), [])
        self.notes.save(self.paths[0], 1, "Check origin")
        args = dict(scope="findings", source_match="shared")
        one = self.review(**args)
        self.assertEqual(one["records"], [])
        self.assertEqual(one["source_match"]["checked"], 1)
        self.notes.save(self.paths[1], 1, "Check clock")
        with self.assertRaisesRegex(ValueError, "selection changed"):
            self.export("json", one, **args)
        seen = self.review(**args)
        self.assertEqual([r["note"] for r in seen["records"]], ["Check origin", "Check clock"])
        self.assertIn(b"Check origin", self.export("csv", seen, **args))
        self.assertEqual(self.rows(**args, detail="red"), [])
        self.assertNotIn(b"Check clock", self.export("json", both, source_match="shared"))

    def test_source_overlap_never_compares_local_ids_or_missing_hashes(self):
        for i in range(2, 8):
            self.paths.append(self.root / f"peer{i}.sqlite")
            self.create(self.paths[-1])
        for i, digest in enumerate(["a"*64, None, "", "x"*64, "a"*63, "A"*64, "b"*64, "a"*64]):
            self.add(i, [None, None])
            with closing(sqlite3.connect(self.paths[i])) as db, db:
                db.execute("UPDATE sources SET sha256=?", (digest,))
        page = self.review(source_match="mark")
        self.assertEqual(page["source_match"]["unavailable"], 8)
        rows = page["records"]
        self.assertEqual(rows[0]["source_hash_peer_indexes"], [5,7])
        self.assertEqual(rows[2]["source_hash_status"], "Unavailable")
        self.assertEqual(rows[12]["source_hash_status"], "No other case match")
        self.assertEqual(rows[-1]["source_hash_peer_indexes"], [0,5])
        shared = self.rows(source_match="shared")
        self.assertEqual([r["case_index"] for r in shared], [0,0,5,5,7,7])
        for mode in ("mark", "shared", None):
            with self.assertRaises(ValueError):
                self.review(source_match=mode, reviewed=self.review()["fingerprint"])
        for mode in ("", True, ["mark"], "other"):
            with self.assertRaises(ValueError):
                self.review(source_match=mode)

    def test_shared_only_limit_applied_after_source_comparison(self):
        self.add(0, [None] * (timeline.PAGE_SIZE+1), target="early.txt")
        self.add(0, [None], target="last.txt")
        self.add(1, [None], target="last.txt")
        with closing(sqlite3.connect(self.paths[0])) as db, db:
            db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES(2,'USN Journal','first.bin',?)", ("b"*64,))
            db.execute("UPDATE events SET source_id=2 WHERE name='early.txt'")
        rows = self.rows(source_match="shared")
        self.assertEqual([r["name"] for r in rows], ["last.txt", "last.txt"])
        with patch.object(combined, "HASH_REVIEW_LIMIT", 2):
            self.assertEqual(len(self.rows(q="last", source_match="mark")), 2)
            self.assertEqual(len(self.rows()), timeline.PAGE_SIZE)
            for mode in ("mark", "shared"):
                with self.assertRaisesRegex(ValueError, "Narrow the filters"):
                    self.review(source_match=mode)

    def test_findings_preserve_notes_in_selection_only(self):
        self.add(0, [None, "2031-02-03T13:14:15.1234561Z"])
        self.add(1, ["2031-02-03T13:14:15.1234562Z"], target="@other")
        self.notes.save(self.paths[0], 2, "A\nB")
        self.notes.save(self.paths[1], 1, "+confidential")
        self.notes.save(self.paths[0], 1, "")
        with patch.object(self.notes, "list", side_effect=AssertionError("No notes in events mode")):
            events = self.review()
            self.assertNotIn(b"confidential", self.export("json", events))
            self.assertNotIn(b"confidential", self.export("csv", events))
            self.assertTrue(all("note" not in r for r in events["records"]))
        seen = self.review(scope="findings")
        self.assertEqual([r["note"] for r in seen["records"]], ["A\nB", "+confidential", ""])
        self.assertEqual([r["id"] for r in self.rows(scope="findings", q="data", activity="create")], [2, 1])
        self.assertEqual(self.rows(scope="findings", q="absent"), [])
        rows = json.loads(self.export("json", seen, scope="findings"))["records"]
        self.assertEqual(rows[1]["name"], "@other")
        self.assertEqual(rows[1]["note"], "+confidential")
        self.assertTrue(rows[0]["saved_utc"])
        self.assertEqual(len(seen["cases"][0]["case_sha256"]), 64)
        raw = self.export("csv", seen, scope="findings").decode("utf-8-sig")
        csv_rows = list(csv.DictReader(io.StringIO(raw)))
        self.assertEqual(csv_rows[1]["note"], "'+confidential")
        self.assertEqual(csv_rows[1]["name"], "'@other")
        self.assertEqual(csv_rows[0]["note"], "A\nB")
        self.notes.save(self.paths[0], 1, "Edited")
        with self.assertRaises(ValueError):
            combined.export(self.paths, {"scope": "findings"}, self.book, "csv", seen["fingerprint"])
        self.assertEqual(events["fingerprint"], self.review()["fingerprint"])

    def test_stale_and_changed_exports_fail_before_iteration(self):
        self.add(0, [None])
        seen = self.review(activity="create")["fingerprint"]
        for selected, args, fmt, key in [
            (self.paths[::-1], {"activity": "create"}, "json", seen),
            (self.paths, {}, "json", seen),
            (self.paths, {"activity": "create", "scope": "findings"}, "csv", seen),
            (self.paths, {"activity": "create"}, "json", None),
            (self.paths, {"activity": "create"}, "zip", seen),
        ]:
            with self.assertRaises(ValueError):
                combined.export(selected, args, self.book, fmt, key)
        self.add(1, [None])
        with self.assertRaises(ValueError):
            combined.export(self.paths, {"activity": "create"}, self.book, "json", seen)
        with self.assertRaises(ValueError):
            self.review(activity="create", reviewed=seen, offset=75)

    def test_detect_change_while_exporting(self):
        rows = combined.export(self.paths, {}, None, "csv", self.review()["fingerprint"])
        self.add(1, [None])
        with self.assertRaises(ValueError):
            b"".join(rows)

    def test_refuse_blank_ambiguous_or_local_filters(self):
        for args in [{"q": ""}, {"ip": None}, {"provider": " "}, {"q": "x"*513},
                     {"detail": "\0"}, {"event_id": "1,"}, {"family": []},
                     {"record_id": "0"}, {"offset": -1}, {"offset": True}, {"offset": "a"},
                     {"scope": ""}, {"scope": "ALL"}, {"kind": "none"}, {"action": "launch"},
                     {"start": "2031-01-01T10:00Z"}, {"end": "2031-01-01"},
                     {"start": "2031-02-01T00:00", "end": "2031-01-01T00:00"},
                     {"reference": "1:2"}, {"file": "3"}, {"history_source": "6"}, {"log_source": "3"},
                     {"zone_anchor": "4"}, {"link_key": "machine"}, {"registry_sort": "name"}]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.review(**args)

    def test_refuse_aliases_and_journals(self):
        for paths in [[], self.paths[:1], self.paths[:1] * 2, self.paths * 5]:
            with self.assertRaises(ValueError):
                combined.page(paths, {}, None)
        journal = Path(str(self.paths[1]) + "-wal")
        journal.touch()
        with self.assertRaises(ValueError):
            self.rows()
        journal.unlink()
        alias = self.root / "link.sqlite"
        try:
            os.link(self.paths[0], alias)
        except OSError:
            self.skipTest("Hard links unavailable")
        with self.assertRaises(ValueError):
            combined.page([self.paths[0], alias], {}, None)

    def test_match_existing_timeline_flags_and_paths(self):
        root = self.root / "demo"
        sample.generate(root)
        demo = self.root / "Demo.sqlite"
        case.build(root, demo, demo=True)
        self.add(1, [None])
        with closing(readonly(demo)) as db:
            login, = timeline.page(db, {"principal": "Casey", "event_id": "4624"})["records"]
            details = json.loads(login["details"])
            for args in [{"event_id": "4624", "principal": "Casey", "family": "Logon"},
                         {"provider": details["Provider"], "computer": details["Computer"],
                          "record_id": str(details["Record ID"])},
                         {"kind": "USN Journal", "q": "planning", "activity": "rename"},
                         {"ip": "192.0.2.10"}, {"detail": "target"}]:
                with self.subTest(args=args):
                    expected = timeline.page(db, args)["records"]
                    seen = combined.page([demo, self.paths[1]], args, None)
                    self.assertEqual(seen["records"],
                                     [dict(r, case_index=0, case_title="Northwind") for r in expected])
                    self.assertEqual(seen["cases"][0], dict(title="Northwind", demo=True))
        self.assertFalse(self.notes.path.exists())

    def test_do_not_silently_sort_an_invalid_time(self):
        self.add(0, ["2031-01-05T00:00:00+03:00"])
        with self.assertRaises(ValueError):
            self.rows()

    def test_http_registered_views_scope_and_export(self):
        from http.client import HTTPConnection
        from threading import Thread
        from urllib.parse import urlsplit
        from strata.manager import Manager
        from strata.web import server

        manager = Manager(self.root / "library")
        self.addCleanup(manager.close)
        try:
            http, url = server(manager=manager)
        except PermissionError as error:
            self.skipTest(f"Loopback bind denied: {error}")
        self.addCleanup(http.server_close)
        worker = Thread(target=http.serve_forever, args=(0.02,))
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(http.shutdown)

        def get(route, status=200):
            with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as client:
                client.request("GET", urlsplit(url).path + route)
                response = client.getresponse()
                body = response.read()
                self.assertEqual(response.status, status, (route, body[:200]))
                self.assertEqual(response.getheader("Cache-Control"), "no-store")
                return body

        root = manager.demo()
        peers = []
        for i, path in enumerate(self.paths):
            self.add(i, [None])
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE files (entity TEXT,name TEXT,last TEXT)")
                db.commit()
            peers.append(manager.register(path, remember=False).split("/")[1])
        self.notes.save(self.paths[1], 1, "Include this note")
        query = f"?peer={peers[0]}&peer={peers[1]}&scope=findings"
        compared = json.loads(get(root + "combined" + query + "&source_match=shared"))
        self.assertEqual(compared["records"], [])
        self.assertEqual(compared["source_match"]["checked"], 1)
        get(root + "combined" + query + "&source_match=shared&source_match=mark", 400)
        result = json.loads(get(root + "combined" + query))
        row, = result["records"]
        self.assertEqual((row["note"], row["case_index"]), ("Include this note", 2))
        scope = query + "&reviewed=" + result["fingerprint"]
        self.assertFalse(json.loads(get(root + "combined" + scope + "&offset=75"))["records"])
        counts = json.loads(get(root + "combined-counts" + scope))
        self.assertEqual([r["total"] for r in counts["cases"]], [0, 0, 1])
        checked = scope + "&counted=" + counts["fingerprint"]
        self.assertEqual(json.loads(get(root + "combined-counts.json" + checked)), counts)
        self.assertNotIn(b"Include this note", get(root + "combined-counts.csv" + checked))
        get(root + "combined-counts" + query, 400)
        get(root + "combined-counts.csv" + scope, 400)
        get(root + "combined-counts.json" + checked + "&scope=events", 400)
        self.assertIn(b"Include this note", get(root + "combined.csv" + scope))
        record, = json.loads(get(root + "combined.json" + scope))["records"]
        self.assertEqual(record, dict(row, details={}))
        self.assertNotIn(b"Include this note", get(root + "combined" + query.replace("findings", "events")))
        get(root + "combined.json" + scope.replace("findings", "events"), 400)
        get(root + "combined.csv" + query, 400)
        get(root + "combined?peer=unknown", 404)
        get(root + "combined?peer=..%2Fevidence.sqlite", 404)
        get(root + "combined?peer=" + root.split("/")[1], 400)
        for suffix in ("", "?peer=", query+"&q=x&q=y", query+"&q=", query+"&log_source=1",
                       query+"&scope=events", query+"&peer="+peers[0], query+"&peer="):
            get(root + "combined" + suffix, 400)
        self.notes.remove(self.paths[1], 1)
        get(root + "combined.json" + scope, 400)
        get(root + "combined-counts.csv" + checked, 400)
