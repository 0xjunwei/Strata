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

from strata import case, combined, notebook, sample, timeline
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
        result = json.loads(get(root + "combined" + query))
        row, = result["records"]
        self.assertEqual((row["note"], row["case_index"]), ("Include this note", 2))
        scope = query + "&reviewed=" + result["fingerprint"]
        self.assertFalse(json.loads(get(root + "combined" + scope + "&offset=75"))["records"])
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
