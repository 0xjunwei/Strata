"""Synthetic MEGAsync client events. No connection to a cloud service."""
from datetime import datetime, timezone
import io
import json
import unittest
from unittest.mock import patch

from strata import transfers


STAMP = "07/05-16:10:53.138451"


def clock(year=2025, second=53, *, delta=2, raw=None, body=None):
    epoch = int(datetime(year, 7, 5, 16, 10, second, tzinfo=timezone.utc).timestamp()) + delta
    payload = body or json.dumps([{"f": [{"h": "not projected", "ts": epoch}]}])
    stamp = raw or f"07/05-16:10:{second}.000"
    return f"{stamp} 4 DBG  cs Received 9: {payload} (at ds: 7) [io.cpp:87]\r\n".encode()


def sdk(state, name="notes 2.txt", *, direction="UPLOAD", stamp=STAMP, level="INFO"):
    return (f"{stamp} 5 {level} Transfer ({direction}) {state}. "
            f"File: {name} [megaapi_impl.cpp:77]\n").encode()


def complete(name="notes 2.txt", stamp=STAMP):
    return f"{stamp} 123 DBG  Upload complete: {name} 7 [transfer.cpp:63]\r\n".encode()


ANCHORS = clock() + clock(second=54)


class TransferTests(unittest.TestCase):
    def parse(self, source, **kwargs):
        rows, warnings = [], []

        def emit(path, action, locator, details, time):
            rows.append((path, action, locator, details, time))

        transfers.read(io.BytesIO(source), emit, warnings.append, **kwargs)
        self.assertNotIn("not projected", json.dumps([rows, warnings]))
        return rows, warnings

    def test_file_completed_then_callback_one_upload_with_two_locations(self):
        name = "Q3 Álbum 版本 2.txt"
        first = b"\xef\xbb\xbf" + sdk("starting", name)
        second = complete(name)
        callback = sdk("finished", name, stamp="07/05-16:10:53.917652")
        rows, warnings = self.parse(first + second + callback + ANCHORS)
        self.assertFalse(warnings)
        start, finish = rows
        self.assertEqual(start[:3], (name, "Upload started", "Line 1 · offset 0"))
        self.assertEqual(finish[:3], (name, "Upload completed", f"Line 2 · offset {len(first)}"))
        self.assertEqual(finish[-1], "2025-07-05T16:10:53.1384510Z")
        self.assertEqual(finish[3]["Recorded time"], STAMP)
        self.assertTrue(finish[3]["Year evidence"][0].startswith("Line 4 · offset "))
        self.assertTrue(finish[3]["Year evidence"][1].startswith("Line 5 · offset "))
        self.assertEqual(finish[3]["Inferred year"], 2025)
        self.assertIn(f"Line 3 · offset {len(first+second)}", finish[3]["Client callback"])
        self.assertIn("53.917652", finish[3]["Client callback"])

    def test_no_completion_from_chunks_unrelated_messages_or_ambiguous_name(self):
        lines = [
            "DBG  Upload chunk completed: 192 [transfer.cpp:6]",
            "INFO Transfer complete: progress to client = 22 [transfer.cpp:1]",
            "INFO text from user: Transfer (UPLOAD) finished. File: x [megaapi_impl.cpp:1]",
            "DBG  Failed: Upload complete: x 4 [transfer.cpp:2]",
            "DBG  Upload complete: x 4 [other.cpp:2]",
            "DBG  Upload complete: x 4 [transfer.cpp:2] trailing",
        ]
        invalid = [sdk("finished", n) for n in ("p/q", r"p\q", "\x00", "x\u202e", "x [megaapi_impl.cpp:45]")]
        rows, warnings = self.parse(ANCHORS + b"".join(invalid) + b"".join(
            f"{STAMP} 1 {l}\n".encode() for l in lines))
        self.assertEqual(rows, [])
        self.assertGreaterEqual(len(warnings), len(invalid))

    def test_errors_unmatched_callbacks_and_download(self):
        source = (sdk("starting") + sdk("failed", level="ERR") + sdk("cancelled", level="WARN")
                  + sdk("finished") + sdk("starting", direction="DOWNLOAD")
                  + sdk("finished", direction="DOWNLOAD") + ANCHORS)
        rows, warnings = self.parse(source)
        self.assertFalse(warnings)
        self.assertEqual([r[1] for r in rows], ["Upload started", "Upload failed", "Upload cancelled",
                                             "Upload finished", "Download started", "Download completed"])

    def test_missing_conflicting_repeated_old_and_untrusted_time_anchors(self):
        epoch = int(datetime(2025, 7, 5, 16, 10, 54, tzinfo=timezone.utc).timestamp())
        for anchors in (b"", clock(), clock() * 2, clock() + clock(2026), ANCHORS + clock(2027),
                        clock(delta=121) + clock(second=54), clock() + clock(body="[" * 5000 + "]" * 5000),
                        clock() + clock(body=f'[{{"ts":{epoch}}}]'),
                        clock() + clock(body=f'[{{"f":[{{"ts":{epoch},"ts":{epoch}}}]}}]'),
                        clock(body=f'[{{"f":[{{"ts":{epoch}}},{{"ts":{epoch+1}}}]}}]')):
            rows, issues = self.parse(anchors + complete())
            self.assertIsNone(rows[0][4])
            self.assertEqual(rows[0][3]["Recorded time"], STAMP)
            self.assertNotIn("Inferred year", rows[0][3])
            self.assertTrue(issues)

    def test_different_date_or_new_client_session_does_not_borrow_a_year(self):
        source = (ANCHORS + complete(stamp="07/06-16:10:53.000") + complete()
                  + b"---------------- Client start ----------------\n" + complete() + sdk("finished"))
        rows, warnings = self.parse(source)
        self.assertEqual([bool(r[-1]) for r in rows], [False, True, False])
        self.assertEqual(len(warnings), 2)
        self.assertNotIn("Client callback", rows[1][3])

    def test_competing_names_time_or_clock_direction_keep_rows_separate(self):
        for entries in (complete() * 2 + sdk("finished"), complete() + sdk("finished", "Notes 2.txt"),
                        complete() + sdk("finished", stamp="07/05-16:10:52.900"),
                        complete() + sdk("finished", stamp="07/05-16:11:03.000")):
            rows, warnings = self.parse(ANCHORS + entries)
            self.assertFalse(warnings)
            self.assertEqual(rows[-1][1], "Upload finished")
            self.assertNotIn("Client callback", rows[0][3])

    def test_bounds_warnings_and_cancel(self):
        bad = (b"x" * 400_000 + b"\n" + b"\xff\n" + complete(stamp="02/31-02:03:04.00")
               + complete(stamp="no clock"))
        rows, issues = self.parse(bad + complete() + ANCHORS)
        self.assertEqual(len(issues), 4)
        self.assertEqual(rows[0][2], f"Line 5 · offset {len(bad)}")
        with patch.object(transfers, "_MAX_EVENTS", 1):
            rows, warnings = self.parse(ANCHORS + complete() * 2)
            self.assertEqual(len(rows), 1)
            self.assertIn("limit", warnings[0])

        def stop():
            raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.parse(complete(), check=stop)

    def test_clock_counts_cover_all_states_beyond_sampled_warnings(self):
        from contextlib import closing
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import sqlite3
        from strata import case, report

        with TemporaryDirectory() as folder:
            root = Path(folder)
            inputs = root / "input"
            inputs.mkdir()
            log = inputs / "MEGAsync.log"
            index = root / "review.sqlite"
            repeats = case.MAX_WARNINGS + 1
            segment = b"---------------- Client start ----------------\n"
            log.write_bytes((sdk("starting") + sdk("finished") + segment) * repeats
                            + ANCHORS + complete() + sdk("finished") + segment + clock() + complete())
            case.build(inputs, index)
            with closing(sqlite3.connect(index)) as db:
                source, = case.summary(db)["sources"]
                self.assertGreater(source["issues"], len(json.loads(source["warnings"])))
                self.assertEqual(source["transfer_clock"]["counts"], {
                    "Inferred UTC": 1, "Insufficient independent references": 1,
                    "No same-day reference": 2 * repeats})
                self.assertEqual(source["undated"], 2 * repeats + 1)
                html = report._coverage(case.summary(db))
                self.assertIn(f"<small>No same-day reference {2 * repeats}</small>", html)
                self.assertIn("<small>Inferred UTC 1</small>", html)
                html_fragment = report._clock_totals(source["kind"], [source, source])
                self.assertIn(f"<small>No same-day reference {4 * repeats}</small>", html_fragment)
                self.assertFalse(report._clock_totals(source["kind"], [source, dict(source, n=1)]))
                with closing(sqlite3.connect(":memory:")) as legacy:
                    db.backup(legacy)
                    legacy.execute("DROP TABLE source_clocks")
                    self.assertNotIn("transfer_clock", case.summary(legacy)["sources"][0])

    def test_client_filename_links_are_leads_with_clock_and_state(self):
        from contextlib import closing
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import sqlite3
        from strata import case, indicators, indicator_report, notebook, observables, relationship_keys, relationships

        with TemporaryDirectory() as folder:
            root = Path(folder)
            inputs = root / "input"
            inputs.mkdir()
            index = root / "review.sqlite"
            name = "notes 2.txt"
            (inputs / "MEGAsync.log").write_bytes(
                ANCHORS + complete(name) + sdk("finished", name)
                + b"---------------- Client start ----------------\n" + sdk("failed", name, level="ERR"))
            case.build(inputs, index)
            with closing(sqlite3.connect(index)) as db:
                first, second = notebook.records(db, [1, 2])
            key, = relationship_keys.extract(first)
            self.assertEqual((key.kind, key.fields), ("filename", ("Client filename",)))
            self.assertIn("lead only", key.caution)
            for value in (" " + name, name + ".", name + " ", "x" * 256):
                self.assertFalse(relationship_keys.extract(dict(first, path=value, name=value)))
            for changes in ({"Evidence": "Transfer callback"}, {"Direction": "Download"},
                            {"Name scope": ""}, {"Transfer state": "failed"}):
                self.assertFalse(relationship_keys.extract(dict(first, details={**first["details"], **changes})))
            self.assertFalse(relationship_keys.extract(dict(first, path="C:\\" + name)))
            result = indicators.scan([index], observables.parse("filename," + name.upper() + "\npath,C:\\" + name))
            hit, miss = result["cases"][0]["results"]
            self.assertEqual((hit["count"], hit["undated"], miss["count"]), (2, 1, 0))
            self.assertFalse(any(s["path"] for s in hit["samples"]))
            self.assertIn("Year evidence 2", indicator_report.render(result))
            explorer = relationships.Explorer()
            start = explorer.action("view", index, dict(action="open", id=first["id"]))
            state = explorer.action("view", index, dict(action="follow", reviewed=start["reviewed"],
                                                       field=0, target=0, id=second["id"]))
            path = explorer.report("view", state["reviewed"])
            for rows in (path["records"], hit["samples"]):
                for row, original in zip(rows, (first, second), strict=True):
                    self.assertEqual(row["transfer"], original["details"])
                    self.assertEqual(row["locator"], original["locator"])
                    self.assertEqual(row["sha256"], original["sha256"])
                    self.assertIsNone(row["path"])
            self.assertNotIn("not projected", json.dumps([path, result]))

    def test_source_digest_separate_entities_and_scoped_export(self):
        from contextlib import closing
        from hashlib import sha256
        from pathlib import Path
        import sqlite3
        from tempfile import TemporaryDirectory
        from strata import case, timeline

        source = (ANCHORS + sdk("starting") + complete() + sdk("finished")
                  + sdk("finished", direction="DOWNLOAD") + sdk("failed", level="ERR"))
        with TemporaryDirectory() as folder:
            root = Path(folder)
            evidence = root / "input"
            evidence.mkdir()
            (evidence / "MEGAsync.log").write_bytes(source)
            (evidence / "unrelated.log").write_bytes(source)
            index = root / "review.sqlite"
            case.build(evidence, index)
            self.assertEqual((evidence / "MEGAsync.log").read_bytes(), source)
            with closing(sqlite3.connect(index)) as db:
                self.assertEqual(db.execute("SELECT COUNT(DISTINCT entity) FROM events").fetchone(), (4,))
                page = timeline.page(db, {"activity": "transfer"})
                self.assertEqual(page["total"], 4)
                filters = {"activity": "uploaded"}
                self.assertEqual(timeline.histogram(db, filters)["dated"], 1)
                report = json.loads(b"".join(timeline.export(db, filters, "json")))
                source_summary, = report["case"]["sources"]
                self.assertEqual(source_summary["transfer_clock"]["counts"], {"Inferred UTC": 4})
                self.assertEqual(source_summary["transfer_clock"]["basis"]["Time basis"], transfers.CLOCK_POLICY)
                record, = report["records"]
                self.assertEqual(record["kind"], transfers.KIND)
                self.assertEqual(record["action"], "Upload completed")
                self.assertEqual(record["sha256"], sha256(source).hexdigest())
                self.assertIn("Client callback", record["details"])
                self.assertNotIn("not projected", json.dumps(report))
