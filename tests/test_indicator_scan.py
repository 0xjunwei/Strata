"""Exercise exact indicator searches against synthetic, indexed STRATA cases."""
import json
import ntpath
import os
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, indicators, sample
from strata.observables import parse


FIRST = "2026-01-31T10:12:34.1234567Z"
LAST = "2026-01-31T11:12:34.1234567Z"
ARTIFACT = "ba" * 32
CONTENT = "ca" * 32


class IndicatorScanTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def indexed(self, title, sources):
        """Build the production schema and indexes with controlled event metadata."""
        path = self.root / (title + ".sqlite")
        with closing(sqlite3.connect(path)) as db:
            db.executescript(case.SCHEMA)
            db.execute("INSERT INTO info VALUES (?, 0)", (title,))
            case.build_paths(db)
            for sid, (kind, rows) in enumerate(sources.items(), 1):
                db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES(?,?,?,?)",
                           (sid, kind, f"artifact-{sid}", ARTIFACT))
                for i, (target, when, metadata) in enumerate(rows, 1):
                    name = ntpath.basename(target)
                    cursor = db.execute("""
                        INSERT INTO events(source_id,entity,name,folded,path,action,time,locator,details)
                        VALUES (?,?,?,?,?,?,?,?,?)
                    """, (sid, f"{kind}:{i}", name, name.casefold(), target, "Observation", when,
                          f"Row {i}", json.dumps(metadata)))
                    if kind == "MFT":
                        db.execute("INSERT INTO historical VALUES (?,?,?,?)",
                                   (cursor.lastrowid, "\\Docs\\" + name, "snapshot", ""))
            db.create_function("fold", 1, str.casefold, deterministic=True)
            db.executescript(case.INDEXES)
        return path

    def test_exact_content_hash_and_name_overlap(self):
        path = self.indexed("Files", {"MFT": [
            ("Travel.PDF", None, {"File SHA-256": CONTENT.upper()}),
            ("Travel.pdf.bak", FIRST, {"File SHA-256": CONTENT}),
            ("TRAVEL.pdf", LAST, {}),
            ("MyTravel.pdf", FIRST, {}),
        ]})
        original = path.read_bytes()
        items = parse("travel.pdf\n" + CONTENT + "\n" + ARTIFACT + "\n" + r"\DOCS\TRAVEL.pdf")
        result, = indicators.scan([path], items)["cases"]
        name, digest, artifact, full = result["results"]
        self.assertEqual([name["count"], digest["count"], artifact["count"], full["count"]], [2, 2, 0, 2])
        self.assertEqual(result["candidates"], 3)
        self.assertEqual({s["id"] for s in digest["samples"]}, {1, 2})
        self.assertEqual({s["id"] for s in full["samples"]}, {1, 3})
        self.assertTrue(all(s["sha256"] == ARTIFACT for s in digest["samples"]))
        self.assertEqual(artifact["samples"], [])
        self.assertIn("Source artifact digests", " ".join(result["warnings"]))
        self.assertEqual(path.read_bytes(), original)

    def test_real_historical_names_around_parent_rename(self):
        path = self.root / "Demo.sqlite"
        sample.generate(self.root / "input")
        case.build(self.root / "input", path, demo=True)
        items = parse("\n".join([
            r"\pLanning\BUDGET draft.xlsx", "/Planning/Budget Q1.xlsx",
            r"\FINANCE\budget q1.xlsx", r"\Finance\Budget draft.xlsx",
            r"D:\Finance\Budget Q1.xlsx",
        ]))
        result, = indicators.scan([path], items)["cases"]
        old, new, moved, stale, wrong_drive = result["results"]
        self.assertEqual([r["count"] for r in result["results"]], [3, 1, 3, 0, 0])
        self.assertEqual(old["by_source"], {"USN Journal": 3})
        self.assertEqual(new["samples"][0]["path"], r"\Planning\Budget Q1.xlsx")
        self.assertEqual(moved["by_source"], {"USN Journal": 2, "MFT": 1})
        self.assertEqual(moved["undated"], 1)
        self.assertIsNone(stale["first"])
        self.assertIsNone(wrong_drive["last"])

    def test_repeated_fields_count_one_record_per_indicator(self):
        ip = "192.0.2.71"
        image = r"C:\Tools\Report.exe"
        details = {"Category": "Sysmon", "Record ID": 701, "Protocol": "TCP",
                   "SourceIp": ip, "SourcePort": 443, "DestinationIp": "::ffff:" + ip,
                   "DestinationPort": "443", "SourceHostname": "files.Example.org.",
                   "DestinationHostname": "files.example.org", "User": r"EXAMPLE\Casey",
                   "TargetDomainName": "example", "TargetUserName": "casey",
                   "Image": image, "ParentImage": image.lower(),
                   "Hash": "SHA256=" + CONTENT, "Hashes": "SHA256=" + CONTENT.upper()}
        browser = {"Current path": image, "URL [0]": "https://FILES.example.org/download",
                   "Tab URL": "https://files.example.org/", "Browser SHA-256": CONTENT}
        other = {"Category": "Sysmon", "Protocol": "UDP", "DestinationIp": ip,
                 "DestinationPort": 443, "Image": image + ".old",
                 "DestinationHostname": "sub.files.example.org",
                 "CommandLine": "Report.exe " + CONTENT}
        path = self.indexed("Multiple", {
            case.EVENTS: [(image, FIRST, details), (image, LAST, other)],
            case.BROWSER: [(image, LAST, browser)],
        })
        items = parse("\n".join([ip, ip + ":443", "report.EXE", "C:/Tools/Report.EXE",
                                 CONTENT, "domain,FILES.example.org", r"example\casey",
                                 "domain,example.org", ip + ":80"]))
        result, = indicators.scan([path], items)["cases"]
        self.assertEqual(result["total"], 3)
        self.assertEqual([r["count"] for r in result["results"]], [2, 1, 2, 2, 2, 2, 1, 0, 0])
        for hit in result["results"]:
            self.assertEqual(len({s["id"] for s in hit["samples"]}), hit["count"])
        tcp, = result["results"][1]["samples"]
        self.assertEqual((tcp["record"], tcp["source"], tcp["locator"]), ("701", "artifact-1", "Row 1"))
        self.assertEqual(result["results"][4]["by_source"], {case.BROWSER: 1, case.EVENTS: 1})

    def test_category_and_endpoint_context(self):
        task, service = r"\Reports\Daily", "Archive"
        events = [(task, FIRST, {"Category": "Task", "TaskName": task}),
                  (service, None, {"Category": "Service", "ServiceName": service}),
                  (service, LAST, {"Category": "Kerberos", "ServiceName": service, "TaskName": task})]
        memory = {"Protocol": "TCPv6", "Local address": "2001:db8::1", "Local port": 8080,
                  "Foreign address": "2001:db8::2", "Foreign port": 443}
        path = self.indexed("Typed", {case.EVENTS: events, case.MEMORY: [("Network", None, memory)]})
        items = parse("\n".join(["task,reports/daily", "service,ARCHIVE", "filename,Archive",
                                 "[2001:db8::1]:8080", "[2001:db8::1]:443", "[2001:db8::2]:443"]))
        result, = indicators.scan([path], items)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [1, 1, 0, 1, 0, 1])
        self.assertEqual(result["results"][-1]["by_source"], {case.MEMORY: 1})
        self.assertEqual(result["results"][-1]["undated"], 1)

    def test_unresolved_ntfs_path_never_matches_as_a_confirmed_location(self):
        path = self.indexed("Partial", {"MFT": [("note.txt", None, {})]})
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE historical SET status='partial'")
        result, = indicators.scan([path], parse("note.txt\n" + r"\Docs\note.txt"))["cases"]
        name, full = result["results"]
        self.assertEqual([name["count"], full["count"]], [1, 0])
        self.assertEqual(name["samples"][0]["path"], "note.txt")

    def test_full_counts_dates_and_bounded_examples_represent_later_sources(self):
        size = indicators.LIMIT + 9
        rows = [(r"C:\Docs\PLAN.txt", LAST, {}) for _ in range(size)]
        rows[-1] = (r"D:\Other\Plan.txt", FIRST, {})
        path = self.indexed("Full", {"Shortcuts": rows, "MFT": [("Plan.txt", None, {})]})
        report = indicators.scan([path], parse("plan.txt"))
        result, = report["cases"]
        hit, = result["results"]
        self.assertEqual(hit["count"], size + 1)
        self.assertEqual(hit["by_source"], {"Shortcuts": size, "MFT": 1})
        self.assertEqual((hit["first"], hit["last"], hit["undated"]), (FIRST, LAST, 1))
        self.assertEqual(len(hit["samples"]), report["limit"])
        self.assertEqual(len({s["id"] for s in hit["samples"]}), indicators.LIMIT)
        self.assertEqual({s["kind"] for s in hit["samples"]}, {"Shortcuts", "MFT"})
        for event in hit["samples"]:
            self.assertTrue(event["source"] and event["locator"] and event["field"])

    def test_separate_coverage_legacy_fallback_and_no_hit(self):
        a = self.indexed("First", {"MFT": [("Note.txt", None, {})], "USN Journal": []})
        b = self.indexed("Second", {"Shortcuts": [(r"C:\memo.txt", FIRST, {})]})
        with closing(sqlite3.connect(b)) as db:
            db.executescript("DROP TABLE source_totals; DROP TABLE historical; UPDATE sources SET issues=2;")
        items = parse("Type,Observable,Label\nfilename,NOTE.txt,Review\npath,\\Docs\\Note.txt,\nip,192.0.2.1,")
        updates = []
        report = indicators.scan([a, b], items, progress=lambda *args: updates.append(args))
        self.assertEqual({args[0] for args in updates}, {1, 2})
        self.assertEqual(report["indicators"][0], dict(kind="filename", value="NOTE.txt", label="Review"))
        first, second = report["cases"]
        self.assertEqual((first["title"], second["title"]), ("First", "Second"))
        self.assertEqual(first["coverage"], {"MFT": 1, "USN Journal": 0})
        self.assertEqual(second["coverage"], {"Shortcuts": 1})
        self.assertEqual((first["total"], second["total"]), (1, 1))
        self.assertEqual([r["count"] for r in first["results"]], [1, 1, 0])
        self.assertEqual([r["count"] for r in second["results"]], [0, 0, 0])
        self.assertEqual(first["results"][0]["undated"], 1)
        self.assertIsNone(first["results"][0]["first"])
        warnings = " ".join(second["warnings"])
        for text in ("2 source issues", "no historical path index", "No Windows events or memory"):
            self.assertIn(text, warnings)

    def test_cancelled_scan_does_not_return_a_partial_result(self):
        path = self.indexed("Cancel", {"Shortcuts": [(r"C:\Demo.txt", FIRST, {})] * 3000})
        items = parse("Demo.txt")
        cancel = False

        def progress(number, phase, rows):
            nonlocal cancel
            if rows:
                cancel = True

        with self.assertRaises(indicators.Cancelled):
            indicators.scan([path], items, progress=progress, stopped=lambda: cancel)
        self.assertTrue(cancel)
        with self.assertRaises(indicators.Cancelled):
            indicators.scan([path], items, stopped=lambda: True)

    def test_rejects_same_case_sidecars_and_changed_case(self):
        path = self.indexed("Closed", {"MFT": [("note.txt", None, {})]})
        items = parse("note.txt")
        with self.assertRaisesRegex(ValueError, "different"):
            indicators.scan([path, path], items)
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(path) + suffix)
            sidecar.touch()
            with self.assertRaisesRegex(ValueError, "sidecar"):
                indicators.scan([path], items)
            sidecar.unlink()
        initial = path.stat()

        def change_time(*args):
            os.utime(path, ns=(initial.st_atime_ns, initial.st_mtime_ns + 5_000_000_000))

        with self.assertRaisesRegex(ValueError, "changed"):
            indicators.scan([path], items, progress=change_time)
