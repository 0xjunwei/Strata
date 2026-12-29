"""Cross-source label searches using generated artifacts and deliberately misleading fields."""
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import plistlib
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, configured_names, host_labels, investigation, notebook,
                    sample_evtx, sample_registry, timeline)
from strata.manager import readonly


def fixtures():
    transcript = "\r\n".join(("**********************", "Windows PowerShell transcript start",
                               "Start time: 20260312090200", "Username: Analyst", "Machine: DEMO.invalid",
                               "Host Application: powershell.exe OMIT_TOKEN", "Process ID: 42", "PSVersion: 5.1.0",
                               "**********************", "OMIT_TOKEN", "**********************",
                               "Windows PowerShell transcript end", "End time: 20260312090202",
                               "**********************")).encode("utf-8-sig")
    return {
        "windows": {
            "Security.evtx": sample_evtx.generate(),
            "PowerShell_transcript.other.example.01.txt": transcript,
            "SYSTEM": sample_registry.hive({
                "Select": {"Current": 1}, r"ControlSet001\Control\ComputerName\ComputerName": {"ComputerName": "DEMO"}
            })
        },
        "linux": {
            "etc/hostname": b"demo.invalid.\n",
            "var/log/auth.log": (
                b"2026-03-12T13:45:15.0000001+05:45 Demo.Invalid sshd[42]: Accepted publickey for Ada "
                b"from 192.0.2.3 port 2134 ssh2: OMIT_TOKEN\r\n"
                b"Feb  3 13:12:11 demo.invalid systemd-logind[88]: New session 3 of user Ada.\n"
                b"Feb  3 13:13:11 demo sshd[42]: pam_unix(sshd:session): session opened for user Ada(uid=1001)\n")
        },
        "macos": {
            "Library/Preferences/SystemConfiguration/preferences.plist": plistlib.dumps({
                "System": {"System": {"HostName": "demo.invalid", "ComputerName": "Demo.invalid"},
                           "Network": {"HostNames": {"LocalHostName": "demo"}}}
            }, fmt=plistlib.FMT_BINARY)
        }
    }


class HostLabels(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.book = notebook.Notebook(self.root / "library")
        self.paths = []
        self.raw = fixtures()
        for name, files in self.raw.items():
            for label, raw in files.items():
                file = self.root / name / label
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(raw)
            path = self.root / (name + ".sqlite")
            case.build(self.root / name, path)
            self.paths.append(path)

    def test_independent_host_fields_and_configured_roles(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError("Resolver call")):
            data = investigation.scan(self.paths, "host-label", "Demo.INVALID.")
        rows = data["records"]
        self.assertEqual(len(rows), 7)
        self.assertCountEqual([next(iter(r["matches"])) for r in rows], [
            "Event header · Computer", "Transcript header · Machine", "Transcript header · Machine",
            "Authentication log · Computer", "Authentication log · Computer", "Configuration · Host name",
            "Configuration · Static host name"])
        for row in rows:
            if row["kind"] in configured_names.KINDS:
                self.assertIsNone(row["time"])
                self.assertIsNone(row["host"])
            else:
                self.assertEqual(row["host"], next(iter(row["matches"].values())))
            self.assertTrue(row["locator"])
            raw = list(self.raw.values())[row["case_index"]][row["source"]]
            self.assertEqual(row["sha256"], sha256(raw).hexdigest())
        self.assertNotIn("OMIT_TOKEN", json.dumps(data))
        self.assertIn("reused", data["limits"])
        self.assertIn("Transcript header", investigation.export_csv(data).decode())
        short = investigation.scan(self.paths, "host-label", "demo")["records"]
        self.assertCountEqual([r["kind"] for r in short], [configured_names.WINDOWS, configured_names.MACOS,
                                                            case.unix_artifacts.AUTH])
        self.assertFalse(investigation.scan(self.paths, "host-label", "other.example")["records"])

    def test_filters_histogram_precise_clocks_and_local_preview(self):
        args = {"host_label": "DeMo.Invalid."}
        with closing(readonly(self.paths[0])) as db:
            self.assertEqual(timeline.page(db, args)["total"], 3)
            self.assertEqual(timeline.page(db, dict(args, pid="42"))["total"], 2)
            self.assertEqual(timeline.page(db, dict(args, computer="DEMO.invalid"))["total"], 1)
            self.assertEqual(timeline.page(db, dict(args, computer="DEMO.invalid."))["total"], 0)
            self.assertEqual(timeline.page(db, dict(args, activity="configured-name"))["total"], 0)
        with closing(readonly(self.paths[1])) as db:
            hist = timeline.histogram(db, args)
            self.assertEqual((hist["dated"], hist["undated"]), (1, 2))
            dated, = timeline.page(db, dict(args, time_scope="dated"))["records"]
            self.assertEqual(dated["time"], "2026-03-12T08:00:15.0000001Z")
            self.assertEqual(timeline.page(db, dict(args, principal="Ada"))["total"], 2)
            records = json.loads(b"".join(timeline.export(db, args, "json")))
            self.assertEqual(records["filters"]["host_label"], args["host_label"])
            self.assertEqual(len(records["records"]), 3)
            csv_text = b"".join(timeline.export(db, args, "csv")).decode("utf-8-sig")
            self.assertEqual(len(list(csv.DictReader(StringIO(csv_text)))), 3)
        result = assistant.preview(self.paths[1], self.book, {"scope": "timeline", "filters": args})
        self.assertEqual(result["matched"], 3)
        self.assertNotIn("demo.invalid", json.dumps(result).lower())
        self.assertNotIn("host_label", assistant.PLAN_FIELDS)

    def test_combined_findings_scopes_and_exports_preserve_each_citation(self):
        before = [sha256(p.read_bytes()).digest() for p in self.paths]
        books = lambda _: self.book
        args = {"host_label": "demo.invalid"}
        data = combined.page(self.paths, args, books)
        self.assertEqual(len(data["records"]), 7)
        self.assertEqual(len(combined.page(self.paths, dict(args, time_scope="undated"), books)["records"]), 5)
        self.assertEqual(len(combined.page(self.paths, dict(args, start="2026-03-12T08:00:15"), books)["records"]), 2)
        saved = set()
        for r in data["records"]:
            if r["case_index"] not in saved:
                saved.add(r["case_index"])
                self.book.save(self.paths[r["case_index"]], r["id"], "Check name source")
        for scope, count in (("events", 7), ("findings", 3)):
            filters = dict(args, scope=scope)
            page = combined.page(self.paths, filters, books)
            self.assertEqual(len(page["records"]), count)
            for fmt in ("csv", "json"):
                body = b"".join(combined.export(self.paths, filters, books, fmt, page["fingerprint"]))
                self.assertNotIn(b"OMIT_TOKEN", body)
                self.assertEqual(b"Check name source" in body, scope == "findings")
                rows = json.loads(body)["records"] if fmt == "json" else list(csv.DictReader(StringIO(body.decode("utf-8-sig"))))
                self.assertEqual([(r["sha256"], r["locator"]) for r in rows],
                                 [(r["sha256"], r["locator"]) for r in page["records"]])
            with self.assertRaises(ValueError):
                combined.export(self.paths, dict(filters, host_label="demo"), books, "json", page["fingerprint"])
        self.assertEqual(before, [sha256(p.read_bytes()).digest() for p in self.paths])

    def test_remote_fields_templates_duplicate_and_oversize_metadata_are_excluded(self):
        with closing(sqlite3.connect(self.paths[0])) as db:
            row_id, = db.execute("SELECT id FROM events WHERE action='Logon succeeded'").fetchone()
            db.execute("UPDATE events SET details=CAST(x'ff' AS TEXT) WHERE id=?", (row_id,))
            db.commit()
            self.assertEqual(timeline.page(db, {"host_label": "trace.example"})["total"], 0)
            self.assertFalse(investigation.scan(self.paths[:1], "host-label", "trace.example")["records"])
            for raw in ('{"Computer":"trace.example","Computer":"elsewhere"}', '{"ClientName":"trace.example",'
                        '"WorkstationName":"trace.example","TargetServerName":"trace.example"}',
                        '{"Computer": "trace.example\\u0000tail"}', '{"Computer": ["trace.example"]}',
                        '{"Computer":"trace.example","unused":"' + "z"*host_labels.MAX_METADATA + '"}', '{'):
                db.execute("UPDATE events SET details=? WHERE id=?", (raw, row_id))
                db.commit()
                self.assertEqual(timeline.page(db, {"host_label": "trace.example"})["total"], 0)
                self.assertFalse(investigation.scan(self.paths[:1], "host-label", "trace.example")["records"])
        for kind in (case.MEMORY, "Linux login records", "Shortcuts", case.VISITS, case.TRANSCRIPTS):
            self.assertFalse(host_labels.match(kind, "Other", None, "", "desk",
                                              {"Computer": "desk", "Machine": "desk", "Remote host": "desk"}, "desk"))
        with closing(sqlite3.connect(self.paths[-1])) as db:
            db.execute("UPDATE events SET locator='wrong' WHERE path='demo.invalid'")
            db.commit()
            self.assertEqual(timeline.page(db, {"host_label": "demo.invalid"})["total"], 0)
            self.assertFalse(investigation.scan(self.paths[-1:], "host-label", "demo.invalid")["records"])

    def test_masked_groups_preserve_spelling_and_skip_unusable_labels(self):
        def host(name):
            return assistant._host({"kind": case.EVENTS, "details": json.dumps({"Computer": name})})
        for value in ("127.0.0.1", "unknown.", "demo..invalid", "desktop-??", "none.local"):
            self.assertIsNone(host(value))
        self.assertEqual(host("Demo.Invalid."), "Demo.Invalid.")

    def test_invalid_filter_cannot_broaden_results(self):
        with closing(readonly(self.paths[0])) as db:
            for bad in ("", " ", "desk ", "ü", "?", "*", "UNKNOWN.", "localhost.localdomain", "none",
                        "127.0.0.1", "::1", "2.3", "host..", "-desk", "desk..example", "a"*64, None, 1, []):
                with self.subTest(value=bad):
                    with self.assertRaises(ValueError):
                        timeline.page(db, {"host_label": bad})
                    with self.assertRaises(ValueError):
                        combined.page(self.paths, {"host_label": bad}, None)
                    with self.assertRaises(ValueError):
                        investigation.scan(self.paths, "host-label", bad)
