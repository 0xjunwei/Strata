"""Synthetic Windows Security logs only. No recorded credentials or external services."""
import csv
import io
import json
import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import case, combined, evtx, investigation, jobs, logon_guids, notebook, report, sample_evtx, timeline
from strata.manager import readonly

GUID = "01234567-89ab-cdef-0123-456789abcdef"
RAW = "{" + GUID.upper() + "}"
OTHER = "abcdabcd-1234-5678-1234-567812345678"
ZERO = "0" * 32
FIRST = "2026-03-12T08:00:15.1234567Z"
SECOND = "2026-03-12T08:00:16.123Z"
LAST = "2026-03-12T08:00:17.0000000Z"
FINE = "2026-03-12T08:00:18.321012345Z"


def build(root, host, entries):
    folder = root / host
    folder.mkdir()
    (folder / "Security.evtx").write_bytes(sample_evtx.generate(entries, computer=host))
    path = folder.with_suffix(".sqlite")
    case.build(folder, path)
    return path


def pair(root):
    one = build(root, "DESK", [
        (501, 4648, (("TargetLogonGuid", RAW), ("LogonGuid", OTHER), ("TargetUserName", "Morgan"),
                     ("TargetServerName", "STORE"), ("CommandLine", "OMIT_COMMAND")), FIRST),
        (502, 4624, (("LogonGuid", GUID), ("LogonGuid", OTHER)), LAST),
        (503, 4624, (("LogonGuid", ZERO),), LAST),
        (504, 4648, (("LogonGuid", GUID), ("ProcessId", "42")), FIRST),
        (505, 4624, (("LogonGuid", OTHER),), LAST)])
    two = build(root, "STORE", [
        (601, 4769, (("LogonGuid", GUID.replace("-", "")), ("TargetUserName", "Morgan"),
                     ("Status", "0x12"), ("ServiceName", "STORE$"), ("Ticket", "OMIT_BLOB")), SECOND),
        (602, 4624, (("LogonGuid", GUID), ("TargetLogonId", "0x42"), ("TargetUserName", "Morgan")), LAST),
        (603, 4769, (("LogonGuid", RAW), ("Status", "0x0")), FINE)])
    return one, two


class LogonGuidTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = pair(self.root)

    def scan(self, value="", **kw):
        return investigation.scan(self.paths, "logon-guids", value, **kw)

    def test_binary_roles_clocks_and_coverage(self):
        result = self.scan()
        one, two = result["cases"]
        self.assertEqual((one["guid_absent"], one["ambiguous"], one["direct"]), (2, 1, 2))
        self.assertEqual((two["direct"], two["undated"]), (3, 1))
        self.assertNotIn("OMIT_", str(result))
        attempt, ticket, unrelated, success, undated = result["records"]
        self.assertEqual(attempt["matches"], {"TargetLogonGuid": RAW})
        self.assertEqual(attempt["time"], FIRST)
        self.assertNotIn(OTHER, str(attempt))
        self.assertEqual(ticket["details"]["system_time_raw"], SECOND)
        self.assertEqual(ticket["details"]["Ticket status"], "Nonzero status")
        self.assertEqual(ticket["details"]["Status"], "0x12")
        self.assertEqual(ticket["details"]["ServiceName"], "STORE$")
        self.assertEqual(success["matches"], {"LogonGuid": GUID})
        self.assertEqual(unrelated["details"]["Rows with this GUID"], 1)
        self.assertIsNone(undated["time"])
        self.assertEqual(undated["details"]["Ticket status"], "Zero status")
        self.assertEqual(undated["details"]["system_time_raw"], FINE)
        for r in (attempt, ticket, success, undated):
            d = r["details"]
            self.assertEqual(d["Event IDs with this GUID"], "4624, 4648, 4769")
            self.assertEqual(d["Comparison GUID"], GUID)
            self.assertEqual((d["Rows with this GUID"], d["Distinct computer labels"], d["Distinct source hashes"]),
                             (4, 2, 2))
            self.assertEqual(r["sha256"], sha256((self.root/r["host"]/r["source"]).read_bytes()).hexdigest())
            self.assertEqual(r["locator"], f"EVTX record {d['Record ID']} · event {d['Event ID']}")

    def test_utc_scope_identifier_pivots_and_copies(self):
        self.assertEqual(self.scan(RAW)["records"], self.scan(GUID.replace("-", ""))["records"])
        self.assertEqual(len(self.scan(OTHER)["records"]), 1)
        row, = self.scan(GUID, start=SECOND[:19], end=SECOND[:19])["records"]
        self.assertEqual(row["details"]["Event IDs with this GUID"], "4769")
        self.assertEqual(row["details"]["Rows with this GUID"], 1)
        copy = self.root / "repeat.sqlite"
        copy.write_bytes(self.paths[0].read_bytes())
        self.paths = (self.paths[0], copy)
        first, second = self.scan(GUID)["records"]
        self.assertEqual(second["details"]["Distinct source hashes"], 1)
        self.assertEqual(first["details"]["Distinct computer labels"], 1)
        self.assertEqual(first["details"]["Event IDs with this GUID"], "4648")

    def test_exclude_collisions_even_before_nulls_disappear(self):
        for code, role in evtx.GUID_ROLES.items():
            base = dict(Provider_Name="Microsoft-Windows-Security-Auditing", EventID=code, Computer="DESK",
                        EventRecordID=42, Channel="Security", TimeCreated_SystemTime=FIRST)
            for extra in ({role.lower(): OTHER}, {role+"_1": None}, {role+"_2": RAW}, {role: "OMIT_TOKEN"}):
                data = {role: GUID, **extra}
                event = evtx._normalize({**base, **data})
                for raw in (event, dict(event, data=data, omitted_fields=[])):
                    meta = evtx.compact(raw)["meta"]
                    self.assertNotIn(role, meta)
                    self.assertNotIn("OMIT_TOKEN", str(meta))
                    self.assertIn(role, meta["Logon fields omitted"])
                    self.assertNotIn("Logon GUID field", meta)
            with self.assertRaises(ValueError):
                evtx._normalize(dict(base, EventRecordID=0.5))

    def test_legacy_conflicts_and_invalid_sources_cannot_join(self):
        self.paths = self.paths[:1]
        path, = self.paths
        with closing(sqlite3.connect(path)) as db:
            row_id, original = db.execute("SELECT id,details FROM events ORDER BY id LIMIT 1").fetchone()
            data = json.loads(original)
            legacy = dict(data)
            del legacy["Logon GUID field"]
            db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(legacy), row_id))
            db.commit()
            result = self.scan(GUID)
            self.assertEqual(result["cases"][0]["guid_legacy"], 1)
            self.assertFalse(result["records"])
            self.assertNotIn(RAW, str(report.event_citation(case.EVENTS, legacy)))
            for field, value in (("Channel", None), ("Provider", "Other"), ("Record ID", 502), ("Computer", []),
                                 ("Event ID", 4648.0), ("targetlogonguid_1", GUID), ("Logon GUID field", "LogonGuid"),
                                 ("Logon fields omitted", "TargetLogonGuid"), ("Provider_1", "other")):
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps({**data, field: value}), row_id))
                db.commit()
                self.assertFalse(self.scan(GUID)["records"], field)
            for raw in (original[:-1]+',"TargetLogonGuid":"'+GUID+'"}', "{" + " " * 300000 + "}"):
                db.execute("UPDATE events SET details=? WHERE id=?", (raw, row_id))
                db.commit()
                self.assertFalse(self.scan(GUID)["records"])
            db.execute("UPDATE events SET details=? WHERE id=?", (original, row_id))
            db.execute("UPDATE sources SET sha256='invalid'")
            db.commit()
            self.assertFalse(self.scan()["records"])

    def test_invalid_filters_limits_and_cancellation(self):
        for raw in (ZERO, " "+RAW, RAW[:-1], GUID+"\n", GUID[1:], "0x1", "urn:uuid:"+GUID):
            with self.assertRaisesRegex(ValueError, "nonzero"):
                self.scan(raw)
        with patch.object(investigation, "LIMIT", 1), self.assertRaises(ValueError):
            self.scan()
        with patch.object(investigation, "MAX_BYTES", 100), self.assertRaises(ValueError):
            self.scan()
        with self.assertRaises(jobs.Cancelled):
            self.scan(stopped=lambda: True)

    def test_cli_timelines_and_findings_keep_citations(self):
        before = [p.read_bytes() for p in self.paths]
        rows = self.scan(GUID)["records"]
        for fmt in ("csv", "json"):
            raw = subprocess.check_output([sys.executable, "-B", "-m", "strata", "trace", *self.paths,
                                           "--mode", "logon-guids", "--value", GUID, "--format", fmt])
            self.assertNotIn(b"OMIT_", raw)
            if fmt == "json":
                self.assertEqual(json.loads(raw)["records"], rows)
            else:
                table = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
                self.assertEqual([json.loads(r["details"]) for r in table], [r["details"] for r in rows])
        with closing(readonly(self.paths[0])) as db:
            page = timeline.page(db, {"kind": case.EVENTS})
            self.assertEqual(page["total"], 5)
            meta = [json.loads(r["details"]) for r in page["records"]]
            self.assertEqual(next(d for d in meta if d["Record ID"] == 502)["Logon fields omitted"], "LogonGuid")
        book = notebook.Notebook(self.root/"notes")
        book.save(self.paths[0], rows[0]["id"], "Verify target")
        book.save(self.paths[1], rows[-1]["id"], "Verify the undated precision")
        self.assertIn(RAW.encode(), report.render(book.report(self.paths[0])))
        query = {"scope": "findings", "time_scope": "dated"}
        result = combined.page(self.paths, query, lambda _: book)
        self.assertEqual(len(result["records"]), 1)
        for fmt in ("csv", "json"):
            raw = b"".join(combined.export(self.paths, query, lambda _: book, fmt, result["fingerprint"]))
            if fmt == "json":
                raw = json.dumps(json.loads(raw), ensure_ascii=False).encode()
            for label in (RAW, "Verify target", rows[0]["sha256"], rows[0]["locator"]):
                self.assertIn(label.encode(), raw)
            self.assertNotIn(b"Verify the undated precision", raw)
            self.assertNotIn(b"OMIT_", raw)
        self.assertEqual([p.read_bytes() for p in self.paths], before)
