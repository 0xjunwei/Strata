"""Synthetic Linux Audit logs only. Keep the input bytes stable on all platforms."""
import csv
import hashlib
import io
import json
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import (assistant, case, combined, indicators, investigation, linux_audit, notebook,
                    observables, relationship_keys, report, sample_ext4, sample_unix, timeline, unix_artifacts)
from strata.manager import readonly

HEADER = b"type=USER_AUTH msg=audit(1735689600.001:9007199254740993): pid=33 uid=0 "
ROW = HEADER + b"msg='op=PAM:authentication acct=42726F6F6B addr=192.0.2.41 res=success'\n"


def parse(raw):
    rows, warnings = [], []

    def emit(name, action, locator, data, *, time):
        rows.append((name, action, locator, data, time))

    linux_audit.read(io.BytesIO(raw), emit, warnings.append, check=lambda: None)
    return rows, warnings


class AuditReaderTests(unittest.TestCase):
    def test_record_clock_and_distinct_identifiers(self):
        rows, warnings = parse(sample_unix.AUDIT)
        self.assertEqual(warnings, [])
        self.assertNotIn("OMIT_TOKEN", str(rows))
        first, last = rows
        self.assertEqual(first[:3], ("Brook", "Audit authentication failed",
                                    f"Line 2 · byte offset {sample_unix.AUDIT.index(b'node=')}"))
        self.assertEqual(first[4], "2025-01-01T00:00:00.0170000Z")
        self.assertEqual(first[3]["Recorded timestamp"], "1735689600.017")
        self.assertEqual(first[3]["Audit node"], "lab-a")
        self.assertEqual(first[3]["Audit UID"], "0")
        self.assertEqual(first[3]["Login UID"], "Unset (4294967295)")
        self.assertEqual(last[3]["Login UID"], "1002")
        self.assertEqual(last[3]["Account ID"], "1002")
        self.assertEqual(last[3]["Audit session"], "8")
        self.assertNotIn("User", last[3])
        self.assertEqual(last[1], "Audit login success")
        self.assertEqual(last[4], "2025-01-01T00:00:01.8200000Z")

    def test_hex_name_repeated_serial_and_unresolved_clock(self):
        rows, warnings = parse(ROW + ROW.replace(b".001", b".0001") + ROW.replace(
            b"1735689600", b"253402300800") + ROW.replace(b"1735689600", b"0"))
        self.assertEqual([r[0] for r in rows], ["Brook"] * 4)
        self.assertEqual(len({r[2] for r in rows}), 4)
        self.assertEqual({r[3]["Audit serial"] for r in rows}, {"9007199254740993"})
        self.assertEqual(rows[0][3]["Account encoding"], "Hex")
        self.assertEqual([r[4] for r in rows], ["2025-01-01T00:00:00.0010000Z", None, None,
                                              "1970-01-01T00:00:00.0010000Z"])
        self.assertEqual(len(warnings), 2)

    def test_malformed_and_duplicate_fields_never_supply_results(self):
        for raw in (ROW.replace(b"pid=33", b"pid=1 pid=2"), ROW.replace(b"pid=33", b"res=failed"),
                    ROW.replace(b"pid=33", b"node=other"), ROW.replace(b"acct=", b'acct="Second" acct='),
                    ROW.replace(b"msg=audit", b"msg=error"), ROW.replace(b".001", b".bad"),
                    ROW.replace(b"res=", b"res=failed res="), ROW.replace(b"res=", b"cmd=res="),
                    ROW.replace(b"success", b"unknown"), ROW.rstrip(b"'\n"),
                    HEADER + b"""msg='cmd="OMIT_TOKEN res=success"'\n""", ROW.replace(b"uid=0", b"\xff"),
                    ROW.replace(b"uid=0", b"\x00"), ROW.replace(b"USER_AUTH", b"USER_CMD")):
            with self.subTest(record=raw[:18]):
                rows, warnings = parse(raw)
                self.assertFalse(rows)
                self.assertTrue(warnings)
                self.assertNotIn("OMIT_TOKEN", str(warnings))

    def test_untrusted_values_and_nonliteral_addresses(self):
        for value in (b"FF", b"00", b"4", b'"<script>"', b'"=formula"', b'"/path"'):
            raw = ROW.replace(b"42726F6F6B", value).replace(b"192.0.2.41", b"invalid.example")
            raw = raw.replace(b"pid=33", b"pid=9999999999").replace(b"op=PAM:authentication",
                b'op=PAM:authentication cmd="OMIT_TOKEN acct=fake addr=192.0.2.1 res=failed"')
            (row,), warnings = parse(raw)
            self.assertEqual(len(warnings), 3)
            for field in ("User", "SourceIp", "Log PID"):
                self.assertNotIn(field, row[3])
            self.assertNotIn("OMIT_TOKEN", str((row, warnings)))
            self.assertEqual(row[1], "Audit authentication success")

    def test_reader_bounds_and_filename_scope(self):
        self.assertEqual(unix_artifacts.identify(("audit.log.12",)), linux_audit.KIND)
        self.assertEqual(unix_artifacts.identify(("audit.log.1.gz",)), linux_audit.KIND)
        for name in ("audit.log.old", "other-audit.log", "audit.log.1.gz.gz", "AUDIT.LOG"):
            self.assertNotEqual(unix_artifacts.identify((name,)), linux_audit.KIND)
        long = b"x" * 65537 + ROW
        with patch.object(unix_artifacts, "_MAX", 2):
            (row,), warnings = parse(long + ROW + ROW)
        self.assertEqual(row[2], f"Line 2 · byte offset {len(long)}")
        self.assertIn("oversized", warnings[0])
        self.assertIn("limit", warnings[1])


class AuditCaseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = []
        self.book = notebook.Notebook(self.root / "notes")
        for host in ("lab-a", "lab-b"):
            sample_unix.put(self.root / host, "var/log/audit/audit.log.1",
                            sample_unix.AUDIT.replace(b"lab-a", host.encode()) + ROW.replace(b".001", b".1"))
            path = self.root / (host + ".sqlite")
            case.build(self.root / host, path, title=host)
            self.paths.append(path)

    def test_folder_filters_undated_clocks_reports_and_masking(self):
        path = self.paths[0]
        before = path.read_bytes()
        self.assertNotIn(b"OMIT_TOKEN", before)
        filters = {"kind": linux_audit.KIND, "principal": "Brook", "ip": "192.0.2.41"}
        with closing(readonly(path)) as db:
            def page(**extra):
                return timeline.page(db, {**filters, **extra})["records"]

            self.assertFalse(page(principal="brook"))
            self.assertFalse(page(pid="31"))
            hit, = page(start="2025-01-01T00:00:00")
            undated, = page(time_scope="undated")
            self.assertIsNone(undated["time"])
            self.assertEqual(json.loads(undated["details"])["Recorded timestamp"], "1735689600.1")
            self.assertEqual((hit["sha256"], hit["source"]), (
                hashlib.sha256(sample_unix.AUDIT + ROW.replace(b".001", b".1")).hexdigest(),
                "var/log/audit/audit.log.1"))
            stats = timeline.histogram(db, filters)
            self.assertEqual((stats["dated"], stats["undated"]), (1, 1))
            info, = case.summary(db)["sources"]
            self.assertEqual((info["issues"], info["n"]), (1, 3))
            data = json.loads(b"".join(timeline.export(db, filters, "json")))
            self.assertEqual([r["id"] for r in data["records"]], [hit["id"], undated["id"]])
            csv_data = b"".join(timeline.export(db, filters, "csv")).decode("utf-8-sig")
            self.assertEqual(len(list(csv.DictReader(io.StringIO(csv_data)))), 2)
        self.book.save(path, hit["id"], "Corroborate the node")
        html = report.render(self.book.report(path)).decode()
        for expected in (hit["locator"], hit["sha256"], "1735689600.017", "Corroborate the node"):
            self.assertIn(expected, html)
        masked = assistant.preview(path, self.book, dict(scope="timeline", filters=filters, paths=True))
        for text in ("Brook", "192.0.2.41", "OMIT_TOKEN"):
            self.assertNotIn(text, json.dumps(masked))
        self.assertEqual(path.read_bytes(), before)

    def test_cross_case_results_are_separate_leads(self):
        node = investigation.scan(self.paths, "linux", "lab-b")
        self.assertEqual([r["case_index"] for r in node["records"]], [1])
        self.assertIsNone(node["records"][0]["host"])
        by_ip = investigation.scan(self.paths, "ip", "2001:0DB8:0:0::41")
        self.assertEqual(len(by_ip["records"]), 2)
        self.assertIn("Account ID", investigation.export_csv(by_ip).decode())
        self.assertFalse(investigation.scan(self.paths, "linux", "brook")["records"])
        for path in self.paths:
            with closing(readonly(path)) as db:
                r, = timeline.page(db, {"principal": "Brook", "time_scope": "dated"})["records"]
                record, = notebook.records(db, [r["id"]])
                key, = relationship_keys.extract(record)
                self.assertEqual((key.kind, key.key), ("ip", "192.0.2.41"))
                self.assertIn("Audit address", key.caution)
            self.book.save(path, r["id"], "Independent check")
        for scope in ("events", "findings"):
            args = dict(scope=scope, time_scope="dated", ip="192.0.2.41", principal="Brook")
            page = combined.page(self.paths, args, lambda _: self.book)
            self.assertEqual(len(page["records"]), 2)
            for fmt in ("csv", "json"):
                data = b"".join(combined.export(self.paths, args, lambda _: self.book, fmt, page["fingerprint"]))
                self.assertEqual(b"Independent check" in data, scope == "findings")
                self.assertIn(b"1735689600.017", data)
                self.assertNotIn(b"OMIT_TOKEN", data)
                rows = (json.loads(data)["records"] if fmt == "json" else
                        list(csv.DictReader(io.StringIO(data.decode("utf-8-sig")))))
                for field in ("sha256", "locator"):
                    self.assertEqual([r[field] for r in rows], [r[field] for r in page["records"]])

    def test_ext4_source_and_indicator_roles(self):
        data = sample_unix.AUDIT.replace(b"Brook", b"Example.exe")
        image = self.root / "disk.raw"
        image.write_bytes(sample_ext4.image(payload=data, name=b"audit.log", directory=b"audit"))
        path = self.root / "disk.sqlite"
        before = image.read_bytes()
        case.build(image, path)
        with closing(readonly(path)) as db:
            row, = timeline.page(db, {"kind": linux_audit.KIND, "principal": "Example.exe"})["records"]
            self.assertEqual(row["source"], "/audit/audit.log")
            self.assertEqual(json.loads(row["details"])["Inode"], 11)
            self.assertEqual(row["sha256"], hashlib.sha256(data).hexdigest())
        summary, = indicators.scan([path], observables.parse("filename,Example.exe\nip,192.0.2.41"))["cases"]
        self.assertEqual([r["count"] for r in summary["results"]], [0, 1])
        self.assertIn(linux_audit.CAUTION, summary["warnings"])
        self.assertEqual(before, image.read_bytes())
