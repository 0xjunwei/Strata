"""Binary synthetic auditd rotations and cross-host session comparisons."""
import csv
import gzip
import hashlib
import io
import json
import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import assistant, case, combined, investigation, linux_audit, notebook, report, sample_ext4, timeline
from strata.manager import readonly
from tests.test_linux_audit import parse

START = (b"node=edge-a type=USER_START msg=audit(1735689600.021:9007199254740993): "
         b"pid=45 uid=0 auid=1024 ses=0 msg='op=PAM:session_open acct=\"River\" "
         b"exe=\"/OMIT_TOKEN\" addr=192.0.2.32 res=success'\x1dUID=\"OMIT_TOKEN\"\r\n")
END = START.replace(b"START", b"END").replace(b"session_open", b"session_close").replace(b"600.", b"602.")
FAILED = END.replace(b"602.", b"603.").replace(b"success", b"failed").replace(b"ses=0", b"ses=unset")
UNDATED = START.replace(b".021", b".02").replace(b"ses=0", b"ses=8")
RAW = START + END + FAILED + UNDATED


def pair(root):
    paths = []
    for name, body, log in (("first", gzip.compress(RAW, mtime=0), "audit.log.1.gz"),
                            ("second", START.replace(b"edge-a", b"edge-b").replace(
                                b"ses=0", b"ses=000").replace(b"600.", b"601."), "audit.log")):
        folder = root / name
        folder.mkdir()
        (folder / log).write_bytes(body)
        paths.append(root / ("audit-" + name + ".sqlite"))
        case.build(folder, paths[-1], title=name)
    return paths


class AuditSessionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.paths = pair(self.root)
        self.path = self.paths[0]

    def scan(self, value="", **kwargs):
        return investigation.scan(self.paths, linux_audit.MODE, value, **kwargs)

    def test_results_are_separate_even_for_same_serial_and_id(self):
        result = self.scan()
        rows = result["records"]
        self.assertEqual([r["action"] for r in rows], [
            "Audit session start success", "Audit session start success", "Audit session end success",
            "Audit session end failed", "Audit session start success"])
        self.assertIsNone(rows[-1]["time"])
        self.assertEqual(rows[-1]["details"]["Recorded timestamp"], "1735689600.02")
        self.assertEqual(rows[3]["details"]["Audit session"], "Unset (unset)")
        first, second = result["cases"]
        self.assertEqual([first[k] for k in ("audit_starts", "audit_ends", "audit_unassigned", "audit_failed",
                                             "undated", "warnings")], [2, 1, 1, 1, 1, 1])
        self.assertEqual((second["audit_starts"], second["audit_ends"]), (1, 0))
        self.assertIn("boots and hosts", result["limits"])
        hits = self.scan("0")["records"]
        self.assertEqual([r["matches"] for r in hits], [{"Audit session": n} for n in ("0", "000", "0")])
        self.assertEqual([r["details"]["Audit node"] for r in hits], ["edge-a", "edge-b", "edge-a"])
        self.assertTrue(all(r["host"] is None for r in rows))
        self.assertFalse(self.scan("45")["records"])
        self.assertFalse(self.scan("1024")["records"])
        bounded = self.scan("000", start="2025-01-01T00:00:02")
        self.assertEqual(bounded["records"], hits[2:])
        self.assertEqual(bounded["cases"][0]["audit_starts"], 0)
        self.assertFalse(self.scan("8", end="2026-01-01T00:00:00")["records"])
        for bad in ("-1", "unset", "4294967295", "0.0", "٠", "ses=0"):
            with self.assertRaisesRegex(ValueError, "Audit session ID"):
                self.scan(bad)

    def test_filter_provenance_findings_and_exports(self):
        before = self.path.read_bytes()
        self.assertNotIn(b"OMIT_TOKEN", before)
        digest = hashlib.sha256((self.root / "first/audit.log.1.gz").read_bytes()).hexdigest()
        decoded = hashlib.sha256(RAW).hexdigest()
        loc = f"Gzip · decoded log · Line 2 · byte offset {len(START)}"
        filters = dict(kind=linux_audit.KIND, principal="River", ip="192.0.2.32")
        book = notebook.Notebook(self.root / "notes")
        with closing(readonly(self.path)) as db:
            rows = timeline.page(db, filters)["records"]
            self.assertEqual(len(rows), 4)
            self.assertFalse(timeline.page(db, dict(filters, pid="45"))["records"])
            counts = timeline.histogram(db, filters)
            self.assertEqual((counts["dated"], counts["undated"]), (3, 1))
            end = rows[1]
            self.assertEqual((end["locator"], end["sha256"]), (loc, digest))
            for fmt in ("csv", "json"):
                data = b"".join(timeline.export(db, filters, fmt)).decode("utf-8-sig")
                for label in (decoded, digest, loc, "1735689602.021", "PAM:session_close"):
                    self.assertIn(label, data)
        book.save(self.path, end["id"], "Verify boot")
        html = report.render(book.report(self.path)).decode()
        for label in (loc, digest, decoded, "1735689602.021", "Verify boot", "USER_END", "PAM:session_close"):
            self.assertIn(label, html)
        masked = assistant.preview(self.path, book, dict(scope="timeline", filters=filters, paths=True))
        for value in ("River", "edge-a", "192.0.2.32", "OMIT_TOKEN"):
            self.assertNotIn(value, str(masked))
        for scope, count in (("events", 5), ("findings", 1)):
            args = dict(filters, scope=scope)
            page = combined.page(self.paths, args, lambda _: book)
            self.assertEqual(len(page["records"]), count)
            for fmt in ("csv", "json"):
                raw = b"".join(combined.export(self.paths, args, lambda _: book, fmt, page["fingerprint"]))
                records = (json.loads(raw)["records"] if fmt == "json" else
                           list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))))
                match, = [r for r in records if r["locator"] == loc]
                self.assertEqual(match["sha256"], digest)
                for label in (decoded, "9007199254740993", "USER_END"):
                    self.assertIn(label, str(match["details"]))
                self.assertEqual(b"Verify boot" in raw, scope == "findings")
                self.assertNotIn(b"OMIT_TOKEN", raw)
        for mode, value in (("ip", "192.0.2.32"), ("linux", "River"), ("audit-sessions", "0")):
            rows = investigation.scan(self.paths, mode, value)["records"]
            self.assertEqual(rows[2]["details"]["Decoded SHA-256"], decoded)
        self.assertEqual(before, self.path.read_bytes())

    def test_cli_serials_and_exact_offsets(self):
        expected = self.scan("0")["records"]
        for fmt in ("csv", "json"):
            raw = subprocess.check_output([sys.executable, "-B", "-m", "strata", "trace", *self.paths,
                                           "--mode", "audit-sessions", "--value", "0", "--format", fmt])
            self.assertNotIn(b"OMIT_TOKEN", raw)
            self.assertIn(b"9007199254740993", raw)
            rows = (json.loads(raw)["records"] if fmt == "json" else
                    list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))))
            self.assertEqual([r["locator"] for r in rows], [r["locator"] for r in expected])

    def test_rejects_damaged_rotations_before_indexing_any_lines(self):
        raw = gzip.compress(RAW, mtime=0)
        folder = self.root / "damaged"
        folder.mkdir()
        for i, payload in enumerate((raw[:-1], raw + raw, raw[:-8] + bytes(8))):
            (folder / f"audit.log.{i}.gz").write_bytes(payload)
        dest = self.root / "damaged.sqlite"
        case.build(folder, dest)
        result = investigation.scan([dest], linux_audit.MODE)
        self.assertFalse(result["records"])
        self.assertEqual(result["cases"][0]["warnings"], 3)

    def test_conflicts_malformed_and_unrelated_fields(self):
        conflict = END.replace(b"session_close", b"session_open")
        unknown = START.replace(b"PAM:session_open", b"OMIT_TOKEN").replace(b"ses=0", b"ses=-5")
        rows, warnings = parse(conflict + unknown + START.replace(b"ses=0", b"ses=0 ses=1")
                               + START.replace(b"acct=", b"ses=0 acct=")
                               + START.replace(b"USER_START", b"EXECVE") + END.replace(b"602.", b"bad."))
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(warnings), 5)
        self.assertNotIn("OMIT_TOKEN", str((rows, warnings)))
        self.assertNotIn("Audit session", rows[-1][3])
        self.assertNotIn("Audit operation", rows[-1][3])
        image = self.root / "disk.raw"
        payload = gzip.compress(conflict, mtime=0)
        image.write_bytes(sample_ext4.image(payload=payload, name=b"audit.log.gz", directory=b"audit"))
        before = image.read_bytes()
        path = self.root / "disk.sqlite"
        case.build(image, path)
        result = investigation.scan([path], linux_audit.MODE, "0")
        info, = result["cases"]
        self.assertEqual((info["audit_ends"], info["audit_conflicts"]), (0, 1))
        row, = result["records"]
        self.assertEqual(row["details"]["Inode"], "11")
        self.assertIn("Operation warning", row["details"])
        self.assertEqual(row["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(image.read_bytes(), before)

    def test_inconsistent_or_duplicate_stored_fields_are_not_comparable(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("UPDATE events SET time=NULL WHERE id=1")
            db.execute("UPDATE events SET details=replace(details,'USER_END','USER_START') WHERE id=2")
            db.execute("""UPDATE events SET details='{"Audit session":"2",' || substr(details,2) WHERE id=3""")
            db.execute("UPDATE events SET locator='Line 1 · byte offset 0' WHERE id=4")
            db.commit()
        result = self.scan()
        self.assertEqual(result["cases"][0]["ambiguous"], 4)
        self.assertEqual(len(result["records"]), 1)
