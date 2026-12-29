"""Bounded gzip rotations using exact synthetic bytes and offline imports."""
from contextlib import closing
import gzip
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (case, clock, combined, gzip_logs, investigation, notebook, sample_ext4,
                    sample_unix, timeline, unix_artifacts as unix)
from strata.manager import readonly

FIRST = b"Jan  2 03:04:05 node sshd[8]: Accepted publickey for River from 192.0.2.1 port 101 ssh2: OMIT_TOKEN\r\n"
SECOND = b"2025-01-02T00:15:01.123456789+05:45 node sshd[9]: Failed password for River from 192.0.2.2 port 102 ssh2\n"


def packed(raw):
    out = BytesIO()
    with gzip.GzipFile(filename="OMIT_NAME", fileobj=out, mode="wb", mtime=1000) as log:
        log.write(raw)
    return out.getvalue()


class Rotations(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.notes = notebook.Notebook(self.root / "library")

    def build(self, files, name="logs"):
        folder = self.root / name
        path = folder.with_suffix(".sqlite")
        for filename, raw in files.items():
            sample_unix.put(folder, filename, raw)
        case.build(folder, path)
        for filename, raw in files.items():
            self.assertEqual((folder / filename).read_bytes(), raw)
        self.assertNotIn(b"OMIT_", path.read_bytes())
        return path

    def test_identification_is_limited_to_selected_log_names(self):
        for name, kind in (("auth.log.2.gz", unix.AUTH), ("secure-20250201.gz", unix.AUTH),
                           ("wtmp.gz", unix.SESSIONS), ("btmp.0.gz", unix.SESSIONS),
                           ("dpkg.log.11.gz", unix.DPKG)):
            self.assertEqual(unix.identify((name,)), kind)
        for name in ("custom.gz", "auth.log.2.gz.gz", "btmp.1.gz.txt", "secure.gz.old", "wtmp.zip",
                     "dpkg.log.1.xz", "dpkg.log.1.GZ", "lastlog.gz", "bad.service.gz", "auth.log.gz.1"):
            self.assertIsNone(unix.identify(("var", "log", name)))

    def test_original_hash_and_decoded_offsets_through_filters_findings_and_exports(self):
        text = FIRST + SECOND
        raw = packed(text)
        path = self.build({"var/log/auth.log.2.gz": raw})
        peer = self.build({"secure-20250201.gz": packed(FIRST)}, "other")
        before = path.read_bytes()
        with closing(readonly(path)) as db:
            source, = case.summary(db)["sources"]
            self.assertEqual((source["bytes"], source["sha256"], source["issues"]),
                             (len(raw), sha256(raw).hexdigest(), 0))
            query = dict(kind=unix.AUTH, time_scope="dated")
            dated, = timeline.page(db, query)["records"]
            local, = timeline.page(db, dict(query, time_scope="undated"))["records"]
            self.assertIsNone(local["time"])
            self.assertEqual(dated["time"], "2025-01-01T18:30:01.123456789Z")
            self.assertEqual(local["locator"], "Gzip · decoded log · Line 1 · byte offset 0")
            self.assertEqual(dated["locator"], f"Gzip · decoded log · Line 2 · byte offset {len(FIRST)}")
            fields = json.loads(dated["details"])
            self.assertEqual(fields["Decoded SHA-256"], sha256(text).hexdigest())
            self.assertEqual(fields["Decoded bytes"], len(text))
            self.assertEqual(fields["Recorded timestamp"], SECOND.split()[0].decode())
            self.notes.save(path, dated["id"], "Confirm rotation")
            for fmt in ("csv", "json"):
                data = b"".join(timeline.export(db, query, fmt))
                self.assertNotIn(b"OMIT_", data)
                self.assertIn(sha256(raw).hexdigest().encode(), data)
                self.assertIn(sha256(text).hexdigest().encode(), data)
                self.assertIn(b"decoded log", data)
                self.assertNotIn(b"Line 1", data)
        self.assertEqual(len(investigation.scan([path, peer], "linux", "River")["records"]), 3)
        cases = [path, peer]
        query = {"scope": "findings"}
        page = combined.page(cases, query, lambda _: self.notes)
        self.assertEqual(len(page["records"]), 1)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(cases, query, lambda _: self.notes, fmt, page["fingerprint"]))
            for key in (b"Confirm rotation", b"auth.log.2.gz", b"decoded log", b"Line 2", sha256(raw).hexdigest().encode()):
                self.assertIn(key, data)
            self.assertNotIn(b"OMIT_", data)
        self.assertEqual(path.read_bytes(), before)

    def test_ext4_compressed_package_history(self):
        raw = packed(sample_unix.DPKG)
        disk = sample_ext4.image(payload=raw, name=b"dpkg.log.4.gz", directory=b"log")
        src, dest = self.root / "system.raw", self.root / "system.sqlite"
        src.write_bytes(disk)
        case.build(src, dest)
        self.assertEqual(src.read_bytes(), disk)
        with closing(readonly(dest)) as db:
            records = timeline.page(db, {"kind": unix.DPKG, "time_scope": "undated"})["records"]
            self.assertEqual(len(records), 2)
            for row in records:
                self.assertEqual(row["sha256"], sha256(raw).hexdigest())
                fields = json.loads(row["details"])
                self.assertEqual(fields["Inode"], 11)
                self.assertEqual(fields["Compression"], "gzip")
                self.assertIn("Inode byte offset", fields)
                self.assertIn("decoded log", row["locator"])
        self.assertNotIn(b"OMIT_", dest.read_bytes())

    def test_accounting_roles_and_validated_clock_marker_coordinates(self):
        pair = packed(sample_unix.CLOCK_PAIR)
        login = sample_unix.wtmp(7, 120).replace(b"OMIT_TOKEN", bytes(10))
        path = self.build({"wtmp-20250131.gz": pair, "btmp.3.gz": packed(login),
                           "wtmp.2.gz": packed(login + b"short")})
        args = {"scope": "wtmp"}
        with closing(readonly(path)) as db:
            actions = dict(db.execute("SELECT s.path,e.action FROM sources s JOIN events e ON s.id=e.source_id"))
            self.assertEqual(actions["btmp.3.gz"], "Failed login recorded")
            self.assertEqual(actions["wtmp.2.gz"], "Login recorded")
            warnings, = db.execute("SELECT warnings FROM sources WHERE path='wtmp.2.gz'").fetchone()
            self.assertIn("Gzip · decoded log · Record 2 · byte offset 384", json.loads(warnings)[0])
            row, = clock.page(db, args)["records"]
            self.assertEqual(row["delta_seconds"], "-300.000001")
            self.assertEqual(row["current_locator"], "Gzip · decoded log · Record 2 · byte offset 384")
            for fmt in ("csv", "json"):
                data = b"".join(clock.export(db, args, fmt))
                self.assertIn(sha256(pair).hexdigest().encode(), data)
                self.assertIn(b"decoded log", data)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE events SET locator='Record 1 · byte offset 0' WHERE id=?", (row["previous_id"],))
        with closing(readonly(path)) as db:
            self.assertEqual(clock.page(db, args)["counts"]["paired"], 0)

    def test_no_partial_results_or_cross_member_records(self):
        valid = packed(FIRST)
        bad = [valid[:-1], valid[:-8] + bytes(8), valid[:-4] + bytes(4),
               valid + packed(SECOND), valid + b"trailing", FIRST, b"", packed(FIRST)[:7]]
        files = {f"secure.{i}.gz": data for i, data in enumerate(bad)}
        files["auth.log.2.gz"] = packed(SECOND)
        path = self.build(files)
        with closing(readonly(path)) as db:
            sources = case.summary(db)["sources"]
            self.assertEqual(len(sources), len(files))
            for s in sources:
                self.assertEqual(s["sha256"], sha256(files[s["path"]]).hexdigest())
                self.assertEqual(s["n"], int(s["path"] == "auth.log.2.gz"))
                if not s["n"]:
                    self.assertIn("No records indexed", s["warnings"])

    def test_bounded_inflation_integrity_and_cancellation(self):
        def decode(raw, progress, digest=None):
            return gzip_logs.decode(BytesIO(raw), len(raw), digest or sha256(raw).hexdigest(), progress)

        limit = gzip_logs._BLOCK
        raw = packed(bytes(limit))
        with patch.object(gzip_logs, "MAX_LOG", limit), patch.object(gzip_logs, "MAX_TOTAL", limit):
            progress = case._Progress()
            with decode(raw, progress)[0] as decoded:
                self.assertEqual(decoded.read(), bytes(limit))
            with self.assertRaisesRegex(ValueError, "budget"):
                decode(raw, progress)
            progress = case._Progress()
            progress.gzip_remaining -= 1
            with self.assertRaisesRegex(ValueError, "budget"):
                decode(raw, progress)
        with patch.object(gzip_logs, "MAX_LOG", limit-1), self.assertRaisesRegex(ValueError, "Decoded gzip"):
            decode(raw, case._Progress())
        with patch.object(gzip_logs, "MAX_INPUT", len(raw)-1), self.assertRaisesRegex(ValueError, "input exceeds"):
            decode(raw, case._Progress())
        with self.assertRaisesRegex(ValueError, "changed"):
            decode(raw, case._Progress(), "0"*64)
        progress = case._Progress()
        with patch.object(progress, "check", side_effect=[None, None, case.ImportCancelled]), \
                self.assertRaises(case.ImportCancelled):
            decode(packed(bytes(limit*5)), progress)
        self.assertLess(progress.gzip_remaining, gzip_logs.MAX_TOTAL)

    def test_aggregate_expansion_budget_covers_all_files(self):
        with patch.object(gzip_logs, "MAX_TOTAL", len(FIRST)):
            path = self.build({"secure.1.gz": packed(FIRST), "secure.2.gz": packed(FIRST)})
        with closing(readonly(path)) as db:
            sources = case.summary(db)["sources"]
            self.assertEqual(sorted(s["n"] for s in sources), [0, 1])
            self.assertTrue(any("budget" in s["warnings"] for s in sources))
