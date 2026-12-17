"""Check collection boundaries and disclosure of Zone.Identifier evidence."""
import json
import os
from hashlib import sha256
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, readers, sample, timeline, zone, zone_ntfs


DATA = b"[ZoneTransfer]\nZoneId=3\nHostUrl=https://files.invalid/info?q=private\n"


class ZoneImportTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory()))
        self.root = self.parent / "input"
        self.root.mkdir()
        self.out = self.parent / "result.sqlite"

    def build(self, **kwargs):
        report = case.build(self.root, self.out, **kwargs)
        self.db = sqlite3.connect(self.out)
        self.addCleanup(self.db.close)
        self.assertEqual(list(self.parent.glob(".strata-*")), [])
        self.assertFalse(self.db.execute("SELECT 1 FROM sqlite_schema WHERE name='queue'").fetchone())
        return [s for s in report["sources"] if s["kind"] == case.ZONE]

    def test_export_is_independent_even_for_equal_names(self):
        files = ("Dept/One.doc.Zone.Identifier", "Team/One.doc.Zone.Identifier")
        for label in files:
            path = self.root / label
            path.parent.mkdir()
            path.write_bytes(DATA)
        (path.parent / "One.doc").write_bytes(b"not a supplied artifact")
        sources = self.build()
        self.assertEqual({s["path"] for s in sources}, set(files))
        self.assertEqual({s["sha256"] for s in sources}, {sha256(DATA).hexdigest()})
        rows = timeline.page(self.db, {"zone_id": "3"})["records"]
        self.assertEqual(len({r["entity"] for r in rows}), 2)
        for row in rows:
            data = json.loads(row["details"])
            self.assertEqual(data["Stream storage"], "Export")
            self.assertNotIn("Target path", data)
            self.assertTrue(row["entity"].startswith("zone:"))
            self.assertIsNone(row["time"])
        selection = assistant.preview(self.out, None, {"scope": "timeline", "filters": {"zone_id": "3"}})
        self.assertNotIn("files.invalid", json.dumps(selection))
        self.assertNotIn("Team", json.dumps(selection))
        with self.assertRaises(ValueError):
            assistant.preview(self.out, None, {"scope": "timeline", "filters": {"zone_id": ""}})

    @unittest.skipIf(os.name == "nt", "Literal colons and symlink fixture require POSIX")
    def test_explicit_exports_only(self):
        (self.root / "x:Zone.Identifier:$DATA").write_bytes(DATA)
        (self.root / "not-a-stream").write_bytes(DATA)
        (self.root / "y.Zone.Identifier").symlink_to(self.root / "not-a-stream")
        (self.root / ".Zone.Identifier").write_bytes(DATA)
        stream, = self.build()
        self.assertEqual(stream["path"], "x:Zone.Identifier:$DATA")
        self.assertEqual(stream["n"], 1)

    def test_oversize_not_hashed_as_if_complete(self):
        (self.root / "bad.Zone.Identifier").write_bytes(DATA.ljust(zone.LIMIT + 1, b" "))
        source, = self.build()
        self.assertEqual((source["bytes"], source["n"], source["sha256"]), (zone.LIMIT + 1, 0, None))
        self.assertIn("64 KiB", source["warnings"])

    def test_changed_mft_discards_pending_streams(self):
        path = self.root / "$MFT"
        path.write_bytes(sample.file_record(0, "a.bin", "08:00:00", zone=DATA))
        def changed(*args, **kwargs):
            readers.mft(*args, **kwargs)
            st = path.stat()
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 10**10))
        with patch.dict(case.READERS, {"MFT": changed}):
            self.assertFalse(self.build())
        self.assertIn("changed", self.db.execute("SELECT warnings FROM sources").fetchone()[0])
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0], 0)

    def test_multiple_names_have_one_stream_and_no_asserted_path(self):
        def hardlink(f, emit, warn, *, check, zone_sink, list_sink):
            for name in ("one.txt", "two.txt"):
                emit(name, "File record snapshot", "FILE 23", {"Directory": False, "In use": True,
                     "Parent reference": "5:1"}, identity="23:2")
            zone_sink(zone_ntfs.Candidate("23:2", "FILE 23", "one.txt", len(DATA), DATA))
        (self.root / "$MFT").write_bytes(b"fixture")
        with patch.dict(case.READERS, {"MFT": hardlink}):
            stream, = self.build()
        self.assertEqual(stream["n"], 1)
        row, = timeline.page(self.db, {"activity": "zone"})["records"]
        fields = json.loads(row["details"])
        self.assertNotIn("Target path", fields)
        self.assertIn("Several", fields["Path limitation"])

    def test_staging_queue_preserves_late_records_and_repeated_digest(self):
        def many(f, emit, warn, *, check, zone_sink, list_sink):
            for i in range(10_006):
                ref = f"{i+6}:1"
                name = f"file{i}.bin"
                emit(name, "File record snapshot", f"FILE {i+6}", {"In use": True, "Directory": False,
                     "Parent reference": "5:1"}, identity=ref)
                zone_sink(zone_ntfs.Candidate(ref, f"FILE {i+6}", name, len(DATA), DATA))
        (self.root / "$MFT").write_bytes(b"fixture")
        with patch.dict(case.READERS, {"MFT": many}):
            sources = self.build()
        self.assertEqual(len(sources), 10_006)
        self.assertEqual(sum(s["issues"] for s in sources), 0)
        row, = timeline.page(self.db, {"zone_id": "3", "reference": "10011:1"})["records"]
        self.assertEqual(json.loads(row["details"])["Target path"], r"\file10005.bin")
