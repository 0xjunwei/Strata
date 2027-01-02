"""Current APFS symlink records and comparison with ext4. Synthetic image bytes only."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import apfs, apfs_links, assistant, case, combined, disk_links, investigation, manager, notebook
from strata import report, sample_apfs as sample, sample_ext4, timeline

QUERY = {"activity": "disk-links"}
TARGET = b"../example.service"
LINK = "/LaunchAgents/review.plist"


def build(root, raw, label, volume=None):
    image = root / (label+".raw")
    image.write_bytes(raw)
    path = image.with_suffix(".sqlite")
    case.build(image, path, title=label, volume=volume)
    return path


def scan(paths, key="", **kw):
    return investigation.scan(paths, "disk-links", key, **kw)


def attribute(raw=TARGET+b"\0", name=apfs_links.NAME, flags=6, number=17):
    return number, name, pack("<HH", flags, len(raw)) + raw


class ApfsLinks(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_payload_hash_target_hash_and_checkpoint_are_distinct_citations(self):
        for i, target in enumerate((TARGET, b"../\xff% \n", b"/etc/./config", b"//abc", b" <path> ")):
            for nul in (False, True):
                raw = target + (b"\0" if nul else b"")
                data = sample.symlink(raw, hashed=nul)
                path = build(self.root, data, f"test-{i}-{nul}")
                item, = scan([path], LINK)["records"]
                d = item["details"]
                self.assertIsNone(item["time"])
                self.assertEqual(item["sha256"], sha256(data).hexdigest())
                self.assertEqual(d["Hash scope"], "APFS container partition")
                self.assertEqual(d["Filesystem UUID"], sample.UUID_TEXT)
                self.assertEqual((d["Volume XID"], d["Checkpoint XID"]), ("7", "7"))
                self.assertEqual(d["Target terminator"], "NUL" if nul else "Absent")
                self.assertEqual(d["Attribute SHA-256"], sha256(raw).hexdigest())
                self.assertEqual(d["Target SHA-256"], sha256(target).hexdigest())
                self.assertEqual(bytes.fromhex(d["Target bytes (hex)"]), target)
                self.assertEqual(d["Target form"], "Absolute" if target.startswith(b"/") else "Relative")
                if i == 1:
                    self.assertEqual(d["Stored target"], "../%FF%25%20%0A")
                pos = int(d["Attribute value offset"])
                self.assertEqual(data[pos:pos+4], pack("<HH", 6, len(raw)))
                self.assertEqual(d["Target container byte"], str(pos+4))
                self.assertTrue(item["locator"].endswith(f"com.apple.fs.symlink · container byte {pos} · payload +4"))
                self.assertEqual(data[pos+4:pos+4+len(raw)], raw)
                self.assertIn("Inode 17 · container byte "+d["Inode byte offset"], item["locator"])
                self.assertIn("parent inode 16 · directory record "+d["Directory entry offset"], item["locator"])
                self.assertEqual(len(investigation.scan([path], "apfs", LINK)["records"]), 5)
                self.assertEqual(investigation.scan([path], "ext4-links")["records"], [])

    def test_match_target_bytes_per_case_and_per_name_without_link_resolution(self):
        paths = [build(self.root, sample.symlink(other_link=1), "first"),
                 build(self.root, sample_ext4.symlink(TARGET), "second"),
                 build(self.root, sample.symlink(b"/example.service"), "third")]
        digest = sha256(TARGET).hexdigest()
        matches = scan(paths, digest.upper())["records"]
        self.assertEqual([r["case_index"] for r in matches], [0, 0, 1])
        self.assertEqual({r["path"] for r in matches[:2]}, {LINK, "/alias.bin"})
        self.assertEqual(len({r["locator"] for r in matches}), 3)
        self.assertEqual(len({r["details"]["Attribute value offset"] for r in matches[:2]}), 1)
        for row in matches:
            self.assertEqual(row["details"]["Identical target bytes in results"], "A × 2 · B × 1")
            self.assertEqual(row["details"]["Matching link rows"], 3)
        self.assertEqual(scan(paths, sha256(TARGET+b"\0").hexdigest())["records"], [])
        self.assertEqual([r["details"]["Matching link rows"] for r in scan(paths, LINK)["records"]], [1, 1])
        self.assertEqual(scan(paths, "/example.service")["records"], [])
        with self.assertRaisesRegex(ValueError, "undated"):
            scan(paths, start="2025-03-04T00:00:00")
        with self.assertRaises(ValueError):
            scan(paths, "../example.service")

    def test_unavailable_attributes_keep_link_metadata_without_target(self):
        for i, (attrs, issue) in enumerate((
                ([], "Missing symlink attribute"),
                ([attribute(), attribute(b"OMIT_EXTRA")], "Duplicate symlink attributes"),
                ([attribute(name=apfs_links.NAME[:-1])], "Malformed symlink attribute"),
                ([attribute(b"OMIT\0MORE")], "Invalid symlink payload"),
                ([attribute(b"\0")], "Invalid symlink payload"),
                ([attribute(b"")], "Malformed symlink attribute"),
                ([attribute(flags=1)], "Unsupported symlink storage"),
                ([attribute(flags=2)], "Unsupported symlink storage"),
                ([attribute(flags=7)], "Unsupported symlink storage"),
                ([attribute(number=16)], "Missing symlink attribute"),
                ([attribute(name=b"com.apple.fs.firmlink\0")], "Missing symlink attribute"))):
            raw = sample.image(symbolic=True, attributes=attrs)
            path = build(self.root, raw, f"test-{i}")
            result = scan([path])
            item, = result["records"]
            self.assertGreater(result["cases"][0]["warnings"], 0)
            self.assertEqual(item["details"]["Link status"], issue)
            self.assertNotIn("Target SHA-256", item["details"])
            self.assertNotIn("Matching link rows", item["details"])
            self.assertNotIn("OMIT", str(result))
            self.assertEqual(scan([path], sha256(TARGET).hexdigest())["records"], [])
            with closing(manager.readonly(path)) as db:
                self.assertNotIn("OMIT", str(db.execute("SELECT warnings FROM sources").fetchall()))

    def test_regular_inode_conflicting_entry_and_budget_limits(self):
        regular = build(self.root, sample.image(attributes=[attribute()]), "regular")
        self.assertEqual(scan([regular])["records"], [])
        conflict = build(self.root, sample.symlink(entry_type=8), "conflict")
        self.assertEqual(scan([conflict])["records"][0]["details"]["Link status"], "Directory type conflict")
        with patch.object(disk_links, "BUDGET", len(TARGET)+1):
            path = build(self.root, sample.symlink(other_link=1), "budget")
        rows = scan([path])["records"]
        self.assertCountEqual([r["details"]["Link status"] for r in rows], ["Stored", "Link read limit reached"])
        with patch.object(apfs.Reader, "contents", side_effect=AssertionError("unexpected data stream")):
            for raw in (sample.symlink(), sample.image(entry_type=10), sample.symlink(target=29)):
                apfs.read(io.BytesIO(raw), lambda *a, **kw: None, lambda _: None, check=lambda: None,
                          artifact=lambda *a, **kw: self.fail("No linked file parsing"), volume_uuid=sample.UUID_TEXT)

    def test_select_volume_and_recheck_saved_metadata(self):
        raw = sample.symlink(second=True)
        path = build(self.root, raw, "first", volume=1)
        other = build(self.root, raw, "second", volume=2)
        self.assertEqual(scan([other])["records"], [])
        self.assertEqual(len(scan([path, other])["records"]), 1)
        with closing(sqlite3.connect(path)) as db:
            original, = db.execute("SELECT details FROM events WHERE action=?", (apfs_links.ACTION,)).fetchone()
            for change in ({"Target SHA-256": "0"*64}, {"Target bytes (hex)": "ff"}, {"Target terminator": "Absent"},
                           {"Target container byte": "10"}, {"Attribute bytes": False}, {"Attribute flags": "0x0002"},
                           {"Stored target": "/other"}, {"Directory type": 8}, {"Filesystem UUID": sample.SECOND},
                           {"Directory": True}, {"Mode": "0o100777"}, {"Checkpoint XID": "6"}, {"Inode": "99"},
                           {"Directory entry offset": 5}, {"Link status": "Missing symlink attribute"}, None):
                data = json.dumps({**json.loads(original), **change}) if change else original[:-1]+',"Inode":"17"}'
                db.execute("UPDATE events SET details=? WHERE action=?", (data, apfs_links.ACTION))
                db.commit()
                result = scan([path])
                self.assertEqual(result["records"], [])
                self.assertEqual(result["cases"][0]["ambiguous"], 1)

    def test_timeline_owners_findings_exports_and_ai_masks(self):
        raw = sample.symlink()
        path = build(self.root, raw, "volume")
        peer = build(self.root, sample_ext4.symlink(), "ext4")
        before = path.read_bytes()
        notes = notebook.Notebook(self.root / "notes")
        paths = [path, peer]
        query = dict(QUERY, inode_owner="UID 0")
        result = scan(paths)
        rows = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual(json.loads(rows[0]["details"]), result["records"][0]["details"])
        inventory = investigation.scan([path], "disk-uids")["cases"][0]
        self.assertEqual((inventory["checked_clocks"], inventory["skipped_clocks"]), (12, 0))
        with closing(manager.readonly(path)) as db:
            item, = timeline.page(db, query)["records"]
            self.assertEqual(timeline.histogram(db, query)["undated"], 1)
            self.assertEqual(timeline.page(db, dict(query, time_scope="dated"))["total"], 0)
            self.assertEqual(timeline.page(db, dict(query, inode_owner="UID 1"))["total"], 0)
            notes.save(path, item["id"], "Compare the volume")
            digest = sha256(TARGET).hexdigest()
            self.assertIn(digest.encode(), report.render(notes.report(path)))
            for scope in ("timeline", "findings"):
                preview = assistant.preview(path, notes, dict(scope=scope, filters=query, paths=True, details=True))
                for term in (LINK, TARGET.decode(), TARGET.hex(), digest, sha256(TARGET+b"\0").hexdigest()):
                    self.assertNotIn(term, json.dumps(preview))
            self.assertEqual(len(combined.page(paths, query, lambda _: notes)["records"]), 2)
            findings = dict(query, scope="findings", detail=digest)
            page = combined.page(paths, findings, lambda _: notes)
            self.assertEqual(len(page["records"]), 1)
            for fmt in ("csv", "json"):
                export = b"".join(combined.export(paths, findings, lambda _: notes, fmt, page["fingerprint"]))
                self.assertIn(b"Compare the volume", export)
                for blob in (export, b"".join(timeline.export(db, query, fmt))):
                    for value in (digest, "Attribute SHA-256", "Target container byte", sample.UUID_TEXT,
                                  "Volume XID", "Checkpoint XID", TARGET.hex(), LINK, sha256(raw).hexdigest()):
                        self.assertIn(value.encode(), blob)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(path.with_suffix(".raw").read_bytes(), raw)
