"""Allocated symbolic links in synthetic ext4 images. Never create or open a host symlink."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from struct import pack_into
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, ext4, ext4_links, investigation, manager, notebook, report
from strata import sample_ext4 as sample, timeline

B = sample.BLOCK
POS = 4*B + 10*256
LINK = "/etc/systemd/system/default.target.wants/example.service"
SHORT = b"../example.service"
LONG = b"/usr/lib/systemd/system/" + b"demo-"*9 + b"example.service"
QUERY = {"activity": "ext4-links"}


def build(root, name, raw):
    image = root / (name+".raw")
    image.write_bytes(raw)
    dest = image.with_suffix(".sqlite")
    case.build(image, dest, title=name)
    return dest


def scan(paths, value="", **kw):
    return investigation.scan(paths, ext4_links.MODE, value, **kw)


class Ext4Links(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_boundary_storage_offsets_hash_and_original_inode_clocks(self):
        for i, target in enumerate((b"/", SHORT, b"x"*59, b"x"*60, LONG, b"/"+b"t"*(B-2))):
            with self.subTest(size=len(target)):
                raw = sample.symlink(target)
                path = build(self.root, str(i), raw)
                item, = scan([path], LINK)["records"]
                d = item["details"]
                self.assertEqual(item["sha256"], sha256(raw).hexdigest())
                self.assertIsNone(item["time"])
                self.assertEqual(d["Link storage"], "Inode i_block" if len(target) < 60 else "Single extent")
                self.assertEqual(d["Target form"], "Absolute" if target.startswith(b"/") else "Relative")
                self.assertEqual(d["Target length (bytes)"], len(target))
                self.assertEqual(d["Target bytes (hex)"], target.hex())
                self.assertEqual(d["Target SHA-256"], sha256(target).hexdigest())
                self.assertEqual(d["Stored target"], target.decode())
                offset = int(d["Target volume byte"])
                self.assertEqual(offset, POS+40 if len(target) < 60 else B*6)
                self.assertEqual(raw[offset:offset+len(target)], target)
                self.assertEqual(item["locator"], f"Inode 11 · volume byte {POS} · i_block +40 · parent inode 15 entry +24")
                self.assertEqual(scan([path], d["Target SHA-256"].upper())["records"][0]["id"], item["id"])
                clocks = investigation.scan([path], "ext4", LINK)["records"]
                self.assertEqual(len(clocks), 4)
                self.assertTrue(all(c["time"] and "Stored target" not in c["details"] for c in clocks))
                inventory = investigation.scan([path], "disk-uids")["cases"][0]
                self.assertEqual((inventory["checked_clocks"], inventory["skipped_clocks"]), (24, 0))
                with closing(manager.readonly(path)) as db:
                    self.assertEqual(timeline.page(db, dict(QUERY, inode_owner="UID 0"))["total"], 1)
                    self.assertEqual(timeline.page(db, dict(QUERY, inode_owner="UID 1"))["total"], 0)
                    self.assertEqual(timeline.page(db, dict(QUERY, time_scope="undated"))["total"], 1)
                    self.assertEqual(timeline.page(db, dict(QUERY, start="2020-01-01T00:00:00"))["total"], 0)
                    self.assertEqual(timeline.histogram(db, QUERY)["undated"], 1)

    def test_single_extent_on_one_and_two_kib_volumes(self):
        # Repack a single-group fixture. The 1 KiB bitmap starts at block one.
        source = sample.symlink(LONG, directory=b"etc")
        for shift in (0, 1):
            bs = 1024 << shift
            first = int(bs == 1024)
            raw = bytearray(32*bs)
            raw[1024:2048] = source[1024:2048]
            pack_into("<III", raw, 1024+20, first, shift, shift)
            pack_into("<III", raw, (first+1)*bs, 3, 4, 5)
            pack_into("<H", raw, 3*bs, 0x1fff >> first)
            pack_into("<H", raw, 4*bs, 0xfff)
            raw[5*bs:5*bs+B] = source[4*B:5*B]
            for number, block in ((2, 10), (11, 11), (12, 12)):
                pos = 5*bs+(number-1)*256
                pack_into("<I", raw, pos+28, bs//512)
                pack_into("<I", raw, pos+60, block)
                raw[block*bs:(block+1)*bs] = source[(block-5)*B:(block-5)*B+bs]
                if number != 11:
                    pack_into("<I", raw, pos+4, bs)
                    pack_into("<H", raw, block*bs+28, bs-24)
            path = build(self.root, str(bs), raw)
            item, = scan([path])["records"]
            self.assertEqual(item["details"]["Target volume byte"], str(11*bs))
            self.assertEqual(item["details"]["Stored target"], LONG.decode())
            raw[3*bs+1] &= ~(1 << (3-first))
            path = build(self.root, "free"+str(bs), raw)
            item, = scan([path])["records"]
            self.assertEqual(item["details"]["Link status"], "Invalid extent or allocation")

    def test_unsafe_target_bytes_never_become_paths_or_share_a_digest(self):
        cases = []
        for i, (target, label) in enumerate(((b"../%FF", "../%FF"), (b"../\xff", "../%FF"),
                                           (b"../%FF\n", "../%25FF%0A"), (b" x ", "%20x%20"),
                                           ("a\u202eb".encode(), "a%E2%80%AEb"), (b"../..//./", "../..//./"))):
            path = build(self.root, str(i), sample.symlink(target))
            cases.append(path)
            item, = scan([path])["records"]
            fields = item["details"]
            self.assertEqual(fields["Stored target"], label)
            self.assertEqual(fields["Target display"], "Literal UTF-8" if i in (0, 5) else "Percent-escaped bytes")
            self.assertEqual(item["path"], LINK)
            self.assertEqual(fields["Target bytes (hex)"], target.hex())
        self.assertEqual(len(scan(cases)["records"]), 6)
        self.assertEqual(scan(cases, sha256(b"../\xff").hexdigest())["records"][0]["case_index"], 1)
        self.assertEqual(scan(cases, "/example.service")["records"], [])
        for key in ("../example.service", "0"*63, "g"*64):
            with self.assertRaises(ValueError):
                scan(cases, key)
        with self.assertRaisesRegex(ValueError, "undated"):
            scan(cases, end="2025-01-01T00:00:00")

    def test_bad_layouts_and_unallocated_blocks_omit_target_keep_observation(self):
        for i, (target, pos, fmt, value) in enumerate((
                (SHORT, POS+32, "I", ext4.ENCRYPTED), (SHORT, POS+32, "I", ext4.INLINE),
                (SHORT, POS+28, "I", 1), (SHORT, POS+104, "I", 1), (SHORT, POS+4, "I", 60),
                (LONG, POS+40, "H", 0), (LONG, POS+46, "H", 1), (LONG, POS+56, "H", 32769),
                (LONG, POS+60, "I", 3), (LONG, POS+60, "I", 4), (LONG, POS+60, "I", 1),
                (LONG, POS+52, "I", 1), (LONG, POS+60, "I", 33), (LONG, 2*B, "B", 63),
                (LONG, B+18, "H", 2), (LONG, POS+4, "I", B), (b"OMIT\x00MARKER", POS+32, "I", 0))):
            with self.subTest(index=i):
                raw = sample.symlink(target)
                pack_into("<"+fmt, raw, pos, value)
                path = build(self.root, str(i), raw)
                result = scan([path])
                self.assertEqual(result["cases"][0]["warnings"], 1)
                item, = result["records"]
                self.assertIn(item["details"]["Link status"], ext4_links.ISSUES)
                self.assertNotIn("Target bytes (hex)", item["details"])
                self.assertNotIn("Target SHA-256", item["details"])
                self.assertNotIn("OMIT", str(result))
                self.assertFalse(scan([path], sha256(target).hexdigest())["records"])
        with patch.object(ext4_links, "BUDGET", 1):
            path = build(self.root, "budget", sample.symlink(LONG))
            self.assertEqual(scan([path])["records"][0]["details"]["Link status"], "Link read limit reached")

    def test_never_parse_a_link_as_an_artifact_or_follow_a_target(self):
        for i, name in enumerate((b"auth.log", b"\xff.log")):
            raw = sample.symlink(b"../../var/log/auth.log", name=name, directory=b"var/log")
            rows, artifacts = [], []
            ext4.read(io.BytesIO(raw), lambda *a, **kw: rows.append(a), lambda _: None, check=lambda: None,
                      artifact=lambda *a, **kw: artifacts.append(a))
            self.assertEqual(artifacts, [])
            item, = [r for r in rows if r[1] == ext4_links.ACTION]
            self.assertEqual(item[3]["Link status"], "Uncertain directory entry" if i else "Stored")
        regular = build(self.root, "regular", sample.image())
        self.assertEqual(scan([regular])["records"], [])

    def test_inconsistent_stored_citations_are_excluded(self):
        path = build(self.root, "altered", sample.symlink())
        with closing(sqlite3.connect(path)) as db:
            raw, = db.execute("SELECT details FROM events WHERE action=?", (ext4_links.ACTION,)).fetchone()
            for change in ({"Target SHA-256": "0"*64}, {"Stored target": "/other"}, {"Size": False},
                           {"Target volume byte": "10"}, {"Target bytes (hex)": "00"}, {"Parent inode": 9},
                           {"Mode": "0o100644"}, {"Link status": "Target read failed"}, None):
                data = json.dumps({**json.loads(raw), **change}) if change else raw[:-1]+',"Size":18}'
                db.execute("UPDATE events SET details=? WHERE action=?", (data, ext4_links.ACTION))
                db.commit()
                result = scan([path])
                self.assertFalse(result["records"])
                self.assertEqual(result["cases"][0]["ambiguous"], 1)

    def test_case_and_combined_exports_findings_and_ai_exclusions(self):
        raw = sample.symlink(LONG)
        path = build(self.root, "first", raw)
        peer = build(self.root, "second", sample.symlink())
        before = path.read_bytes()
        paths = [path, peer]
        notes = notebook.Notebook(self.root / "notes")
        digest = sha256(LONG).hexdigest()
        result = scan(paths, digest)
        item, = result["records"]
        notes.save(path, item["id"], "Verify stored bytes")
        saved, = csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig")))
        self.assertEqual(json.loads(saved["details"]), item["details"])
        self.assertIn(digest.encode(), report.render(notes.report(path)))
        with closing(manager.readonly(path)) as db:
            for scope in ("timeline", "findings"):
                preview = assistant.preview(path, notes, dict(scope=scope, filters=QUERY, details=True, paths=True))
                for text in (digest, LONG.hex(), LONG.decode(), LINK):
                    self.assertNotIn(text, json.dumps(preview))
            self.assertEqual(len(combined.page(paths, QUERY, lambda _: notes)["records"]), 2)
            findings = dict(QUERY, detail=digest, scope="findings")
            page = combined.page(paths, findings, lambda _: notes)
            self.assertEqual([r["id"] for r in page["records"]], [item["id"]])
            for fmt in ("csv", "json"):
                body = b"".join(combined.export(paths, findings, lambda _: notes, fmt, page["fingerprint"]))
                self.assertIn(b"Verify stored bytes", body)
                for blob in (body, b"".join(timeline.export(db, QUERY, fmt))):
                    for value in (digest.encode(), LONG.hex().encode(), LONG, LINK.encode(), sha256(raw).hexdigest().encode()):
                        self.assertIn(value, blob)
        self.assertEqual(before, path.read_bytes())
        self.assertEqual(path.with_suffix(".raw").read_bytes(), raw)
