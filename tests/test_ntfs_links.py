"""Resident NTFS reparse fixtures. No host links or mounted volumes."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, investigation, manager, notebook, ntfs_links, report, sample, timeline

TARGET = r"\??\C:\Synthetic\Archive"
LABEL = r"D:\Displayed"
DIGEST = sha256(sample.wide(TARGET)).hexdigest()
QUERY = {"activity": "ntfs-links"}


def image(*blocks):
    return (sample.file_record(0, "$MFT", "10:00:00") + bytes(4096)
            + sample.file_record(5, ".", "10:00:00", seq=1, directory=True) + b"".join(blocks))


def build(root, name, *blocks):
    folder = root / name
    folder.mkdir()
    (folder / "$MFT").write_bytes(image(*blocks))
    path = root / (name+".sqlite")
    case.build(folder, path, title=name)
    return path


def link(index=6, target=TARGET, label=LABEL, **kwargs):
    return sample.reparse_record(index, target, label, **kwargs)


def scan(paths, value="", **kw):
    return investigation.scan(paths, "ntfs-links", value, **kw)


class ReparseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_both_name_orders_mount_and_relative_sector_fixups(self):
        for i, (target, label, kwargs) in enumerate((
                (TARGET, LABEL, {}), (TARGET, LABEL, dict(mount=True, reverse=True)),
                (r"..\other", "", dict(relative=True)), ("\\??\\C:\\" + "界"*142, "😀", dict(reverse=True)),
                ("a\u202eb", "a  b", dict(relative=True)))):
            block = link(target=target, label=label, **kwargs)
            path = build(self.root, str(i), block)
            item, = scan([path], "6:3")["records"]
            self.assertIsNone(item["time"])
            self.assertEqual(item["sha256"], sha256(image(block)).hexdigest())
            self.assertEqual(item["locator"], "FILE 6 · offset 6144")
            self.assertEqual(item["historical_path"], r"\Alias")
            self.assertEqual(item["reference"], "ntfs:6:3")
            data = item["details"]
            self.assertEqual(data["Parent reference"], "5:1")
            self.assertEqual(data["Target form"], ("Absolute", "Mount point", "Relative", "Absolute", "Relative")[i])
            self.assertEqual(data["Target SHA-256"], sha256(sample.wide(target)).hexdigest())
            # Restore both sector tails before comparing the value and name bytes.
            restored = bytearray(block)
            restored[510:512], restored[1022:1024] = block[50:52], block[52:54]
            pos = int(data["Reparse value offset"]) - 6144
            self.assertEqual(data["Attribute offset"]+24, pos)
            self.assertEqual(data["Reparse SHA-256"], sha256(restored[pos:pos+data["Reparse bytes"]]).hexdigest())
            for key, offset, text in (("Target", "Substitute", target), ("Print", "Print", label)):
                at = int(data["Path buffer offset"])-6144+data[offset+" offset"]
                self.assertEqual(restored[at:at+len(sample.wide(text))], sample.wide(text))
                self.assertEqual(data[key+" bytes (hex)"], sample.wide(text).hex())
            if i == 4:
                self.assertEqual(data["Target display"], "Hex bytes")
                self.assertNotIn(target, str(item))
            else:
                self.assertEqual((data["Substitute name"], data["Print name"]), (target, label))

    def test_reject_malformed_names_flags_and_ambiguous_attributes(self):
        data = pack("<4HI", 0, 8, 8, 0, 1) + sample.wide("OMIT")
        buf = pack("<IHH", ntfs_links.SYMLINK, len(data), 0) + data

        def changed(pos, raw):
            return buf[:pos] + raw + buf[pos+len(raw):]

        for i, kwargs in enumerate((
                {"point": buf[:-1]}, {"point": changed(8, b"\1")},
                {"point": changed(10, b"\xff")}, {"point": changed(12, pack("<HH", 2, 4))},
                {"point": changed(16, b"\2")}, {"point": changed(20, b"\0\0")},
                {"point": changed(20, b"\0\xd8")}, {"point": changed(0, pack("<I", 0x8000001B))},
                {"flags": 0}, {"mount": True, "directory": False},
                {"extra": sample._resident(192, buf, 4)}, {"extra": sample._resident(128, b"x", 3)})):
            with self.subTest(i=i):
                path = build(self.root, str(i), link(**kwargs), link(7, name="Later"))
                result = scan([path])
                omitted, later = result["records"]
                self.assertIn(omitted["details"]["Reparse status"], ntfs_links.ISSUES)
                self.assertNotIn("Target SHA-256", omitted["details"])
                self.assertNotIn("Matching link rows", omitted["details"])
                self.assertNotIn("OMIT", str(omitted))
                self.assertEqual(later["details"]["Target SHA-256"], DIGEST)
                self.assertEqual([r["reference"] for r in scan([path], DIGEST)["records"]], ["ntfs:7:3"])

    def test_truncated_header_does_not_hide_following_file(self):
        broken = link(point=pack("<IHH", ntfs_links.SYMLINK, 12, 0)[:7])
        path = build(self.root, "truncated", broken, link(7, name="Later"))
        with closing(manager.readonly(path)) as db:
            warnings, = db.execute("SELECT warnings FROM sources WHERE kind='MFT'").fetchone()
            self.assertIn("FILE 6: Incomplete or invalid FILE record or attribute", warnings)
        self.assertEqual([r["reference"] for r in scan([path])["records"]], ["ntfs:7:3"])

    def test_unallocated_record_and_per_name_limit(self):
        unused = link()
        pack_into("<H", unused, 22, 0)
        path = build(self.root, "unused", unused)
        item, = scan([path])["records"]
        self.assertEqual(item["details"]["Reparse status"], "Unsupported FILE or attribute list")
        with patch.object(ntfs_links, "BUDGET", 120):
            path = build(self.root, "limit", link(alias="Another"))
        first, second = scan([path])["records"]
        self.assertEqual(first["details"]["Reparse status"], "Stored")
        self.assertEqual(second["details"]["Reparse status"], "Reparse read limit reached")

    def test_compare_exact_bytes_not_display_text_or_file_identity(self):
        paths = [build(self.root, "first", link(alias="Another")), build(self.root, "second", link(mount=True, label="")),
                 build(self.root, "third", link(target=TARGET.lower()))]
        rows = scan(paths, DIGEST.upper())["records"]
        self.assertEqual([r["case_index"] for r in rows], [0, 0, 1])
        self.assertEqual({r["path"] for r in rows}, {"Alias", "Another"})
        self.assertEqual(len({r["details"]["Name attribute offset"] for r in rows[:2]}), 2)
        for r in rows:
            self.assertEqual(r["details"]["Identical target bytes in results"], "A × 2 · B × 1")
        self.assertEqual(len(scan(paths, "6:3")["records"]), 4)
        self.assertEqual(scan(paths, "6:4")["records"], [])
        self.assertEqual(scan(paths, sha256(sample.wide(LABEL)).hexdigest())["records"], [])
        for term in ("6", "6:0", "6:65536", "281474976710656:1", LABEL):
            with self.assertRaises(ValueError):
                scan(paths, term)
        with self.assertRaisesRegex(ValueError, "undated"):
            scan(paths, start="2026-01-01T00:00:00")

    def test_malformed_case_data_excluded_from_comparisons(self):
        path = build(self.root, "forged", link())
        with closing(sqlite3.connect(path)) as db:
            original, = db.execute("SELECT details FROM events WHERE name='Alias'").fetchone()
            for change in ({"Substitute name": "other"}, {"Print name": "other"}, {"Target bytes (hex)": "00"},
                           {"Reparse tag": "0xA0000003"}, {"Target SHA-256": "f"*64}, {"Target form": "Relative"},
                           {"Path buffer offset": "0"}, {"Attribute offset": 6}, {"Symlink flags": True},
                           {"Reparse value offset": "6144"}, {"In use": False}, {"FILE reference": "6:4"}, {"Print offset": 2}, None):
                raw = json.dumps({**json.loads(original), **change}) if change else original[:-1]+',"Print name":"x"}'
                db.execute("UPDATE events SET details=? WHERE name='Alias'", (raw,))
                db.commit()
                result = scan([path])
                self.assertEqual(result["records"], [])
                self.assertEqual(result["cases"][0]["ambiguous"], 1)

    def test_timeline_filters_findings_exports_and_ai(self):
        path = build(self.root, "first", link())
        second = build(self.root, "second", link(mount=True))
        paths = [path, second]
        original = path.read_bytes()
        book = notebook.Notebook(self.root/"notes")
        result = scan(paths)
        rows = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual(json.loads(rows[0]["details"]), result["records"][0]["details"])
        with closing(manager.readonly(path)) as db:
            self.assertEqual(timeline.page(db, {"activity": "snapshot"})["total"], 3)
            self.assertEqual(timeline.histogram(db, QUERY)["undated"], 1)
            self.assertEqual(timeline.page(db, dict(QUERY, time_scope="dated"))["total"], 0)
            self.assertEqual(timeline.page(db, dict(QUERY, reference="6:4"))["total"], 0)
            item, = timeline.page(db, dict(QUERY, reference="6:3", detail=DIGEST))["records"]
            book.save(path, item["id"], "Verify parent")
            self.assertIn(DIGEST.encode(), report.render(book.report(path)))
            for scope in ("timeline", "findings"):
                preview = assistant.preview(path, book, dict(scope=scope, filters=QUERY, paths=True, details=True))
                self.assertIn("[NTFS reparse point]", json.dumps(preview))
                for value in ("Displayed", "Archive", DIGEST, sample.wide(TARGET).hex()):
                    self.assertNotIn(value, json.dumps(preview))
            self.assertEqual(len(combined.page(paths, QUERY, lambda _: book)["records"]), 2)
            query = dict(QUERY, scope="findings", detail=DIGEST)
            page = combined.page(paths, query, lambda _: book)
            self.assertEqual(len(page["records"]), 1)
            for fmt in ("csv", "json"):
                export = b"".join(combined.export(paths, query, lambda _: book, fmt, page["fingerprint"]))
                self.assertIn(b"Verify parent", export)
                for blob in (export, b"".join(timeline.export(db, QUERY, fmt))):
                    for field in (DIGEST, "Reparse SHA-256", "Path buffer offset", "FILE 6", "$SI CreationTime",
                                  sample.wide(TARGET).hex(), sample.wide(LABEL).hex(), item["sha256"]):
                        self.assertIn(field.encode(), blob)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual((self.root/"first"/"$MFT").read_bytes(), image(link()))
