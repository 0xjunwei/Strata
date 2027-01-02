"""Synthetic case inventories only. Never open an original input during comparison."""
from contextlib import closing
import csv
from hashlib import sha256
from http.client import HTTPConnection
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import zipfile

from strata import case, combined, disk_compare, gpt, manager, sample_apfs, sample_ext4, sample_gpt, web
from tests.test_images import mbr, ntfs
from tests.test_vmdk import descriptor


def part(value, size=42):
    return {"sha256": value*64, "bytes": size, "name": "//invalid.example/OMIT_LABEL"}


class DiskComparison(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def manifest(self, name, parts=None, **fields):
        path = self.root / (name+".sqlite")
        with closing(sqlite3.connect(path)) as db:
            db.executescript("CREATE TABLE info(title,demo); INSERT INTO info VALUES ('OMIT_TITLE',0);"
                             "CREATE TABLE provenance(image);")
            if parts is not None:
                data = dict(parts=parts, format="E01") | fields
                db.execute("INSERT INTO provenance VALUES (?)", (json.dumps(data),))
            db.commit()
        return path

    def test_matching_range_keeps_gpt_warnings_and_case_letters(self):
        for fs, data in (("ntfs", ntfs()), ("ext4", sample_ext4.image()), ("apfs", sample_apfs.image())):
            with self.subTest(fs=fs):
                paths = []
                for label in ("clean", "checksum", "overlap"):
                    raw = sample_gpt.disk(data, overlap=label == "overlap")
                    if label == "checksum":
                        raw[1024+56:1024+68] = b"OMIT_CONTENT"
                    src = self.root/f"OMIT_{fs}_{label}.raw"
                    src.write_bytes(raw)
                    dest = src.with_suffix(".sqlite")
                    case.build(src, dest, hash_disk_range=True, title="OMIT_TITLE")
                    self.assertEqual(src.read_bytes(), raw)
                    src.rename(src.with_suffix(".moved"))
                    paths.append(dest)
                before = [p.read_bytes() for p in paths]
                result = disk_compare.compare(paths)
                self.assertEqual([e["gpt_status"] for e in result["cases"]],
                                 ["Checks passed", "Review required", "Review required"])
                self.assertEqual(result["cases"][1]["gpt_notes"],
                                 ["Primary entry array at byte 1024 · CRC-32 mismatch", "Entry arrays differ"])
                self.assertIn("Overlapping ranges · 2 slots affected", result["cases"][2]["gpt_notes"][0])
                for pair in result["comparisons"]:
                    self.assertEqual((pair["disk"], pair["range_hash"]), ("Different", "Matched"))
                    self.assertEqual(pair["selection"], "Matching volume metadata")
                    self.assertEqual(pair["right_gpt"], "Review required")
                for fmt in ("json", "csv"):
                    exported = disk_compare.export(result, fmt)
                    for marker in (b"OMIT_", str(self.root).encode(), sample_ext4.UUID_TEXT.encode(),
                                   sample_apfs.UUID_TEXT.encode()):
                        self.assertNotIn(marker, exported)
                    self.assertIn(b"Overlapping ranges", exported)
                    self.assertIn(b"CRC-32 mismatch", exported)
                rows = list(csv.DictReader(io.StringIO(exported.decode("utf-8-sig"))))
                self.assertEqual((rows[0]["left_gpt"], rows[0]["right_gpt"]), ("Checks passed", "Review required"))
                self.assertEqual(rows[0]["range_hash"], "Matched")
                b, = [row for row in rows if row["row"] == "Case" and row["case"] == "B"]
                self.assertEqual(b["gpt_notes"], " | ".join(result["cases"][1]["gpt_notes"]))
                self.assertEqual(before, [p.read_bytes() for p in paths])

    def test_gpt_summary_keeps_missing_and_untrusted_checks_separate_from_hashes(self):
        from copy import deepcopy

        raw = sample_gpt.disk(sample_ext4.image(), 4096)
        saved = gpt.inspect(io.BytesIO(raw), len(raw), 4096, lambda: None)
        old = deepcopy(saved)
        for n in (1, 3):
            del old["checks"][n]["layout"]
        delayed = gpt.inspect(io.BytesIO(raw), len(raw), 4096, lambda: None, defer_backup=True)
        for report in (old, saved, delayed):
            report["limits"] = "OMIT_LIMITS"
            report["checks"][0]["path"] = "OMIT_PATH"
        paths = [self.manifest("plain", [part("a")], disk_size=len(raw))]
        paths.extend(self.manifest(str(i), [part("a")], disk_size=len(raw), gpt=report)
                     for i, report in enumerate((old, saved, delayed)))
        result = disk_compare.compare(paths)
        self.assertEqual([e["gpt_status"] for e in result["cases"]],
                         ["Not recorded", "Partition checks unavailable", "Checks passed", "Backup deferred"])
        self.assertNotIn("OMIT_", json.dumps(result))
        for change in ({"status": "=OMIT_STATUS"}, {"checks": [None]*4}, {"disk_bytes": 0},
                       {"geometry": [True, 1]}, {"entry_arrays": "Different"}, {"shared_fields": []}):
            self.assertEqual(gpt.saved_summary({"disk_size": len(raw), "gpt": saved | change})[0],
                             "Invalid GPT metadata")
        for index, change in enumerate(({"stored": "OMIT_CRC"}, {"offset": "0"}, {"status": "Mismatch"},
                                        {"sha256": "f"*64}, {"layout": None}, {"copy": "=OMIT_COPY"},
                                        {"layout": saved["checks"][1]["layout"] | {"issues": [None]*6}},
                                        {"layout": saved["checks"][1]["layout"] |
                                         {"issues": [{"reason": "OMIT_REASON", "affected": 1}]}})):
            bad = deepcopy(saved)
            bad["checks"][1].update(change)
            invalid = self.manifest("bad"+str(index), [part("a")], disk_size=len(raw), gpt=bad)
            comparison = disk_compare.compare([paths[2], invalid])
            pair, = comparison["comparisons"]
            self.assertEqual(pair["right_gpt"], "Invalid GPT metadata")
            self.assertEqual(pair["physical"], "All inputs match in order")
            for fmt in ("json", "csv"):
                self.assertNotIn(b"OMIT_", disk_compare.export(comparison, fmt))

    def test_raw_and_zipped_disk_different_volumes_and_filtered_rows(self):
        raw = mbr(ntfs(), ntfs(99))
        disk, archive = self.root / "OMIT_IMAGE.dd", self.root / "OMIT.zip"
        disk.write_bytes(raw)
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("OMIT_MEMBER.raw", raw)
        a, b, c = paths = [self.root / (letter+".sqlite") for letter in "abc"]
        for src, db, v in ((disk, a, 1), (disk, b, 2), (archive, c, 1)):
            case.build(src, db, volume=v, title="OMIT_TITLE")
        disk.rename(self.root/"moved.dd")
        archive.rename(self.root/"moved.zip")
        before = [sha256(p.read_bytes()).digest() for p in paths]
        report = disk_compare.compare(paths)
        aa, bb, cc = report["cases"]
        self.assertEqual([c["volume"]["volume"] for c in report["cases"]], ["1", "2", "1"])
        self.assertNotEqual(aa["volume"]["offset"], bb["volume"]["offset"])
        self.assertEqual(aa["inputs"][0]["peer_cases"], ["B"])
        self.assertEqual(cc["disk"]["basis"], "Extracted ZIP member")
        self.assertEqual(cc["disk"]["sha256"], sha256(raw).hexdigest())
        ab, ac, bc = report["comparisons"]
        self.assertEqual(ab["physical"], "All inputs match in order")
        self.assertEqual([p["selection"] for p in (ab, ac, bc)],
                         ["Different ranges", "Same selection", "Different ranges"])
        for pair in (ac, bc):
            self.assertEqual((pair["shared_inputs"], pair["disk"]), (0, "Matched"))
        for fmt in ("json", "csv"):
            body = disk_compare.export(report, fmt)
            self.assertNotIn(b"OMIT", body)
            self.assertNotIn(self.root.name.encode(), body)
            self.assertIn(sha256(raw).hexdigest().encode(), body)
        rows = list(csv.DictReader(io.StringIO(disk_compare.export(report, "csv").decode("utf-8-sig"))))
        self.assertEqual([r["disk"] for r in rows if r["row"] == "Comparison"], ["Matched"]*3)
        self.assertEqual([r["peer_cases"] for r in rows if r["row"] == "Physical input"], ["B", "A", ""])
        self.assertEqual(combined.page(paths, {"q":"absent-string"}, None)["records"], [])
        self.assertEqual(len(combined.page(paths, {}, None)["records"]), 15)
        self.assertEqual(before, [sha256(p.read_bytes()).digest() for p in paths])

    def test_apfs_selection_uses_slots_and_uuids_without_exporting_identifiers(self):
        image = self.root / "OMIT_SOURCE.raw"
        image.write_bytes(sample_apfs.mixed_disk())
        paths = []
        for name, volume in zip("ABC", (1, 3, 3)):
            path = self.root / (name + ".sqlite")
            case.build(image, path, volume=volume, title="OMIT_TITLE")
            paths.append(path)
        image.unlink()
        # A previous selector for the same slot must not change the comparison.
        with closing(sqlite3.connect(paths[2])) as db:
            saved = json.loads(db.execute("SELECT image FROM provenance").fetchone()[0])
            saved["volume"] = 2
            db.execute("UPDATE provenance SET image=?", (json.dumps(saved),))
            db.commit()
        before = [p.read_bytes() for p in paths]
        result = disk_compare.compare(paths)
        self.assertEqual([c["volume"]["apfs_slot"] for c in result["cases"]], ["0", "1", "1"])
        self.assertEqual([p["disk"] for p in result["comparisons"]], ["Matched"]*3)
        self.assertEqual([p["selection"] for p in result["comparisons"]],
                         ["Different APFS volumes", "Different APFS volumes", "Same selection"])
        self.assertEqual([p.read_bytes() for p in paths], before)
        for fmt in ("csv", "json"):
            body = disk_compare.export(result, fmt)
            for secret in (sample_apfs.UUID_TEXT, sample_apfs.SECOND, "OMIT", self.root.name):
                self.assertNotIn(secret.encode(), body)
            for text in ("apfs_slot", "Different APFS volumes", "Same selection", "selection_basis"):
                self.assertIn(text.encode(), body)

    def test_selection_fails_closed_and_review_includes_comparison(self):
        common = dict(format="Raw", disk_size=8192, size=8192, offset=0, volume=1,
                      serial=sample_apfs.UUID_TEXT, filesystem="APFS", scheme="Standalone 1 · APFS slot 0")

        def write(name, **fields):
            return self.manifest(name, [part("b", 8192)], **(common | fields))

        a = write("a")
        for i, changes in enumerate(({"scheme": "=OMIT · APFS slot 0"}, {"scheme": "MBR 1 · APFS slot 100"},
                                     {"serial": None}, {"serial": "0"*36}, {"serial": "OMIT"},
                                     {"serial": "00000000-0000-0000-0000-000000000000"},
                                     {"offset": True}, {"size": 1}, {"shadow": {}}, {"filesystem": []})):
            with self.subTest(i=i):
                result = disk_compare.compare([a, write(str(i), **changes)])
                self.assertEqual(result["comparisons"][0]["selection"], "Unresolved")
                self.assertNotIn("OMIT", str(result))
        b = write("b", serial=sample_apfs.SECOND)
        c = write("c", scheme="Standalone 1 · APFS slot 1")
        d = write("d", filesystem="ext4")
        pairs = disk_compare.compare([a, b, c, d])["comparisons"]
        self.assertEqual([p["selection"] for p in pairs[:3]], ["Conflicting metadata"]*3)
        with patch.object(combined, "_stamps", return_value=[(1,), (2,)]):
            same = disk_compare.compare([a, write("same")])
            conflict = disk_compare.compare([a, b])
            self.assertEqual(same["cases"], conflict["cases"])
            self.assertNotEqual(same["fingerprint"], conflict["fingerprint"])

    def test_ext4_id_and_ntfs_shadow_selection(self):
        serial = "000000000000002A"

        def saved(name, **fields):
            values = dict(format="Raw", disk_size=8192, size=8192, volume=1, offset=0, serial=serial)
            return self.manifest(name, [part("b", 8192)], **(values | fields))

        shadow = dict(id=sample_apfs.UUID_TEXT, size=8192, filetime="116444736000000000",
                      created="1970-01-01T00:00:00.0000000Z")
        a = saved("a", shadow=shadow)
        cases = [a, saved("live"), saved("same", serial=serial.lower(), shadow=shadow),
                 saved("other", shadow=dict(shadow, id=sample_apfs.SECOND)),
                 saved("conflict", shadow=dict(shadow, size=4096)), saved("bad", shadow=dict(shadow, created=None)),
                 saved("wrong", serial="000000000000002B"), saved("empty", serial="0"*16)]
        result = disk_compare.compare(cases)
        self.assertEqual([p["selection"] for p in result["comparisons"][:7]],
                         ["Different views", "Same selection", "Different shadow copies", "Conflicting metadata",
                          "Unresolved", "Conflicting metadata", "Unresolved"])
        for fmt in ("csv", "json"):
            body = disk_compare.export(result, fmt)
            for value in (serial, serial.lower(), sample_apfs.UUID_TEXT, sample_apfs.SECOND, shadow["filetime"]):
                self.assertNotIn(value.encode(), body)
        paths = [saved("ext"+str(i), filesystem="ext4", serial=ident)
                 for i, ident in enumerate((sample_ext4.UUID_TEXT, sample_ext4.UUID_TEXT, sample_apfs.SECOND))]
        pairs = disk_compare.compare(paths)["comparisons"]
        self.assertEqual([p["selection"] for p in pairs], ["Same selection", "Conflicting metadata",
                                                          "Conflicting metadata"])

    def test_repeated_segment_counts_and_permutations(self):
        a, b, c = part("A"), part("b"), part("C")
        inventories = [[a, a, b], [b, a, a], [a, b, c], [part("a"), a, b]]
        paths = [self.manifest(str(i), entries) for i, entries in enumerate(inventories)]
        result = disk_compare.compare(paths)
        ab, ac, ad = result["comparisons"][:3]
        self.assertEqual((ab["physical"], ab["shared_inputs"]), ("Same inputs in different order", 3))
        self.assertEqual((ac["physical"], ac["shared_inputs"]), ("Some inputs match", 2))
        self.assertEqual(ad["physical"], "All inputs match in order")
        self.assertEqual(result["cases"][0]["inputs"][1]["peer_cases"], ["B", "C", "D"])
        self.assertTrue(all(p["disk"] == "Unavailable" and p["selection"] == "Not compared"
                            for p in result["comparisons"]))
        self.assertNotIn("OMIT", str(result))

    def test_descriptor_and_extents_do_not_supply_a_disk_hash(self):
        raw = mbr(ntfs())
        extent = self.root / "disk-flat.vmdk"
        extent.write_bytes(raw)
        src = self.root / "disk.vmdk"
        src.write_bytes(descriptor(f'RW {len(raw)//512} FLAT "disk-flat.vmdk" 0'))
        a, b = self.root / "a.sqlite", self.root / "b.sqlite"
        case.build(src, a)
        case.build(extent, b, fmt="raw")
        pair, = disk_compare.compare([a, b])["comparisons"]
        self.assertEqual((pair["shared_inputs"], pair["disk"]), (1, "Unavailable"))

    def test_ext4_and_apfs_and_empty_inventory(self):
        paths = [self.manifest("folder")]
        for name, raw in (("ext4", sample_ext4.image()), ("APFS", sample_apfs.image())):
            src = self.root / (name+".raw")
            src.write_bytes(raw)
            paths.append(src.with_suffix(".sqlite"))
            case.build(src, paths[-1])
        result = disk_compare.compare(paths)
        self.assertEqual(result["cases"][0]["status"], "No disk inventory")
        self.assertEqual([c["volume"]["filesystem"] for c in result["cases"][1:]], ["ext4", "APFS"])
        one, two, three = result["comparisons"]
        self.assertIsNone(one["shared_inputs"])
        self.assertEqual(two["physical"], "Unavailable")
        self.assertEqual(three["disk"], "Different")

    def test_inconsistent_untrusted_and_incomplete_hashes(self):
        paths = [self.manifest("raw", [part("a")], format="Raw", disk_size=42),
                 self.manifest("zip", [part("b")], format="ZIP (raw)", member=part("a"), disk_size=43),
                 self.manifest("bad", [part("a", True)]), self.manifest("wide", [part("a", 2**60)]),
                 self.manifest("extra", [part("b")]*1025), self.manifest("missing", [part("d"), {}]),
                 self.manifest("duplicate", [part("d")]), self.manifest("unknown", [part("x")])]
        with closing(sqlite3.connect(paths[6])) as db:
            db.execute('UPDATE provenance SET image=?', ('{"parts":[],"parts":[]}',))
            db.commit()
        result = disk_compare.compare(paths)
        self.assertEqual(len(result["comparisons"]), 28)
        self.assertIsNone(result["cases"][1]["disk"])
        self.assertEqual(result["cases"][3]["inputs"][0]["bytes"], str(2**60))
        self.assertEqual(result["comparisons"][2]["physical"], "Conflicting sizes for one hash")
        for index in (2, 4, 5, 6, 7):
            self.assertFalse(result["cases"][index]["inputs"])
            self.assertIsNone(result["comparisons"][index-1]["shared_inputs"])
        for selection in ([], paths[:1], [paths[0]]*2, paths+[paths[0]]):
            with self.assertRaises(ValueError):
                disk_compare.compare(selection)
        with patch.object(combined, "_stamps", side_effect=[[(1,)], [(2,)]]), self.assertRaises(ValueError):
            disk_compare.compare(paths[:2])

    def test_view_registry_and_reviewed_selection(self):
        a, b = self.root/"first.sqlite", self.root/"second.sqlite"
        for db, serial in ((a, 42), (b, 44)):
            src = db.with_suffix(".dd")
            src.write_bytes(mbr(ntfs(serial)))
            case.build(src, db, title="OMIT_TITLE")
        app = manager.Manager(self.root/"library", recent_limit=0)
        self.addCleanup(app.close)
        try:
            http, base = web.server(manager=app)
        except PermissionError:
            self.skipTest("Loopback unavailable")
        self.addCleanup(http.server_close)
        worker = Thread(target=http.serve_forever, args=(0.02,))
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(http.shutdown)
        first, second = (app.register(path, remember=False) for path in (a, b))
        peer = "?peer="+second.split("/")[1]

        def get(route, status=200):
            with closing(HTTPConnection("127.0.0.1", http.server_port, timeout=5)) as client:
                client.request("GET", urlsplit(base).path+first+"disk-comparison"+route)
                reply = client.getresponse()
                body = reply.read(4096)
                self.assertEqual(reply.status, status, body[:90])
                self.assertNotIn(b"OMIT", body)
                return body

        data = json.loads(get(peer))
        self.assertEqual(data["comparisons"][0]["selection"], "Not compared")
        query = peer+"&reviewed="+data["fingerprint"]
        self.assertEqual(json.loads(get(".json"+query)), data)
        self.assertIn(b"No shared inputs", get(".csv"+query))
        get(".json"+peer, 400)
        get(peer+"&scope=findings", 400)
        get(peer+"&peer="+second.split("/")[1], 400)
        with closing(sqlite3.connect(b)) as db:
            db.execute("DELETE FROM provenance")
            db.commit()
        get(".csv"+query, 400)
        get(".json"+query, 400)
