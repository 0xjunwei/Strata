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

from strata import case, combined, disk_compare, manager, sample_apfs, sample_ext4, web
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
        self.assertTrue(all(p["disk"] == "Unavailable" for p in result["comparisons"]))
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
