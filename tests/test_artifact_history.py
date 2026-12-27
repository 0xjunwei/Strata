"""Exercise optional artifact readers using isolated miniature inputs."""
import hashlib
import io
import json
import sqlite3
import struct
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from strata import artifact_databases as databases, case, device_history, ntfs_history, sample, sample_registry
from strata.manager import readonly
from tests.test_link_items import entry


class ArtifactHistory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.source = self.root / "input"
        self.source.mkdir()
        self.output = self.root / "output"
        self.rows, self.warnings = [], []

    def emit(self, *args, **kwargs):
        self.rows.append((args, kwargs))

    def build(self):
        before = {p: p.read_bytes() for p in self.source.iterdir()}
        summary = case.build(self.source, self.output)
        self.assertEqual(before, {p: p.read_bytes() for p in self.source.iterdir()})
        with closing(readonly(self.output)) as db:
            self.assertFalse([r["warnings"] for r in summary["sources"] if r["issues"] and r["kind"] in case.EXTRA])
            return {action: (path, json.loads(data), time) for action, path, data, time in db.execute(
                "SELECT action,path,details,time FROM events")}

    def test_database_clocks_and_allowlists(self):
        with closing(sqlite3.connect(self.source / "places.sqlite")) as db:
            db.executescript("""CREATE TABLE moz_places(id,url);
              CREATE TABLE moz_historyvisits(id,place_id,visit_type,visit_date);
              INSERT INTO moz_places VALUES (1,'https://example.invalid');
              INSERT INTO moz_historyvisits VALUES(2,1,7,1000001);
              CREATE TABLE moz_annos(id,place_id,anno_attribute_id,content);
              CREATE TABLE moz_anno_attributes(id,name);
              INSERT INTO moz_anno_attributes VALUES(6,'downloads/destinationFileURI');
              INSERT INTO moz_annos VALUES(3,1,6,'file:///C:/Test%20File.txt');""")
        with closing(sqlite3.connect(self.source / "ActivitiesCache.db")) as db:
            db.executescript("""CREATE TABLE Activity(Id,ActivityType,StartTime,EndTime,Payload);
              INSERT INTO Activity VALUES(zeroblob(16),5,1,2,'excluded');""")
        records = self.build()
        self.assertEqual(records["Firefox download transition"][2], "1970-01-01T00:00:01.0000010Z")
        self.assertEqual(records["Firefox download destination"][0], r"C:\Test File.txt")
        self.assertIsNone(records["Firefox download destination"][2])
        self.assertEqual(records["Windows activity recorded"][2], "1970-01-01T00:00:01.0000000Z")
        self.assertNotIn("excluded", repr(records))

    def test_ese_projections_only(self):
        def table(name, row):
            return SimpleNamespace(column_names=list(row), name=name, records=lambda: iter([row]))
        search = table("SystemIndex_PropertyStore", {"123-System_ItemPathDisplay": r"X:\file.txt"})
        jobs = table("Jobs", {"Id": bytes(range(16)), "Blob": b"excluded"})
        db = SimpleNamespace(table=lambda name: search, tables=lambda: [jobs])
        with patch.object(databases, "_ese", return_value=db):
            databases.search(None, self.emit, self.fail)
            databases.bits(None, self.emit, self.fail)
        self.assertEqual(len(self.rows), 2)
        self.assertNotIn("excluded", repr(self.rows))
        self.assertEqual(self.rows[1][0][3]["Blob SHA-256"], hashlib.sha256(b"excluded").hexdigest())

    def test_usb_cache_shell_and_bin(self):
        path = sample.wide(r"C:\Test.exe")
        data = struct.pack("<I4sIIH", 4, b"10ts", 0, len(path)+14, len(path)) + path + struct.pack("<QI", 1, 0)
        (self.source / "SYSTEM").write_bytes(sample_registry.hive({
            "Select": {"Current": 1}, r"ControlSet001\Enum\USB\Device\Instance": {"Name": "excluded"},
            r"ControlSet001\Control\Session Manager\AppCompatCache": {"AppCompatCache": data}}))
        (self.source / "UsrClass.dat").write_bytes(sample_registry.hive({
            device_history.ROOTS[0]: {"0": entry("folder", folder=True)}}))
        (self.source / "$I123456.txt").write_bytes(sample.bin_item(r"C:\Doc.txt", "08:00"))
        (self.source / "$R123456.txt").write_bytes(b"test")
        records = self.build()
        self.assertEqual(records["USB instance recorded"][0], "Instance")
        self.assertEqual(records["ShellBag item recorded"][0], "folder")
        self.assertIsNone(records["Shimcache path recorded"][2])
        self.assertEqual(records["Sent to Recycle Bin"][1]["Paired $R SHA-256"], hashlib.sha256(b"test").hexdigest())

    def test_verified_bin_export_from_disk_and_folder(self):
        from strata import recycle
        from tests.test_images import ntfs
        from tests.test_zone_ntfs import resident, zone_record

        disk = bytearray(ntfs())
        for n, (name, data) in enumerate((("$I123456.txt", sample.bin_item("doc.txt", "08:00")),
                                           ("$R123456.txt", b"test")), 1):
            (self.source / name).write_bytes(data)
            pos = 4096 + n*1024
            disk[pos:pos+1024] = zone_record(resident(data, "", 3), index=n, target=name)
        image = self.root / "copy.raw"
        image.write_bytes(disk)
        target = self.root / "exports"
        target.mkdir()
        for index, path in enumerate((self.source, image)):
            db = self.root / str(index)
            case.build(path, db)
            with closing(readonly(db)) as conn:
                event, = conn.execute("SELECT id FROM events WHERE action='Sent to Recycle Bin'").fetchone()
            source = image if index else self.source / "$R123456.txt"
            copy = target / f"{index}.bin"
            info = recycle.recover(db, event, source, copy)
            self.assertEqual(info["sha256"], hashlib.sha256(b"test").hexdigest())
            self.assertEqual(copy.read_bytes(), b"test")
            with self.assertRaises(ValueError):
                recycle.recover(db, event, source, copy)
            source.write_bytes(source.read_bytes()+bytes(1))
            failed = target / "failed.bin"
            with self.assertRaises(ValueError):
                recycle.recover(db, event, source, failed)
            self.assertFalse(failed.exists())

    def test_selected_shadow_is_not_current_volume(self):
        from importlib.util import find_spec
        from uuid import UUID
        from strata.manager import Manager
        from tests.test_images import ntfs

        # One in-volume shadow with a preserved first block. Remove an MFT
        # record only from the current view, keeping the snapshot intact.
        block = 16384
        raw = bytearray(ntfs()) + bytearray(16*block)
        struct.pack_into("<Q", raw, 40, len(raw)//512-1)
        raw[-512:] = raw[:512]
        store = UUID(int=1)
        for pos, code in ((0x1e00, 1), (4*block, 2), (5*block, 4), (6*block, 3), (7*block, 5), (8*block, 6)):
            struct.pack_into("<16sIIQQQ", raw, pos, ntfs_history.VSS_IDENTIFIER, 1, code,
                             pos if code == 1 else 0, pos if code != 1 else 0, 0)
        struct.pack_into("<Q8x16s16s", raw, 0x1e00+48, block*4, UUID(int=2).bytes_le, UUID(int=2).bytes_le)
        struct.pack_into("<QQ16s16xQ", raw, block*4+128, 2, len(raw), store.bytes_le, sample.stamp("12:34"))
        struct.pack_into("<QQ16sQQQQQQ", raw, block*4+256, 3, block*6, store.bytes_le,
                         block*5, block*7, block*8, 0, 4*block, 0)
        struct.pack_into("<16x16s16sIIIIHH", raw, block*5+128, UUID(int=3).bytes_le, UUID(int=4).bytes_le,
                         1, 1, 0, 0, 0, 0)
        struct.pack_into("<QQQII", raw, block*6+128, 0, 0, block*9, 0, 0)
        struct.pack_into("<QQQ", raw, block*7+128, block*9, 0, block)
        raw[block*9:block*10] = raw[:block]
        raw[4096+6*1024:4096+7*1024] = bytes(1024)
        image = self.source / "volume.raw"
        image.write_bytes(raw)
        app = Manager(self.root, recent_limit=0)
        self.addCleanup(app.close)
        inspected = app.inspect(str(image), "image")
        volume, = inspected["volumes"]
        self.assertEqual(volume["stores"][0]["id"], str(store))
        with self.assertRaises(ValueError):
            app.start(inspected["key"], "Unknown", str(self.root), volume["number"], shadow=str(UUID(int=5)))
        with patch.dict("sys.modules", {"pyvshadow": None}), self.assertRaisesRegex(ValueError, "libvshadow"):
            case.build(image, self.output, shadow=str(store))
        self.assertFalse(self.output.exists())
        if find_spec("pyvshadow"):
            app.start(inspected["key"], "Earlier", str(self.root), volume["number"], shadow=str(store))
            app.worker.join(10)
            job = app.state()["job"]
            self.assertEqual(job["state"], "done")
            case.build(image, self.output)
            with closing(readonly(Path(job["path"]))) as prior, closing(readonly(self.output)) as current:
                q = "SELECT COUNT(*) FROM events WHERE action='File record snapshot'"
                self.assertEqual(prior.execute(q).fetchone()[0], current.execute(q).fetchone()[0]+1)
                self.assertEqual(case.summary(prior)["image"]["shadow"]["id"], str(store))
        self.assertEqual(image.read_bytes(), raw)

    def test_shadow_catalog_and_cycle(self):
        data = bytearray(32768)
        for pos, kind in ((0x1e00, 1), (16384, 2)):
            struct.pack_into("<16sII", data, pos, ntfs_history.VSS_IDENTIFIER, 1, kind)
        struct.pack_into("<Q", data, 0x1e00+48, 16384)
        struct.pack_into("<Q", data, 16384+32, 16384)
        struct.pack_into("<QQ16s16xQ", data, 16384+128, 2, len(data), bytes(range(16)), sample.stamp("08:00"))
        catalog = ntfs_history.shadow_data(io.BytesIO(data), lambda: None)
        ntfs_history.shadows(catalog, self.emit, self.fail)
        self.assertEqual(self.rows[0][1]["time"], "2026-03-12T08:00:00.0000000Z")
        struct.pack_into("<Q", data, 16384+40, 16384)
        with self.assertRaises(ValueError):
            ntfs_history.shadow_data(io.BytesIO(data), lambda: None)

    def test_log_page_fixups_and_truncation(self):
        start, record = bytearray(4096), bytearray(4096)
        for header, page in ((b"RSTR", start), (b"RCRD", record)):
            struct.pack_into("<4sHH", page, 0, header, 40, 9)
            for i in range(512, 4097, 512):
                page[i-2:i] = b"AB"
            page[40:42] = b"AB"
        struct.pack_into("<IIH", start, 16, 4096, 4096, 64)
        struct.pack_into("<HH", start, 64+36, 48, 64)
        struct.pack_into("<HHH", record, 20, 1, 1, 144)
        struct.pack_into("<QQQIIIIH", record, 64, 5, 4, 0, 32, 1, 1, 0, 0)
        struct.pack_into("<H", record, 112, 2)
        ntfs_history.logfile(io.BytesIO(start*2+record), self.emit, self.fail)
        self.assertEqual(self.rows[0][0][3]["LSN"], "5")
        record[-2:] = bytes(2)
        ntfs_history.logfile(io.BytesIO(start*2+record), self.fail, self.warnings.append)
        self.assertIn("Torn", self.warnings[0])
