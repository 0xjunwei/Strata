"""Exercise hive discovery from NTFS file records through each disk reader."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import case, sample, sample_registry
from tests.test_images import ewf_part, mbr, ntfs
from tests.test_vmdk import descriptor


SYSTEM = r"\Windows\System32\config\SYSTEM"
SOFTWARE = r"\Windows\System32\config\SOFTWARE"
NTUSER = r"\Users\Casey\NTUSER.DAT"


def registry_disk(hives):
    volume = bytearray(ntfs()).ljust(256 * 512, b"\0")
    struct.pack_into("<QQQ", volume, 40, 255, 8, 240)

    def record(index, name, parent=5, *, directory=False, active=True, sector=None, size=0):
        block = sample.file_record(index, name, "12:00", seq=1, parent=parent, directory=directory)
        if not active:
            struct.pack_into("<H", block, 22, 0)
        if sector is not None:
            # One nonresident $DATA run, with a two-byte signed cluster offset.
            clusters = size // 512
            attr = struct.pack("<IIBBHHHQQHHIQQQ", 128, 72, 1, 0, 0, 0, 2,
                               0, clusters - 1, 64, 0, 0, size, size, size)
            attr += struct.pack("<BBh4x", 0x21, clusters, sector)
            used, = struct.unpack_from("<I", block, 24)
            block[used-8:used-8+len(attr)] = attr
            struct.pack_into("<I", block, used-8+len(attr), 0xffffffff)
            struct.pack_into("<I", block, 24, used+len(attr))
            # Distinguish $SI creation time from the $FN timestamps.
            struct.pack_into("<Q", block, 56 + 24, sample.stamp("11:59"))
        offset = 4096 + index * 1024
        volume[offset:offset+1024] = block

    record(0, "$MFT", sector=8, size=32 * 1024)
    record(16, "Windows", directory=True)
    record(17, "System32", 16, directory=True)
    record(18, "config", 17, directory=True)
    record(19, "Users", directory=True)
    record(20, "Casey", 19, directory=True)
    record(21, "Downloads", 20, directory=True)
    # Every decoy has a valid stream, so opening an extra copy yields extra observations.
    sector = 80
    for index, (path, parent, active) in enumerate([
        (SYSTEM, 18, True), (SOFTWARE, 18, True), (NTUSER, 20, True),
        (SYSTEM, 21, True), (SOFTWARE, 21, True),
        (SYSTEM, 18, False), (SOFTWARE, 18, False), (NTUSER, 20, False),
    ], start=22):
        data = hives[path]
        record(index, path.split("\\")[-1], parent, active=active, sector=sector, size=len(data))
        volume[sector*512:sector*512+len(data)] = data
        sector += len(data) // 512
    return mbr(bytes(volume))


class RegistryImageTests(unittest.TestCase):
    def test_live_hive_import(self):
        hives = {SYSTEM: sample_registry.system(), SOFTWARE: sample_registry.software(),
                 NTUSER: sample_registry.ntuser()}
        disk = registry_disk(hives)
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "disk.dd").write_bytes(disk)
            # The segment boundary splits the active NTUSER.DAT stream.
            (root / "disk.E01").write_bytes(ewf_part(1, disk[:65536], len(disk), False))
            (root / "disk.E02").write_bytes(ewf_part(2, disk[65536:], len(disk), True))
            (root / "disk-flat.vmdk").write_bytes(disk)
            (root / "disk.vmdk").write_bytes(descriptor(f'RW {len(disk)//512} FLAT "disk-flat.vmdk" 0'))
            for name, kind in [("disk.dd", "Raw"), ("disk.E01", "E01"), ("disk.vmdk", "VMDK")]:
                with self.subTest(kind=kind):
                    output = root / (kind + ".sqlite")
                    info = case.build(root / name, output)
                    self.assertEqual(info["image"]["format"], kind)
                    self.assertFalse([s for s in info["sources"] if s["issues"]])
                    sources = [s for s in info["sources"] if s["kind"] in
                               (*case.REGISTRY, case.USERASSIST, "RecentDocs")]
                    self.assertCountEqual([(s["kind"], s["path"]) for s in sources], [
                        (case.SERVICES, SYSTEM), (case.PROFILES, SOFTWARE), (case.STARTUP, SOFTWARE),
                        (case.STARTUP, NTUSER), (case.USERASSIST, NTUSER), ("RecentDocs", NTUSER)])
                    for source in sources:
                        self.assertEqual(source["n"], 1)
                        self.assertEqual(source["sha256"], hashlib.sha256(hives[source["path"]]).hexdigest())
                    with closing(sqlite3.connect(output)) as db:
                        self.check_snapshots(db)

    def check_snapshots(self, db):
        files = db.execute("""SELECT time, details FROM events WHERE action='File record snapshot'
                            AND folded IN ('system','software','ntuser.dat')""").fetchall()
        self.assertCountEqual([json.loads(d)["In use"] for _, d in files], [True] * 5 + [False] * 3)
        for timestamp, details in files:
            self.assertIsNone(timestamp)
            meta = json.loads(details)
            self.assertEqual(meta["$SI CreationTime"], "2026-03-12T11:59:00.0000000Z")
            self.assertEqual(meta["$FN CreationTime"], "2026-03-12T12:00:00.0000000Z")
        rows = db.execute("""SELECT e.entity, e.time, e.details FROM events e JOIN sources s
                           ON s.id=e.source_id WHERE s.kind IN (?,?,?)""", case.REGISTRY).fetchall()
        self.assertEqual(len(rows), 4)
        self.assertEqual(len({entity for entity, _, _ in rows}), 4)
        for _, timestamp, details in rows:
            self.assertIsNone(timestamp)
            self.assertTrue(json.loads(details)["Key last write (UTC)"])
