"""Read synthetic BAM, DAM and Amcache records via the case import boundary."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import case, sample, sample_registry as reg
from tests import registry_logs
from tests.test_images import ewf_part
from tests.test_registry_image import NTUSER, SOFTWARE, SYSTEM, registry_disk
from tests.test_vmdk import descriptor


AMCACHE = r"\Windows\appcompat\Programs\Amcache.hve"
DEVICE = r"\Device\HarddiskVolume3\Tools\example.exe"
SHA1 = "abcde12345" * 4


def system(bam_clock="09:12"):
    keys = {"Select": {"Current": 1},
            reg.SERVICE: {"ImagePath": reg.EXAMPLE, "Start": 2, "Type": 16}}
    for manager, clock in (("bam", bam_clock), ("dam", "09:15")):
        key = rf"ControlSet001\Services\{manager}\State\UserSettings\{reg.SID}"
        keys[key] = {DEVICE: struct.pack("<Q12xI", sample.stamp(clock) + 1234567, 2)}
    return reg.hive(keys)


def amcache():
    return reg.hive({r"Root\InventoryApplicationFile\example.exe|001": {
        "Name": "example.exe", "LowerCaseLongPath": reg.EXAMPLE.lower(),
        "FileId": "0000" + SHA1, "Publisher": "Northwind", "Size": 4096}})


def program_disk(primary, inventory):
    """Keep the existing live and decoy SYSTEM entries. Add Amcache to the same MFT."""
    disk = bytearray(registry_disk({SYSTEM: primary, SOFTWARE: reg.software(), NTUSER: reg.ntuser()}))
    volume = 4096

    def record(index, name, parent, sector=None, active=True):
        block = sample.file_record(index, name, "12:00", seq=1, parent=parent, directory=sector is None)
        if not active:
            struct.pack_into("<H", block, 22, 0)
        if sector is not None:
            size = len(inventory)
            clusters = size // 512
            attr = struct.pack("<IIBBHHHQQHHIQQQ", 128, 72, 1, 0, 0, 0, 2,
                               0, clusters - 1, 64, 0, 0, size, size, size)
            attr += struct.pack("<BBh4x", 0x21, clusters, sector)
            used, = struct.unpack_from("<I", block, 24)
            block[used-8:used-8+len(attr)] = attr
            struct.pack_into("<I", block, used-8+len(attr), 0xffffffff)
            struct.pack_into("<I", block, 24, used+len(attr))
            start = volume + sector * 512
            disk[start:start+size] = inventory
        offset = volume + 4096 + 1024 * index
        disk[offset:offset+1024] = block

    record(28, "appcompat", 16)
    record(29, "Programs", 28)
    record(30, "Amcache.hve", 29, 176)
    record(26, "Amcache.hve", 21, 144)  # A valid hive in Downloads.
    record(31, "Amcache.hve", 29, 192, active=False)
    return bytes(disk)


class ProgramInventoryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.primary = system()
        self.inventory = amcache()

    def check_case(self, source, label, *, image=False):
        output = self.root / (label + ".sqlite")
        case.build(source, output)
        with closing(sqlite3.connect(output)) as db:
            info = case.summary(db)
            self.assertFalse([s for s in info["sources"] if s["issues"]])
            system_path = SYSTEM if image else "SYSTEM"
            inventory_path = AMCACHE if image else "Amcache.hve"
            sources = [s for s in info["sources"] if s["kind"] in (case.BAM, case.SERVICES, case.AMCACHE)]
            self.assertCountEqual([(s["kind"], s["path"], s["n"]) for s in sources], [
                (case.SERVICES, system_path, 1), ("BAM/DAM", system_path, 2), ("Amcache", inventory_path, 1)])
            for s in sources:
                data = self.inventory if s["kind"] == case.AMCACHE else self.primary
                self.assertEqual(s["sha256"], sha256(data).hexdigest())
                self.assertEqual(s["bytes"], len(data))
            rows = db.execute("""SELECT s.kind, e.action, e.path, e.time, e.details
                FROM events e JOIN sources s ON e.source_id=s.id WHERE s.kind IN (?,?,?)""",
                              (case.BAM, case.SERVICES, case.AMCACHE))
            events = {action: (kind, path, time, json.loads(meta)) for kind, action, path, time, meta in rows}
            if image:
                flags = db.execute("""SELECT details FROM events WHERE action='File record snapshot'
                                   AND folded IN ('system','amcache.hve')""")
                self.assertCountEqual([json.loads(d)["In use"] for d, in flags], [True] * 4 + [False] * 2)
        for manager, minute in (("BAM", "12"), ("DAM", "15")):
            kind, path, time, fields = events[manager + " activity"]
            self.assertEqual((kind, path), (case.BAM, DEVICE))
            self.assertEqual(time, f"2026-03-12T09:{minute}:00.1234567Z")
            self.assertEqual(fields["User SID"], reg.SID)
            self.assertEqual(fields["Manager"], manager)
        kind, path, time, fields = events["Amcache file inventory"]
        self.assertEqual((kind, path, time), (case.AMCACHE, reg.EXAMPLE.lower(), None))
        self.assertEqual(fields["Amcache SHA-1"], SHA1)
        self.assertEqual(events["Service configuration snapshot"][:3], (case.SERVICES, reg.EXAMPLE, None))
        return info["image"]

    def test_folder_roles_and_untimed_inventory(self):
        folder = self.root / "evidence"
        folder.mkdir()
        (folder / "SYSTEM").write_bytes(self.primary)
        (folder / "Amcache.hve").write_bytes(self.inventory)
        self.assertIsNone(self.check_case(folder, "folder"))

    def test_images_require_live_hives_at_expected_paths_and_preserve_provenance(self):
        disk = program_disk(self.primary, self.inventory)
        # The E01 segment boundary falls inside the live Amcache hive.
        files = {"disk.dd": disk,
                 "disk.E01": ewf_part(1, disk[:98304], len(disk), False),
                 "disk.E02": ewf_part(2, disk[98304:], len(disk), True),
                 "disk.vmdk": descriptor(f'RW {len(disk)//512} FLAT "disk-flat.vmdk" 0'),
                 "disk-flat.vmdk": disk}
        for name, data in files.items():
            (self.root / name).write_bytes(data)
        for kind, names in [("Raw", ["disk.dd"]), ("E01", ["disk.E01", "disk.E02"]),
                            ("VMDK", ["disk.vmdk", "disk-flat.vmdk"])]:
            with self.subTest(kind=kind):
                image = self.check_case(self.root / names[0], kind, image=True)
                self.assertEqual((image["format"], image["offset"]), (kind, 4096))
                self.assertCountEqual([(part["name"], part["sha256"]) for part in image["parts"]],
                                      [(name, sha256(files[name]).hexdigest()) for name in names])

    def test_system_replay_compares_bam_and_services_independently(self):
        folder = self.root / "evidence"
        folder.mkdir()
        before, after = self.primary, system("09:22")
        primary = registry_logs._header(before, "SYSTEM", 61, 60) + before[512:]
        (folder / "SYSTEM").write_bytes(primary)
        (folder / "SYSTEM.LOG2").write_bytes(registry_logs._log("SYSTEM", before, after, 60))
        output = self.root / "replay.sqlite"
        info = case.build(folder, output)
        self.assertEqual({s["sha256"] for s in info["sources"]}, {sha256(primary).hexdigest()})
        reports = {s["kind"]: s["registry"]["comparison"] for s in info["sources"]}
        self.assertEqual(reports[case.SERVICES]["unchanged"], 1)
        self.assertEqual(reports[case.BAM]["unchanged"], 1)
        self.assertEqual(reports[case.BAM]["changed"], 1)
        with closing(sqlite3.connect(output)) as db:
            time, details = db.execute("SELECT time, details FROM events WHERE action='BAM activity'").fetchone()
        self.assertEqual(time, "2026-03-12T09:22:00.1234567Z")
        self.assertEqual(json.loads(details)["Hive comparison"], "Fields differ")
