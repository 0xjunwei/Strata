"""Import dirty Registry hives with real binary sidecars via folders and NTFS images."""
from contextlib import closing
from hashlib import sha256
import json
import ntpath
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import case, sample
from tests import registry_logs as logs
from tests.test_images import ewf_part
from tests.test_registry_image import NTUSER, SOFTWARE, SYSTEM, registry_disk
from tests.test_vmdk import descriptor


def recovery_disk(inputs, *, detached=False):
    """Replace spare hive copies in FILE records 25–30 with active nonresident logs."""
    disk = bytearray(registry_disk({path: inputs[ntpath.basename(path)] for path in (SYSTEM, SOFTWARE, NTUSER)}))
    volume = 4096
    sector = 182
    names = [name for name in inputs if name.endswith((".LOG1", ".LOG2"))]
    for index, name in enumerate(names, 25):
        data = inputs[name]
        clusters = len(data) // 512
        parent = 20 if name.startswith("NTUSER.DAT") else 18
        if detached and name.endswith(".LOG2"):
            parent = 21  # Downloads contains a valid but unrelated sibling name.
        block = sample.file_record(index, name, "12:00", seq=1, parent=parent)
        if detached and name.endswith(".LOG1"):
            struct.pack_into("<H", block, 22, 0)  # Deleted, despite the matching parent.
        attr = struct.pack("<IIBBHHHQQHHIQQQ", 128, 72, 1, 0, 0, 0, 2,
                           0, clusters - 1, 64, 0, 0, len(data), len(data), len(data))
        attr += struct.pack("<BBh4x", 0x21, clusters, sector)
        used, = struct.unpack_from("<I", block, 24)
        block[used-8:used-8+len(attr)] = attr
        struct.pack_into("<I", block, used-8+len(attr), 0xffffffff)
        struct.pack_into("<I", block, 24, used+len(attr))
        offset = volume + 4096 + index * 1024
        disk[offset:offset+1024] = block
        start = volume + sector * 512
        disk[start:start+len(data)] = data
        sector += clusters
    return bytes(disk)


class RegistryRecoveryImages(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.inputs = {k: v for hive in logs.NAMES for k, v in logs.files(hive).items()}

    def check_import(self, path, label, replayed, **options):
        output = self.root / (label + ".sqlite")
        info = case.build(path, output, **options)
        sources = [s for s in info["sources"] if s["kind"] in (*case.REGISTRY, case.USERASSIST, "RecentDocs")]
        self.assertEqual(len(sources), 6)
        if replayed:
            self.assertFalse([s for s in info["sources"] if s["issues"]])
        target = logs.RECOVERED if replayed else logs.ORIGINAL
        expected = {
            (case.SERVICES, "SYSTEM"): target,
            (case.PROFILES, "SOFTWARE"): r"C:\Users\Robin" if replayed else r"C:\Users\Casey",
            (case.STARTUP, "SOFTWARE"): target,
            (case.STARTUP, "NTUSER.DAT"): target,
            (case.USERASSIST, "NTUSER.DAT"): target,
            ("RecentDocs", "NTUSER.DAT"): ntpath.basename(target),
        }
        with closing(sqlite3.connect(output)) as db:
            for source in sources:
                name = ntpath.basename(source["path"])
                raw = sha256(self.inputs[name]).hexdigest()
                self.assertEqual(source["sha256"], raw)
                self.assertEqual(source["n"], 1)
                event, = db.execute("SELECT path, details FROM events WHERE source_id=?", (source["id"],))
                self.assertEqual(event[0], expected.pop((source["kind"], name)))
                details = json.loads(event[1])
                view = source["registry"]
                if not replayed:
                    self.assertTrue(source["issues"])
                    self.assertEqual(view["state"], "main")
                    self.assertFalse(view["applied"])
                    self.assertFalse(view.get("derived_sha256"))
                    if options.get("registry_replay", True):
                        self.assertEqual(view["logs"], [])
                    else:
                        self.assertFalse(any(log["sha256"] for log in view["logs"]))
                    self.assertNotIn("Recovered hive SHA-256", details)
                    continue
                self.assertEqual(view["state"], "replayed")
                self.assertEqual(view["applied"], 2)
                digest = sha256(logs.expected(name)).hexdigest()
                self.assertEqual(view["derived_sha256"], digest)
                self.assertEqual(details["Registry view"], "Replayed")
                self.assertEqual(details["Recovered hive SHA-256"], digest)
                for items in (view["logs"], details["Applied Registry logs"]):
                    applied = [(entry["name"], entry["sha256"], entry["first"], entry["last"],
                                entry["entries"]) for entry in items]
                    self.assertCountEqual(applied, [
                        (name + suffix, sha256(self.inputs[name + suffix]).hexdigest(), seq, seq, 1)
                        for suffix, seq in ((".LOG2", 60), (".LOG1", 61))])
        self.assertFalse(expected)

    def test_folder_replay_and_opt_out_leave_inputs_unchanged(self):
        folder = self.root / "evidence"
        folder.mkdir()
        for name, data in self.inputs.items():
            (folder / name).write_bytes(data)
        self.check_import(folder, "on", True, registry_replay=True)
        self.check_import(folder, "off", False, registry_replay=False)
        self.assertEqual({p.name: p.read_bytes() for p in folder.iterdir()}, self.inputs)

    def test_folder_ignores_other_directory_logs(self):
        folder = self.root / "evidence"
        other = folder / "elsewhere"
        other.mkdir(parents=True)
        for name, data in self.inputs.items():
            parent = folder if name in logs.NAMES else other
            (parent / name).write_bytes(data)
        self.check_import(folder, "unrelated", False)

    def test_images_replay_by_default_and_preserve_primary_hashes(self):
        disk = recovery_disk(self.inputs)
        (self.root / "disk.dd").write_bytes(disk)
        # Split inside the first LOG1 stream.
        (self.root / "disk.E01").write_bytes(ewf_part(1, disk[:98304], len(disk), False))
        (self.root / "disk.E02").write_bytes(ewf_part(2, disk[98304:], len(disk), True))
        (self.root / "disk-flat.vmdk").write_bytes(disk)
        (self.root / "disk.vmdk").write_bytes(descriptor(f'RW {len(disk)//512} FLAT "disk-flat.vmdk" 0'))
        for ext in ("dd", "E01", "vmdk"):
            with self.subTest(ext=ext):
                image = self.root / ("disk." + ext)
                self.check_import(image, ext + "-default", True)
                self.check_import(image, ext + "-off", False, registry_replay=False)

    def test_disk_ignores_deleted_and_other_directory_logs(self):
        image = self.root / "detached.dd"
        image.write_bytes(recovery_disk(self.inputs, detached=True))
        self.check_import(image, "detached", False)
