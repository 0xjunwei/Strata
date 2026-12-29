"""Segmented capture fixtures only. No acquired memory or external engine."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, investigation, memory_layout, notebook, raw_memory, sample_tasks, timeline, web
from strata.manager import readonly


def changed(data, offset, fmt, value):
    buf = bytearray(data)
    struct.pack_into("<"+fmt, buf, offset, value)
    return bytes(buf)


class Segments(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.notes = notebook.Notebook(self.root/"library")

    def build(self, system, data):
        src = self.root / (system + ".mem")
        src.write_bytes(data)
        dest = src.with_suffix(".sqlite")
        with patch.object(raw_memory, "CHUNK", 23):
            case.build(src, dest, fmt="memory", memory_os=system)
        self.assertEqual(src.read_bytes(), data)
        self.assertNotIn(b"OMIT_", dest.read_bytes())
        return dest

    def test_physical_and_virtual_ranges_hashes_exports_and_privacy(self):
        paths = []
        for system, raw, pos, address, role, missing in (
                ("linux", sample_tasks.lime(), 68, "0x20000000001003", "Physical address", 0),
                ("macos", sample_tasks.core(), 515, "0xffff800000000043", "Virtual address", 4160)):
            path = self.build(system, raw)
            paths.append(path)
            with closing(readonly(path)) as db:
                page = web.query(db, "memory-map", {})
                self.assertEqual(page["sha256"], sha256(raw).hexdigest())
                self.assertEqual(page["coverage"]["Address role"], role)
                self.assertEqual(page["coverage"]["Address gaps between segments"], 1)
                self.assertEqual(page["coverage"]["Unbacked segment bytes"], str(missing))
                self.assertEqual(page["segments"][1]["segment"], 2)
                if system == "macos":
                    self.assertIsNone(page["segments"][0]["file_offset"])
                    self.assertEqual(page["segments"][1]["mapped_start"], "0xffff800000000040")
                self.assertEqual(timeline.histogram(db, {})["undated"], 1)
                hit, = timeline.page(db, {})["records"]
                self.notes.save(path, hit["id"], "Compare range")
            record, = investigation.scan([path], "memory-banner")["records"]
            self.assertIsNone(record["time"])
            d = record["details"]
            self.assertEqual(d["Recorded address"], address)
            self.assertEqual(d["Address role"], role)
            self.assertEqual(d["File offset"], str(pos))
            self.assertEqual(d["Segment"], "2")
            self.assertEqual(d["Banner SHA-256"], sha256(raw[pos:pos+int(d["Banner bytes"])]).hexdigest())
            self.assertEqual(d["Capture SHA-256"], page["sha256"])
            args = {"scope": "timeline", "paths": True}
            self.assertNotIn(address, json.dumps(assistant.preview(path, self.notes, args)))
            self.assertIn(address, json.dumps(assistant.preview(path, self.notes, dict(args, details=True))))
        query = {"scope": "findings", "time_scope": "undated"}
        page = combined.page(paths, query, lambda _: self.notes)
        self.assertEqual(len(page["records"]), 2)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, query, lambda _: self.notes, fmt, page["fingerprint"]))
            for text in (b"Physical address", b"0xffff800000000043", b"Compare range", b"File offset 68"):
                self.assertIn(text, data)
            self.assertNotIn(b"OMIT_", data)

    def test_no_crossing_and_map_without_events(self):
        # Adjacent Mach-O file bytes separated by different virtual mappings.
        data = sample_tasks.core(0x01000007)
        size = len(data)-513
        data = changed(data, 104+48, "Q", size-1)
        data = changed(data, 176+40, "Q", len(data)-2)
        data = changed(data, 176+48, "Q", 2)
        data = changed(data, 176+32, "Q", 2)
        path = self.build("macos", data)
        self.assertFalse(investigation.scan([path], "memory-banner")["records"])
        with closing(readonly(path)) as db:
            self.assertEqual(memory_layout.page(db)["coverage"]["Layout"], "Mach-O core · x86_64")
        path = self.build("linux", sample_tasks.lime([(i, b"x") for i in range(26)]))
        with closing(readonly(path)) as db:
            self.assertEqual(len(memory_layout.page(db)["segments"]), 25)
            last, = web.query(db, "memory-map", {"offset": "25"})["segments"]
            self.assertEqual(last["address_end"], "0x19")
            self.assertEqual(last["file_offset"], str(25*33+32))
        result = subprocess.run([sys.executable, "-X", "utf8", "-m", "strata", "memory-map", path],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(json.loads(result.stdout)["segments"]), 26)

    def test_mach_protection_citations_are_scoped_and_not_execution(self):
        path = self.build("macos", sample_tasks.core())
        record, = investigation.scan([path], "memory-banner")["records"]
        details = record["details"]
        self.assertEqual((details["Mach-O initprot"], details["Mach-O maxprot"]), ("0x00000003", "0x00000007"))
        self.assertEqual((details["Initial permissions"], details["Maximum permissions"]), ("rw-", "rwx"))
        self.assertNotIn("ELF flags", details)
        self.assertNotIn("Protection warning", details)
        self.assertEqual(details["Header offset"], "104")
        self.assertIsNone(record["time"])
        with closing(readonly(path)) as db:
            self.assertEqual(timeline.page(db, {"activity": "launch"})["total"], 0)
            self.assertEqual(timeline.page(db, {"time_scope": "undated"})["total"], 1)
            for fmt in ("csv", "json"):
                raw = b"".join(timeline.export(db, {}, fmt))
                for marker in (b"Maximum permissions", b"Mach-O initprot", b"0x00000007", b"File offset 515"):
                    self.assertIn(marker, raw)
                self.assertNotIn(b"OMIT_", raw)
        self.notes.save(path, record["id"], "Verify the original mapping.")
        args = {"scope": "findings", "paths": True}
        self.assertNotIn("initprot", json.dumps(assistant.preview(path, self.notes, args)))
        explicit = json.dumps(assistant.preview(path, self.notes, dict(args, details=True)))
        self.assertIn("Mach-O initprot", explicit)
        self.assertNotIn("Verify the original mapping.", explicit)
        self.assertNotIn("OMIT_", explicit)

    def test_mach_protection_words_and_anomalies(self):
        raw = sample_tasks.core(0x01000007)
        for bits, label in enumerate(("---", "r--", "-w-", "rw-", "--x", "r-x", "-wx", "rwx")):
            data = changed(raw, 104+60, "I", bits)
            info = memory_layout.inspect(BytesIO(data))
            row = info.ranges[1].row()
            self.assertEqual(row["initial_rwx"], label)
            self.assertEqual(row["initprot"], f"0x{bits:08x}")
            self.assertIsNone(row["protection_warning"])
        # Preserve unknown words separately. Do not label them using the low three bits.
        data = changed(raw, 104+60, "I", 0x80000007)
        data = changed(data, 176+56, "I", 0)
        path = self.build("macos", data)
        with closing(readonly(path)) as db:
            report = memory_layout.page(db)
            empty, high, last = report["segments"]
            self.assertEqual(report["coverage"]["Segments with protection warnings"], 2)
            self.assertEqual(empty["initial_rwx"], "---")
            self.assertIsNone(empty["file_offset"])
            self.assertEqual(high["initprot"], "0x80000007")
            self.assertIsNone(high["initial_rwx"])
            self.assertEqual(high["maximum_rwx"], "rwx")
            self.assertIn("Additional", high["protection_warning"])
            self.assertIn("exceed", last["protection_warning"])
            self.assertEqual(last["maximum_rwx"], "---")
            observed, = timeline.page(db, {})["records"]
            details = json.loads(observed["details"])
            self.assertEqual(details["Initial permissions"], "Unresolved")
            self.assertEqual(details["Protection warning"], high["protection_warning"])
            self.assertEqual(details["Mach-O initprot"], high["initprot"])

    def test_reject_inconsistent_or_unsupported_layouts(self):
        lime, core = sample_tasks.lime(), sample_tasks.core()
        invalid = [lime[:-1], lime+b"x", core[:-1], core[:100], b"LiME", b"\xfe\xed\xfa\xcf",
                   sample_tasks.lime([(1, b"xy"), (2, b"z")])]
        for offset, fmt, value in ((4, "I", 2), (24, "Q", 1), (33, "I", 0), (41, "Q", 2**64-1)):
            invalid.append(changed(lime, offset, fmt, value))
        for offset, fmt, value in ((4, "I", 7), (12, "I", 2), (16, "I", 10000), (20, "I", 215),
                                   (32, "I", 0xff), (36, "I", 0), (36, "I", 73), (104+64, "I", 1),
                                   (104+68, "I", 8), (104+24, "Q", 2**64-1), (104+40, "Q", 32),
                                   (104+32, "Q", 1), (176+40, "Q", 512), (176+24, "Q", 0x1000)):
            invalid.append(changed(core, offset, fmt, value))
        for i, data in enumerate(invalid):
            with self.subTest(case=i), self.assertRaises(ValueError):
                memory_layout.inspect(BytesIO(data))
        with patch.object(memory_layout, "LIMIT", 1):
            with self.assertRaises(ValueError):
                memory_layout.inspect(BytesIO(lime))
        def cancel():
            raise case.ImportCancelled
        with self.assertRaises(case.ImportCancelled):
            memory_layout.inspect(BytesIO(core), cancel)

    def test_unsupported_inputs_never_reach_flat_readers_or_volatility(self):
        from strata import firewall, volatility
        from strata.manager import Manager
        from tests.test_firewall import TCP

        src, dest = self.root/"capture", self.root/"invalid.sqlite"
        with (closing(Manager(self.root/"manager", recent_limit=0)) as manager,
              patch.object(firewall, "read") as windows, patch.object(raw_memory, "read") as unix,
              patch.object(volatility, "analyze") as engine):
            for header, message in ((b"PAGEDUMP", "Windows crash dump"), (b"PAGEDU64", "Windows crash dump"),
                                    (b"PK\x03\x04", "Archive"), (b"\x1f\x8b", "compression"),
                                    (b"EVF\x09", "Disk image"), (b"vhdxfile", "Disk image")):
                raw = header + b"\0" + TCP + sample_tasks.flat("linux") + b"OMIT_PAYLOAD"
                src.write_bytes(raw)
                with self.subTest(header=header):
                    with self.assertRaisesRegex(ValueError, message) as exc:
                        manager.inspect(str(src), "memory")
                    self.assertNotIn("OMIT_", str(exc.exception))
                    for system in (None, "windows", "linux", "macos"):
                        with self.assertRaisesRegex(ValueError, message):
                            case.build(src, dest, fmt="memory", memory_os=system, volatility=system is not None)
                        self.assertFalse(dest.exists())
                    self.assertEqual(src.read_bytes(), raw)
            windows.assert_not_called()
            unix.assert_not_called()
            engine.assert_not_called()

    def test_cli_rejects_crash_dump_without_publishing_case(self):
        from tests.test_firewall import TCP

        src, dest = self.root/"capture", self.root/"invalid.sqlite"
        src.write_bytes(b"PAGEDU64\0" + TCP)
        result = subprocess.run([sys.executable, "-X", "utf8", "-m", "strata", "ingest", src, dest,
                                 "--format", "memory"], capture_output=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Windows crash dump", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)
        self.assertNotIn(b"192.0.2.11", result.stdout + result.stderr)
        self.assertFalse(dest.exists())

    def test_input_signatures_only_at_origin(self):
        from tests.test_firewall import TCP

        for magic in (b"BZh", b"\xfd7zXZ", b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18", b"7z\xbc\xaf\x27\x1c",
                      b"PK\x05\x06", b"EVF2\r\n\x81\0", b"QFI\xfb"):
            stream = BytesIO(magic + b"\0"*64)
            with self.assertRaises(ValueError):
                memory_layout.inspect(stream)
            self.assertEqual(stream.tell(), 8)
        # PAGE alone is insufficient. An embedded signature cannot classify the whole file.
        path = self.build("windows", b"PAGEabc\0PAGEDU64\0" + TCP)
        with closing(readonly(path)) as db:
            row, = timeline.page(db, {})["records"]
            self.assertEqual(row["action"], "Firewall allow")
            self.assertEqual(row["locator"], "Firewall text · byte offset 17")

    def test_memory_input_rejects_network_paths_before_open(self):
        for value in ("//example.invalid/file", r"\\example.invalid\file"):
            with self.assertRaisesRegex(ValueError, "local memory"):
                memory_layout.check_local(value)

    def test_wrong_platform_and_no_invalid_fallback(self):
        src, dest = self.root/"ram", self.root/"invalid.sqlite"
        for data, platform, engine in ((sample_tasks.lime(), "macos", False),
                                        (sample_tasks.core(), "windows", False),
                                        (sample_tasks.core(), "macos", True),
                                        (sample_tasks.lime()[:-1], "linux", False)):
            src.write_bytes(data)
            with self.assertRaises(ValueError):
                case.build(src, dest, fmt="memory", memory_os=platform, volatility=engine)
            self.assertFalse(dest.exists())

    def test_elf_note_exclusion_and_precise_citations(self):
        path = self.build("linux", sample_tasks.elf())
        record, = investigation.scan([path], "memory-banner")["records"]
        self.assertIsNone(record["time"])
        self.assertEqual(record["details"]["Recorded address"], "0xffff800000001003")
        self.assertEqual(record["details"]["File offset"], "4099")
        self.assertEqual(record["details"]["ELF flags"], "r-x")
        self.assertEqual(record["details"]["ELF p_paddr"], "0x0")
        self.assertEqual(record["details"]["Header offset"], "176")
        self.assertEqual(record["details"]["Address role"], "Virtual address")
        self.notes.save(path, record["id"], "Confirm mapping")
        args = {"scope": "findings"}
        self.assertNotIn("ELF flags", json.dumps(assistant.preview(path, self.notes, args)))
        details = json.dumps(assistant.preview(path, self.notes, dict(args, details=True)))
        self.assertIn("ELF flags", details)
        self.assertNotIn("OMIT_", details)
        with closing(readonly(path)) as db:
            page = web.query(db, "memory-map", {"all": "1"})
            self.assertEqual(page["coverage"]["Segments"], 2)
            self.assertEqual(page["coverage"]["Outside segments (bytes)"], "4096")
            self.assertEqual(page["segments"][0]["permissions"], "rw-")
            self.assertIsNone(page["segments"][0]["file_offset"])
            self.assertEqual(page["segments"][1]["mapped_start"], "0xffff800000001000")
            self.assertEqual(timeline.histogram(db, {})["undated"], 1)
            for fmt in ("csv", "json"):
                raw = b"".join(timeline.export(db, {"time_scope": "undated"}, fmt))
                for marker in (b"0xffff800000001003", b"ELF flags", b"File offset 4099", record["sha256"].encode()):
                    self.assertIn(marker, raw)
                self.assertNotIn(b"OMIT_", raw)

    def test_elf_validation(self):
        raw = sample_tasks.elf(183)
        info = memory_layout.inspect(BytesIO(raw))
        self.assertEqual(info.name, "ELF64 core · AArch64")
        self.assertEqual(info.ranges[1].paddr, 0)
        for offset, fmt, value in (
                (4, "B", 1), (5, "B", 2), (6, "B", 0), (7, "B", 9),
                (16, "H", 2), (18, "H", 3), (20, "I", 2), (32, "Q", 56), (32, "Q", 65),
                (40, "Q", 500), (52, "H", 32), (54, "H", 32), (56, "H", 0), (56, "H", 65535),
                (64, "I", 2), (72, "Q", 4096), (96, "Q", 7000), (176, "I", 0),
                (180, "I", 8), (184, "Q", 0), (192, "Q", 0x400000), (192, "Q", 2**64-4095),
                (208, "Q", 4097), (216, "Q", 2), (224, "Q", 3), (192, "Q", 0xffff800000001001)):
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                memory_layout.inspect(BytesIO(changed(raw, offset, fmt, value)))
        with self.assertRaises(ValueError):
            memory_layout.inspect(BytesIO(raw[:-1]))
        # Both address and file offset have the same nonzero remainder modulo 8192.
        aligned = memory_layout.inspect(BytesIO(changed(raw, 224, "Q", 8192)))
        self.assertEqual(aligned.summary(), info.summary())
        self.assertEqual(aligned.ranges[1].row(), {**info.ranges[1].row(), "p_align": "8192"})
        # Preserve nonzero p_paddr as recorded, never treat it as the virtual mapping.
        atypical = changed(raw, 200, "Q", 0xdead0000)
        info = memory_layout.inspect(BytesIO(atypical))
        self.assertEqual(info.ranges[1].row()["p_paddr"], "0xdead0000")
        self.assertEqual(info.ranges[1].address, 0xffff800000001000)

    def test_lookup_in_both_directions_and_boundaries(self):
        path = self.build("linux", sample_tasks.elf())
        digest = sha256(path.read_bytes()).digest()
        # An immutable case remains usable without the original capture.
        (self.root/"linux.mem").rename(self.root/"renamed.mem")
        with closing(readonly(path)) as db:
            for offset, address in ((4096, "0xffff800000001000"), (4099, "0xffff800000001003"),
                                    (len(sample_tasks.elf())-1, hex(0xffff800000000000+len(sample_tasks.elf())-1))):
                result = memory_layout.lookup(db, address=address)
                self.assertEqual(result["lookup"], {"status": "File-backed", "file_offset": str(offset), "address": address})
                self.assertEqual(memory_layout.lookup(db, file_offset=hex(offset)), result)
                self.assertEqual(result["segment"]["segment"], 2)
            for address in ("0x400000", "0x400fff", "0xffff800000001fff"):
                result = memory_layout.lookup(db, address=address)
                self.assertEqual(result["lookup"]["status"], "Unbacked")
                self.assertIsNone(result["lookup"]["file_offset"])
            self.assertEqual(memory_layout.lookup(db, address="0x401000")["lookup"]["status"], "Outside declared ranges")
            self.assertEqual(memory_layout.lookup(db, file_offset="256")["lookup"]["status"], "Outside file-backed segments")
            self.assertEqual(memory_layout.lookup(db, file_offset=str(len(sample_tasks.elf())))["lookup"]["status"], "Outside capture")
            for value in ("", "-1", "0x", "0xG", "1_2", "1.5", "1e6", "١", " 32", str(2**64), True):
                with self.assertRaises(ValueError):
                    memory_layout.lookup(db, address=value)
            with self.assertRaises(ValueError):
                memory_layout.lookup(db, address="0", file_offset="0")
        self.assertEqual(digest, sha256(path.read_bytes()).digest())
        for flag, value in (("--address", "0XFFFF800000001003"), ("--file-offset", "4099")):
            result = subprocess.run([sys.executable, "-X", "utf8", "-m", "strata", "memory-map", path, flag, value],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)["lookup"]["file_offset"], "4099")

    def test_lime_and_mach_high_vm_lookup(self):
        for system, data, start, file in (
                ("linux", sample_tasks.lime(), 0x20000000001000, 65),
                ("macos", sample_tasks.core(), 0xffff800000000040, 512)):
            path = self.build(system, data)
            with closing(readonly(path)) as db:
                self.assertEqual(memory_layout.lookup(db, file_offset=str(file))["lookup"]["address"], hex(start))
                self.assertEqual(memory_layout.lookup(db, address=str(start))["lookup"]["file_offset"], str(file))
                if system == "macos":
                    self.assertEqual(memory_layout.lookup(db, address=hex(start-1))["lookup"]["status"], "Unbacked")
                else:
                    self.assertEqual(memory_layout.lookup(db, address="0")["lookup"]["file_offset"], "32")
