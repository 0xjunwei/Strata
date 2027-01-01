"""Synthetic APFS disk selection, source integrity and review."""
from contextlib import closing
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import apfs, assistant, case, combined, investigation, notebook, report
from strata import sample_apfs as sample, timeline, unix_artifacts
from strata.images import open_image
from strata.manager import Manager, readonly
from tests.test_images import gpt, mbr, ntfs

B = apfs.BLOCK


class ApfsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.source = self.root / "disk.raw"
        self.output = self.root / "review.sqlite"

    def test_selected_sources_and_clocks(self):
        raw = sample.image(hashed=True)
        self.source.write_bytes(gpt(raw))
        before = self.source.read_bytes()
        info = case.build(self.source, self.output)
        self.assertEqual(info["image"]["filesystem"], "APFS")
        self.assertEqual(info["image"]["serial"], sample.UUID_TEXT)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertNotIn(b"OMIT_TOKEN", self.output.read_bytes())
        with closing(readonly(self.output)) as db:
            job, = timeline.page(db, {"kind": unix_artifacts.LAUNCH})["records"]
            self.assertEqual(job["sha256"], hashlib.sha256(sample.PLIST).hexdigest())
            self.assertEqual(json.loads(job["details"])["Inode"], "17")
            self.assertEqual(json.loads(job["details"])["Checkpoint XID"], "7")
            self.assertEqual(job["source"], "/LaunchAgents/review.plist")
            self.assertEqual(len(case.search(db, job["source"])), 1)
            chart = timeline.histogram(db, {"kind": apfs.KIND})
            self.assertEqual((chart["dated"], chart["undated"]), (14, 0))
        rows = investigation.scan([self.output], "apfs", job["source"])["records"]
        self.assertEqual(len(rows), 5)
        self.assertTrue(all(r["sha256"] == hashlib.sha256(raw).hexdigest() for r in rows))
        self.assertTrue(all("container byte" in r["locator"] for r in rows))
        self.assertEqual(rows[0]["action"], apfs.ENTRY)
        self.assertEqual(rows[0]["time"], "2024-07-03T09:46:40.0000000Z")
        self.assertEqual(rows[1]["time"], "2024-07-03T09:46:40.1234567Z")
        self.assertEqual(rows[-1]["time"], "2024-07-03T09:46:40.123457001Z")
        self.assertEqual(rows[-1]["details"]["Recorded timestamp"], "2024-07-03T09:46:40.123457001Z")
        self.assertFalse(investigation.scan([self.output], "apfs", "/launchagents/review.plist")["records"])

    def test_sibling_volumes_and_findings(self):
        self.source.write_bytes(mbr(ntfs(), sample.image(second=True)))
        with open_image(self.source) as disk:
            self.assertEqual([v.filesystem for v in disk.volumes], ["NTFS", "APFS", "APFS"])
            self.assertEqual(disk.select(2).offset, disk.select(3).offset)
        with self.assertRaisesRegex(ValueError, "--volume"):
            case.build(self.source, self.output)
        case.build(self.source, self.output, volume=2)
        sibling = self.root / "sibling.sqlite"
        info = case.build(self.source, sibling, volume=3)
        self.assertEqual(info["image"]["serial"], sample.SECOND)
        self.assertEqual(len(investigation.scan([sibling], "apfs")["records"]), 4)
        paths = [self.output, sibling]
        notes = notebook.Notebook(self.root / "notes")
        query = {"kind": apfs.KIND, "q": "/LaunchAgents/review.plist", "time_scope": "dated"}
        rows = combined.page(paths, query, lambda _: notes)["records"]
        self.assertEqual(len(rows), 5)
        row = rows[-1]
        self.assertEqual(row["case_index"], 0)
        notes.save(self.output, row["id"], "Verify access precision")
        query["scope"] = "findings"
        page = combined.page(paths, query, lambda _: notes)
        for fmt in ("csv", "json"):
            raw = b"".join(combined.export(paths, query, lambda _: notes, fmt, page["fingerprint"]))
            self.assertIn(b"Verify access precision", raw)
            self.assertIn(b".123457001Z", raw)
            self.assertIn(sample.UUID_TEXT.encode(), raw)
            self.assertNotIn(sample.SECOND.encode(), raw)

    def test_unrecognized_partitions_reserve_their_numbers(self):
        raw = sample.image(second=True)
        table = bytearray(gpt(raw))
        start = len(table)//512
        struct.pack_into("<16s16sQQ", table, 1024+128, b"T"*16, b"V"*16, start, start+31)
        struct.pack_into("<I", table, 458, start+31)
        table.extend(bytes(16384))
        for scheme, blob in (("MBR", sample.mixed_disk()), ("GPT", table)):
            with self.subTest(scheme=scheme):
                self.source.write_bytes(blob)
                dest = self.root / f"{scheme}.sqlite"
                with closing(Manager(self.root / "output", recent_limit=0)) as app:
                    info = app.inspect(str(self.source), "image")
                    self.assertEqual([v["number"] for v in info["volumes"]], [1, 3])
                    self.assertEqual(len(info["warnings"]), 2 if scheme == "GPT" else 1)
                    warning = info["warnings"][-1]
                    self.assertIn(f"{scheme} partition 2 omitted", warning)
                    self.assertIn("offset 102,400 bytes", warning)
                    self.assertIn("size 16,384 bytes", warning)
                    with self.assertRaisesRegex(ValueError, "inspected volumes"):
                        app.start(info["key"], "Omitted", str(self.root), volume=2)
                with self.assertRaisesRegex(ValueError, "--volume"):
                    case.build(self.source, dest, volume=2)
                self.assertFalse(dest.exists())
                summary = case.build(self.source, dest, volume=3)
                disk = summary["image"]
                self.assertIn(warning, disk["warnings"])
                self.assertEqual((disk["volume"], disk["offset"], disk["serial"]), (3, 4096, sample.SECOND))
                self.assertEqual(disk["scheme"], f"{scheme} 1 · APFS slot 1")
                self.assertEqual(disk["parts"][0]["sha256"], hashlib.sha256(blob).hexdigest())
                self.assertEqual(summary["sources"][0]["sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(self.source.read_bytes(), blob)

    def test_selector_collision_does_not_shift_another_container(self):
        raw = sample.image(second=True)
        self.source.write_bytes(mbr(raw, raw, bytes(4096)))
        with open_image(self.source) as image:
            self.assertEqual(len(image.volumes), 4)
            with self.assertRaisesRegex(ValueError, "--volume"):
                image.select(3)
            # Selector 4 must still select slot 1 in the second container.
            self.assertEqual(image.select(4).offset, 4096+len(raw))
            self.assertEqual(image.select(4).scheme, "MBR 2 · APFS slot 1")
            self.assertEqual(image.select(5).offset, 4096)
            self.assertEqual(image.select(5).scheme, "MBR 1 · APFS slot 1")

    def test_omission_display_limit_does_not_release_partition_numbers(self):
        raw = bytearray(gpt(sample.image(second=True)))
        struct.pack_into("<I", raw, 512+80, 8)
        for i in range(1, 8):
            start = len(raw)//512
            struct.pack_into("<16s16sQQ", raw, 1024+128*i, b"T"*16, bytes([i])*16, start, start+7)
            raw.extend(bytes(4096))
        struct.pack_into("<I", raw, 458, len(raw)//512-1)
        self.source.write_bytes(raw)
        with open_image(self.source) as image:
            self.assertEqual([v.number for v in image.volumes], [1, 9])
            self.assertEqual(len(image.warnings), 6)
            self.assertTrue(image.warnings[0].startswith("GPT · "))
            self.assertIn("3 more GPT partitions omitted", image.warnings[-1])

    def test_encrypted_sealed_and_bad_checkpoints(self):
        for block, pos, value, reason in ((4, 264, 0, "Encrypted"), (4, 56, 32, "Sealed"),
                                          (0, 104, 100000, "checkpoint"), (1, 64, 256, "container"),
                                          (4, 36, 99, "superblock")):
            with self.subTest(reason=reason):
                raw = sample.image()
                struct.pack_into("<I", raw, block*B+pos, value)
                sample.seal(raw, block)
                self.source.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, reason):
                    case.build(self.source, self.output)
                self.assertFalse(self.output.exists())

    def test_unsupported_sibling_is_reported(self):
        raw = sample.image(second=True)
        raw[10*B+264] = 0
        sample.seal(raw, 10)
        self.source.write_bytes(raw)
        info = case.build(self.source, self.output)
        self.assertIn("Encrypted", " ".join(info["image"]["warnings"]))
        self.assertEqual(info["image"]["serial"], sample.UUID_TEXT)

    def test_structural_damage_never_publishes_partial_case(self):
        for offset, value, seal in ((32, 0, False), (36, 1025, True), (56, 4095, True), (24, 3, True)):
            with self.subTest(offset=offset):
                raw = sample.image()
                struct.pack_into("<I", raw, 7*B+offset, value)
                if seal:
                    sample.seal(raw, 7)
                self.source.write_bytes(raw)
                with self.assertRaises(ValueError):
                    case.build(self.source, self.output)
                self.assertFalse(self.output.exists())

    def test_bad_extents_keep_inode_only(self):
        for i, (field, value) in enumerate(((0, 0), (8, 25), (16, 2))):
            raw = sample.image()
            val = struct.unpack_from("<H", raw, 7*B+56+5*8+4)[0]
            struct.pack_into("<Q", raw, 8*B-40-val+field, value)
            sample.seal(raw, 7)
            self.source.write_bytes(raw)
            result = case.build(self.source, self.root / f"{i}.sqlite")
            self.assertEqual({s["kind"] for s in result["sources"]}, {apfs.KIND})
            self.assertTrue(result["sources"][0]["issues"])

    def test_virtual_child_and_stale_mapping(self):
        raw = sample.image()
        # Move the records to a non-root, virtual leaf. Its value area has no footer.
        start = 18*B
        raw[start:start+B] = raw[7*B:8*B]
        raw[start+2048:start+B] = raw[8*B-2048-40:8*B-40]
        struct.pack_into("<Q", raw, start+8, 3000)
        struct.pack_into("<I", raw, start+24, 3)
        struct.pack_into("<H", raw, start+32, 2)
        sample.seal(raw, 18)
        # A single internal record points at OID 3000 in the volume object map.
        struct.pack_into("<HHI", raw, 7*B+32, 1, 1, 1)
        struct.pack_into("<4H", raw, 7*B+56, 0, 8, 8, 8)
        struct.pack_into("<Q", raw, 8*B-48, 3000)
        sample.seal(raw, 7)
        struct.pack_into("<I", raw, 6*B+36, 4)
        for i, (version, block) in enumerate(((5, 19), (6, 18), (8, 20)), 1):
            struct.pack_into("<HH", raw, 6*B+56+i*4, i*16, (i+1)*16)
            struct.pack_into("<QQ", raw, 6*B+312+i*16, 3000, version)
            struct.pack_into("<IIQ", raw, 7*B-40-(i+1)*16, 0, B, block)
        sample.seal(raw, 6)
        self.source.write_bytes(raw)
        case.build(self.source, self.output)
        job, = investigation.scan([self.output], "macos")["records"]
        self.assertGreater(int(job["details"]["Inode byte offset"]), start)
        entry, = [r for r in investigation.scan([self.output], "apfs", "review.plist")["records"]
                  if r["action"] == apfs.ENTRY]
        clock = int(entry["details"]["Clock byte offset"])
        self.assertGreater(clock, start)
        self.assertEqual(struct.unpack_from("<Q", raw, clock)[0], int(entry["details"]["Directory time (raw)"]))
        # A deleted mapping at the selected transaction must not resurrect a stale block.
        struct.pack_into("<I", raw, 7*B-40-3*16, 1)
        sample.seal(raw, 6)
        self.source.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "Missing"):
            case.build(self.source, self.root / "deleted.sqlite")

    def test_each_name_has_its_own_clock_and_exact_location(self):
        early = 1720000000123456789
        for hashed in (True, False):
            data = sample.image(hashed=hashed, added=early, other_link=early+1)
            self.source.write_bytes(data)
            out = self.root / f"names-{hashed}.sqlite"
            case.build(self.source, out)
            self.assertEqual(self.source.read_bytes(), data)
            args = {"activity": "apfs-entry", "start": "2024-07-03T09:46:40", "end": "2024-07-03T09:46:40"}
            with closing(readonly(out)) as db:
                page = timeline.page(db, args)
                self.assertEqual(page["total"], 3)
                folder, first, second = page["records"]
                self.assertEqual(folder["path"], "/LaunchAgents")
                self.assertEqual(first["path"], "/LaunchAgents/review.plist")
                self.assertEqual(second["path"], "/alias.bin")
                self.assertEqual(first["time"], "2024-07-03T09:46:40.123456789Z")
                self.assertEqual(second["time"], "2024-07-03T09:46:40.123456790Z")
                self.assertEqual(first["entity"], second["entity"])
                self.assertNotEqual(first["locator"], second["locator"])
                for row, parent, expected in ((first, 16, early), (second, 2, early+1)):
                    fields = json.loads(row["details"])
                    self.assertEqual(fields["Inode"], "17")
                    self.assertEqual(fields["Parent inode"], str(parent))
                    self.assertEqual(fields["Directory time (raw)"], str(expected))
                    pos = fields["Directory entry offset"]
                    self.assertEqual(struct.unpack_from("<QQ", data, pos), (17, expected))
                    self.assertEqual(int(fields["Clock byte offset"]), pos+8)
                    self.assertEqual(row["locator"],
                                     f"Parent inode {parent} · directory record · container byte {pos} · date_added +8")
                    self.assertEqual(row["sha256"], hashlib.sha256(data).hexdigest())
                self.assertEqual(timeline.histogram(db, args)["dated"], 3)
                self.assertEqual(timeline.page(db, dict(args, activity="create"))["total"], 0)
                self.assertEqual(timeline.page(db, dict(args, activity="launch"))["total"], 0)
                self.assertEqual(timeline.page(db, dict(args, kind=unix_artifacts.LAUNCH))["total"], 0)
                self.assertEqual(timeline.page(db, dict(args, q="alias.bin"))["total"], 1)
                selected = timeline.page(db, {"kind": apfs.KIND, "q": "alias.bin"})["records"]
                self.assertEqual(len(selected), 5)
                self.assertEqual(sum("date_added" in r["details"] for r in selected), 1)
                text = b"".join(timeline.export(db, args, "csv")).decode("utf-8-sig")
                csv_rows = list(csv.DictReader(io.StringIO(text)))
                json_rows = json.loads(b"".join(timeline.export(db, args, "json")))["records"]
                self.assertEqual([json.loads(r["details"]) for r in csv_rows], [r["details"] for r in json_rows])
                self.assertEqual(json_rows[-1]["details"]["Directory time (raw)"], str(early+1))
            report = investigation.scan([out], "apfs", "/alias.bin")
            entry, = [r for r in report["records"] if r["action"] == apfs.ENTRY]
            self.assertEqual(entry["details"]["Directory time (raw)"], str(early+1))
            self.assertIn(str(early+1).encode(), investigation.export_csv(report))

    def test_unresolved_directory_times_keep_citations_and_findings(self):
        bad = 2**64-1
        data = sample.image(added=0, other_link=bad, second=True)
        self.source.write_bytes(data)
        summary = case.build(self.source, self.output, volume=1)
        sibling = self.root / "second.sqlite"
        case.build(self.source, sibling, volume=2)
        disk, = [s for s in summary["sources"] if s["kind"] == apfs.KIND]
        self.assertEqual((disk["undated"], disk["issues"]), (2, 2))
        self.assertIn("date_added +8", disk["warnings"])
        args = {"activity": "apfs-entry", "time_scope": "undated"}
        with closing(readonly(self.output)) as db:
            results = timeline.page(db, args)["records"]
            self.assertEqual(len(results), 2)
            self.assertEqual(timeline.histogram(db, args)["undated"], 2)
            self.assertEqual(timeline.page(db, {"activity": "apfs-entry", "start": "1900-01-01T00:00:00"})["total"], 1)
            for row in results:
                self.assertIsNone(row["time"])
                fields = json.loads(row["details"])
                self.assertNotIn("Recorded timestamp", fields)
                if row["path"] == "/alias.bin":
                    self.assertEqual(fields["Directory time (raw)"], str(bad))
                    self.assertIn("High bit", fields["Time status"])
                else:
                    self.assertEqual(fields["Directory time (raw)"], "0")
                    self.assertIn("Zero", fields["Time status"])
        before = self.output.read_bytes()
        paths = [self.output, sibling]
        notes = notebook.Notebook(self.root / "library")
        original = combined.page(paths, args, lambda _: notes)
        self.assertEqual(original["records"], [dict(r, case_index=0, case_title=original["cases"][0]["title"])
                                               for r in results])
        alias, = [r for r in results if r["path"] == "/alias.bin"]
        notes.save(self.output, alias["id"], "Check name and parent")
        args["scope"] = "findings"
        reviewed = combined.page(paths, args, lambda _: notes)
        chosen, = reviewed["records"]
        self.assertEqual(chosen["locator"], alias["locator"])
        for fmt in ("csv", "json"):
            exported = b"".join(combined.export(paths, args, lambda _: notes, fmt, reviewed["fingerprint"]))
            for term in (str(bad).encode(), b"Check name and parent", b"/alias.bin", b"date_added +8"):
                self.assertIn(term, exported)
            self.assertNotIn(b"OMIT_TOKEN", exported)
            self.assertNotIn(sample.SECOND.encode(), exported)
        self.assertEqual(self.output.read_bytes(), before)

    def test_missing_target_keeps_only_the_directory_record(self):
        stamp = 1720000000123456789
        target = 2**64-1
        data = sample.image(target=target, added=stamp, other_link=0, second=True)
        self.source.write_bytes(data)
        summary = case.build(self.source, self.output, volume=1)
        sibling = self.root / "sibling.sqlite"
        case.build(self.source, sibling, volume=2)
        disk, = summary["sources"]
        self.assertEqual((disk["kind"], disk["undated"], disk["issues"]), (apfs.KIND, 1, 3))
        self.assertEqual(disk["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(disk["warnings"].count("APFS inode unavailable"), 2)
        self.assertNotIn("review.plist", disk["warnings"])
        before = self.output.read_bytes()
        args = {"activity": "apfs-entry", "detail": "Inode unavailable"}
        with closing(readonly(self.output)) as db:
            dated, undated = timeline.page(db, args)["records"]
            self.assertEqual(dated["time"], "2024-07-03T09:46:40.123456789Z")
            self.assertIsNone(undated["time"])
            self.assertNotEqual(dated["entity"], undated["entity"])
            self.assertEqual(timeline.page(db, dict(args, start="2024-07-03T09:46:40"))["records"], [dated])
            self.assertEqual(timeline.page(db, dict(args, time_scope="undated"))["records"], [undated])
            hist = timeline.histogram(db, args)
            self.assertEqual((hist["dated"], hist["undated"]), (1, 1))
            for row, raw, parent in ((dated, stamp, 16), (undated, 0, 2)):
                self.assertEqual(timeline.page(db, {"q": row["path"]})["total"], 1)
                self.assertEqual(timeline.page(db, {"q": row["path"], "inode_owner": "UID 0"})["total"], 0)
                self.assertEqual(case.search(db, row["path"])[0]["n"], 1)
                fields = json.loads(row["details"])
                self.assertEqual(fields["Target status"], "Inode unavailable")
                self.assertEqual(fields["Referenced file ID"], str(target))
                self.assertEqual(fields["Parent inode"], str(parent))
                self.assertEqual(fields["Directory time (raw)"], str(raw))
                for key in ("Inode", "Inode byte offset", "Directory", "Mode", "Owner UID", "Group GID"):
                    self.assertNotIn(key, fields)
                pos = fields["Directory entry offset"]
                self.assertEqual(struct.unpack_from("<QQ", data, pos), (target, raw))
                self.assertEqual(int(fields["Clock byte offset"]), pos+8)
                self.assertIn(f"container byte {pos} · date_added +8", row["locator"])
            for fmt in ("csv", "json"):
                exported = b"".join(timeline.export(db, args, fmt))
                for value in ("Inode unavailable", str(stamp), str(target), disk["sha256"], sample.UUID_TEXT):
                    self.assertIn(value.encode(), exported)
        result = investigation.scan([self.output], "apfs", dated["path"])
        entry, = result["records"]
        self.assertEqual(entry["details"]["Referenced file ID"], str(target))
        self.assertIn(b"Inode unavailable", investigation.export_csv(result))
        inventory = investigation.scan([self.output], "disk-uids")["cases"][0]
        self.assertEqual((inventory["owner_inodes"], inventory["checked_clocks"]), (2, 8))
        notes = notebook.Notebook(self.root / "library")
        notes.save(self.output, dated["id"], "Verify target separately")
        self.assertIn(b"Inode unavailable", report.render(notes.report(self.output)))
        for scope in ("timeline", "findings"):
            preview = assistant.preview(self.output, notes, dict(scope=scope, filters=args, paths=True, details=True))
            for value in ("review.plist", "alias.bin", str(target), "OMIT_TOKEN"):
                self.assertNotIn(value, json.dumps(preview))
        paths = [self.output, sibling]
        self.assertEqual(len(combined.page(paths, args, lambda _: notes)["records"]), 2)
        args["scope"] = "findings"
        page = combined.page(paths, args, lambda _: notes)
        selected, = page["records"]
        self.assertEqual(selected["locator"], dated["locator"])
        for fmt in ("csv", "json"):
            payload = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            for value in ("Verify target separately", str(target), str(stamp), "Inode unavailable", disk["sha256"]):
                self.assertIn(value.encode(), payload)
            self.assertNotIn(b"OMIT_TOKEN", payload)
        self.assertEqual(self.output.read_bytes(), before)
        self.assertEqual(self.source.read_bytes(), data)

    def test_unresolved_directory_does_not_expose_descendants(self):
        data = sample.image(hashed=True, other_link=1)
        needle = struct.pack("<QQH", 16, 1720000000000000000, 4)
        self.assertEqual(data.count(needle), 1)
        pos = data.index(needle)
        struct.pack_into("<QQ", data, pos, 0, 1 << 63)
        sample.seal(data, pos//B)
        self.source.write_bytes(data)
        disk, = case.build(self.source, self.output)["sources"]
        self.assertEqual(disk["issues"], 3)
        self.assertIn("outside the reachable APFS root", disk["warnings"])
        with closing(readonly(self.output)) as db:
            row, = timeline.page(db, {"q": "LaunchAgents"})["records"]
            self.assertEqual(row["path"], "/LaunchAgents")
            self.assertIsNone(row["time"])
            fields = json.loads(row["details"])
            self.assertEqual(fields["Referenced file ID"], "0")
            self.assertEqual(fields["Directory time (raw)"], str(1 << 63))
            self.assertIn("High bit", fields["Time status"])
            self.assertEqual(timeline.page(db, {"q": "alias.bin"})["total"], 5)

    def test_short_directory_value_rejected_before_clock_read(self):
        raw = sample.image()
        struct.pack_into("<H", raw, 7*B+56+3*8+6, 15)
        sample.seal(raw, 7)
        self.source.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "Invalid APFS directory record"):
            case.build(self.source, self.output)
        self.assertFalse(self.output.exists())

    def test_directory_clock_boundaries(self):
        for raw, expected in ((1, "1970-01-01T00:00:00.000000001Z"),
                              (2**63-1, "2262-04-11T23:47:16.854775807Z"),
                              (2**63, None)):
            with self.subTest(raw=raw):
                self.source.write_bytes(sample.image(added=raw))
                output = self.root / f"boundary-{raw}.sqlite"
                case.build(self.source, output)
                with closing(readonly(output)) as db:
                    row, = timeline.page(db, {"activity": "apfs-entry", "q": "review.plist"})["records"]
                    self.assertEqual(row["time"], expected)
                    self.assertEqual(json.loads(row["details"])["Directory time (raw)"], str(raw))
