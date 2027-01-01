"""Compact generated layouts for ext4 stream and partition checks."""
from contextlib import closing
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
import zipfile

from strata import assistant, case, combined, ext4, investigation, notebook, report, sample_ext4 as sample, timeline, unix_artifacts
from strata.images import open_image
from strata.manager import Manager, readonly
from tests.test_images import gpt, mbr, ntfs


class ExtTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.source = self.root / "disk.raw"
        self.output = self.root / "case.sqlite"

    def test_volume_and_source_hashes(self):
        data = sample.image()
        self.source.write_bytes(data)
        result = case.build(self.source, self.output)
        self.assertEqual(result["image"]["serial"], sample.UUID_TEXT)
        self.assertEqual(result["image"]["filesystem"], "ext4")
        self.assertEqual(result["image"]["parts"][0]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(self.source.read_bytes(), data)
        with closing(readonly(self.output)) as db:
            auth, = timeline.page(db, {"kind": unix_artifacts.AUTH})["records"]
            self.assertEqual(auth["source"], "/auth.log")
            self.assertEqual(auth["sha256"], hashlib.sha256(sample.AUTH).hexdigest())
            self.assertEqual(json.loads(auth["details"])["Inode"], 11)
            self.assertEqual(auth["time"], "2025-01-02T01:01:01.0000000Z")
            self.assertEqual(timeline.page(db, {"q": "/linked.log"})["total"], 4)
            item, = case.search(db, "/auth.log")
            self.assertEqual(item["n"], 8)
            self.assertEqual(timeline.page(db, {"kind": ext4.KIND})["total"], 12)
        result = investigation.scan([self.output], "ext4", "/auth.log")
        self.assertEqual(len(result["records"]), 4)
        self.assertEqual(result["records"][-1]["time"], "2024-07-03T09:46:42.1234567Z")
        self.assertEqual(result["records"][0]["details"]["Inode generation"], "101")
        self.assertFalse(investigation.scan([self.output], "ext4", "/AUTH.LOG")["records"])

    def test_duplicate_entries_do_not_select_a_log_by_record_order(self):
        cases = []
        notes = notebook.Notebook(self.root / "notes")
        args = {"detail": "Duplicate name", "q": "/auth.log", "inode_owner": "UID 0"}
        for reverse in (False, True):
            data = sample.duplicate_name_image(reverse=reverse)
            disk = self.root / f"volume{reverse}.raw"
            disk.write_bytes(data)
            dest = disk.with_suffix(".sqlite")
            cases.append(dest)
            source, = case.build(disk, dest)["sources"]
            self.assertEqual(source["issues"], 2)
            self.assertNotIn("auth.log", source["warnings"])
            self.assertEqual(source["sha256"], hashlib.sha256(data).hexdigest())
            before = dest.read_bytes()
            with closing(readonly(dest)) as db:
                rows = timeline.page(db, args)["records"]
                self.assertEqual(len(rows), 8)
                self.assertEqual(timeline.histogram(db, args)["dated"], 8)
                for row in rows:
                    meta = json.loads(row["details"])
                    self.assertEqual(meta["Directory status"], "Duplicate name")
                    self.assertEqual(meta["Observed name entries"], 2)
                    self.assertEqual(meta["Parent inode"], 2)
                    offset = meta["Directory entry offset"]
                    self.assertIn(offset, (24, 40))
                    self.assertEqual(meta["Inode"], struct.unpack_from("<I", data, sample.BLOCK*5 + offset)[0])
                for fmt in ("csv", "json"):
                    payload = b"".join(timeline.export(db, args, fmt))
                    for item in (b"Duplicate name", b"Directory entry offset", source["sha256"].encode()):
                        self.assertIn(item, payload)
            result = investigation.scan([dest], "ext4", "/auth.log")
            self.assertEqual(len(result["records"]), 8)
            self.assertEqual({r["details"]["Inode"] for r in result["records"]}, {"11", "12"})
            self.assertIn(b"Duplicate name", investigation.export_csv(result))
            inventory = investigation.scan([dest], "disk-uids")["cases"][0]
            self.assertEqual((inventory["owner_inodes"], inventory["checked_clocks"]), (3, 12))
            notes.save(dest, rows[0]["id"], "Compare competing entries")
            self.assertIn(b"Duplicate name", report.render(notes.report(dest)))
            self.assertEqual(dest.read_bytes(), before)
            self.assertEqual(disk.read_bytes(), data)
        query = dict(args, scope="findings")
        page = combined.page(cases, query, lambda _: notes)
        self.assertEqual(len(page["records"]), 2)
        for fmt in ("csv", "json"):
            payload = b"".join(combined.export(cases, query, lambda _: notes, fmt, page["fingerprint"]))
            self.assertIn(b"Compare competing entries", payload)
            self.assertIn(b"Observed name entries", payload)

    def test_duplicate_directory_or_account_name_and_incomplete_tail(self):
        for variant in ("parent", "file", "short"):
            data = sample.image(directory=b"etc", name=b"passwd", payload=b"test:x:501:10::/test:/bin/sh\n")
            parent = variant == "parent"
            pos = sample.BLOCK*(5 if parent else 7)
            struct.pack_into("<H", data, pos+28, 16)
            if variant != "short":
                name = b"etc" if parent else b"passwd"
                struct.pack_into("<IHBB", data, pos+40, 12 if parent else 11, sample.BLOCK-40,
                                 len(name), 2 if parent else 1)
                data[pos+48:pos+48+len(name)] = name
            self.source.write_bytes(data)
            path = self.root / (variant+".sqlite")
            source, = case.build(self.source, path)["sources"]
            self.assertGreater(source["issues"], 0)
            result = investigation.scan([path], "ext4", "/etc" if parent else "/etc/passwd")
            status = "Incomplete directory" if variant == "short" else "Duplicate name"
            self.assertEqual(len(result["records"]), 4 if variant == "short" else 8)
            for row in result["records"]:
                self.assertEqual(row["details"]["Directory status"], status)
            if parent:
                self.assertFalse(investigation.scan([path], "ext4", "/etc/passwd")["records"])
            self.assertEqual(investigation.scan([path], "disk-uids")["cases"][0]["account_rows"], 0)

    def test_duplicate_escaped_name_preserves_distinct_sibling(self):
        data = sample.image(name=b"\xff")
        pos = sample.BLOCK*5
        for entry, name, length in ((40, b"auth.log", 16), (56, b"\xff", sample.BLOCK-56)):
            struct.pack_into("<IHBB", data, pos+entry, 11, length, len(name), 1)
            data[pos+entry+8:pos+entry+8+len(name)] = name
        self.source.write_bytes(data)
        case.build(self.source, self.output)
        with closing(readonly(self.output)) as db:
            self.assertEqual(timeline.page(db, {"kind": unix_artifacts.AUTH})["total"], 1)
        result = investigation.scan([self.output], "ext4", "bytes /%FF")
        self.assertEqual(len(result["records"]), 8)
        for row in result["records"]:
            self.assertEqual(row["details"]["Name bytes (hex)"], "ff")
            self.assertEqual(row["details"]["Directory status"], "Duplicate name")

    def test_mixed_partitions(self):
        self.source.write_bytes(mbr(ntfs(), sample.image()))
        with closing(Manager(self.root / "output", recent_limit=0)) as app:
            inspected = app.inspect(str(self.source), "image")
            self.assertEqual([v["filesystem"] for v in inspected["volumes"]], ["NTFS", "ext4"])
        with self.assertRaisesRegex(ValueError, "--volume"):
            case.build(self.source, self.output)
        with self.assertRaisesRegex(ValueError, "Windows"):
            case.build(self.source, self.output, volume=2, transcript_offset="+01:00")
        result = case.build(self.source, self.output, volume=2)
        self.assertEqual(result["image"]["offset"], 4096 + len(ntfs()))
        self.assertEqual(result["image"]["size"], len(sample.image()))
        with closing(readonly(self.output)) as db:
            self.assertEqual(timeline.page(db, {"kind": "MFT"})["total"], 0)
            self.assertEqual(timeline.page(db, {"kind": unix_artifacts.AUTH})["total"], 1)

    def test_gpt_and_standalone_zip(self):
        self.source.write_bytes(gpt(sample.image()))
        with open_image(self.source) as raw:
            self.assertEqual(raw.select(None).filesystem, "ext4")
        zipped = self.source.with_suffix(".zip")
        with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("disk.raw", sample.image())
        result = case.build(zipped, self.output)
        self.assertEqual(result["image"]["member"]["sha256"], hashlib.sha256(sample.image()).hexdigest())

    def test_precision_dirty_and_unallocated(self):
        data = sample.image()
        struct.pack_into("<H", data, 1024+58, 0)
        struct.pack_into("<I", data, 4*sample.BLOCK+10*256+136, 123456789 << 2)
        self.source.write_bytes(data)
        result = case.build(self.source, self.output)
        self.assertTrue(any("Unclean" in row["warnings"] for row in result["sources"]))
        match, = [r for r in investigation.scan([self.output], "ext4", "/auth.log")["records"]
                  if r["action"] == "ext4 modification time"]
        self.assertEqual(match["time"], "2024-07-03T09:46:42.123456789Z")
        self.assertTrue(match["details"]["Recorded timestamp"].endswith(".123456789Z"))
        data[3*sample.BLOCK+1] &= ~4
        self.source.write_bytes(data)
        out = self.root / "unallocated.sqlite"
        result = case.build(self.source, out)
        self.assertFalse(any(r["kind"] == unix_artifacts.AUTH for r in result["sources"]))
        self.assertTrue(any("unallocated" in row["warnings"] for row in result["sources"]))

    def test_escaped_names_and_literal_percent_spelling_have_separate_citations(self):
        raw = sample.byte_name_image()
        self.source.write_bytes(raw)
        summary = case.build(self.source, self.output)
        volume, = summary["sources"]
        self.assertEqual(volume["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(volume["issues"], 1)
        self.assertIn("Non-UTF-8", volume["warnings"])
        self.assertNotIn(".log", volume["warnings"])
        before = self.output.read_bytes()
        label = "bytes /%FF.log"
        args = {"kind": ext4.KIND, "q": label, "inode_owner": "UID 0"}
        with closing(readonly(self.output)) as db:
            rows = timeline.page(db, args)["records"]
            self.assertEqual(len(rows), 4)
            self.assertEqual(timeline.histogram(db, args)["dated"], 4)
            self.assertEqual(timeline.page(db, dict(args, time_scope="undated"))["total"], 0)
            self.assertEqual(timeline.page(db, {"detail": "Percent-escaped bytes"})["records"], rows)
            self.assertEqual(case.search(db, label)[0]["n"], 8)
            for row in rows:
                fields = json.loads(row["details"])
                self.assertEqual(row["path"], label)
                self.assertEqual(row["sha256"], volume["sha256"])
                self.assertEqual(fields["Name encoding"], "Non-UTF-8")
                self.assertEqual(fields["Inode"], 11)
                self.assertEqual(fields["Parent inode"], 2)
                self.assertEqual(fields["Directory entry offset"], 24)
                self.assertEqual(fields["Name offset in directory"], 32)
                start = 5*sample.BLOCK + fields["Name offset in directory"]
                name = raw[start:start+fields["Name length (bytes)"]]
                self.assertEqual(bytes.fromhex(fields["Name bytes (hex)"]), name)
                self.assertEqual(name, b"\xff.log")
            for key, bad in (("Name bytes (hex)", "00"), ("Name encoding", "<text>"),
                             ("Name offset in directory", 33), ("Name length (bytes)", True),
                             ("Directory entry offset", -1)):
                self.assertFalse(ext4.name_citation(label, {**fields, key: bad}))
            for fmt in ("csv", "json"):
                payload = b"".join(timeline.export(db, args, fmt))
                for value in (label, "ff2e6c6f67", volume["sha256"], "Name offset in directory"):
                    self.assertIn(value.encode(), payload)
        for query, expected in ((label, label), ("%FF.log", "/%FF.log"), ("/%FF.log", "/%FF.log")):
            result = investigation.scan([self.output], "ext4", query)
            self.assertEqual([row["path"] for row in result["records"]], [expected]*4)
            if query == label:
                self.assertIn(b"ff2e6c6f67", investigation.export_csv(result))
                self.assertEqual(result["records"][0]["matches"], {"Escaped path": label})
        inventory = investigation.scan([self.output], "disk-uids")["cases"][0]
        self.assertEqual((inventory["owner_inodes"], inventory["checked_clocks"]), (2, 12))
        notes = notebook.Notebook(self.root / "notebook")
        notes.save(self.output, rows[0]["id"], "Verify entry offset")
        self.assertIn(b"ff2e6c6f67", report.render(notes.report(self.output)))
        for scope in ("findings", "timeline"):
            preview = assistant.preview(self.output, notes, dict(scope=scope, filters=args, paths=True, details=True))
            for value in (label, "%FF.log", "ff2e6c6f67"):
                self.assertNotIn(value, json.dumps(preview))
        peer = self.root / "peer.sqlite"
        other = self.root / "peer.raw"
        other.write_bytes(sample.image())
        case.build(other, peer)
        self.assertEqual(self.source.read_bytes(), raw)
        query = dict(args, scope="findings", detail="Percent-escaped bytes")
        page = combined.page([self.output, peer], query, lambda _: notes)
        self.assertEqual([r["path"] for r in page["records"]], [label])
        for fmt in ("csv", "json"):
            payload = b"".join(combined.export([self.output, peer], query, lambda _: notes, fmt, page["fingerprint"]))
            for value in (b"ff2e6c6f67", b"Verify entry offset", volume["sha256"].encode()):
                self.assertIn(value, payload)
        self.assertEqual(self.output.read_bytes(), before)

    def test_metadata_only_for_escaped_ancestors_and_control_names(self):
        from urllib.parse import unquote_to_bytes

        for directory, name in ((b"dir%/\xfe", b"auth.log"), (b"\x80", b"\xff"*255),
                                (b"safe", b"line\nbreak"), (b"safe", b"\xe2\x80\xae.txt")):
            with self.subTest(name=name[:8]):
                data = sample.image(directory=directory, name=name)
                records, warnings = [], []
                ext4.read(io.BytesIO(data), lambda path, action, loc, meta, **kw: records.append((path, meta)),
                          warnings.append, check=lambda: None, artifact=lambda *a: self.fail("Read escaped artifact"))
                files = [(path, meta) for path, meta in records if meta["Inode"] == 11]
                self.assertEqual(len(files), 4)
                self.assertTrue(warnings)
                for path, meta in files:
                    self.assertTrue(path.isascii() and path.isprintable() and path.startswith("bytes /"))
                    self.assertEqual(unquote_to_bytes(path[6:]), b"/" + directory + b"/" + name)
                    self.assertEqual(ext4.name_citation(path, meta)["Name bytes (hex)"], name.hex())
                json.dumps(records, ensure_ascii=False).encode("utf-8")
        for name in (b"", b"\xff/", b"\xff\0", b".", b".."):
            rows = []
            ext4.read(io.BytesIO(sample.image(name=name)), lambda path, *a, **kw: rows.append(path),
                      lambda _: None, check=lambda: None, artifact=lambda *a: self.fail("Invalid component"))
            self.assertEqual(set(rows), {"/", "/linked.log"})

    def test_non_utf8_names_without_losing_later_entries(self):
        data = sample.image()
        data[5*sample.BLOCK+32] = 0xff
        self.source.write_bytes(data)
        result = case.build(self.source, self.output)
        self.assertTrue(any("UTF-8" in row["warnings"] for row in result["sources"]))
        self.assertEqual(len(investigation.scan([self.output], "ext4", "/linked.log")["records"]), 4)

    def test_epoch_extension_and_missing_precision(self):
        data = sample.image()
        inode = 4*sample.BLOCK+10*256
        struct.pack_into("<i", data, inode+16, -1)
        struct.pack_into("<I", data, inode+136, 1)
        for extra, expected in ((0, "1969-12-31T23:59:59Z"), (32, "2106-02-07T06:28:15.000000000Z")):
            struct.pack_into("<H", data, inode+128, extra)
            self.source.write_bytes(data)
            out = self.root / f"clock-{extra}.sqlite"
            case.build(self.source, out)
            match, = [r for r in investigation.scan([out], "ext4", "/auth.log")["records"]
                      if r["action"] == "ext4 modification time"]
            self.assertEqual(match["details"]["Recorded timestamp"], expected)
            self.assertEqual(match["details"]["Precision"], "nanoseconds" if extra else "seconds")

    def test_reject_invalid_inputs(self):
        for offset, fmt, value in ((1024+24, "I", 31), (1024+4, "I", 1000), (5*sample.BLOCK+4, "H", 0),
                                   (4*sample.BLOCK+256+60, "I", 999), (4*sample.BLOCK+256+46, "H", 12)):
            with self.subTest(offset=offset):
                data = sample.image()
                struct.pack_into("<"+fmt, data, offset, value)
                self.source.write_bytes(data)
                with self.assertRaises(ValueError):
                    case.build(self.source, self.output)
                self.assertFalse(self.output.exists())

    def test_unsafe_file_content_never_parsed(self):
        for offset, fmt, value in ((32, "I", 0x80800), (32, "I", 0x10000000),
                                   (60, "I", 999), (0, "H", 0o120777)):
            with self.subTest(value=value):
                data = sample.image()
                struct.pack_into("<"+fmt, data, 4*sample.BLOCK+10*256+offset, value)
                self.source.write_bytes(data)
                result = case.build(self.source, self.root / f"{value}.sqlite")
                self.assertEqual({r["kind"] for r in result["sources"]}, {ext4.KIND})

    def test_creation_fields_stop_at_declared_size(self):
        inode = 4*sample.BLOCK + 10*256
        for size in (0, 16, 19, 20, 21, 23, 24, 32):
            with self.subTest(size=size):
                data = sample.image()
                struct.pack_into("<H", data, inode+128, size)
                struct.pack_into("<iI", data, inode+144, -1, (123456789 << 2) | 1)
                self.source.write_bytes(data)
                out = self.root / f"declared-{size}.sqlite"
                summary = case.build(self.source, out)
                disk, = [s for s in summary["sources"] if s["kind"] == ext4.KIND]
                self.assertEqual("unaligned" in disk["warnings"], bool(size % 4))
                report = investigation.scan([out], "ext4", "/auth.log")
                creation = [r for r in report["records"] if r["action"] == "ext4 creation time"]
                if size < 20:
                    self.assertFalse(creation)
                    continue
                row, = creation
                clock = row["details"]
                self.assertEqual(clock["i_extra_isize"], str(size))
                self.assertEqual(clock["Seconds word"], "0xffffffff")
                self.assertEqual(clock["Seconds offset in inode"], "144")
                self.assertIn("field +144", row["locator"])
                if size < 24:
                    self.assertEqual(row["time"], "1969-12-31T23:59:59.0000000Z")
                    self.assertEqual(clock["Precision"], "seconds")
                    self.assertNotIn("extra +148", row["locator"])
                    for key in ("Epoch bits", "Extra word", "Extra offset in inode", "Nanoseconds"):
                        self.assertNotIn(key, clock)
                else:
                    self.assertEqual(row["time"], "2106-02-07T06:28:15.123456789Z")
                    self.assertEqual(clock["Extra word"], "0x1d6f3455")
                    self.assertEqual(clock["Epoch bits"], "1")
                    self.assertEqual(clock["Extra offset in inode"], "148")
                    self.assertIn("extra +148", row["locator"])
                    self.assertIn(b"0x1d6f3455", investigation.export_csv(report))

    def test_creation_at_epoch_and_extended_seconds(self):
        for epoch in range(4):
            data = sample.image()
            inode = 4*sample.BLOCK + 10*256
            struct.pack_into("<II", data, inode+144, 0, (999999999 << 2) | epoch)
            self.source.write_bytes(data)
            out = self.root / f"epoch-{epoch}.sqlite"
            case.build(self.source, out)
            row, = [r for r in investigation.scan([out], "ext4", "/linked.log")["records"]
                    if r["action"] == "ext4 creation time"]
            self.assertEqual(int(row["details"]["Unix seconds"]), epoch << 32)
            self.assertTrue(row["time"].endswith(".999999999Z"))

    def test_clock_coverage_filters_and_exports(self):
        data = sample.clock_image()
        self.source.write_bytes(data)
        summary = case.build(self.source, self.output)
        digest = hashlib.sha256(data).hexdigest()
        disk, = [s for s in summary["sources"] if s["kind"] == ext4.KIND]
        self.assertEqual(disk["sha256"], digest)
        self.assertEqual((disk["n"], disk["undated"], disk["issues"]), (12, 3, 2))
        self.assertIn("field +16 · extra +136", json.loads(disk["warnings"])[0])
        filters = {"kind": ext4.KIND, "time_scope": "undated"}
        with closing(readonly(self.output)) as db:
            counts = timeline.histogram(db, {"kind": ext4.KIND})
            self.assertEqual((counts["dated"], counts["undated"]), (9, 3))
            rows = timeline.page(db, filters)["records"]
            self.assertEqual({r["path"] for r in rows}, {"/", "/auth.log", "/linked.log"})
            self.assertTrue(all(r["time"] is None and r["sha256"] == digest for r in rows))
            invalid = next(r for r in rows if r["path"] == "/auth.log")
            zero = next(r for r in rows if r["path"] == "/")
            self.assertEqual(json.loads(zero["details"])["Time status"], "All-zero creation field")
            details = json.loads(invalid["details"])
            self.assertEqual(details["Time status"], "Invalid nanoseconds")
            self.assertEqual(details["Extra word"], "0xee6b2800")
            self.assertNotIn("Recorded timestamp", details)
            decoded = json.loads(b"".join(timeline.export(db, filters, "json")))["records"]
            csv_text = b"".join(timeline.export(db, filters, "csv")).decode("utf-8-sig")
            exported = list(csv.DictReader(io.StringIO(csv_text)))
            self.assertEqual([json.loads(r["details"]) for r in exported], [r["details"] for r in decoded])
            self.assertEqual([r["locator"] for r in decoded], [r["locator"] for r in rows])
            self.assertTrue(all(not r["time"] for r in exported))
            dated = timeline.page(db, {"kind": ext4.KIND, "start": "2024-07-03T09:46:39",
                                       "end": "2024-07-03T09:46:39"})["records"]
            self.assertEqual({r["path"] for r in dated}, {"/auth.log", "/linked.log"})
            self.assertTrue(all(json.loads(r["details"])["Precision"] == "seconds" for r in dated))
        other = self.root / "other.sqlite"
        self.source.write_bytes(sample.image())
        case.build(self.source, other)
        before = self.output.read_bytes()
        notes = notebook.Notebook(self.root / "library")
        notes.save(self.output, invalid["id"], "Check raw word")
        paths = [self.output, other]
        args = dict(filters, scope="findings")
        page = combined.page(paths, args, lambda _: notes)
        row, = page["records"]
        self.assertEqual(row["note"], "Check raw word")
        self.assertEqual(row["locator"], invalid["locator"])
        self.assertEqual(row["sha256"], digest)
        for fmt in ("csv", "json"):
            raw = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            if fmt == "json":
                saved, = json.loads(raw)["records"]
            else:
                saved, = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
                saved["details"] = json.loads(saved["details"])
            self.assertEqual(saved["details"], details)
            for key in ("note", "sha256", "locator"):
                self.assertEqual(saved[key], row[key])
        self.assertEqual(self.output.read_bytes(), before)

    def test_zero_creation_and_epoch_modification_without_extra_word(self):
        data = sample.image()
        inode = 4*sample.BLOCK + 10*256
        struct.pack_into("<H", data, inode+128, 20)
        struct.pack_into("<II", data, inode+144, 0, 0xffffffff)
        struct.pack_into("<I", data, inode+16, 0)
        struct.pack_into("<I", data, inode+136, 0)
        self.source.write_bytes(data)
        case.build(self.source, self.output)
        rows = investigation.scan([self.output], "ext4", "/auth.log")["records"]
        creation, = [r for r in rows if r["action"] == "ext4 creation field"]
        self.assertIsNone(creation["time"])
        self.assertEqual(creation["details"]["Time status"], "All-zero creation field")
        self.assertNotIn("Extra word", creation["details"])
        changed, = [r for r in rows if r["action"] == "ext4 modification time"]
        self.assertEqual(changed["time"], "1970-01-01T00:00:00.0000000Z")
