from contextlib import closing
import hashlib
import io
import json
import sqlite3
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, readers, sample
from strata.__main__ import query


class CaseTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "collection"
        self.out = self.root.parent / "case.sqlite"
        self.root.mkdir()

    def build(self):
        self.info = case.build(self.root, self.out)
        self.db = sqlite3.connect(self.out)
        self.addCleanup(self.db.close)

    def test_all_demo_artifacts_and_former_name(self):
        self.root = self.root.parent / "other"
        sample.generate(self.root)
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.rglob("*") if p.is_file()}
        self.build()
        self.assertEqual({s["kind"] for s in self.info["sources"] if s["n"] and not s["issues"]},
                         set(case.READERS) - {case.SRUM, case.firewall.KIND, *case.EXTRA})
        for s in self.info["sources"]:
            if s["kind"] == case.ZONE:
                # A resident stream is a logical source inside the $MFT.
                mft, _ = before[self.root / "$MFT"]
                physical = 2 if "Travel.pdf" in s["path"] else 10
                offset = mft.index(b"[ZoneTransfer]", physical * 1024, (physical+1) * 1024)
                self.assertEqual(s["sha256"], hashlib.sha256(mft[offset:offset+s["bytes"]]).hexdigest())
                self.assertEqual(s["n"], 1)
                continue
            p = self.root / s["path"]
            self.assertEqual(before[p], (p.read_bytes(), p.stat().st_mtime_ns))
            self.assertEqual(s["sha256"], hashlib.sha256(p.read_bytes()).hexdigest())
        matches = query(self.db, "files", {"q": "DRAFT"})
        self.assertEqual([f["name"] for f in matches], ["Budget Q1.xlsx"])
        event_id = matches[0]["id"]
        events = query(self.db, "history", {"id": event_id})
        self.assertEqual(len(events), 7)
        self.assertEqual(case.search(self.db, "planning/budget"), matches)
        self.assertEqual(events[0]["historical_path"], r"\Planning\Budget draft.xlsx")
        self.assertEqual(events[4]["historical_path"], r"\Finance\Budget Q1.xlsx")
        self.assertEqual(events[4]["path_status"], "reconstructed")
        self.assertEqual(events[-1]["path_status"], "snapshot")
        self.assertEqual([e["action"] for e in events[2:4]], ["Rename · old name", "Rename · new name"])
        self.assertIn("$SI CreationTime", json.loads(events[-1]["details"]))
        self.assertIsNone(events[-1]["time"])
        others = query(self.db, "related", {"id": event_id})
        self.assertCountEqual([e["kind"] for e in others], ["Shortcuts", "Jump Lists", "RecentDocs"])
        self.assertTrue(all(e["time"] is None for e in others))

    def test_mft_reuse_and_non_ascii_search(self):
        (self.root / "$J").write_bytes(sample.usn("Año.doc", 91, 512, "10:00", 0, 8)
                                       + sample.usn("Año.doc", 91, 256, "10:01", 88, 9))
        self.build()
        groups = case.search(self.db, "aÑo")
        self.assertEqual([f["entity"] for f in groups], ["ntfs:91:9", "ntfs:91:8"])
        self.assertEqual(case.history(self.db, groups[1]["id"])[0]["action"], "File deleted")
        self.assertEqual(case.search(self.db, "%"), [])

    def test_possible_matches_recheck_former_names_before_pagination(self):
        records = [
            sample.usn("Straße.txt", 20, 0x100, "08:00:00", 1),
            sample.usn("K.txt", 20, 0x2000, "08:00:01", 2),
            sample.usn("STRASSE.txt", 21, 0x100, "08:00:02", 3),
            sample.usn("K.txt", 22, 0x100, "08:00:02", 4),
        ]
        records.extend(sample.usn("STRAẞE.txt", 23, 1, "08:00:03", n) for n in range(5, 105))
        records.append(sample.usn("K.TXT", 20, 0x100, "08:00:04", 105, seq=4))
        with (self.root / "$J").open("wb") as journal:
            for record in records:
                remaining = 4096 - journal.tell() % 4096
                if len(record) > remaining:
                    journal.write(bytes(remaining))
                journal.write(record)
        self.build()
        first = case.history(self.db, 2, related=True)
        second = case.history(self.db, 2, related=True, offset=100)
        self.assertEqual([row["name"] for row in first], ["STRAẞE.txt"] * 100)
        self.assertEqual([row["name"] for row in second], ["K.TXT"])
        self.assertFalse(case.history(self.db, 3, related=True))
        self.assertFalse(case.history(self.db, 4, related=True))
        self.assertEqual([row["name"] for row in case.history(self.db, 2)], ["Straße.txt", "K.txt"])

    def test_invalid_journal_names_do_not_hide_later_records(self):
        first = sample.usn("first", 10, 256, "10:00", 0)
        bad = bytearray(sample.usn("bad", 11, 256, "10:01", len(first)))
        odd = bytearray(bad)
        struct.pack_into("<H", odd, 58, 61)
        bounds = bytearray(bad)
        struct.pack_into("<H", bounds, 56, 65534)
        bad[60:62] = b"\x00\xd8"  # Unpaired UTF-16 surrogate
        prefix = first + bad + bounds + odd
        data = prefix + sample.usn("資料.txt", 12, 256, "10:02", len(prefix))
        (self.root / "$J").write_bytes(data)
        self.build()
        source, = self.info["sources"]
        self.assertEqual((source["n"], source["issues"]), (2, 3))
        self.assertEqual(source["sha256"], hashlib.sha256(data).hexdigest())
        for i, warning in enumerate(json.loads(source["warnings"])):
            self.assertIn(f"offset {len(first)+i*len(bad)}", warning)
            self.assertIn("Skipped record", warning)
        rows = self.db.execute("SELECT name, locator FROM events ORDER BY id").fetchall()
        self.assertEqual(rows, [("first", "USN 0 · offset 0"),
                                ("資料.txt", f"USN {len(prefix)} · offset {len(prefix)}")])

    def test_invalid_journal_length_still_stops_the_page(self):
        valid = sample.usn("next", 12, 256, "10:02", 4096)
        for length in (0, 8, 57, 65, 4104):
            with self.subTest(length=length):
                page = struct.pack("<IHH", length, 2, 0) + sample.usn("ignore", 10, 256, "10:00", 8)
                rows, warnings = [], []
                readers.usn(io.BytesIO(page.ljust(4096, b"\0") + valid),
                            lambda name, *args, **kwargs: rows.append(name), warnings.append)
                self.assertEqual(rows, ["next"])
                self.assertEqual(len(warnings), 1)
                self.assertIn("Skipped remainder of page", warnings[0])

    def test_recovery_at_next_page(self):
        data = sample.usn("doc", 1, 256, "10:30", 0)
        (self.root / "$UsnJrnl_$J").write_bytes(
            (data + b"\xff"*8).ljust(4096, b"\0") + bytes(4096)
            + sample.usn("doc", 1, 1, "11:00", 8192))
        self.build()
        s, = self.info["sources"]
        self.assertEqual((s["n"], s["issues"]), (2, 2))
        self.assertEqual(s["first"], "2026-03-12T10:30:00.0000000Z")
        self.assertEqual(s["last"], "2026-03-12T11:00:00.0000000Z")

    def test_bad_inputs_distinguished_from_absence(self):
        for name in ("$I123456.txt", "$MFT", "bad.lnk", "NTUSER.DAT", "$J"):
            (self.root / name).write_bytes(b"broken")
        self.build()
        self.assertEqual(len(self.info["sources"]), 8)
        self.assertIn(case.device_history.BAGS, {s["kind"] for s in self.info["sources"]})
        self.assertTrue(all(s["issues"] and not s["n"] for s in self.info["sources"]))
        self.assertEqual(self.info["files"], 0)

    def test_file_filter_keeps_distinct_unicode_paths_separate(self):
        from strata import link_groups, timeline

        names = ("Straße", "STRAẞE", "STRASSE", "Strasse")
        targets = ["C:\\" + folder + "\\note.txt" for folder in names]
        for i, path in enumerate(targets):
            (self.root / f"{i}.lnk").write_bytes(sample.link(path))
        self.build()
        groups = case.search(self.db, "strasse")
        self.assertEqual(len(groups), 2)
        for group in groups:
            events = case.history(self.db, group["id"])
            expected = targets[:2] if group["path"] in targets[:2] else targets[2:]
            self.assertCountEqual([e["path"] for e in events], expected)
            for event in events:
                link_groups.page(self.db, {"record": event["id"]})
            data = json.loads(b"".join(timeline.export(self.db, {"file": group["id"]}, "json")))
            self.assertCountEqual([r["path"] for r in data["records"]], expected)

    def test_bin_pairing_requires_a_unique_suffix_within_the_folder(self):
        from tests.test_images import ntfs
        from tests.test_zone_ntfs import resident, zone_record

        # Use NTFS records to exercise duplicate names on any host filesystem.
        variants = (
            (("$I123456.ß", "$R123456.SS"), "Not collected"),
            (("$I123456.Doc", "$R123456.DOC"), "$R123456.DOC"),
            (("$I123456.Doc", "$R123456.doc", "$R123456.DOC"), "Ambiguous"),
            (("$I123456.Doc", "$I123456.doc", "$R123456.DOC"), "Ambiguous"))
        for index, (names, expected) in enumerate(variants):
            with self.subTest(names=names):
                disk = bytearray(ntfs())
                for i, name in enumerate(names, 1):
                    raw = sample.bin_item(r"C:\Doc.txt", "08:00") if name.startswith("$I") else b""
                    start = 4096 + 1024 * i
                    disk[start:start+1024] = zone_record(resident(raw, "", 3), index=i, target=name)
                image = self.root / "test.raw"
                image.write_bytes(disk)
                output = self.root.parent / f"pair-{index}.sqlite"
                summary = case.build(image, output)
                sources = [s for s in summary["sources"] if s["kind"] == "Recycle Bin"]
                self.assertEqual(len(sources), sum(n.startswith("$I") for n in names))
                for source in sources:
                    self.assertEqual(source["issues"], int(expected == "Ambiguous"))
                with closing(sqlite3.connect(output)) as db:
                    rows = db.execute("SELECT details FROM events WHERE action='Sent to Recycle Bin'").fetchall()
                    self.assertEqual(len(rows), len(sources))
                    for raw, in rows:
                        self.assertTrue(json.loads(raw)["Paired $R in folder"].startswith(expected))

    def test_bin_v1_same_folder_only(self):
        data = struct.pack("<QQQ", 1, 50, sample.stamp("13:10")) + sample.wide("D:\\old.doc")
        for name in ("A", "B"):
            folder = self.root / "$Recycle.Bin" / name
            folder.mkdir(parents=True)
            (folder / "$I123456.doc").write_bytes(data.ljust(544, b"\0"))
        (folder / "$R123456.doc").write_bytes(b"test")
        self.build()
        events = case.history(self.db, case.search(self.db)[0]["id"])
        self.assertEqual([json.loads(e["details"])["Paired $R in folder"] for e in events],
                         ["Not collected", "$R123456.doc"])

    def test_mft_directory_snapshot_stops_on_stale_sequence(self):
        mft = bytearray(sample.file_record(0, "$MFT", "11:10") + bytes(4096))
        directory = sample.file_record(5, ".", "11:10", seq=1)
        struct.pack_into("<H", directory, 22, 3)
        (self.root / "$MFT").write_bytes(mft + directory)
        (self.root / "$J").write_bytes(sample.usn("old.txt", 55, 1, "11:10")
                                       + sample.usn("bad.txt", 56, 1, "11:11", 80, parent=100))
        self.build()
        for name, expected in [("old", True), ("bad", False)]:
            e, = case.history(self.db, case.search(self.db, name)[0]["id"])
            self.assertEqual(e["path_status"] == "reconstructed", expected)
            if expected:
                self.assertEqual(e["historical_path"], r"\old.txt")
            else:
                self.assertNotIn("old.txt", e["historical_path"] or "")

    def test_case_guards(self):
        (self.root / "$J").write_bytes(bytes(8))
        with self.assertRaises(ValueError):
            case.build(self.root, self.root / "unwanted.sqlite")
        self.out.touch()
        with self.assertRaises(FileExistsError):
            case.build(self.root, self.out)
        (self.root / "$UsnJrnl_$J").touch()
        with self.assertRaisesRegex(ValueError, "one volume"):
            case.collect(self.root)

    def test_symlinks_skipped(self):
        try:
            (self.root / "$Recycle.Bin").symlink_to(self.root, target_is_directory=True)
            (self.root / "outside.lnk").symlink_to(__file__)
        except OSError:
            self.skipTest("Symlinks unavailable")
        self.assertEqual(case.collect(self.root), [])

    def test_linkinfo_unicode_and_serial(self):
        target = "C:\\资料\\note.txt"
        text = sample.wide(target + "\0")
        info = struct.pack("<9I", 56+len(text), 36, 1, 36, 52, 0, 53, 56, 54)
        info += struct.pack("<IIII", 16, 3, 42, 0) + bytes(4) + text
        (self.root / "a.lnk").write_bytes(readers.LINK + struct.pack("<I", 2) + bytes(52) + info)
        self.build()
        e, = case.history(self.db, case.search(self.db)[0]["id"])
        self.assertEqual(e["path"], target)
        self.assertEqual(json.loads(e["details"])["Volume serial"], "0000002A")

    def test_unsupported_journal_and_precision(self):
        warnings = []
        readers.usn(io.BytesIO(struct.pack("<IHH", 8, 4, 0)), self.fail, warnings.append)
        self.assertIn("Unsupported USN v4", warnings[0])
        self.assertEqual(readers.utc(sample.stamp("00:00")+9), "2026-03-12T00:00:00.0000009Z")

    def test_automatic_jump_list_compound_stream(self):
        # Small CFB v3 with one regular 4096-byte stream, one directory and one FAT.
        free, end, fat = 0xffffffff, 0xfffffffe, 0xfffffffd
        header = bytearray(512)
        header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
        struct.pack_into("<5H", header, 24, 62, 3, 0xfffe, 9, 6)
        struct.pack_into("<9I", header, 40, 0, 1, 0, 0, 4096, end, 0, end, 0)
        struct.pack_into("<109I", header, 76, 9, *([free]*108))
        directory = bytearray(512)
        for pos, name, kind, child, start, size in [(0,"Root Entry",5,1,end,0),(128,"a",2,free,1,4096)]:
            text = sample.wide(name+"\0")
            directory[pos:pos+len(text)] = text
            struct.pack_into("<HBBIII", directory, pos+64, len(text), kind, 1, free, free, child)
            struct.pack_into("<IQ", directory, pos+116, start, size)
        stream = sample.link("C:\\notes.txt").ljust(4096, b"\0")
        table = struct.pack("<128I", end, *range(2,9), end, fat, *([free]*118))
        (self.root / "app.automaticDestinations-ms").write_bytes(header + directory + stream + table)
        self.build()
        event, = case.history(self.db, case.search(self.db)[0]["id"])
        self.assertEqual((event["path"], event["locator"]), ("C:\\notes.txt", "OLE stream a"))


if __name__ == "__main__":
    unittest.main()
