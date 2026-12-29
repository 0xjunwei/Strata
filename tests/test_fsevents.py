"""Synthetic 1SLD, 2SLD and 3SLD pages. The expected offsets count decoded bytes."""
from contextlib import closing
import gzip
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, fsevents, gzip_logs, investigation, notebook, sample_apfs, timeline
from strata.manager import readonly
from strata.sample_unix import put


NAME = "0000000000000008"
KIND = fsevents.KIND
# Pages contain out-of-order event IDs, a repeated node ID and a 3SLD extra word.
FIRST = (b"1SLD\xcc\x33\xaa\x55\x29\0\0\0Example/change-A\0"
         b"\x01\0\0\0\0\0\x20\0\x11\0\x80\0")
SECOND = (b"2SLD\xcc\x33\xaa\x55\x31\0\0\0Example/change-B\0"
          b"\x06\0\0\0\0\0\0\0\x08\0\x80\0\xfb\xff\xff\xff\xff\xff\xff\xff")
THIRD = (b"3SLD\xcc\x33\xaa\x55\x35\0\0\0Example/change-C\0"
         b"\x07\0\0\0\0\0\0\0\x02\0\x80\0\xfb\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff")


def packed(data):
    return gzip.compress(data, mtime=123456789)


LOG = packed(FIRST + SECOND) + packed(THIRD)


class FSEvents(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.notes = notebook.Notebook(self.root / "notes")

    def build(self, label, raw=LOG, image=False):
        if image:
            source = put(self.root, label+".raw", sample_apfs.image(directory=".fseventsd", name=NAME, payload=raw))
        else:
            source = self.root / label
            put(source, ".fseventsd/"+NAME, raw)
        path = self.root / (label+".sqlite")
        result = case.build(source, path)
        entry, = [s for s in result["sources"] if s["kind"] == KIND]
        self.assertEqual(entry["sha256"], sha256(raw).hexdigest())
        return path, entry

    def test_gzip_members_folder_and_apfs(self):
        for image in (False, True):
            path, source = self.build("image" if image else "folder", image=image)
            self.assertEqual((source["n"], source["undated"], source["issues"]), (3, 3, 0))
            with closing(readonly(path)) as db:
                rows = db.execute("SELECT entity,time,locator,details FROM events WHERE source_id=? ORDER BY id",
                                  (source["id"],)).fetchall()
                self.assertEqual(len({r[0] for r in rows}), 3)
                self.assertTrue(all(r[1] is None for r in rows))
                details = [json.loads(r[3]) for r in rows]
                for i, offset in enumerate((12, 53, 102)):
                    self.assertEqual(rows[i][2], f"Gzip · decoded log · Page {i+1} · byte offset {offset}")
                    self.assertEqual(details[i]["Gzip members"], 2)
                    self.assertEqual(details[i]["Decoded SHA-256"], sha256(FIRST + SECOND + THIRD).hexdigest())
                    self.assertEqual(details[i]["Layout"], f"{i+1}SLD")
                    self.assertEqual("Container UUID" in details[i], image)
                self.assertEqual(details[0]["FSEvent ID"], "9007199254740993")
                self.assertNotIn("Node ID", details[0])
                self.assertEqual(details[0]["Recorded flags"], "Created · Modified · File")
                self.assertEqual(details[1]["Flags"], "0x00800008")
                self.assertEqual(details[2]["Node ID"], "18446744073709551611")
                self.assertEqual(details[2]["3SLD extra word"], "0xfffffffe")
                self.assertNotIn("UID", details[2])

    def test_filters_findings_and_masking(self):
        path, _ = self.build("folder")
        peer, _ = self.build("peer", packed(FIRST))
        before = path.read_bytes()
        query = {"kind": KIND, "time_scope": "undated"}
        with closing(readonly(path)) as db:
            self.assertEqual(timeline.page(db, dict(query, time_scope="dated"))["total"], 0)
            rows = timeline.page(db, query)["records"]
            self.assertEqual(len(rows), 3)
            self.notes.save(path, rows[0]["id"], "Verify chronology")
            for fmt in ("csv", "json"):
                data = b"".join(timeline.export(db, query, fmt))
                self.assertIn(b"18446744073709551611", data)
                self.assertIn(b"9007199254740993", data)
                self.assertIn(sha256(LOG).hexdigest().encode(), data)
                self.assertIn(b"byte offset 102", data)
        scan = investigation.scan([path, peer], "macos", "18446744073709551611")
        self.assertEqual(len(scan["records"]), 2)
        self.assertTrue(all(row["details"]["Node ID"] == "18446744073709551611" for row in scan["records"]))
        for scope, count in (("events", 4), ("findings", 1)):
            filters = dict(query, scope=scope)
            result = combined.page([path, peer], filters, lambda _: self.notes)
            self.assertEqual(len(result["records"]), count)
            for fmt in ("csv", "json"):
                raw = b"".join(combined.export([path, peer], filters, lambda _: self.notes, fmt, result["fingerprint"]))
                self.assertIn(sha256(LOG).hexdigest().encode(), raw)
                self.assertEqual(b"Verify chronology" in raw, scope == "findings")
        preview = assistant.preview(path, self.notes, dict(scope="timeline", filters=query, paths=True, details=True))
        self.assertNotIn("change-", json.dumps(preview))
        self.assertEqual(preview["matched"], 3)
        self.assertEqual(path.read_bytes(), before)

    def test_invalid_checksum_trailer_and_limits_discard_all_members(self):
        altered = bytearray(LOG)
        altered[-8] ^= 1
        for i, raw in enumerate((LOG[:-1], bytes(altered), LOG + b"junk", FIRST)):
            _, s = self.build(str(i), raw)
            self.assertEqual((s["n"], s["issues"]), (0, 1))
        for field, limit in (("MAX_MEMBERS", 1), ("MAX_TOTAL", 142), ("MAX_LOG", 142)):
            with patch.object(gzip_logs, field, limit):
                _, s = self.build(field)
                self.assertEqual((s["n"], s["issues"]), (0, 1))
        with patch.object(gzip_logs, "_BLOCK", 3):
            _, s = self.build("small-chunks")
            self.assertEqual((s["n"], s["issues"]), (3, 0))

    def test_path_queries_keep_windows_and_volume_paths(self):
        from strata import sample

        root = self.root / "mixed"
        sample.generate(root)
        put(root, ".fseventsd/"+NAME, LOG)
        path = self.root / "mixed.sqlite"
        case.build(root, path)
        with closing(readonly(path)) as db:
            for q in ("planning/budget", "example/change-c"):
                self.assertEqual(len(case.search(db, q)), 1)
                self.assertGreater(timeline.page(db, {"q": q})["total"], 0)
            self.assertEqual(timeline.page(db, {"q": "example/change-c", "kind": KIND})["total"], 1)

    def test_entry_and_page_boundaries(self):
        for index, raw in enumerate((FIRST + SECOND[:-1], FIRST + b"1SLD", FIRST + b"4SLD" + SECOND[4:],
                                     FIRST + SECOND[:8] + b"\xff"*4 + SECOND[12:])):
            _, s = self.build(f"test-{index}", packed(raw))
            self.assertEqual((s["n"], s["issues"]), (1, 1))
        # A missing NUL cannot consume the next page as part of the path.
        invalid = FIRST[:12] + b"A" * 29
        _, s = self.build("invalid", packed(invalid + SECOND))
        self.assertEqual((s["n"], s["issues"]), (1, 1))
        with patch.object(fsevents, "MAX_RECORDS", 1):
            _, s = self.build("limit")
            self.assertEqual((s["n"], s["issues"]), (1, 1))
        with self.assertRaises(case.ImportCancelled):
            fsevents.read(BytesIO(FIRST), None, None, check=self.cancel)

    def cancel(self):
        raise case.ImportCancelled

    def test_multiple_entries_padding_and_uninterpreted_bits(self):
        first = FIRST[12:]
        empty = b"\0" + (23).to_bytes(8, "little") + bytes.fromhex("00 08 00 00")
        payload = empty + first + bytes(20)
        page = FIRST[:8] + (12 + len(payload)).to_bytes(4, "little") + payload
        path, source = self.build("padding", packed(page))
        self.assertEqual((source["n"], source["issues"]), (2, 0))
        with closing(readonly(path)) as db:
            a, b = db.execute("SELECT locator,details FROM events ORDER BY id")
            self.assertEqual(json.loads(a[1])["Path status"], "Empty")
            self.assertEqual(json.loads(a[1])["Uninterpreted flags"], "0x00000800")
            self.assertEqual(b[0], "Gzip · decoded log · Page 1 · byte offset 25")
        with patch.object(fsevents, "MAX_PAGES", 1):
            _, s = self.build("pages", packed(page + SECOND))
            self.assertEqual((s["n"], s["issues"]), (2, 1))

    def test_directory_scope_and_malformed_path(self):
        folder = self.root / "copy"
        for name in (NAME, ".fseventsd/short", ".fseventsd/fseventsd-uuid", ".fseventsd/sub/"+NAME):
            put(folder, name, packed(FIRST))
        self.assertFalse(case.collect(folder))
        put(folder, ".fseventsd/"+NAME, packed(FIRST.replace(b"Example", b"\xffxample")))
        result = case.build(folder / ".fseventsd", self.root / "review.sqlite")
        self.assertEqual(result["folder_coverage"]["primary"], 1)
        self.assertEqual(result["sources"][0]["issues"], 1)
        self.assertEqual(result["sources"][0]["n"], 1)
