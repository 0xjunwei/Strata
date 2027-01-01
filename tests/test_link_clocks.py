"""Synthetic Shell Link headers and OLE mini-streams. No acquisition data."""
import csv
import io
import json
import struct
import unittest
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, combined, destlist, link_clocks, notebook, report, sample, shell_links, timeline
from strata.manager import readonly
from tests.test_automatic_links import NAME, PATH, TIME, compound
from tests.test_destlist import entry, stream


TICKS = 132223104000000007
MAX = 2**64 - 1


def shortcut():
    data = bytearray(sample.link(PATH))
    struct.pack_into("<QQQ", data, 28, TICKS-1, 0, TICKS+1)
    return bytes(data)


def automatic(ticks=TICKS, path=PATH):
    return compound({"a": shortcut(), "DestList": stream(4, entry(number=10, path=path, ticks=ticks))})


class LinkClocks(unittest.TestCase):
    def test_entry_field_offsets_and_precision_through_variable_entries(self):
        for version in (1, 3, 4, 6):
            first = entry(version, 1, "long🍎", extra=b"\xff"*15)
            data = stream(version, first, entry(version, 2))
            row = destlist.parse(data, self.fail)[2]
            pos = row["DestList FILETIME offset"]
            self.assertEqual(pos, 32 + len(first) + 100)
            self.assertEqual(data[pos:pos+8], struct.pack("<Q", TICKS))
            self.assertEqual(row["DestList FILETIME"], str(TICKS))
            self.assertEqual(row["DestList last modified"], TIME)

    def test_reserved_and_extreme_ticks_cannot_date_a_link(self):
        for ticks, status in ((0, "Zero"), (MAX, "All bits"), (MAX-1, "Outside"), (2**63, "Outside")):
            with self.subTest(ticks=ticks):
                warnings, rows = [], []
                shell_links.jumps(io.BytesIO(automatic(ticks)), lambda *a, **kw: rows.append((a[-1], kw["time"])),
                                  warnings.append)
                (meta, time), = rows
                self.assertIsNone(time)
                self.assertNotIn("Time source", meta)
                self.assertNotIn("DestList last modified", meta)
                self.assertEqual(meta["DestList FILETIME"], str(ticks))
                self.assertIn(status, meta["DestList FILETIME status"])
                self.assertEqual(bool(warnings), status == "Outside")
                if warnings:
                    self.assertIn("entry 10 at offset 32", warnings[0])
                damaged = bytearray(shortcut())
                struct.pack_into("<Q", damaged, 36, ticks)
                _, target = shell_links.decode(damaged, warnings.append)
                self.assertEqual(target["Target access FILETIME"], str(ticks))
                self.assertIn(status, target["Target access FILETIME status"])
                self.assertFalse(target.get("Target access"))
                self.assertEqual(target["Target modification"], "2020-01-01T00:00:00.0000008Z")

    def test_embedded_header_offsets_stay_relative_and_never_date_custom_links(self):
        rows = []
        shell_links.jumps(io.BytesIO(b"prefix"+shortcut()), lambda *args: rows.append(args), self.fail)
        (_, _, locator, meta), = rows
        self.assertEqual(locator, "Embedded signature · offset 6")
        self.assertEqual(meta["Target creation FILETIME"], str(TICKS-1))
        self.assertIn("creation +28", meta["Target FILETIME offsets"])
        self.assertNotIn("Time source", meta)
        self.assertNotIn("DestList FILETIME", meta)

    def test_compact_projections_verify_ticks_and_exclude_unrelated_metadata(self):
        meta = destlist.parse(stream(4, entry()), self.fail)[12]
        kind = "Jump Lists"
        fields = report.source_citations(kind, meta)["link_clocks"]
        self.assertEqual(fields["DestList FILETIME"], str(TICKS))
        projected = dict(report.citation_fields(dict(kind=kind, link_clocks=fields)))
        self.assertEqual(projected["DestList last modified"], TIME)
        self.assertNotIn(PATH, json.dumps(projected))
        self.assertFalse(link_clocks.citation("Shortcuts", meta))
        _, target = shell_links.decode(shortcut(), self.fail)
        compact = link_clocks.citation("Shortcuts", target)
        self.assertEqual(compact["Target access FILETIME"], "0")
        self.assertNotIn("Target access", compact)
        self.assertEqual(compact, link_clocks.citation("Shortcuts", compact))
        self.assertFalse(link_clocks.citation(kind, {"DestList last modified": TIME}))
        for key, value in (("DestList offset", True), ("DestList FILETIME offset", 133),
                           ("DestList FILETIME", str(TICKS+1)), ("DestList FILETIME", "0"+str(TICKS)),
                           ("DestList FILETIME", TICKS), ("DestList FILETIME", str(MAX+1)),
                           ("DestList last modified", "OMIT"), ("DestList FILETIME status", ["OMIT"])):
            fields = link_clocks.citation(kind, {**meta, key: value})
            self.assertNotIn("DestList FILETIME", fields)
            self.assertNotIn("OMIT", json.dumps(fields))
            self.assertIn("verify source", fields["DestList FILETIME status"])

    def test_findings_filters_and_exports_keep_entry_and_target_clocks_separate(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        book = notebook.Notebook(root / "library")
        paths, hashes = [], []
        for i, data in enumerate((automatic(), automatic(path=r"C:\Reports\Different.txt"))):
            folder = root / str(i)
            folder.mkdir()
            source = folder / NAME
            source.write_bytes(data)
            out = root / f"index{i}.sqlite"
            case.build(folder, out)
            paths.append(out)
            hashes.append(sha256(data).hexdigest())
            self.assertEqual(source.read_bytes(), data)
        before = [p.read_bytes() for p in paths]
        args = {"activity": "shortcut"}
        with closing(readonly(paths[0])) as db:
            row, = json.loads(b"".join(timeline.export(db, args, "json")))["records"]
            csv_row, = csv.DictReader(io.StringIO(b"".join(timeline.export(db, args, "csv")).decode("utf-8-sig")))
            self.assertEqual(json.loads(csv_row["details"]), row["details"])
            self.assertEqual(row["time"], TIME)
            self.assertEqual(row["details"]["Target creation FILETIME"], str(TICKS-1))
        page = combined.page(paths, args, None)
        self.assertEqual([r["time"] for r in page["records"]], [TIME, TIME, None])
        self.assertEqual([r["action"] for r in page["records"]],
                         ["Jump List reference", "DestList reference", "Jump List reference"])
        self.assertIn("Different destination", page["clocks"][2]["fields"]["DestList clock role"])
        self.assertIsNone(page["clocks"][2]["unix_ns"])
        for scope, size in (("dated", 2), ("undated", 1)):
            result = combined.page(paths, dict(args, time_scope=scope), None)
            self.assertEqual(len(result["records"]), size)
        for r in page["records"]:
            book.save(paths[r["case_index"]], r["id"], "Verify independently")
        html = report.render(book.report(paths[0])).decode()
        for text in (str(TICKS), str(TICKS-1), hashes[0], "Verify independently"):
            self.assertIn(text, html)
        args["scope"] = "findings"
        page = combined.page(paths, args, lambda _: book)
        for fmt in ("csv", "json"):
            blob = b"".join(combined.export(paths, args, lambda _: book, fmt, page["fingerprint"]))
            rows = list(csv.DictReader(io.StringIO(blob.decode("utf-8-sig")))) if fmt == "csv" else json.loads(blob)["records"]
            self.assertEqual(len(rows), 3)
            for r in rows:
                self.assertEqual(r["sha256"], hashes[int(r["case_index"])])
                self.assertEqual(r["note"], "Verify independently")
                self.assertIn("entry 10 · offset 32", r["locator"])
                details = json.loads(r["details"]) if fmt == "csv" else r["details"]
                self.assertEqual(details["DestList FILETIME"], str(TICKS))
                self.assertEqual(details["DestList FILETIME offset"], 132)
                if r["action"] == "DestList reference":
                    self.assertNotIn("Target creation FILETIME", details)
        self.assertEqual(before, [p.read_bytes() for p in paths])
