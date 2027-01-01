"""Synthetic APFS WhereFroms records and independent quarantine references."""
from contextlib import closing
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import plistlib
import sqlite3
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, indicators, investigation, notebook, observables,
                    report, sample_apfs, timeline, where_froms as origin)
from strata.manager import readonly
from tests.test_quarantine_attr import EVENT, VALUE, embedded, pair


def binary(items):
    return plistlib.dumps(items, fmt=plistlib.FMT_BINARY)


URLS = binary(["https://OMIT_USER:OMIT_PASSWORD@Files.Example:443/OMIT_URL?OMIT_QUERY#OMIT_FRAGMENT",
               "https://[2001:db8::5]:8443/OMIT_PATH"])


def attr(raw=URLS, **kwargs):
    return embedded(raw, name=origin.NAME, **kwargs)


def fixtures(root):
    _, events = pair(root)
    image = root / "second.raw"
    image.write_bytes(sample_apfs.image(directory="Downloads", name="preview.pkg", attributes=[attr(), embedded()]))
    output = root / "origin.sqlite"
    case.build(image, output)
    return output, events


class WhereFroms(unittest.TestCase):
    def build(self, *entries, **kwargs):
        root = Path(self.enterContext(TemporaryDirectory()))
        source, db = root / "disk.raw", root / "review.sqlite"
        raw = sample_apfs.image(directory="Downloads", name="preview.pkg", attributes=entries, **kwargs)
        source.write_bytes(raw)
        with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected lookup")):
            info = case.build(source, db)
        self.assertEqual(source.read_bytes(), raw)
        self.assertNotIn(b"OMIT_", db.read_bytes())
        self.assertNotIn("OMIT_", json.dumps(info))
        with closing(readonly(db)) as conn:
            rows = timeline.page(conn, {"activity": "apfs-wherefroms"})["records"]
        return db, rows, info["sources"][0]["warnings"]

    def test_exact_offsets_hashes_and_web_hosts_on_hard_links(self):
        for hashed in (False, True):
            db, rows, warnings = self.build(attr(), embedded(), hashed=hashed, other_link=1)
            raw = (db.parent / "disk.raw").read_bytes()
            self.assertEqual(json.loads(warnings), [])
            self.assertEqual({r["path"] for r in rows}, {"/Downloads/preview.pkg", "/alias.bin"})
            self.assertEqual(len({r["entity"] for r in rows}), 1)
            base = raw.index(URLS)
            for row in rows:
                self.assertIsNone(row["time"])
                self.assertEqual(row["sha256"], sha256(raw).hexdigest())
                self.assertIn(f"container byte {base-4}", row["locator"])
                d = json.loads(row["details"])
                self.assertEqual(d["Attribute SHA-256"], sha256(URLS).hexdigest())
                self.assertEqual(d["Payload offset"], str(base))
                self.assertEqual(raw[int(d["Array marker offset"])], 0xa2)
                for slot in origin.SLOTS:
                    self.assertEqual(raw[int(d[slot + " marker offset"])] >> 4, 5)
                self.assertEqual(d["Item 1 host"], "Files.Example")
                self.assertEqual(d["Item 2 host"], "2001:db8::5")
                self.assertNotIn("Event identifier", d)
                self.assertNotIn("Recorded timestamp", d)
                self.assertEqual(d["Quarantine attribute SHA-256"], sha256(VALUE).hexdigest())
            compared = investigation.scan([db], "macos-quarantine", EVENT)["records"]
            self.assertEqual(len(compared), 4)
            by_id = {str(r["id"]): r for r in compared}
            for item in compared[2:]:
                d = item["details"]
                sibling = by_id[d["Quarantine record ID"]]
                self.assertEqual((sibling["locator"], sibling["path"]), (d["Quarantine locator"], item["path"]))
                self.assertEqual(d["Related quarantine UUID"], EVENT)
                self.assertIsNone(item["time"])

    def test_malformed_unreachable_and_duplicate_attributes(self):
        for entries, reason in (
                ([attr(), attr()], "duplicate WhereFroms"),
                ([attr(flags=1)], "unsupported WhereFroms storage"),
                ([attr(number=81)], "no reachable inode"),
                ([embedded(URLS, name=origin.NAME[:-1])], "malformed WhereFroms"),
                ([(17, origin.NAME, pack("<HH", 2, 4) + URLS)], "unsupported WhereFroms size"),
                ([attr(URLS[:-1])], "bounded binary plist"),
                ([attr(b"OMIT_NOT_A_PLIST")], "unsupported WhereFroms"),
                ([attr(binary([]))], "one or two strings"),
                ([attr(binary(["a", "b", "c"]))], "one or two strings"),
                ([attr(binary([1, "OMIT_"]))], "one or two strings"),
                ([attr(binary({"url": "OMIT_"}))], "one or two strings")):
            with self.subTest(reason=reason):
                db, rows, warnings = self.build(embedded(), *entries)
                self.assertFalse(rows)
                self.assertIn(reason, warnings)
                self.assertEqual(len(investigation.scan([db], "macos-quarantine")["records"]), 1)
        db, (row,), warnings = self.build(attr(), embedded(), embedded())
        self.assertIn("duplicate quarantine", warnings)
        self.assertNotIn("Quarantine locator", row["details"])
        self.assertFalse(investigation.scan([db], "macos-quarantine")["records"])

    def test_non_web_values_and_invalid_hosts_stay_in_place(self):
        for text, status in (("", "Empty"), ("file:///OMIT_PATH", "Outside HTTP and HTTPS scope"),
                             ("OMIT_MAIL@example.org", "Outside HTTP and HTTPS scope"),
                             ("http://bad.example:99999/OMIT_PORT", "Invalid web address"),
                             ("https://host.example\\@other.example/OMIT_", "Invalid web address"),
                             ("https://host.example/\nOMIT_", "Invalid web address")):
            db, (row,), _ = self.build(attr(binary([text, "http://192.0.2.4/OMIT_🍎"])))
            d = json.loads(row["details"])
            self.assertEqual(d["Item 1 status"], status)
            self.assertNotIn("Item 1 host", d)
            self.assertEqual(d["Item 2 host"], "192.0.2.4")
            self.assertFalse(investigation.scan([db], "macos-quarantine")["records"])

    def test_single_and_shared_string_markers(self):
        for count in (1, 2):
            db, (row,), _ = self.build(attr(binary(["https://Files.Example/OMIT_"] * count)))
            data = json.loads(row["details"])
            self.assertTrue(origin.verified(data, None, row["locator"]))
            self.assertEqual(data["Item count"], count)
            if count == 2:
                self.assertEqual(data["Item 1 marker offset"], data["Item 2 marker offset"])
            data["Item 2 host"] = "elsewhere.example"
            self.assertFalse(origin.verified(data, None, row["locator"]))

    def test_indicators_and_domain_trace_keep_positions(self):
        db, _, _ = self.build(attr(binary(["https://Files.Example/OMIT_", "http://files.example"])))
        items = observables.parse("domain,files.example\ndomain,example\ntcp,192.0.2.1:80")
        result, = indicators.scan([db], items)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [1, 0, 0])
        self.assertEqual(result["results"][0]["by_field"], {"Item 1 and 2 host": 1})
        row, = investigation.scan([db], "domain", "files.example")["records"]
        self.assertEqual(row["matches"], {"Item 1 host": "Files.Example", "Item 2 host": "files.example"})
        self.assertFalse(row["host"])
        self.assertFalse(row["stages"])
        db, _, _ = self.build(attr())
        row, = investigation.scan([db], "ip", "2001:db8::5")["records"]
        self.assertEqual(row["matches"], {"Item 2 host": "2001:db8::5"})

    def test_companion_cannot_cross_case_source_volume_or_path(self):
        db, (row,), _ = self.build(attr(), embedded())
        other, _, _ = self.build(embedded())
        original = json.loads(row["details"])
        with closing(sqlite3.connect(db)) as conn:
            for field, value in (("Quarantine locator", "different"), ("Inode byte offset", 123),
                                 ("Container UUID", "different"), ("Filesystem UUID", "different"),
                                 ("Checkpoint XID", "99"), ("Quarantine attribute SHA-256", "0"*64),
                                 ("Inode", "123"), ("Item 1 host", "https://OMIT_URL"),
                                 ("Payload offset", "1"), ("Item 1 marker offset", "99999999")):
                with conn:
                    conn.execute("UPDATE events SET details=? WHERE id=?",
                                 (json.dumps({**original, field: value}), row["id"]))
                result = investigation.scan([db, other], "macos-quarantine", EVENT)
                self.assertEqual(len(result["records"]), 2)
                self.assertNotIn("OMIT_", json.dumps(result))
            with conn:
                conn.execute("UPDATE events SET details=?,path='/different' WHERE id=?",
                             (row["details"], row["id"]))
            self.assertEqual(len(investigation.scan([db], "macos-quarantine", EVENT)["records"]), 1)

    def test_filters_notes_and_exports_keep_times_separate(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        paths = fixtures(root)
        before = [p.read_bytes() for p in paths]
        book = notebook.Notebook(root / "notes")
        result = investigation.scan(paths, "macos-quarantine", EVENT.lower())
        self.assertEqual(len(result["records"]), 3)
        item = result["records"][-1]
        self.assertEqual(item["action"], origin.ACTION)
        self.assertIsNone(item["time"])
        self.assertEqual(len(investigation.scan(paths, "macos-quarantine", EVENT, "2000-01-01T00:00:00")["records"]), 2)
        book.save(paths[0], item["id"], "Compare recorded positions")
        args = {"activity": "apfs-wherefroms", "scope": "findings"}
        for scope, expected in (("dated", 0), ("undated", 1)):
            page = combined.page(paths, dict(args, time_scope=scope), lambda _: book)
            self.assertEqual(len(page["records"]), expected)
        html = report.render(book.report(paths[0]))
        self.assertIn(b"Hard links", html)
        self.assertIn(b"Files.Example", html)
        self.assertNotIn(b"OMIT_", html)
        for explicit in (False, True):
            preview = assistant.preview(paths[0], book, {"scope": "findings", "paths": True, "details": explicit})
            for secret in ("Files.Example", "2001:db8", "OMIT_", "preview.pkg"):
                self.assertNotIn(secret, json.dumps(preview))
        page = combined.page(paths, args, lambda _: book)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, args, lambda _: book, fmt, page["fingerprint"]))
            for term in ("Files.Example", "Item 2 marker offset", "Compare recorded positions", sha256(URLS).hexdigest()):
                self.assertIn(term.encode(), data)
            self.assertNotIn(b"OMIT_", data)
        rows = list(csv.DictReader(StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertIn("Related quarantine UUID", json.dumps(rows))
        self.assertNotIn("OMIT_", json.dumps(rows))
        self.assertEqual([p.read_bytes() for p in paths], before)
