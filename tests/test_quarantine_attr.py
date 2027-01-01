"""Synthetic APFS attribute and Launch Services records from distinct inputs."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack
from tempfile import TemporaryDirectory
import unittest

from strata import (assistant, case, combined, investigation, notebook, quarantine_attr as attr,
                    report, sample_apfs, timeline)
from strata.manager import readonly
from tests.test_quarantine import NAME, fixture

EVENT = "A9BBD301-1000-4100-AA00-000000000001"
VALUE = b"0083;66851e00;OMIT_AGENT;" + EVENT.encode()


def embedded(raw=VALUE, number=17, flags=2, name=attr.NAME):
    return number, name, pack("<HH", flags, len(raw)) + raw


def pair(root):
    raw = root / "disk.raw"
    source = root / "folder" / NAME
    fixture(source)
    with closing(sqlite3.connect(source)) as db, db:
        db.execute("UPDATE LSQuarantineEvent SET LSQuarantineEventIdentifier=?", (EVENT.lower(),))
        db.execute("INSERT INTO LSQuarantineEvent(LSQuarantineEventIdentifier) VALUES(?)", (EVENT[:-1]+"2",))
    raw.write_bytes(sample_apfs.image(directory="Downloads", name="review.pkg", attributes=[embedded()]))
    paths = [root / "files.sqlite", root / "events.sqlite"]
    case.build(raw, paths[0])
    case.build(source.parent, paths[1])
    return paths


class AttributeReview(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.book = notebook.Notebook(self.root / "notes")

    def build(self, *attributes, **options):
        folder = Path(self.enterContext(TemporaryDirectory()))
        image, output = folder / "test.raw", folder / "case.sqlite"
        raw = sample_apfs.image(attributes=attributes, **options)
        image.write_bytes(raw)
        summary = case.build(image, output)
        self.assertEqual(raw, image.read_bytes())
        self.assertNotIn(b"OMIT_", output.read_bytes())
        with closing(readonly(output)) as db:
            records = timeline.page(db, {"activity": "apfs-quarantine"})["records"]
        warnings = summary["sources"][0]["warnings"]
        return raw, records, warnings

    def test_inode_hard_links_and_independent_clock(self):
        for hashed in (False, True):
            raw, rows, _ = self.build(embedded(), hashed=hashed, added=1, other_link=2)
            self.assertEqual({r["path"] for r in rows}, {"/LaunchAgents/review.plist", "/alias.bin"})
            self.assertEqual(len({r["entity"] for r in rows}), 1)
            pos = raw.index(VALUE)
            for row in rows:
                self.assertEqual(row["time"], "2024-07-03T09:46:40.0000000Z")
                self.assertEqual(row["sha256"], sha256(raw).hexdigest())
                self.assertIn(f"container byte {pos-4}", row["locator"])
                d = json.loads(row["details"])
                self.assertEqual(d["Payload offset"], str(pos))
                self.assertEqual(d["Clock byte offset"], str(pos+5))
                self.assertEqual(d["Event UUID offset"], str(raw.index(EVENT.encode())))
                self.assertEqual(d["Recorded timestamp"], "66851e00")
                self.assertEqual(d["Attribute SHA-256"], sha256(VALUE).hexdigest())
                self.assertEqual(d["Event identifier"], EVENT)
                self.assertNotIn("Owner UID", d)

    def test_rejected_or_ambiguous_attributes_never_choose_a_value(self):
        for attrs, reason in (
                ([embedded(), embedded(VALUE[:-1]+b"2")], "duplicate quarantine"),
                ([embedded(flags=1)], "unsupported quarantine storage"),
                ([embedded(number=37)], "no reachable inode"),
                ([embedded(VALUE+b";OMIT_EXTRA")], "unsupported quarantine attribute format"),
                ([embedded(b"z"*1025)], "invalid quarantine attribute size"),
                ([(17, attr.NAME, b"\2\0\1\0"+VALUE)], "invalid quarantine attribute size"),
                ([embedded(name=attr.NAME[:-1])], "malformed quarantine record"),
                ([(17, attr.NAME, b"\2")], "malformed quarantine record")):
            with self.subTest(reason=reason):
                _, rows, warnings = self.build(*attrs)
                self.assertEqual(rows, [])
                self.assertIn(reason, warnings)
                self.assertNotIn("OMIT_", warnings)
        _, rows, _ = self.build(embedded(name=b"com.apple.quarantine.other\0"))
        self.assertFalse(rows)

    def test_unresolved_clocks_and_optional_uuid(self):
        for token in (b"0", b"OMIT_CLOCK", b"ffffffffffffffff", b""):
            _, (row,), warnings = self.build(embedded(VALUE.replace(b"66851e00", token)))
            self.assertIsNone(row["time"])
            self.assertIn("kept undated", warnings)
            self.assertEqual(json.loads(row["details"])["Event identifier"], EVENT)
        for suffix in (b"", b";", b";OMIT_ID", b";00000000-0000-0000-0000-000000000000"):
            _, (row,), _ = self.build(embedded(b"0083;1;OMIT_AGENT"+suffix))
            self.assertEqual(row["time"], "1970-01-01T00:00:01.0000000Z")
            self.assertNotIn("Event identifier", json.loads(row["details"]))

    def test_uuid_pivot_filters_findings_and_privacy(self):
        paths = pair(self.root)
        before = [p.read_bytes() for p in paths]
        result = investigation.scan(paths, attr.MODE, EVENT)
        dbrow, file = result["records"]
        self.assertEqual(dbrow["details"]["Event identifier"], EVENT.lower())
        self.assertNotEqual(dbrow["sha256"], file["sha256"])
        self.assertEqual(file["details"]["Attribute SHA-256"], sha256(VALUE).hexdigest())
        self.assertIn("lead only", result["limits"])
        self.assertNotIn(b"OMIT_", investigation.export_csv(result))
        self.assertEqual(len(investigation.scan(paths, attr.MODE)["records"]), 3)
        self.assertEqual(len(investigation.scan(paths, attr.MODE, EVENT.lower(), "2024-07-03T09:46:40",
                                                "2024-07-03T09:46:40")["records"]), 1)
        for key in ("00", "0"*36, EVENT+" ", "00000000-0000-0000-0000-000000000000"):
            with self.assertRaises(ValueError):
                investigation.scan(paths, attr.MODE, key)
        self.book.save(paths[0], file["id"], "Compare these independent clocks")
        html = report.render(self.book.report(paths[0]))
        self.assertIn(b"lead only", html)
        self.assertIn(EVENT.encode(), html)
        self.assertNotIn(b"OMIT_", html)
        self.book.save(paths[1], dbrow["id"], "Compare the original database")
        for path in paths:
            for explicit in (False, True):
                options = {"scope": "findings", "paths": True, "details": explicit}
                preview = assistant.preview(path, self.book, options)
                self.assertNotIn(EVENT.lower(), json.dumps(preview).lower())
        query = {"scope": "findings", "activity": "apfs-quarantine"}
        page = combined.page(paths, query, lambda _: self.book)
        self.assertEqual(len(page["records"]), 1)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, query, lambda _: self.book, fmt, page["fingerprint"]))
            for term in (EVENT, "66851e00", "Compare these independent clocks", file["sha256"], sha256(VALUE).hexdigest()):
                self.assertIn(term.encode(), data)
            self.assertNotIn(b"OMIT_", data)
        self.assertEqual([p.read_bytes() for p in paths], before)

    def test_repeated_uuid_preserves_database_rows_and_undated_attribute(self):
        raw, folder = self.root / "links.raw", self.root / "folder"
        source = folder / NAME
        fixture(source)
        with closing(sqlite3.connect(source)) as db, db:
            db.execute("UPDATE LSQuarantineEvent SET LSQuarantineEventIdentifier=?", (EVENT,))
            db.execute("INSERT INTO LSQuarantineEvent(LSQuarantineEventIdentifier) VALUES(?)", (EVENT,))
        raw.write_bytes(sample_apfs.image(other_link=1, attributes=[embedded(VALUE.replace(b"66851e00", b"0"))]))
        paths = [self.root / "disk.sqlite", self.root / "launch.sqlite"]
        case.build(raw, paths[0])
        case.build(folder, paths[1])
        rows = investigation.scan(paths, attr.MODE, EVENT)["records"]
        self.assertEqual(len(rows), 4)
        self.assertEqual(len({r["locator"] for r in rows}), 3)
        self.assertEqual(sum(r["time"] is None for r in rows), 3)
        self.assertEqual(len(investigation.scan(paths, attr.MODE, EVENT, "1999-01-01T00:00")["records"]), 1)
        with closing(readonly(paths[0])) as db:
            page = timeline.page(db, {"activity": "apfs-quarantine", "time_scope": "undated"})
            self.assertEqual(page["total"], 2)
            self.assertEqual(timeline.page(db, {"activity": "apfs-quarantine", "inode_owner": "GID 0"})["total"], 0)

    def test_changed_citations_are_withheld_from_uuid_search(self):
        paths = pair(self.root)
        for p in paths:
            with closing(sqlite3.connect(p)) as db, db:
                db.execute("UPDATE events SET locator='wrong'")
        result = investigation.scan(paths, attr.MODE, EVENT)
        self.assertFalse(result["records"])
        self.assertEqual([c["ambiguous"] for c in result["cases"]], [1, 2])
