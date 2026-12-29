"""Static name declarations only. No resolver, live filesystem artifacts or network access."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, hosts_file as hosts, indicators, investigation, notebook, observables
from strata import relationship_keys, sample, sample_apfs, sample_ext4, timeline
from strata.manager import readonly
from strata.sample_unix import put
from tests.test_images import gpt, ntfs

WIN = "Windows/System32/drivers/etc/hosts"
RAW = b"\xef\xbb\xbf# OMIT_TOKEN\r\n  192.0.2.14\tAPP.example.  alias.example # OMIT_TOKEN\r\n"
OTHER = b"2001:0DB8::14 app.example\n192.0.2.14 mirror.example\n"
FILTER = {"activity": hosts.MODE}


def fixtures(root):
    paths = []
    for label, source, raw in (("Office", WIN, RAW), ("Archive", "private/etc/hosts", OTHER)):
        path = root / (label + ".sqlite")
        put(root / label, source, raw)
        case.build(root / label, path, title=label)
        paths.append(path)
    return paths


def parse(raw):
    rows, warnings = [], []
    hosts.read(BytesIO(raw), lambda *args, time: rows.append((*args, time)), warnings.append, check=lambda: None)
    return rows, warnings


def windows_disk():
    volume = bytearray(ntfs())
    # Extend the synthetic MFT data run from 8 to 12 records.
    mft = sample.file_record(0, "$MFT", "12:00", seq=1)
    used, = struct.unpack_from("<I", mft, 24)
    attr = struct.pack("<IIBBHHHQQHHIQQQ", 128, 72, 1, 0, 0, 0, 2, 0, 23, 64, 0, 0, 12288, 12288, 12288)
    volume[4096+used-8:4096+used+64] = attr + b"\x11\x18\x08" + bytes(5)
    for i, name in enumerate(("Windows", "SYSTEM32", "drivers", "etc", "Hosts", "hosts"), 6):
        block = sample.file_record(i, name, "12:00", seq=1, parent=5 if i == 11 else i-1, directory=i < 10)
        if i >= 10:  # The second file is an unrelated root-level decoy.
            end, = struct.unpack_from("<I", block, 24)
            block = sample._block(i, 1, False, block[56:end-8] + sample._resident(128, RAW, 2))
        start = 4096 + i * 1024
        volume[start:start+1024] = block
    return bytes(volume)


class HostsFile(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_byte_citations_and_exclusions(self):
        rows, warnings = parse(RAW)
        self.assertFalse(warnings)
        self.assertEqual(len(rows), 2)
        for i, (path, action, locator, d, time) in enumerate(rows, 1):
            self.assertIsNone(time)
            name = ("APP.example.", "alias.example")[i-1]
            self.assertEqual(path, name + " · 192.0.2.14")
            self.assertEqual(d["Line offset"], RAW.index(b"  192"))
            self.assertEqual(d["Address offset"], RAW.index(b"192"))
            self.assertEqual(d["Name offset"], RAW.index(name.encode()))
            self.assertEqual(locator, f"Line 2 · name {i} · byte {d['Name offset']}")
            self.assertTrue(hosts.verified(action, time, locator, path, d))
        self.assertNotIn("OMIT_", str(rows))
        lone, = parse(b"\xef\xbb\xbf::1 localhost")[0]
        self.assertEqual(lone[3]["Address offset"], 3)

    def test_whole_line_rejection_and_bounded_recovery(self):
        for bad in (b"01.2.3.4 a", b"fe80::1%eth0 a", b"192.0.2.14", b"::1 first bad/name",
                    b"::1 bad\0name", b"::1 bad\rname", b"::1 .invalid", b"::1 127.0.0.1",
                    b"::1 a b \xff", b"::1 " + b"a " * 65, b"x" * hosts.MAX_LINE):
            rows, warnings = parse(bad + b"\n::1 accepted\n")
            self.assertEqual([r[0] for r in rows], ["accepted · ::1"])
            self.assertEqual(len(warnings), 1)
            self.assertTrue(warnings[0].startswith("Line 1 · byte 0"))
        self.assertFalse(parse(b" " * (hosts.MAX_FILE+1))[0])
        with patch.object(hosts, "MAX_ROWS", 2):
            rows, warnings = parse(b"::1 one\n::1 two three\n::1 four\n")
        self.assertEqual(len(rows), 1)
        self.assertIn("Line 2", warnings[0])
        self.assertFalse(parse(b"# OMIT_TOKEN\n \t # another\r\n")[0])

    def test_folder_locations_and_source_coverage(self):
        folder = self.root / "bundle"
        for name in ("linux/etc/hosts", "mac/private/etc/hosts", "backup/" + WIN.upper()):
            put(folder, name, RAW + b"broken OMIT_MARKER\n")
        for name in ("hosts", "etc/hosts.bak", "drivers/etc/hosts", "other/hosts", "etc/hosts.txt"):
            put(folder, name, b"::1 OMIT_MARKER\n")
        path = self.root / "bundle.sqlite"
        summary = case.build(folder, path)
        self.assertEqual(len(summary["sources"]), 3)
        self.assertEqual([(s["kind"], s["n"], s["issues"]) for s in summary["sources"]], [(hosts.KIND, 2, 1)] * 3)
        self.assertNotIn(b"OMIT_", path.read_bytes())

    def test_disk_sources_and_coordinates(self):
        for i, (disk, key, expected) in enumerate((
                (windows_disk(), "NTFS reference", "ntfs:10:1"),
                (gpt(sample_ext4.image(directory=b"etc", name=b"hosts", payload=RAW)), "Inode", "11"),
                (gpt(sample_apfs.image(directory="private/etc", name="hosts", payload=RAW)), "Inode", "17"))):
            with self.subTest(key=key, index=i):
                source, dest = self.root / f"{i}.raw", self.root / f"{i}.sqlite"
                source.write_bytes(disk)
                case.build(source, dest)
                row, = investigation.scan([dest], hosts.MODE, "alias.example")["records"]
                self.assertEqual(row["details"][key], expected)
                self.assertEqual(row["sha256"], sha256(RAW).hexdigest())
                self.assertEqual(row["details"]["Name offset"], RAW.index(b"alias"))
                self.assertEqual(source.read_bytes(), disk)

    def test_comparison_and_exact_ip_name_pivots(self):
        paths = fixtures(self.root)
        with patch("socket.getaddrinfo", side_effect=AssertionError("unexpected lookup")):
            result = investigation.scan(paths, hosts.MODE, "App.Example")
        self.assertEqual(len(result["records"]), 2)
        for row in result["records"]:
            self.assertEqual(row["details"]["Cases listing name"], "A, B")
            self.assertEqual(row["details"]["IPs for name in selection"], 2)
            self.assertFalse(row["stages"])
            self.assertIsNone(row["host"])
            self.assertIsNone(row["time"])
        self.assertFalse(result["flows"])
        self.assertEqual(len(investigation.scan(paths, hosts.MODE)["records"]), 4)
        self.assertFalse(investigation.scan(paths, hosts.MODE, "example")["records"])
        selected, = investigation.scan(paths, hosts.MODE, "2001:db8::14")["records"]
        self.assertEqual(selected["details"]["IPs for name in selection"], 1)
        self.assertEqual(selected["details"]["Cases listing name"], "B")
        self.assertEqual(selected["details"]["Recorded IP"], "2001:0DB8::14")
        for kind, value, count in (("domain", "app.example.", 2), ("ip", "::ffff:192.0.2.14", 3)):
            trace = investigation.scan(paths, kind, value)
            self.assertEqual(len(trace["records"]), count)
            self.assertIn(hosts.CONTEXT, trace["limits"])
        for mode, value in (("network", ""), ("host-label", "app.example"), ("filename", "app.example")):
            self.assertFalse(investigation.scan(paths, mode, value)["records"])
        for value in ("https://app.example", "192.0.2.14:80", "*.example"):
            with self.assertRaises(ValueError):
                investigation.scan(paths, hosts.MODE, value)
        with self.assertRaises(ValueError):
            investigation.scan(paths, hosts.MODE, start="2025-01-01T00:00")
        rows = list(csv.DictReader(StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual([json.loads(r["details"])["IPs for name in selection"] for r in rows], [2, 2])

    def test_indicators_findings_timeline_masking_and_exports(self):
        paths = fixtures(self.root)
        before = [p.read_bytes() for p in paths]
        book = notebook.Notebook(self.root / "notes")
        for path in paths:
            query = dict(FILTER, q="app.example")
            with closing(readonly(path)) as db:
                row, = timeline.page(db, query)["records"]
                address = json.loads(row["details"])["Recorded IP"]
                self.assertEqual(timeline.page(db, dict(query, ip=address))["total"], 1)
                self.assertEqual(timeline.page(db, {"activity": "network"})["total"], 0)
                self.assertEqual(timeline.page(db, dict(query, time_scope="dated"))["total"], 0)
                self.assertEqual(timeline.histogram(db, query)["undated"], 1)
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, query, fmt))
                    self.assertIn(row["sha256"].encode(), data)
                    self.assertIn(address.encode(), data)
                obs, = notebook.records(db, [row["id"]])
                for kind in ("ip", "domain"):
                    self.assertEqual(len(relationship_keys.extract(obs, kind)), 1)
                book.save(path, row["id"], "Review static declaration")
            sweep, = indicators.scan([path], observables.parse("domain,app.example\nip," + address))["cases"]
            self.assertEqual(sweep["results"][0]["by_field"], {"Hosts file name": 1})
            self.assertIn(hosts.CONTEXT, sweep["warnings"])
            self.assertIn(hosts.CONTEXT, str(book.report(path)))
            preview = assistant.preview(path, book, dict(scope="timeline", filters=FILTER, paths=True,
                                                          details=True, citations=True))
            self.assertNotIn("app.example", json.dumps(preview).lower())
            self.assertNotIn(address, json.dumps(preview))
        for scope in ("events", "findings"):
            args = dict(query, scope=scope)
            page = combined.page(paths, args, lambda _: book)
            self.assertEqual(len(page["records"]), 2)
            for fmt in ("csv", "json"):
                data = b"".join(combined.export(paths, args, lambda _: book, fmt, page["fingerprint"]))
                self.assertIn(b"Line 2", data)
                self.assertIn(b"Name offset", data)
                self.assertEqual(b"Review static declaration" in data, scope == "findings")
        self.assertEqual(before, [p.read_bytes() for p in paths])

    def test_ambiguous_case_fields_cannot_supply_matches(self):
        path, _ = fixtures(self.root)
        with closing(sqlite3.connect(path)) as db:
            key, raw = db.execute("SELECT id,details FROM events ORDER BY id LIMIT 1").fetchone()
            for field, bad in (("Line", True), ("Address offset", -1), ("Name offset", 0), ("Recorded IP", "::1"),
                               ("Name position", 3), ("Recorded name", "other")):
                db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps({**json.loads(raw), field: bad}), key))
                db.commit()
                self.assertFalse(investigation.scan([path], hosts.MODE, "app.example")["records"])
                self.assertEqual(timeline.page(db, dict(FILTER, q="app.example", ip="192.0.2.14"))["total"], 0)
            db.execute("UPDATE events SET details=? WHERE id=?", ('{"Line":2,' + raw[1:], key))
            db.commit()
            self.assertEqual(investigation.scan([path], hosts.MODE)["cases"][0]["ambiguous"], 1)
