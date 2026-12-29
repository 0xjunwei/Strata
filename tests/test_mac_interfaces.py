"""Generated interface inventories only. Do not consult the running host."""
from contextlib import closing
import csv
import hashlib
import io
import json
from pathlib import Path
import plistlib
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, case, combined, investigation, mac_interfaces as nic
from strata import notebook, sample_apfs, timeline, unix_artifacts
from strata.manager import readonly
from strata.sample_unix import put
from tests.test_images import gpt

MAC = "02:00:00:00:12:ab"
RAW = bytes.fromhex("0200000012ab")
PATH = "/".join(nic.LOCATION)
FILTER = {"activity": nic.MODE}


def payload(rows, fmt=plistlib.FMT_BINARY):
    return plistlib.dumps({"Interfaces": rows, "Other": "OMIT_TOKEN"}, fmt=fmt)


def parse(raw):
    rows, warnings = [], []
    nic.read(io.BytesIO(raw), lambda *args, **kw: rows.append((*args, kw["time"])),
             warnings.append, check=lambda: None)
    return rows, warnings


def build(root, title, rows, fmt=plistlib.FMT_BINARY):
    folder, path = root / title, root / (title + ".sqlite")
    put(folder, PATH, payload(rows, fmt))
    case.build(folder, path, title=title)
    return path


def fixtures(root):
    a = build(root, "Office", [
        {"BSD Name": "en0", "IOMACAddress": RAW, "IOPathMatch": "OMIT_TOKEN",
         "SCNetworkInterfaceInfo": {"UserDefinedName": "OMIT_TOKEN"}},
        {"BSD Name": "en2", "IOMACAddress": bytes.fromhex("000000000021")},
        {"BSD Name": "bridge0", "IOMACAddress": bytes(6)}])
    b = build(root, "Archive", [{"BSD Name": "en4", "IOMACAddress": RAW},
                                 {"BSD Name": "en0", "IOMACAddress": bytes(6)}], plistlib.FMT_XML)
    return a, b


class InterfaceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_locations_exact_fields_and_unsupported_values(self):
        self.assertEqual(unix_artifacts.identify(("volume", *nic.LOCATION)), nic.KIND)
        for wrong in (nic.LOCATION[1:], ("other", nic.LOCATION[-1]), (*nic.LOCATION[:-1], "networkinterfaces.plist")):
            self.assertIsNone(unix_artifacts.identify(wrong))
        for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
            rows, warnings = parse(payload([
                {"BSD Name": "en0", "IOMACAddress": RAW}, {"BSD Name": "en2"},
                {"BSD Name": "en3", "IOMACAddress": MAC}, {"BSD Name": "en4", "IOMACAddress": RAW+b"x"},
                {"BSD Name": "OMIT_TOKEN", "IOMACAddress": RAW},
                {"BSD Name": "en6", "IOMACAddress": b"\xff"*6},
                {"BSD Name": "en7", "IOMACAddress": b"\x01"*6}, ["OMIT_TOKEN"],
                {"IOPathMatch": "OMIT_TOKEN"}, {"BSD Name": "en0", "IOMACAddress": RAW}], fmt))
            self.assertTrue(warnings)
            self.assertNotIn("OMIT_TOKEN", str((rows, warnings)))
            self.assertEqual([r[3]["Address type"] for r in rows],
                             ["Locally administered", "Missing", "Unsupported", "Unsupported",
                              "Locally administered", "Broadcast", "Group address", "Locally administered"])
            self.assertEqual(rows[4][0], MAC)
            self.assertTrue(all(r[-1] is None for r in rows))
            self.assertEqual(rows[-1][2], "Interfaces[9]")

    def test_malformed_binary_xml_duplicates_and_limits(self):
        for raw in (b"bplist00", payload([])[:-1], bytes(nic.MAX_BYTES+1),
                    b'<!DOCTYPE plist [<!ENTITY x "OMIT_TOKEN">]><plist><dict/></plist>',
                    b'<plist><dict><key>Interfaces</key><array/><key>Interfaces</key><array/></dict></plist>',
                    payload([{}]*(nic.MAX_ITEMS+1)), plistlib.dumps({"Interfaces": "OMIT_TOKEN"})):
            rows, warnings = parse(raw)
            self.assertFalse(rows)
            self.assertTrue(warnings)
            self.assertNotIn("OMIT_TOKEN", str(warnings))
        for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
            duplicate = payload([{"BSD Name": "en0", "Bad Name": "en1", "IOMACAddress": RAW}], fmt)
            rows, warnings = parse(duplicate.replace(b"Bad Name", b"BSD Name"))
            self.assertFalse(rows)
            self.assertTrue(warnings)

    def test_apfs_provenance_and_no_image_changes(self):
        raw = payload([{"BSD Name": "en7", "IOMACAddress": RAW}])
        disk, dest = self.root / "demo.raw", self.root / "disk.sqlite"
        original = gpt(sample_apfs.image(directory="/".join(nic.LOCATION[:-1]), name=nic.LOCATION[-1], payload=raw))
        disk.write_bytes(original)
        case.build(disk, dest)
        row, = investigation.scan([dest], nic.MODE)["records"]
        self.assertEqual(row["details"]["Inode"], "17")
        self.assertEqual(row["details"]["Checkpoint XID"], "7")
        self.assertEqual(row["source"], "/"+PATH)
        self.assertEqual(row["locator"], "Interfaces[0]")
        self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(disk.read_bytes(), original)

    def test_trace_matches_across_cases_and_disallows_fabricated_network_use(self):
        a, b = fixtures(self.root)
        for query in ("0200000012ab", "02-00-00-00-12-AB", MAC):
            for mode in (nic.MODE, "macos"):
                report = investigation.scan([a, b], mode, query)
                self.assertEqual([r["details"]["BSD Name"] for r in report["records"]], ["en0", "en4"])
                self.assertEqual([r["details"]["Same address in cases"] for r in report["records"]], ["B", "A"])
                self.assertTrue(all(not r["host"] and r["time"] is None for r in report["records"]))
                self.assertFalse(report["flows"])
                table = list(csv.DictReader(io.StringIO(investigation.export_csv(report).decode("utf-8-sig"))))
                self.assertEqual([r["case_title"] for r in table], ["Office", "Archive"])
                self.assertEqual(json.loads(table[0]["details"])["MAC address"], MAC)
        all_rows = investigation.scan([a, b], nic.MODE)["records"]
        self.assertEqual(len(all_rows), 5)
        self.assertEqual(sum("Same address in cases" in r["details"] for r in all_rows), 2)
        self.assertFalse(any("Same address in cases" in r["details"]
                             for r in investigation.scan([a, b], nic.MODE, "en0")["records"]))
        for mode, key in (("network", ""), ("filename", "en0"), ("ip", "192.0.2.1")):
            self.assertFalse(investigation.scan([a, b], mode, key)["records"])
        for invalid in ("02-00:00-00-12-AB", "00:11", " en0 ", "en0*"):
            with self.assertRaises(ValueError):
                investigation.scan([a], nic.MODE, invalid)
        with self.assertRaises(ValueError):
            investigation.scan([a], nic.MODE, start="2025-01-01T00:00")
        proc = subprocess.run([sys.executable, "-m", "strata", "trace", str(a), str(b),
                               "--mode", nic.MODE, "--value", MAC], capture_output=True, check=True)
        self.assertEqual(len(json.loads(proc.stdout)["records"]), 2)

    def test_compact_addresses_never_match_interface_names(self):
        path = build(self.root, "Labels", [{"BSD Name": "abcdef123456", "IOMACAddress": RAW}])
        for value in ("abcdef123456", "AB:CD:EF:12:34:56"):
            self.assertFalse(investigation.scan([path], nic.MODE, value)["records"])

    def test_inconsistent_labels_and_fields_do_not_supply_leads(self):
        a, b = fixtures(self.root)
        original = a.read_bytes()
        for statement in ("UPDATE events SET locator='Interfaces[99]'",
                          "UPDATE events SET path='en5'",
                          "UPDATE sources SET sha256='bad'",
                          """UPDATE events SET details=json_set(details, '$."Address type"', 'Missing')""",
                          """UPDATE events SET details='{"MAC address":"x","MAC address":"y"}'"""):
            a.write_bytes(original)
            with closing(sqlite3.connect(a)) as db:
                db.execute(statement)
                db.commit()
            result = investigation.scan([a, b], nic.MODE, MAC)
            self.assertEqual(result["cases"][0]["ambiguous"], 3)
            records = result["records"]
            self.assertEqual(len(records), 1)
            self.assertNotIn("Same address in cases", records[0]["details"])

    def test_findings_exports_and_local_masking(self):
        paths = fixtures(self.root)
        before = [p.read_bytes() for p in paths]
        book = notebook.Notebook(self.root / "notes")
        for p in paths:
            self.assertNotIn(b"OMIT_TOKEN", p.read_bytes())
            with closing(readonly(p)) as db:
                query = dict(FILTER, q=MAC.upper())
                row, = timeline.page(db, query)["records"]
                self.assertEqual(row["locator"], "Interfaces[0]")
                self.assertEqual(row["sha256"], hashlib.sha256((p.with_suffix("")/PATH).read_bytes()).hexdigest())
                self.assertEqual(timeline.page(db, dict(query, time_scope="dated"))["total"], 0)
                self.assertEqual(timeline.histogram(db, query)["undated"], 1)
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, query, fmt))
                    self.assertIn(MAC.encode(), data)
                    self.assertIn(row["sha256"].encode(), data)
                book.save(p, row["id"], "Check the interface listing")
            for verbose in (False, True):
                preview = assistant.preview(p, book, dict(scope="timeline", filters=FILTER, paths=verbose,
                                                           details=verbose, citations=verbose))
                self.assertNotIn(MAC, json.dumps(preview))
                self.assertNotIn("en0", json.dumps(preview))
        for scope in ("events", "findings"):
            args = dict(query, scope=scope)
            page = combined.page(paths, args, lambda _: book)
            self.assertEqual(len(page["records"]), 2)
            for fmt in ("json", "csv"):
                data = b"".join(combined.export(paths, args, lambda _: book, fmt, page["fingerprint"]))
                self.assertIn(MAC.encode(), data)
                self.assertIn(b"Interfaces[0]", data)
                self.assertEqual(b"Check the interface listing" in data, scope == "findings")
        self.assertEqual(before, [p.read_bytes() for p in paths])
