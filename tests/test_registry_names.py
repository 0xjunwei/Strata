"""Synthetic SYSTEM name settings and offline case review."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import (assistant, case, combined, configured_names as names, hosts, indicators,
                    investigation, notebook, observables, registry_names, report, sample_registry as reg,
                    sample_unix, timeline)
from strata.manager import readonly
from tests.test_registry_comparison import transaction
from tests.test_registry_recovery_images import recovery_disk


KEY = r"ControlSet001\Control\ComputerName\ComputerName"
TCP = r"ControlSet001\Services\Tcpip\Parameters"
VALUE = "ComputerName"


def parse(raw, check=lambda: None):
    rows, warnings = [], []
    registry_names.read(BytesIO(raw), lambda *args: rows.append(args), warnings.append, check=check)
    return rows, warnings


def system(name):
    return reg.hive({"Select": {"Current": 1}, reg.SERVICE: {"Start": 2, "Type": 16},
                     KEY: {VALUE: name, "Other": "OMIT_TOKEN"}})


class WindowsNames(unittest.TestCase):
    def test_selected_only_preserves_spelling_roles_and_ticks(self):
        key = KEY.replace("001", "002").lower()
        active = key.rsplit("\\", 1)[0] + "\\ActiveComputerName"
        tcp = TCP.replace("ControlSet001", "controlset002")
        ticks = 134177802600000001
        rows, warnings = parse(reg.hive({
            "select": {"CURRENT": 2, "Default": 1}, KEY: {VALUE: "OMIT_TOKEN"},
            key: {"COMPUTERNAME": "DESK_1"}, active: {VALUE: "OLD"},
            tcp: {"HostName": "OLD", "NV Hostname": "a"*63, "Domain": "OMIT_TOKEN"},
        }, timestamp=ticks))
        self.assertFalse(warnings)
        self.assertEqual([row[0] for row in rows], ["DESK_1", "OLD", "OLD", "a"*63])
        self.assertEqual([row[3]["Name role"] for row in rows], [
            "ComputerName setting", "ActiveComputerName setting", "TCP/IP Hostname", "TCP/IP NV Hostname"])
        self.assertEqual(rows[0][2], key + " · COMPUTERNAME")
        self.assertEqual(rows[2][2], tcp + " · HostName")
        self.assertNotIn("OMIT_TOKEN", str(rows))
        for _, action, _, data in rows:
            self.assertEqual(action, names.ACTION)
            self.assertNotIn("Computer", data)
            self.assertEqual(data["Select Current"], 2)
            self.assertEqual(data["Key last write FILETIME"], str(ticks))
            self.assertTrue(data["Key last write (UTC)"].endswith(".0000001Z"))
            self.assertEqual(data["Time status"], "Undated")

    def test_no_fallback_or_ambiguous_paths(self):
        for select in ({"Default": 1}, {"Current": 0}, {"Current": 2}, {"Current": 1000},
                       {"Current": "1"}, {"Current": b"\x01\0\0\0"}, {"Current": 1, "current": 1}):
            rows, warnings = parse(reg.hive({"Select": select, KEY: {VALUE: "wrong"}}))
            self.assertTrue(warnings)
            self.assertFalse(rows)
        for keys in ({KEY: {VALUE: "one", "computername": "two"}},
                     {KEY: {VALUE: "one"}, KEY.lower(): {VALUE: "two"}},
                     {KEY: {VALUE: "one"}, KEY[:-12]+"computername": {VALUE: "one"}}):
            rows, warnings = parse(reg.hive({"Select": {"Current": 1}, **keys}))
            self.assertTrue(warnings)
            self.assertFalse(rows)

    def test_invalid_data_does_not_poison_independent_values(self):
        for bad in (b"binary", 1, "", "x"*64, "-desk", "x.y", "a\0b", "a\0", "a b", "é", "%VAR%", "a_b"):
            rows, warnings = parse(reg.hive({"Select": {"Current": 1},
                                             TCP: {"Hostname": bad, "NV Hostname": "X"}}))
            self.assertTrue(warnings)
            self.assertEqual([row[0] for row in rows], ["X"])
        for bad in ("x"*16, "a.b", "aa\nbb", "a/b", "x"*500):
            rows, warnings = parse(system(bad))
            self.assertTrue(warnings)
            self.assertFalse(rows)
        for offset, val in [(2, 25), (12, 2), (4, 5), (4, 130)]:
            raw = bytearray(system("desk"))
            start = raw.index(VALUE.encode("utf-16-le")) - 20
            self.assertEqual(raw[start:start+2], b"vk")
            struct.pack_into("<H" if offset == 2 else "<I", raw, start + offset, val)
            rows, warnings = parse(raw)
            self.assertTrue(warnings)
            self.assertFalse(rows)
        rows, warnings = parse(system("desk").replace(b"d\0e\0", b"\0\xd8e\0"))
        self.assertTrue(warnings)
        self.assertFalse(rows)

    def test_invalid_clock_bounds_and_cancellation(self):
        rows, warnings = parse(reg.hive({"Select": {"Current": 1}, KEY: {VALUE: "A"}}, timestamp=2**64-1))
        self.assertTrue(warnings)
        self.assertEqual(rows[0][3]["Key last write FILETIME"], str(2**64-1))
        self.assertNotIn("Key last write (UTC)", rows[0][3])
        for count in (1, 3, 65537):
            raw = bytearray(system("desk"))
            struct.pack_into("<I", raw, raw.index(b"ROOT") - 76 + 20, count)
            rows, warnings = parse(raw)
            self.assertTrue(warnings)
            self.assertFalse(rows)

        def check():
            nonlocal calls
            calls += 1
            if calls == 4:
                raise InterruptedError
        calls = 0
        with self.assertRaises(InterruptedError):
            parse(system("desk"), check)


class ReviewWindowsNames(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "input"
        self.dest = self.root / "windows.sqlite"
        self.files = transaction("SYSTEM", system("BEFORE"), system("AFTER"))
        for name, data in self.files.items():
            sample_unix.put(self.folder, name, data)
        self.main = sha256(self.files["SYSTEM"]).hexdigest()
        self.log = sha256(self.files["SYSTEM.LOG2"]).hexdigest()
        self.args = {"scope": "configured", "q": "fTe"}

    def test_registry_backups_keep_distinct_source_layouts(self):
        for part in ("Windows/System32/config", "Windows/System32/config/RegBack", "archive"):
            sample_unix.put(self.folder, part+"/SYSTEM", self.files["SYSTEM"])
        case.build(self.folder, self.dest)
        with closing(readonly(self.dest)) as db:
            page = hosts.page(db, {"scope": "configured", "layout": "RegBack path"})
            row, = page["records"]
            self.assertEqual(row["source"], "Windows/System32/config/RegBack/SYSTEM")
            self.assertEqual(row["sha256"], self.main)
            self.assertEqual(row["name"], "BEFORE")
            for key in ("Collection root", "RegBack path", "Nested path", "Hive filename only"):
                self.assertEqual(page["layouts"][key], 1)
        review = investigation.scan([self.dest], "host-label", "BEFORE")
        self.assertCountEqual([r["details"]["Source layout"] for r in review["records"]],
                              ["Collection root", "RegBack path", "Nested path"])

    def test_folder_and_image_replay_preserve_citations(self):
        image = self.root / "disk.raw"
        raw = recovery_disk({**self.files, "SOFTWARE": reg.software(), "NTUSER.DAT": reg.ntuser()})
        image.write_bytes(raw)
        for source in (self.folder, image):
            dest = self.root / (source.name + ".sqlite")
            case.build(source, dest)
            self.assertNotIn(b"OMIT_TOKEN", dest.read_bytes())
            with closing(readonly(dest)) as db:
                report, = [s["registry"] for s in case.summary(db)["sources"] if s["kind"] == names.WINDOWS]
                self.assertEqual(report["comparison"]["changed"], 1)
                row, = hosts.page(db, self.args)["records"]
                self.assertEqual((row["name"], row["sha256"]), ("AFTER", self.main))
                self.assertEqual(row["source_layout"], "Hive filename only" if source == self.folder else "Volume root")
                meta = row["system_hive"]
                self.assertEqual(meta["Registry view"], "Replayed")
                self.assertEqual(meta["Hive comparison"], "Fields differ")
                self.assertEqual(meta["Recovered hive SHA-256"], report["derived_sha256"])
                self.assertEqual(meta["Applied Registry logs"][0]["sha256"], self.log)
                self.assertNotEqual(self.main, report["derived_sha256"])
                selected = timeline.page(db, {"activity": "configured-name"})
                event, = selected["records"]
                self.assertEqual(event["id"], row["id"])
                self.assertIsNone(event["time"])
                self.assertEqual(json.loads(event["details"])["Main hive fields"]["Configured name"], "BEFORE")
                for extra in ({"computer": "AFTER"}, {"time_scope": "dated"}, {"start": "2026-01-01T00:00"}):
                    self.assertEqual(timeline.page(db, dict(extra, activity="configured-name"))["total"], 0)
                self.assertEqual(hosts.page(db, {"scope": "changes"})["total"], 0)
                for fmt in ("csv", "json"):
                    data = b"".join(hosts.export(db, self.args, fmt))
                    events = b"".join(timeline.export(db, {"activity": "configured-name"}, fmt))
                    for marker in (self.main, report["derived_sha256"], self.log, "AFTER", "ControlSet001"):
                        self.assertIn(marker.encode(), data)
                        self.assertIn(marker.encode(), events)
                    self.assertIn(b"BEFORE", events)
                    self.assertNotIn(b"BEFORE", data)
        self.assertEqual(raw, image.read_bytes())
        for name, data in self.files.items():
            self.assertEqual((self.folder / name).read_bytes(), data)

    def test_main_only_and_inconsistent_case(self):
        case.build(self.folder, self.dest, registry_replay=False)
        with closing(sqlite3.connect(self.dest)) as db:
            self.assertFalse(hosts.page(db, self.args)["records"])
            row, = hosts.page(db, {"scope": "configured"})["records"]
            self.assertEqual(row["name"], "BEFORE")
            self.assertEqual(row["system_hive"]["Registry view"], "No replay recorded")
            self.assertNotIn("Applied Registry logs", row["system_hive"])
            data = json.loads(db.execute("SELECT details FROM events WHERE id=?", (row["id"],)).fetchone()[0])
            data["Select Current"] = 2
            db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps(data), row["id"]))
            db.commit()
            invalid = hosts.page(db, {"scope": "configured"})
            self.assertFalse(invalid["records"])
            self.assertIn("1 invalid", str(invalid["notices"]))
        self.assertFalse(investigation.scan([self.dest], "hostnames")["records"])

    def test_trace_findings_and_masked_preview(self):
        case.build(self.folder, self.dest)
        linux = self.root / "linux.sqlite"
        sample_unix.put(self.root / "unix", "etc/hostname", b"AFTER\n")
        case.build(self.root / "unix", linux)
        paths = [self.dest, linux]
        original = self.dest.read_bytes()
        notes = notebook.Notebook(self.root / "library")
        trace = investigation.scan(paths, "hostnames", "AFTER")
        self.assertEqual(len(trace["records"]), 2)
        self.assertTrue(all(not r["host"] and r["time"] is None and not r["stages"] for r in trace["records"]))
        self.assertTrue(all(not c["hosts"] for c in trace["cases"]))
        for value in ("BEFORE", "after", "AFT", "ComputerName"):
            self.assertFalse(investigation.scan(paths, "hostnames", value)["records"])
        self.assertFalse(investigation.scan(paths, "hostnames", start="2026-01-01T00:00")["records"])
        hits = indicators.scan(paths, observables.parse("filename,AFTER"))
        self.assertTrue(all(r["count"] == 0 for c in hits["cases"] for r in c["results"]))
        record, = [r for r in trace["records"] if r["kind"] == names.WINDOWS]
        self.assertEqual(record["locator"], KEY + " · ComputerName")
        recovered = record["details"]["Recovered hive SHA-256"]
        for marker in (self.main, recovered, self.log):
            self.assertIn(marker.encode(), investigation.export_csv(trace))
        notes.save(self.dest, record["id"], "Check the original")
        html = report.render(notes.report(self.dest))
        for marker in (self.main, self.log, recovered, "Main hive SHA-256", "Check the original", "Undated"):
            self.assertIn(marker.encode(), html)
        args = {"scope": "findings", "activity": "configured-name"}
        page = combined.page(paths, args, lambda _: notes)
        self.assertEqual(len(page["records"]), 1)
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            for marker in (self.main, recovered, self.log, "Check the original", "AFTER", "ControlSet001"):
                self.assertIn(marker.encode(), data)
            self.assertNotIn(b"OMIT_TOKEN", data)
        for paths_flag in (True, False):
            preview = {"scope": "findings", "paths": paths_flag}
            masked = json.dumps(assistant.preview(self.dest, notes, preview))
            self.assertNotIn("AFTER", masked)
            self.assertNotIn("BEFORE", masked)
            details = json.dumps(assistant.preview(self.dest, notes, dict(preview, details=True)))
            self.assertIn("AFTER", details)
            self.assertIn(recovered, details)
            self.assertNotIn("BEFORE", details)
        self.assertEqual(self.dest.read_bytes(), original)
