"""Synthetic DHCP settings in offline SYSTEM hives and transaction logs."""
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

from strata import (assistant, case, combined, indicators, investigation, notebook, observables,
                    registry_dhcp as dhcp, relationship_keys, report, sample_registry as reg,
                    sample_unix, timeline)
from strata.manager import readonly
from tests.test_registry_comparison import transaction
from tests.test_registry_recovery_images import recovery_disk

KEY = reg.TCPIP + "\\" + reg.INTERFACE
OTHER = KEY.replace("a021", "b022")
CLIENT = "192.0.2.14"
SERVER = "192.0.2.254"
WHEN = "2026-03-12T08:00:00.0000000Z"
END = "2026-03-12T09:00:00.0000000Z"


def hive(values, other=None):
    keys = {"Select": {"Current": 1}, KEY: values}
    if other is not None:
        keys[OTHER] = other
    return reg.hive(keys)


def parse(raw, check=lambda: None):
    rows, issues = [], []
    dhcp.read(BytesIO(raw), lambda *args, time=None: rows.append((*args, time)), issues.append, check=check)
    return rows, issues


def fixtures(root):
    paths = []
    for title, values, other in (
        ("Workstation", reg.dhcp_values(), {"EnableDHCP": 0, "DhcpIPAddress": "198.51.100.9",
                                            "LeaseTerminatesTime": 1773306000}),
        ("Archive", dict(reg.dhcp_values(), DhcpIPAddress="192.0.2.18",
                         LeaseObtainedTime=1735603200, LeaseTerminatesTime=1735606800), None),
    ):
        sample_unix.put(root / title, "SYSTEM", hive(values, other))
        dest = root / (title + ".sqlite")
        case.build(root / title, dest, title=title)
        paths.append(dest)
    return paths


class DHCPSettings(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_current_selection_literal_spelling_unsigned_seconds_and_exclusions(self):
        key = KEY.replace("001", "002", 1).upper()
        raw = reg.hive({"Select": {"Current": 2}, KEY: {"DhcpIPAddress": "203.0.113.9"},
                        key: {"dHCPipAddress": CLIENT, "LeaseObtainedTime": 0x80000000,
                              "LeaseTerminatesTime": 0xfffffffe, "IPAddress": "203.0.113.10",
                              "DhcpNameServer": "OMIT_TOKEN"}, key + "\\Other": reg.dhcp_values()})
        rows, issues = parse(raw)
        self.assertFalse(issues)
        (path, action, locator, data, when), = rows
        self.assertEqual((data["Select Current"], locator, data["Value names"][0]), (2, key, "dHCPipAddress"))
        self.assertEqual(when, "2038-01-19T03:14:08.0000000Z")
        self.assertEqual(data["Scheduled expiry (UTC)"], "2106-02-07T06:28:14.0000000Z")
        self.assertTrue(dhcp.verified(action, when, locator, path, data))
        for excluded in ("OMIT_TOKEN", "203.0.113", SERVER):
            self.assertNotIn(excluded, str(rows))

    def test_ambiguous_and_damaged_lists_and_cancellation(self):
        self.assertEqual(parse(reg.system()), ([], []))
        for raw in (reg.hive({KEY: reg.dhcp_values()}),
                    hive(dict(reg.dhcp_values(), dhcpServer="192.0.2.4")),
                    reg.hive({"Select": {"Current": 1}, KEY: reg.dhcp_values(),
                              KEY[:-38] + reg.INTERFACE.upper(): reg.dhcp_values()})):
            rows, issues = parse(raw)
            self.assertFalse(rows)
            self.assertTrue(issues)
        with patch.object(dhcp, "VALUE_LIMIT", 7):
            rows, issues = parse(hive(reg.dhcp_values(), reg.dhcp_values()))
            self.assertEqual(len(rows), 1)
            self.assertTrue(issues)
        calls = 0

        def check():
            nonlocal calls
            calls += 1
            if calls == 11:
                raise case.ImportCancelled

        with self.assertRaises(case.ImportCancelled):
            parse(hive(reg.dhcp_values()), check)

    def test_typed_values_unallocated_data_and_no_derived_times(self):
        for bad in ("192.0.2.1 ", "192.0.02.1", "::1", "1.2.3.4\0x", 123, "OMIT_TOKEN"):
            rows, issues = parse(hive({"DhcpIPAddress": bad, "EnableDHCP": 2, "DhcpServer": SERVER,
                                       "LeaseObtainedTime": bytes(4), "Lease": "3600"}))
            self.assertEqual(len(issues), 4)
            self.assertIsNone(rows[0][-1])
            self.assertEqual(rows[0][3]["Value names"], ["DhcpServer"])
            self.assertNotIn("OMIT_TOKEN", str((rows, issues)))
        raw = bytearray(hive({"DhcpIPAddress": CLIENT}))
        offset = raw.index(CLIENT.encode("utf-16-le")) - 4
        struct.pack_into("<i", raw, offset, -struct.unpack_from("<i", raw, offset)[0])
        self.assertFalse(parse(raw)[0])
        for value in (0, 0xffffffff):
            rows, issues = parse(hive(dict(reg.dhcp_values(), LeaseObtainedTime=value)))
            self.assertTrue(issues)
            self.assertIsNone(rows[0][-1])
            self.assertEqual(rows[0][3]["LeaseObtainedTime"], value)
            self.assertEqual(rows[0][3]["Scheduled expiry (UTC)"], END)
        for end, label in ((1773302400, "at or before"), (1773302600, "differs")):
            rows, _ = parse(hive(dict(reg.dhcp_values(), LeaseTerminatesTime=end)))
            self.assertEqual(rows[0][-1], WHEN)
            self.assertIn(label, rows[0][3]["Review"])

    def test_case_selection_filters_indicators_and_clock_scope(self):
        a, b = fixtures(self.root)
        records = investigation.scan([a, b], "dhcp")["records"]
        self.assertEqual(len(records), 3)
        self.assertEqual([r["time"] for r in records][1:], [WHEN, None])
        self.assertTrue(all(not r["host"] and not r["stages"] for r in records))
        self.assertIn("disabled", records[-1]["details"]["Review"])
        for value in (SERVER, reg.INTERFACE[1:-1].upper(), reg.INTERFACE):
            self.assertEqual(len(investigation.scan([a, b], "dhcp", value)["records"]), 2)
        for value in ("192.0", "0.0.0.0", "255.255.255.255", "224.0.0.1", "192.0.2.1/24", reg.INTERFACE[:-1]):
            with self.assertRaises(ValueError):
                investigation.scan([a], "dhcp", value)
        for mode in ("network", "network-profiles", "memory"):
            self.assertFalse(investigation.scan([a], mode)["records"])
        self.assertEqual(len(investigation.scan([a], "registry", "HKLM\\SYSTEM\\" + KEY)["records"]), 1)
        with closing(readonly(a)) as db:
            src, = [s for s in case.summary(db)["sources"] if s["kind"] == dhcp.KIND]
            self.assertEqual((src["n"], src["undated"]), (2, 1))
            self.assertEqual(timeline.page(db, {"activity": "dhcp", "time_scope": "undated"})["total"], 1)
            self.assertFalse(timeline.page(db, {"activity": "network"})["total"])
            for address, role in ((CLIENT, "DHCP client IPv4"), (SERVER, "DHCP server IPv4")):
                item, = investigation.scan([a], "ip", address)["records"]
                self.assertEqual(item["matches"], {role: address})
                row, = timeline.page(db, {"activity": "dhcp", "ip": address})["records"]
                obs, = notebook.records(db, [row["id"]])
                self.assertEqual(len(relationship_keys.extract(obs, "ip")), 2)
                sweep, = indicators.scan([a], observables.parse("ip," + address))["cases"]
                self.assertEqual(sweep["results"][0]["by_field"], {role: 1})
                self.assertIn(dhcp.CONTEXT, sweep["warnings"])
            for start, count in (("2026-03-12T08:00", 1), ("2026-03-12T09:00", 0)):
                args = {"activity": "dhcp", "start": start}
                self.assertEqual(timeline.page(db, args)["total"], count)
                self.assertEqual(len(investigation.scan([a, b], "dhcp", start=start)["records"]), count)
                self.assertEqual(len(combined.page([a, b], args, lambda _: None)["records"]), count)

    def test_ambiguous_stored_fields_and_placeholders_do_not_supply_leads(self):
        for ip in ("0.0.0.0", "255.255.255.255", "224.0.0.1"):
            self.assertFalse(list(dhcp.addresses({"DhcpServer": ip})))
        for index, sql in enumerate(("time=NULL", "locator='other'", "path='other'", "action='other'",
                    """details=json_set(details,'$.LeaseObtainedTime',5)""",
                    """details=details || 'x'""",
                    """details='{"DhcpServer":"192.0.2.254",' || substr(details,2)""")):
            a, _ = fixtures(self.root / str(index))
            with closing(sqlite3.connect(a)) as db:
                db.execute("UPDATE events SET " + sql + " WHERE time IS NOT NULL")
                db.commit()
            self.assertFalse(investigation.scan([a], "dhcp", SERVER)["records"])
            with closing(readonly(a)) as db:
                self.assertFalse(timeline.page(db, {"ip": SERVER})["records"])

    def test_replay_disk_export_findings_and_ai_exclusion(self):
        files = transaction("SYSTEM", hive(dict(reg.dhcp_values(), DhcpIPAddress="192.0.2.25")),
                            hive(reg.dhcp_values()))
        folder = self.root / "input"
        for name, data in files.items():
            sample_unix.put(folder, name, data)
        image = self.root / "disk.raw"
        disk = recovery_disk({**files, "SOFTWARE": reg.software(), "NTUSER.DAT": reg.ntuser()})
        image.write_bytes(disk)
        notes = notebook.Notebook(self.root / "library")
        args = {"activity": "dhcp", "ip": SERVER}
        paths = []
        for source in (folder, image):
            path = self.root / (source.name + ".sqlite")
            case.build(source, path)
            paths.append(path)
            initial = path.read_bytes()
            with closing(readonly(path)) as db:
                row, = timeline.page(db, args)["records"]
                d = json.loads(row["details"])
                self.assertEqual(d["Registry view"], "Replayed")
                self.assertEqual(d["Main hive fields"]["DhcpIPAddress"], "192.0.2.25")
                self.assertEqual(d["Replayed fields"]["DhcpIPAddress"], CLIENT)
                markers = [sha256(files["SYSTEM"]).hexdigest(), sha256(files["SYSTEM.LOG2"]).hexdigest(),
                           d["Recovered hive SHA-256"], reg.INTERFACE, CLIENT, SERVER, WHEN, END,
                           "1773302400", "1773306000", "1 second", d["Key last write FILETIME"]]
                for fmt in ("csv", "json"):
                    payload = b"".join(timeline.export(db, args, fmt))
                    for marker in markers:
                        self.assertIn(marker.encode(), payload)
            notes.save(path, row["id"], "Check lease boundaries")
            html = report.render(notes.report(path))
            for marker in (*markers, "Main hive SHA-256", "cannot establish a disconnect"):
                self.assertIn(marker.encode(), html)
            for scope in ("timeline", "findings"):
                preview = assistant.preview(path, notes, {"scope": scope, "details": True, "paths": True})
                for private in (CLIENT, SERVER, reg.INTERFACE):
                    self.assertNotIn(private, json.dumps(preview))
            self.assertEqual(path.read_bytes(), initial)
        self.assertEqual(image.read_bytes(), disk)
        for name, data in files.items():
            self.assertEqual((folder / name).read_bytes(), data)
        args["scope"] = "findings"
        page = combined.page(paths, args, lambda _: notes)
        self.assertEqual(len(page["records"]), 2)
        for fmt in ("csv", "json"):
            payload = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            for marker in (*markers, "Check lease boundaries"):
                self.assertIn(marker.encode(), payload)
        result = investigation.scan(paths, "dhcp")
        csv_rows = list(csv.DictReader(StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual(len(csv_rows), 2)
        for record in csv_rows:
            for marker in markers:
                self.assertIn(marker, str(record))
            self.assertNotIn("OMIT_TOKEN", str(record))
