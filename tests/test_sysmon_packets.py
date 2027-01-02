"""Synthetic Sysmon 3 and packet clocks only. No network or live event sources."""
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import sqlite3
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import case, combined, investigation, notebook, report, sample_evtx
from tests.test_evtx_context import CHANNEL, GUID, IMAGE, SYSMON
from tests.test_packet_clocks import classic, enhanced, interface, section, simple
from tests.test_socket_packets import MAC_ROW, build, ipv6

SECOND = 1700000000
STAMP = "2023-11-14 22:13:20.0000001"
LOGGED = "2023-11-15T00:00:00.0000000Z"
CAPTURE = classic("<", [(SECOND, n) for n in (98, 99, 100, 100, 101, 102)])
FIELDS = dict(Protocol="udp", SourceIp="192.0.2.1", SourcePort="1234", DestinationIp="192.0.2.2",
              DestinationPort="53", ProcessId="73", ProcessGuid=GUID, Image=IMAGE, Initiated="true",
              CommandLine="OMIT_ARGUMENT", Message="OMIT_MESSAGE")


def log(stamps=(STAMP,), *, channel=CHANNEL, provider=SYSMON, host="first.invalid", **changes):
    entries = []
    for i, stamp in enumerate(stamps):
        fields = list({**FIELDS, **changes}.items())
        if stamp is not None:
            fields.append(("UtcTime", stamp))
        entries.append((17+i, 3, fields, LOGGED))
    return sample_evtx.generate(entries, provider=provider, channel=channel, computer=host)


def pair(root, frames=CAPTURE, events=None):
    return [build(root, "events", **{"Sysmon.evtx": events if events is not None else log()}),
            build(root, "packets", **{"example.pcap": frames})]


def scan(paths, mode="network", key="", **options):
    return investigation.scan(paths, mode, key, **options)


class SysmonPackets(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_exact_ties_brackets_direction_and_clock_signs(self):
        paths = pair(self.root)
        for mode, key in (("network", ""), ("network", "192.0.2.1"), ("ip", "192.0.2.2")):
            result = scan(paths, mode, key)
            *frames, event = result["records"]
            self.assertEqual([c["clock_candidates"] for c in result["cases"]], [1, 6])
            self.assertEqual(event["time"], LOGGED)
            d = event["details"]
            self.assertEqual(d["Sysmon UTC"], "2023-11-14T22:13:20.0000001Z")
            self.assertEqual(d["UtcTime"], STAMP)
            self.assertEqual((d["Same endpoint order"], d["Reverse endpoint order"]), (3, 3))
            self.assertEqual((d["Packet candidates"], d["Packet flows"]), (6, 1))
            for role, index, count, delta, other in (
                    ("Earlier", 1, 1, "-0.000000001", "Later"),
                    ("Equal", 2, 2, "0.000000000", "Equal"),
                    ("Later", 4, 1, "+0.000000001", "Earlier")):
                label = role+" packet"
                self.assertEqual(d[label+" (rows)"], count)
                self.assertEqual(d[label+" example"], f"B · R{index+1}")
                self.assertEqual(d[label+" UTC"], frames[index]["time"])
                self.assertEqual(d[label+" delta (s)"], delta)
                peer = frames[index]["details"]
                self.assertEqual(peer[other+" Sysmon delta (s)"], delta)
                self.assertEqual(peer[other+" Sysmon example"], "A · R1")
                self.assertNotIn("ProcessId", peer)
            self.assertEqual(d["Earlier packet order"], "Reverse")
            self.assertNotIn("OMIT_", str(result))

    def test_multiple_hosts_repeated_flows_and_undated_readings(self):
        frames = section()+interface()+enhanced(SECOND*10**6)+simple()+enhanced((SECOND+1800)*10**6)
        paths = pair(self.root, frames, log((STAMP, None, "2023-02-30 22:13:20")))
        paths.append(build(self.root, "duplicate", **{"other.evtx": log(host="second.invalid")}))
        result = scan(paths)
        packet, later, original, missing, bad, duplicate, undated = result["records"]
        d = packet["details"]
        self.assertEqual((d["Sysmon candidates"], d["Sysmon clocks unresolved"]), (4, 2))
        self.assertEqual(d["Later Sysmon (rows)"], 2)
        self.assertNotEqual(original["host"], duplicate["host"])
        self.assertEqual(duplicate["details"]["Earlier packet example"], "B · R1")
        self.assertEqual(original["details"]["Later packet delta (s)"], "+1799.999999900")
        self.assertEqual(original["details"]["Packet flows"], 3)
        self.assertEqual(original["details"]["Packet clocks unresolved"], 1)
        self.assertIsNone(undated["time"])
        for row in (missing, bad, undated):
            self.assertEqual(row["details"]["Packet clock review"], "Clock unresolved")
            self.assertNotIn("delta (s)", str(row))
        self.assertIn("Missing", missing["details"]["Clock comparison issue"])
        self.assertIn("Unusable", bad["details"]["Clock comparison issue"])
        self.assertEqual(result["cases"][0]["clock_unresolved"], 2)

    def test_ipv6_tcp_and_inclusive_bounds_use_logged_time(self):
        events = log(Protocol="tcp", SourceIp="2001:0DB8:0::2", SourcePort="443",
                     DestinationIp="2001:db8::1", DestinationPort="45000")
        paths = pair(self.root, ipv6(), events)
        packet, event = scan(paths, "tcp", "[2001:db8::2]:443")["records"]
        self.assertEqual(event["details"]["Later packet order"], "Reverse")
        self.assertEqual(event["details"]["Later packet delta (s)"], "+0.000000900")
        only, = scan(paths, end="2023-11-14T22:13:20")["records"]
        self.assertEqual(only["time"], packet["time"])
        self.assertNotIn("Sysmon candidates", only["details"])
        only, = scan(paths, start="2023-11-15T00:00:00")["records"]
        self.assertEqual(only["time"], LOGGED)
        self.assertNotIn("Packet candidates", only["details"])

    def test_conflicting_and_ambiguous_fields_never_create_peers(self):
        event, packets = pair(self.root)
        for index, attrs in enumerate(({"channel": "Security"}, {"provider": "unrelated"},
                                      {"SourcePort": "0"}, {"DestinationPort": "54"}, {"Protocol": "tcp"},
                                      {"SourceIp": "0.0.0.0"})):
            other = build(self.root, str(index), **{"Sysmon.evtx": log(**attrs)})
            result = scan([packets, other])
            self.assertNotIn("delta (s)", str(result))
            self.assertNotIn("Earlier packet example", str(result))
        with closing(sqlite3.connect(event)) as db:
            raw = json.loads(db.execute("SELECT details FROM events").fetchone()[0])
            for change in ({"UtcTime_1": STAMP}, {"SourcePort_1": "1234"}, {"Record ID": 18},
                           {"Network fields omitted": "UtcTime"}):
                db.execute("UPDATE events SET details=?", (json.dumps({**raw, **change}),))
                db.commit()
                result = scan([event, packets])
                self.assertNotIn("delta (s)", str(result))
                if "UtcTime_1" in change or "Network fields omitted" in change:
                    self.assertIn("Ambiguous or omitted Sysmon UtcTime", str(result))

    def test_only_clock_literals_survive_malformed_payloads(self):
        raw = "2023-02-30 22:13:20"
        paths = pair(self.root, events=log(("OMIT_CLOCK", raw)))
        for mode, key in (("network", ""), ("ip", "192.0.2.2")):
            result = scan(paths, mode, key)
            self.assertNotIn("OMIT_", str(result))
            self.assertNotIn(b"OMIT_", investigation.export_csv(result))
            self.assertNotIn("delta (s)", str(result))
            invalid, calendar = result["records"][-2:]
            self.assertNotIn("UtcTime", invalid["details"])
            self.assertEqual(calendar["details"]["event_time_raw"], raw)
            for row in (invalid, calendar):
                self.assertEqual(row["details"]["Clock comparison issue"], "Unusable Sysmon UtcTime")

    def test_packet_clock_replay_and_inconsistent_source_fields(self):
        opts = pack("<HHB3xHHqHH", 9, 1, 0x8a, 14, 8, -2, 0, 0)
        base = (SECOND+2)*1024
        paths = pair(self.root, section()+interface(opts)+enhanced(base+2))
        packet, event = scan(paths)["records"]
        self.assertEqual(event["details"]["Later packet delta (s)"], "+0.001953025")
        partial = build(self.root, "fraction", **{"partial.pcapng": section()+interface(opts)+enhanced(base+1)})
        unresolved = scan([paths[0], partial])
        self.assertNotIn("delta (s)", str(unresolved))
        self.assertIsNone(unresolved["records"][-1]["time"])
        self.assertIn("Not an exact nanosecond", str(unresolved))
        self.assertEqual(packet["details"]["Ticks per second"], "1024")
        with closing(sqlite3.connect(paths[1])) as db:
            raw = json.loads(db.execute("SELECT details FROM events").fetchone()[0])
            for change in ({"Recorded ticks": "12345"}, {"Ticks per second": "0"}, {"Time status": "Invalid"},
                           {"Interface offset (s)": "0"}, {"Resolution basis": "pcapng default"}):
                db.execute("UPDATE events SET details=?", (json.dumps({**raw, **change}),))
                db.commit()
                result = scan(paths)
                self.assertNotIn("delta (s)", str(result))
                self.assertEqual(result["cases"][1]["clock_unresolved"], 1)
            db.execute("UPDATE events SET locator='missing'")
            db.commit()
        self.assertEqual(scan(paths)["cases"][1]["clock_excluded"], 1)

    def test_socket_coexistence_exports_findings_limits_and_case_integrity(self):
        paths = pair(self.root)
        paths.append(build(self.root, "sockets", **{"mac.netstat.csv": MAC_ROW}))
        before = [p.read_bytes() for p in paths]
        result = scan(paths)
        packet, *_, event, socket = result["records"]
        self.assertEqual(packet["details"]["Socket rows"], 1)
        self.assertEqual(packet["details"]["Sysmon candidates"], 1)
        self.assertIsNone(socket["time"])
        self.assertNotIn("Sysmon candidates", socket["details"])
        csv_rows = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual([json.loads(r["details"]) for r in csv_rows], [r["details"] for r in result["records"]])
        with patch.object(investigation, "MAX_BYTES", sum(len(json.dumps(r)) for r in result["records"])-1):
            with self.assertRaises(ValueError):
                scan(paths)
        notes = notebook.Notebook(self.root/"notes")
        for path, row in zip(paths, (event, packet)):
            notes.save(path, row["id"], "Check acquisition clocks")
            self.assertIn(row["locator"].encode(), report.render(notes.report(path)))
        args = {"scope": "findings"}
        page = combined.page(paths, args, lambda _: notes)
        self.assertEqual([r["time"] for r in page["records"]], [packet["time"], LOGGED])
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            for row in (event, packet):
                self.assertIn(row["sha256"].encode(), data)
            self.assertNotIn(b"OMIT_", data)
        self.assertEqual([p.read_bytes() for p in paths], before)
