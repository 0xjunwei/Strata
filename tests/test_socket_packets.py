"""Compare synthetic packet headers with offline CSV rows. No network activity."""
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

from strata import case, combined, investigation, notebook, report, sample
from tests.test_memory_sockets import LINUX, MAC
from tests.test_packets import pcap

PAIR = b"192.0.2.1,1234,192.0.2.2,53"
MAC_ROW = MAC.replace(b"192.0.2.44,53000,192.0.2.45,53", PAIR)
WIN = (b"Offset,Proto,LocalAddr,LocalPort,ForeignAddr,ForeignPort,State,PID,Owner,Created\r\n"
       b"0x1000,UDPv4,192.0.2.2,53,192.0.2.1,1234,,73,client.exe,2025-01-02 03:04:05 UTC\r\n")
SRC = "Local matches packet source"
DST = "Local matches packet destination"


def build(root, label, **files):
    folder = root/label
    folder.mkdir()
    for name, data in files.items():
        (folder/name).write_bytes(data)
    path = folder.with_suffix(".sqlite")
    case.build(folder, path)
    return path


def pair(root, raw=MAC_ROW):
    return [build(root, "sockets", **{"mac.netstat.csv": raw}), build(root, "traffic", **{"demo.pcap": pcap()})]


def ipv6():
    # One raw IP packet with a TCP header and no payload.
    addresses = bytes.fromhex("20010db8000000000000000000000001 20010db8000000000000000000000002")
    tcp = pack(">HHIIHHHH", 45000, 443, 0, 0, 0x5002, 0, 0, 0)
    frame = pack(">IHBB", 6 << 28, len(tcp), 6, 64) + addresses + tcp
    return pack("<IHHIIII4I", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101, 1700000000, 1, len(frame), len(frame)) + frame


class SocketPackets(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_mac_both_packet_directions_and_ip_filter(self):
        paths = pair(self.root)
        for mode, value in (("network", ""), ("network", "192.0.2.2"), ("ip", "192.0.2.1")):
            result = investigation.scan(paths, mode, value)
            request, reply, socket = result["records"]
            self.assertEqual([c["endpoint_matches"] for c in result["cases"]], [1, 2])
            d = socket["details"]
            self.assertEqual((d["Packet rows"], d["Capture flows"]), (2, 1))
            self.assertIsNone(socket["time"])
            self.assertEqual(d["Direction"], "Not recorded")
            for packet, role in ((request, SRC), (reply, DST)):
                self.assertEqual(packet["details"][role+" example"], "A · R1")
                self.assertEqual(packet["details"]["Socket rows"], 1)
                self.assertNotIn("PID", packet["details"])
                self.assertEqual(d[role+" example"], f"B · R{packet['id']}")
                self.assertEqual(d[role+" (rows)"], 1)
            self.assertNotIn("OMIT_", str(result))
        self.assertFalse(investigation.scan(paths, "tcp", "192.0.2.2:53")["records"])

    def test_linux_ipv6_spellings_and_tcp_filter(self):
        raw = LINUX.replace(b"2001:db8::1", b"2001:0DB8:0000::1")
        paths = [build(self.root, "ipv6", **{"tcp.pcap": ipv6()}),
                 build(self.root, "linux", **{"linux.sockstat.csv": raw})]
        for mode, key in (("network", ""), ("ip", "2001:db8::1"), ("tcp", "[2001:db8::2]:443")):
            packet, socket = investigation.scan(paths, mode, key)["records"]
            self.assertEqual(packet["details"][SRC+" example"], "B · R1")
            self.assertEqual(socket["details"]["NetNS"], "4026531993")
            self.assertEqual(socket["details"]["Local address"], "2001:0DB8:0000::1")
            self.assertNotIn("OMIT_FILTER", str(socket))

    def test_windows_created_clock_competing_rows_and_bounds(self):
        paths = pair(self.root)
        paths.append(build(self.root, "win", **{"windows.netscan.csv": WIN}))
        request, reply, win, mac = investigation.scan(paths, "network")["records"]
        self.assertEqual(win["time"], "2025-01-02T03:04:05.0000000Z")
        self.assertEqual(win["details"]["Time basis"], "Endpoint creation")
        self.assertEqual(win["details"][SRC+" example"], "B · R2")
        self.assertEqual(mac["details"][SRC+" example"], "B · R1")
        for row in request, reply:
            self.assertEqual(row["details"]["Endpoint comparison"], "Multiple socket rows")
            self.assertEqual(row["details"]["Socket rows"], 2)
        self.assertEqual(request["details"][DST+" example"], "C · R1")
        self.assertEqual(request["details"][SRC+" example"], "A · R1")
        early = investigation.scan(paths, "network", end="2020-01-01T00:00")
        self.assertEqual(len(early["records"]), 2)
        self.assertNotIn("Socket rows", str(early))
        recent = investigation.scan(paths, "network", start="2020-01-01T00:00")
        self.assertEqual(len(recent["records"]), 1)
        self.assertNotIn("Packet rows", str(recent))

    def test_separate_flows_undated_packets_and_copies(self):
        peer = MAC_ROW.replace(PAIR, b"192.0.2.1,40000,192.0.2.2,40001")
        capture = sample.capture()
        paths = [build(self.root, "mac", **{"mac.netstat.csv": peer}),
                 build(self.root, "frames", **{"one.pcapng": capture, "two.pcapng": capture})]
        result = investigation.scan(paths, "network")
        self.assertNotIn("OMIT_", str(result))
        self.assertEqual(len(result["flows"]), 6)
        self.assertEqual(result["cases"][1]["undated"], 2)
        socket, = [r for r in result["records"] if r["kind"] == case.MEMORY]
        d = socket["details"]
        self.assertEqual((d["Packet rows"], d["Capture flows"], d[SRC+" (rows)"]), (8, 6, 8))
        self.assertEqual(d["Endpoint comparison"], "Multiple flows")

    def test_incomplete_mismatched_ambiguous_and_malformed_rows(self):
        cases = pair(self.root)
        for token, replacement, verdict in (
                (b"UDP", b"TCP", "No matching packet"),
                (b"1234", b"1235", "No matching packet"),
                (b"192.0.2.1", b"192.0.2.11", "No matching packet"),
                (b"192.0.2.1", b"0.0.0.0", "Incomplete or ambiguous endpoints"),
                (b"1234", b"0", "Incomplete or ambiguous endpoints"),
                (b"192.0.2.2,53", b"192.0.2.1,1234", "Incomplete or ambiguous endpoints")):
            path = build(self.root, replacement.hex(), **{"mac.netstat.csv": MAC_ROW.replace(token, replacement)})
            result = investigation.scan([cases[1], path], "network")
            socket = result["records"][-1]
            self.assertEqual(socket["details"]["Endpoint comparison"], verdict)
            self.assertNotIn(SRC+" example", str(result))
            self.assertEqual(result["cases"][1]["endpoint_excluded"], int(verdict.startswith("Incomplete")))
        for change in ({"CSV byte offset": "999999"}, {"Local port": True}, {"Local address": "192.0.2.7"}):
            with closing(sqlite3.connect(cases[0])) as db, db:
                fields = json.loads(db.execute("SELECT details FROM events").fetchone()[0])
                db.execute("UPDATE events SET details=?", (json.dumps({**fields, **change}),))
                db.commit()
                result = investigation.scan(cases, "network")
                self.assertEqual(result["cases"][0]["endpoint_excluded"], 1)
                self.assertNotIn(DST+" example", str(result))
                db.execute("UPDATE events SET details=?", (json.dumps(fields),))
        with closing(sqlite3.connect(cases[1])) as db, db:
            db.execute("UPDATE events SET locator='missing' WHERE id=1")
            db.execute("UPDATE events SET details=json_remove(details,'$.SourcePort') WHERE id=2")
        result = investigation.scan(cases, "network")
        self.assertEqual(result["cases"][1]["endpoint_excluded"], 2)
        self.assertEqual(len(result["flows"]), 1)
        self.assertNotIn(SRC+" example", str(result))

    def test_wildcards_version_conflicts_and_truncated_packet_spans(self):
        traffic = build(self.root, "wire", **{"demo.pcap": pcap()})
        raw = WIN + WIN.splitlines(keepends=True)[1].replace(b"UDPv4", b"UDPv6")
        raw += WIN.splitlines(keepends=True)[1].replace(b"192.0.2.1,1234", b"*,0")
        win = build(self.root, "windows", **{"netscan.csv": raw})
        result = investigation.scan([traffic, win], "network")
        self.assertEqual(result["cases"][1]["endpoint_excluded"], 2)
        self.assertEqual(result["records"][0]["details"]["Socket rows"], 1)
        with closing(sqlite3.connect(traffic)) as db, db:
            db.execute("UPDATE sources SET bytes=bytes-1")
        result = investigation.scan([traffic, win], "network")
        self.assertEqual(result["cases"][0]["endpoint_excluded"], 1)
        self.assertEqual(result["records"][1]["details"]["Endpoint comparison"], "Unverified source citation")
        self.assertEqual(result["records"][2]["details"]["Packet rows"], 1)

    def test_exports_notes_limits_and_read_only_sources(self):
        paths = pair(self.root)
        before = [p.read_bytes() for p in paths]
        result = investigation.scan(paths, "network")
        request, _, socket = result["records"]
        rows = list(csv.DictReader(io.StringIO(investigation.export_csv(result).decode("utf-8-sig"))))
        self.assertEqual([json.loads(r["details"]) for r in rows], [r["details"] for r in result["records"]])
        size = sum(len(json.dumps(r)) for r in result["records"])
        with patch.object(investigation, "MAX_BYTES", size-1), self.assertRaises(ValueError):
            investigation.scan(paths, "network")
        book = notebook.Notebook(self.root/"notes")
        for path, row in zip(paths, (socket, request)):
            book.save(path, row["id"], "Check the capture context")
            self.assertIn(row["locator"].encode(), report.render(book.report(path)))
        for clock, row in (("dated", request), ("undated", socket)):
            query = {"scope": "findings", "time_scope": clock}
            page = combined.page(paths, query, lambda _: book)
            self.assertEqual(len(page["records"]), 1)
            for fmt in ("csv", "json"):
                data = b"".join(combined.export(paths, query, lambda _: book, fmt, page["fingerprint"]))
                self.assertIn(row["sha256"].encode(), data)
                self.assertNotIn(b"OMIT_", data)
        self.assertEqual([p.read_bytes() for p in paths], before)
