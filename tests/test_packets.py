"""Build inert pcap/pcapng structures in memory. No network interfaces are used."""
import io
import json
import struct
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, combined, investigation, packets, timeline
from strata.manager import readonly


def packet(reply=False):
    a, b = bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2])
    ports = (1234, 53)
    dns = struct.pack(">6H", 1, 0x8180 if reply else 0x100, 1, int(reply), 0, 0)
    dns += b"\x07example\x07invalid\x00\x00\x01\x00\x01"
    if reply:
        dns += struct.pack(">HHHIH", 0xc00c, 1, 1, 1, 4) + bytes([192, 0, 2, 3])
        a, b, ports = b, a, ports[::-1]
    udp = struct.pack(">4H", *ports, len(dns)+8, 0) + dns
    return struct.pack(">BBHHHBBH4s4s", 69, 0, len(udp)+20, 1, 0, 64, 17, 0, a, b) + udp


def pcap():
    data = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)
    for n, frame in enumerate((packet(), packet(True))):
        data += struct.pack("<4I", 1, n, len(frame), len(frame)) + frame
    return data


def ng(order, ticks):
    def block(kind, data):
        data += bytes(-len(data) % 4)
        return struct.pack(order+"II", kind, len(data)+12) + data + struct.pack(order+"I", len(data)+12)
    head = block(0x0a0d0d0a, struct.pack(order+"IHHq", 0x1a2b3c4d, 1, 0, -1))
    options = struct.pack(order+"HHB3xHHq", 9, 1, 9, 14, 8, 1)
    interface = block(1, struct.pack(order+"HHI", 101, 0, 65535) + options)
    frame = packet()
    return head + interface + block(6, struct.pack(order+"5I", 0, 0, ticks, len(frame), len(frame)) + frame)


class CaptureTests(unittest.TestCase):
    def test_dns_flow_and_clock_export(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            cases = []
            for n, data in enumerate((pcap(), ng("<", 100)+ng(">", 101))):
                folder = root/str(n)
                folder.mkdir()
                src = folder / ("data.pcapng" if n else "data.pcap")
                src.write_bytes(data)
                db = root / f"{n}.sqlite"
                cases.append(db)
                info = case.build(folder, db)
                self.assertEqual(info["sources"][0]["issues"], 0)
                self.assertEqual(src.read_bytes(), data)
            report = investigation.scan(cases, "network")
            self.assertEqual(len(report["records"]), 4)
            self.assertEqual([r["time"] for r in report["records"]], [
                "1970-01-01T00:00:01.0000000Z", "1970-01-01T00:00:01.0000001Z",
                "1970-01-01T00:00:01.000000101Z", "1970-01-01T00:00:01.0000010Z"])
            self.assertEqual(len(report["flows"]), 3)
            bound = "1970-01-01T00:00:01"
            limited = investigation.scan(cases, "network", "", bound, bound)
            self.assertEqual(len(limited["records"]), 4)
            self.assertTrue(all(row["time"] for row in limited["records"]))
            with self.assertRaises(ValueError):
                investigation.scan(cases, "network", "", bound, bound[:-1]+"0")
            self.assertEqual((report["flows"][0]["ab"], report["flows"][0]["ba"]),
                             (len(packet())-28, len(packet(True))-28))
            self.assertEqual(report["records"][1]["time"], "1970-01-01T00:00:01.0000001Z")
            self.assertEqual(len(investigation.scan(cases, "domain", "example.invalid")["records"]), 4)
            with closing(readonly(cases[0])) as db:
                self.assertEqual(timeline.page(db, {"ip": "192.0.2.3"})["total"], 1)
                self.assertEqual(timeline.page(db, {"activity": "network"})["total"], 2)
            args = {"ip": "192.0.2.1"}
            page = combined.page(cases, args, None)
            rows = json.loads(b"".join(combined.export(cases, args, None, "json", page["fingerprint"])))["records"]
            self.assertEqual([r["time"] for r in rows], [r["time"] for r in report["records"]])
            self.assertTrue(all(r["details"]["Packet SHA-256"] and r["locator"] for r in rows))

    def test_invalid_bounds_and_fragments(self):
        for data in (pcap()[:23], ng(">", 99)[:-1], pcap()[:32]+b"\xff"*8):
            with self.assertRaises((ValueError, struct.error)):
                packets.read(io.BytesIO(data), self.fail, self.fail)
        fragmented = bytearray(packet())
        fragmented[6] = 32
        with self.assertRaises(ValueError):
            packets._packet(fragmented, 101)

    def test_share_request_is_not_a_response(self):
        share = r"\\server.invalid\share"
        name = share.encode("utf-16-le")
        body = b"\xfeSMB"+struct.pack("<HHIH", 64, 0, 0, 3)+bytes(50)
        body += struct.pack("<HHHH", 9, 0, 72, len(name))+name
        data = packets._share(struct.pack(">I", len(body))+body)
        self.assertEqual(data["ShareName"], share)
        self.assertEqual(data["SMB2 role"], "Request")
        self.assertNotIn("SMB2 status", data)
