"""Inert classic pcap and pcapng clocks, including explicitly undated observations."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import case, combined, investigation, notebook, packets, sample, timeline
from strata.manager import readonly
from tests.test_packets import packet


def classic(order, clocks, magic=0xa1b23c4d):
    data = struct.pack(order+"IHHIIII", magic, 2, 4, 0, 0, 65535, 101)
    for i, (seconds, fraction) in enumerate(clocks):
        frame = packet(i % 2)
        data += struct.pack(order+"4I", seconds, fraction, len(frame), len(frame)) + frame
    return data


def block(kind, body, order="<"):
    body += bytes(-len(body) % 4)
    return struct.pack(order+"II", kind, len(body)+12) + body + struct.pack(order+"I", len(body)+12)


def section(order="<"):
    return block(0x0a0d0d0a, struct.pack(order+"IHHq", 0x1a2b3c4d, 1, 0, -1), order)


def interface(options=b"", order="<", snap=0, link=101):
    return block(1, struct.pack(order+"HHI", link, 0, snap)+options, order)


def enhanced(ticks, index=0, order="<"):
    n = len(packet())
    return block(6, struct.pack(order+"5I", index, ticks >> 32, ticks & 0xffffffff, n, n) + packet(), order)


def simple(order="<", extra=0):
    return block(3, struct.pack(order+"I", len(packet())+extra)+packet(), order)


def decode(raw):
    rows, warnings = [], []

    def emit(name, action, locator, details, time):
        rows.append((time, details, locator))

    packets.read(io.BytesIO(raw), emit, warnings.append)
    return rows, warnings


class PacketClocks(unittest.TestCase):
    def test_classic_fractions_and_exact_flow_boundary(self):
        for endian in ("<", ">"):
            clocks = [(0, 1), (60, 1), (120, 2), (120, 1), (120, 10**9), (120, 3)]
            rows, issues = decode(classic(endian, clocks))
            self.assertEqual([d["Flow"] for _, d, _ in rows], [1, 1, 2, 3, 4, 5])
            self.assertEqual(rows[0][0], "1970-01-01T00:00:00.000000001Z")
            self.assertEqual(rows[1][1]["Direction"], "B to A")
            stamp, bad, loc = rows[4]
            self.assertIsNone(stamp)
            self.assertNotIn("Recorded ticks", bad)
            self.assertEqual((bad["Recorded seconds"], bad["Recorded fraction"]), ("120", "1000000000"))
            self.assertEqual(issues, [loc+" · Fraction outside recorded second"])
            self.assertEqual(rows[5][0], "1970-01-01T00:02:00.000000003Z")
            micro, issues = decode(classic(endian, [(1, 999999), (1, 1000000), (2, 0)], 0xa1b2c3d4))
            self.assertEqual([r[0] for r in micro],
                             ["1970-01-01T00:00:01.9999990Z", None, "1970-01-01T00:00:02.0000000Z"])
            self.assertEqual(len(issues), 1)

    def test_binary_resolution_subnanoseconds_and_overflow(self):
        for order in ("<", ">"):
            raw = section(order)
            for i, (resolution, shift, ticks) in enumerate([
                (0x8a, -1, 1), (0x8a, -1, 2), (10, 0, 10), (10, 0, 11),
                (9, 2**63-1, 0), (9, -2**63, 0), (0xff, 0, 2**64-1), (127, 0, 0)
            ]):
                raw += interface(struct.pack(order+"HHB3xHHq", 9, 1, resolution, 14, 8, shift), order)
                raw += enhanced(ticks, i, order)
            rows, issues = decode(raw)
            self.assertEqual([r[0] for r in rows], [None, "1969-12-31T23:59:59.001953125Z",
                "1970-01-01T00:00:00.000000001Z", None, None, None, None, "1970-01-01T00:00:00.0000000Z"])
            self.assertEqual(len(issues), 5)
            self.assertEqual(rows[0][1]["Ticks per second"], "1024")
            self.assertEqual(rows[0][1]["Time status"], "Not an exact nanosecond")
            self.assertEqual(rows[1][1]["Resolution basis"], "if_tsresol 0x8a")
            self.assertEqual(rows[4][1]["Time status"], "Outside UTC range")
            self.assertEqual(rows[6][1]["Recorded ticks"], str(2**64-1))

    def test_simple_block_is_first_interface_only_and_never_includes_padding(self):
        data = b""
        for order in ("<", ">"):
            data += section(order) + interface(order=order, snap=len(packet())) + interface(order=order, link=1)
            data += simple(order, extra=16)
        rows, issues = decode(data)
        self.assertEqual(issues, [])
        self.assertEqual([d["Interface"] for _, d, _ in rows], ["0:0", "1:0"])
        for stamp, fields, _ in rows:
            self.assertIsNone(stamp)
            self.assertEqual(fields["Wire bytes"], len(packet())+16)
            self.assertEqual(fields["Captured bytes"], len(packet()))
            self.assertEqual(fields["Packet SHA-256"], sha256(packet()).hexdigest())
            self.assertEqual(fields["QueryName"], "example.invalid")
            for name in ("Recorded ticks", "Ticks per second", "Interface offset (s)", "Resolution basis"):
                self.assertNotIn(name, fields)

    def test_invalid_options_and_bounded_blocks_do_not_shift_interfaces(self):
        option = struct.pack("<HHB3x", 9, 1, 9)
        for bad in (option*2, struct.pack("<HH", 14, 8), struct.pack("<HH", 0, 1)):
            raw = (section()+simple()+block(1, b"")+interface(bad)+interface()+simple()
                   +enhanced(1, 1)+block(6, b"")+enhanced(1, 2)+section()+interface()
                   +simple(extra=12)+simple()+enhanced(2))
            rows, issues = decode(raw)
            self.assertEqual([d["Interface"] for _, d, _ in rows], ["0:1", "0:2", "1:0", "1:0"])
            self.assertIsNone(rows[0][0])
            self.assertEqual(rows[0][1]["Recorded ticks"], "1")
            self.assertNotIn("Ticks per second", rows[0][1])
            self.assertEqual(rows[1][1]["Resolution basis"], "pcapng default")
            self.assertEqual(rows[1][0], "1970-01-01T00:00:00.0000010Z")
            self.assertEqual(rows[-1][0], "1970-01-01T00:00:00.0000020Z")
            self.assertTrue(any("Invalid packet length" in issue for issue in issues))

    def test_unresolved_clock_totals_do_not_depend_on_warning_sampling(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        src = folder / "packets"
        src.mkdir()
        count = case.MAX_WARNINGS + 2
        bad = interface(struct.pack("<HHB3x", 9, 1, 10))
        raw = section() + bad + enhanced(1)*count + simple() + enhanced(10)
        (src / "mixed.pcapng").write_bytes(raw)
        dest = folder / "mixed.sqlite"
        source, = case.build(src, dest)["sources"]
        self.assertEqual(source["issues"], count)
        self.assertLess(len(json.loads(source["warnings"])), count)
        self.assertEqual(source["packet_clock"]["counts"], {
            "Exact UTC": 1, "Not an exact nanosecond": count, "No timestamp in simple packet block": 1})
        with closing(readonly(dest)) as db:
            self.assertEqual(timeline.histogram(db, {})["undated"], count+1)
            self.assertEqual(timeline.page(db, {"time_scope": "dated"})["total"], 1)

    def test_case_combined_network_review_and_findings(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        paths, originals = [], []
        a = "2023-11-14T22:13:20"
        for i, data in enumerate((sample.capture(), classic(">", [(1700000000, 99), (1700000000, 999999999)]))):
            src = root / str(i)
            src.mkdir()
            artifact = src / ("a.pcapng" if not i else "b.pcap")
            artifact.write_bytes(data)
            dest = src.with_suffix(".sqlite")
            source, = case.build(src, dest)["sources"]
            self.assertEqual(source["sha256"], sha256(data).hexdigest())
            self.assertEqual(artifact.read_bytes(), data)
            self.assertEqual(source["issues"], 0)
            if not i:
                self.assertEqual(source["packet_clock"]["counts"],
                                 {"Exact UTC": 3, "No timestamp in simple packet block": 1})
                self.assertEqual((source["first"], source["last"], source["undated"]),
                                 (a+".0000001Z", a+".000000102Z", 1))
            paths.append(dest)
            originals.append(sha256(dest.read_bytes()).digest())
        args = {"kind": packets.KIND, "activity": "network", "ip": "192.0.2.1"}
        with closing(readonly(paths[0])) as db:
            scope = dict(args, time_scope="undated")
            row, = timeline.page(db, scope)["records"]
            self.assertEqual(row["locator"], "Packet offset 232 · interface 0:0")
            self.assertEqual(timeline.histogram(db, args)["undated"], 1)
            self.assertEqual(timeline.page(db, dict(args, start=a, end=a))["total"], 3)
            exported = json.loads(b"".join(timeline.export(db, scope, "json")))["records"]
            table = list(csv.DictReader(io.StringIO(b"".join(timeline.export(db, scope, "csv")).decode("utf-8-sig"))))
            self.assertEqual(exported[0]["details"], json.loads(table[0]["details"]))
            self.assertEqual(exported[0]["details"]["Interface block offset"], 28)

        report = investigation.scan(paths, "network")
        self.assertEqual([r["time"] for r in report["records"]], [a+v for v in (
            ".000000099Z", ".0000001Z", ".000000101Z", ".000000102Z", ".999999999Z")] + [None])
        self.assertEqual(len(investigation.scan(paths, "network", "", a, a)["records"]), 5)
        self.assertEqual(len(report["flows"]), 4)
        self.assertEqual(report["records"][2]["details"]["Offset basis"], "if_tsoffset")
        self.assertIn(b"1700000002000000101", investigation.export_csv(report))
        notes = notebook.Notebook(root / "library")
        notes.save(paths[0], row["id"], "Clock absent")
        for scope in ("events", "findings"):
            query = dict(args, scope=scope)
            result = combined.page(paths, query, lambda _: notes)
            if scope == "events":
                self.assertEqual([r["time"] for r in result["records"]], [r["time"] for r in report["records"]])
            else:
                self.assertEqual(len(result["records"]), 1)
            for fmt in ("csv", "json"):
                raw = b"".join(combined.export(paths, query, lambda _: notes, fmt, result["fingerprint"]))
                self.assertEqual(b"Clock absent" in raw, scope == "findings")
                self.assertIn(b"pcapng simple", raw)
                self.assertNotIn(b"OMIT_SYNTHETIC_BODY", raw)
        self.assertEqual([sha256(p.read_bytes()).digest() for p in paths], originals)
