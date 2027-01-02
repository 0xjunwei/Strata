"""Synthetic DNS messages only. No live name resolution or capture."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from struct import pack
from tempfile import TemporaryDirectory
import unittest

from strata import case, combined, investigation, notebook, packets, report, timeline
from strata.manager import readonly
from tests.test_packets import packet, pcap
from tests.test_socket_packets import build

V4 = bytes((192, 0, 2, 3))
V6 = bytes.fromhex("20010db8"+"00"*11+"01")


def answer(kind=1, data=V4, ttl=300, cls=1):
    return pack(">HHHIH", 0xc00c, kind, cls, ttl, len(data))+data


def message(body, count=1, flags=0x8180, question=1):
    return (pack(">6H", 0, flags, 1, count, 0, 0)+b"\x07example\x07invalid\x00"
            + pack(">HH", question, 1)+body)


def frame(data):
    header = packet(True)
    return (header[:2]+pack(">H", 28+len(data))+header[4:24]+pack(">H", 8+len(data))+header[26:28]+data)


def capture(*messages):
    result = pcap()[:24]
    for n, data in enumerate(messages):
        raw = frame(data)
        result += pack("<4I", 1700000000, n, len(raw), len(raw))+raw
    return result


def sample():
    return capture(message(answer()+b"\xc0", 2), message(answer(28, V6), question=28),
                   message(b"", 0), message(answer(), flags=0x8380), message(b"", 0, flags=0x8183))


class DNSAnswers(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_every_incomplete_suffix_retains_the_valid_prefix(self):
        second = answer(28, V6)
        for length in range(len(second)):
            raw = message(answer()+second[:length], 2, question=255)
            for tcp in (False, True):
                data = packets._question(pack(">H", len(raw))+raw if tcp else raw, tcp)
                self.assertEqual(data["DNS answer review"], "Limited")
                self.assertEqual(data["Answers inspected"], 1)
                self.assertEqual(data["DNS addresses"], ["192.0.2.3"])
                self.assertIn("DNS answer 2", data["Decode warning"])
                self.assertEqual(data["QueryName"], "example.invalid")
        raw = message(answer(ttl=0)+answer(28, V6, 0xffffffff), 2, question=255)
        d = packets._question(raw, False)
        self.assertEqual(d, packets._question(pack(">H", len(raw))+raw, True))
        self.assertEqual(d["DNS answer review"], "Direct addresses")
        self.assertEqual(packets.address_records(d), [
            {"Answer": 1, "Address": "192.0.2.3", "Type": "A", "TTL (raw)": 0, "DNS offset": 33},
            {"Answer": 2, "Address": "2001:db8::1", "Type": "AAAA", "TTL (raw)": 4294967295, "DNS offset": 49}])
        for record in d["DNS address records"]:
            offset = record["DNS offset"]
            self.assertEqual(raw[offset:offset+2], b"\xc0\x0c")

    def test_owner_limits_type_differences_and_unsupported_data(self):
        for body, reason in ((b"\xc0\x21OMIT_OWNER", "owner encoding"),
                             (answer(data=b"OMIT_LENGTH"), "invalid address length")):
            d = packets._question(message(body+answer(), 2), False)
            self.assertNotIn("DNS addresses", d)
            self.assertEqual(d["Answers inspected"], 0)
            self.assertIn(reason, d["Decode warning"])
            self.assertNotIn("OMIT_", str(d))
        mixed = answer(16, b"OMIT_TEXT")+answer(cls=3)+answer(28, V6)
        d = packets._question(message(mixed, 3), False)
        self.assertEqual((d["Answers inspected"], d["Unsupported DNS answers"], d["DNS type differences"]), (3, 2, 1))
        self.assertEqual(d["DNS addresses"], ["2001:db8::1"])
        self.assertEqual(d["DNS address records"][0]["Answer"], 3)
        self.assertEqual(d["DNS answer review"], "Limited")
        self.assertNotIn("OMIT_", str(d))
        mismatch = packets._question(message(answer(28, V6)), False)
        self.assertIn("differs", mismatch["Decode warning"])
        self.assertEqual(mismatch["DNS addresses"], ["2001:db8::1"])
        capped = packets._question(message(answer()*32+answer(28, V6), 33), False)
        self.assertEqual((capped["Answers inspected"], len(packets.address_records(capped))), (32, 32))
        self.assertIn("first 32", capped["Decode warning"])
        self.assertNotIn("2001:db8", str(capped))

    def test_response_status_and_warning_sampling(self):
        for flags, status in ((0x8380, "Truncated"), (0x8183, "Error response"), (0x8383, "Truncated")):
            d = packets._question(message(answer(), flags=flags), False)
            self.assertEqual((d["DNS answer review"], d["Response code"]), (status, flags & 15))
            self.assertEqual(d["DNS flags"], f"0x{flags:04x}")
            self.assertNotIn("DNS addresses", d)
        self.assertNotIn("DNS answer review", packets._question(packet()[28:], False))
        count = 113
        folder = self.root/"packets"
        folder.mkdir()
        (folder/"many.pcap").write_bytes(capture(*([message(answer(), 2)]*count)))
        source, = case.build(folder, folder.with_suffix(".sqlite"))["sources"]
        self.assertEqual(source["issues"], count)
        self.assertLess(len(json.loads(source["warnings"])), count)
        self.assertEqual(source["packet_clock"]["dns_responses"], {"Limited": count})

    def test_filter_coverage_citations_findings_and_exports(self):
        data = sample()
        folder = self.root/"packets"
        folder.mkdir()
        src = folder/"records.pcap"
        src.write_bytes(data)
        path = folder.with_suffix(".sqlite")
        source, = case.build(folder, path)["sources"]
        self.assertEqual(source["sha256"], sha256(data).hexdigest())
        self.assertEqual(source["packet_clock"]["dns_responses"],
                         {"Limited": 1, "Direct addresses": 1, "No answers": 1, "Truncated": 1, "Error response": 1})
        self.assertEqual(source["issues"], 1)
        before = path.read_bytes()
        args = {"ip": "192.0.2.3"}
        with closing(readonly(path)) as db:
            row, = timeline.page(db, args)["records"]
            self.assertEqual(row["locator"], "Packet offset 24 · interface 0:0")
            d = json.loads(row["details"])
            self.assertEqual(d["Packet SHA-256"], sha256(frame(message(answer()+b"\xc0", 2))).hexdigest())
            self.assertEqual(d["DNS answer review"], "Limited")
            for fmt in ("csv", "json"):
                self.check_export(b"".join(timeline.export(db, args, fmt)), d)
        notes = notebook.Notebook(self.root/"notes")
        notes.save(path, row["id"], "Verify the missing answer")
        html = report.render(notes.report(path))
        for label in (b"TTL (raw) 300", b"offset 33 from DNS ID", b"incomplete owner", source["sha256"].encode()):
            self.assertIn(label, html)
        other = build(self.root, "second", **{"negative.pcap": capture(message(b"", 0, 0x8183))})
        for scope in ("events", "findings"):
            query = dict(args, scope=scope)
            page = combined.page([path, other], query, lambda _: notes)
            self.assertEqual(len(page["records"]), 1)
            for fmt in ("csv", "json"):
                raw = b"".join(combined.export([path, other], query, lambda _: notes, fmt, page["fingerprint"]))
                self.check_export(raw, d)
        for mode in ("ip", "network"):
            view = investigation.scan([path], mode, args["ip"])
            item, = view["records"]
            self.assertEqual(item["details"]["DNS address records"], d["DNS address records"])
            self.assertEqual(item["details"]["Decode warning"], d["Decode warning"])
            self.check_export(investigation.export_csv(view), item["details"])
        self.assertEqual(len(investigation.scan([path], "domain", "example.invalid")["records"]), 5)
        self.assertEqual((src.read_bytes(), path.read_bytes()), (data, before))

    def check_export(self, raw, expected):
        if raw.startswith(b"{"):
            entry, = json.loads(raw)["records"]
            details = entry["details"]
        else:
            entry, = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
            details = json.loads(entry["details"])
        self.assertEqual(details, expected)

    def test_legacy_and_invalid_address_citations_are_never_reconstructed(self):
        path = build(self.root, "packets", **{"legacy.pcap": capture(message(answer()))})
        with closing(sqlite3.connect(path)) as db:
            d = json.loads(db.execute("SELECT details FROM events").fetchone()[0])
            record, = d["DNS address records"]
            self.assertEqual(packets.address_records({**d, "Transport payload bytes": 48}), [])
            for changes in ({"Address": "OMIT_TEXT"}, {"TTL (raw)": -1}, {"DNS offset": True}, {"DNS offset": 34},
                            {"Answer": 33}, {"Type": "AAAA"}, {"Unexpected": "OMIT_KEY"}):
                bad = {**d, "DNS address records": [{**record, **changes}]}
                self.assertEqual(packets.address_records(bad), [])
            for key in ("DNS address records", "DNS flags", "DNS answer review", "Answers inspected"):
                del d[key]
            db.execute("UPDATE events SET details=?", (json.dumps(d),))
            db.commit()
        before = path.read_bytes()
        row, = investigation.scan([path], "network")["records"]
        self.assertEqual(row["details"]["DNS addresses"], "192.0.2.3")
        self.assertNotIn("DNS answer review", row["details"])
        self.assertNotIn("DNS address records", row["details"])
        self.assertEqual(path.read_bytes(), before)
