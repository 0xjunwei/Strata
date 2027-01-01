"""Exact synthetic utmp bytes, including non-text address fields."""
from contextlib import closing
import csv
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest

from strata import (assistant, case, combined, indicators, investigation, linux_login, notebook,
                    observables, relationship_keys, report, sample_ext4, timeline)
from strata.manager import readonly
from strata.sample_unix import put


V4 = "c0000209" + "00"*12
V6 = "20010db8000000000000000000000046"
HOST = "192.0.2.46"
IP = "2001:db8::46"
FILTER = {"activity": linux_login.MODE, "ip": IP, "principal": "River"}


def record(raw=V6, host=HOST.encode(), *, kind=7, seconds=1735756204, user=b"River", tty=b"pts/3"):
    block = bytearray(384)
    struct.pack_into("<h2xi32s4x32s256s", block, 0, kind, 33, tty, user, host)
    struct.pack_into("<ii", block, 340, seconds, 123456)
    block[348:364] = bytes.fromhex(raw)
    block[364:374] = b"OMIT_TOKEN"
    return bytes(block)


PLAIN = record(V4, b"192.0.2.9") + record() + record(host=b"client.example")
FAILED = record(kind=6, seconds=0)


def fixtures(root):
    paths = []
    for name, log, data in (("First", "wtmp", PLAIN), ("Other", "btmp.1.gz", gzip.compress(FAILED, mtime=0))):
        folder = root / name
        put(folder, "var/log/"+log, data)
        path = folder.with_suffix(".sqlite")
        case.build(folder, path, title=name)
        paths.append(path)
    return paths


class LoginAddresses(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def build(self, raw, name="wtmp"):
        put(self.root/"logs", "var/log/"+name, raw)
        path = self.root/"logs.sqlite"
        case.build(self.root/"logs", path)
        return path

    def test_original_bytes_independent_fields_and_conflicts(self):
        first, _ = fixtures(self.root)
        with closing(readonly(first)) as db:
            row, = timeline.page(db, FILTER)["records"]
            self.assertEqual(row["sha256"], sha256(PLAIN).hexdigest())
            self.assertEqual(row["locator"], "Record 2 · byte offset 384")
            d = json.loads(row["details"])
            self.assertEqual(d["Host byte offset"], 460)
            self.assertEqual(d["Address byte offset"], 732)
            self.assertEqual(d["Address bytes"], V6)
            self.assertEqual(d["IPv6 candidate"], IP)
            self.assertNotIn("IPv4 candidate", d)
            self.assertEqual(d["Address comparison"], linux_login.CONFLICT)
            self.assertEqual(d["Microseconds"], 123456)
            self.assertEqual(timeline.page(db, {"ip": IP})["total"], 2)
            self.assertEqual(timeline.page(db, dict(FILTER, ip=HOST))["total"], 1)
            self.assertEqual(timeline.page(db, dict(FILTER, principal="river"))["total"], 0)
            for fmt in ("csv", "json"):
                payload = b"".join(timeline.export(db, FILTER, fmt))
                for value in (HOST, IP, V6, row["sha256"], row["locator"]):
                    self.assertIn(value.encode(), payload)
                self.assertNotIn(b"client.example", payload)
        self.assertNotIn(b"OMIT_TOKEN", first.read_bytes())

    def test_ambiguous_family_keeps_both_candidates_and_mapped_equivalence(self):
        path = self.build(record(V4, b"c000:209::") + record(V4, b"::ffff:192.0.2.9") +
                          record("00"*10+"ffffc0000209", b"192.0.2.9") + record(V4, b""))
        with closing(readonly(path)) as db:
            self.assertEqual(timeline.page(db, {"activity": linux_login.MODE})["total"], 0)
            for address, count in (("192.0.2.9", 4), ("::ffff:192.0.2.9", 4), ("c000:0209::", 3)):
                self.assertEqual(timeline.page(db, {"ip": address})["total"], count)
                self.assertEqual(len(investigation.scan([path], "ip", address)["records"]), count)
            data = [json.loads(r["details"]) for r in timeline.page(db, {"ip": "c000:209::"})["records"]]
            self.assertTrue(all(d["IPv4 candidate"] == "192.0.2.9" and d["IPv6 candidate"] == "c000:209::"
                                for d in data))

    def test_invalid_text_zero_slot_and_unrelated_record_types(self):
        path = self.build(record(host=b"\xff") + record("00"*16, HOST.encode()) +
                          record(kind=2) + record(kind=8) + record(kind=4) + record()[:360])
        with closing(readonly(path)) as db:
            source, = case.summary(db)["sources"]
            self.assertEqual(source["issues"], 2)
            self.assertEqual(timeline.page(db, {"activity": linux_login.MODE})["total"], 0)
            self.assertEqual(timeline.page(db, {"ip": IP})["total"], 1)
            row, = timeline.page(db, {"ip": HOST})["records"]
            self.assertNotIn("IPv6 candidate", json.loads(row["details"]))
            self.assertFalse(timeline.page(db, {"ip": "::"})["total"])
        self.assertEqual(len(investigation.scan([path], "ip", IP)["records"]), 1)

    def test_mention_roles_never_promote_account_or_terminal(self):
        path = self.build(PLAIN + record(host=b"client.example", user=b"192.0.2.77", tty=b"tty.example"))
        items = observables.parse("domain,client.example\nip,2001:db8::46\nip,192.0.2.77\ndomain,tty.example\n"
                                  "ip,192.0.2.9\ntcp,[2001:db8::46]:22")
        result, = indicators.scan([path], items)["cases"]
        self.assertEqual([r["count"] for r in result["results"]], [2, 3, 0, 0, 1, 0])
        self.assertEqual(result["results"][1]["by_field"], {"IPv6 candidate": 3})
        self.assertEqual(result["results"][4]["by_field"], {"Remote host and IPv4 candidate": 1})
        self.assertIn("ut_addr_v6", " ".join(result["warnings"]))
        self.assertEqual(len(investigation.scan([path], "domain", "CLIENT.EXAMPLE")["records"]), 2)
        self.assertEqual(len(investigation.scan([path], "linux", IP)["records"]), 3)
        self.assertFalse(investigation.scan([path], "network", IP)["records"])
        row, = investigation.scan([path], "ip", "192.0.2.9")["records"]
        self.assertEqual(set(row["matches"]), {"IPv4 candidate", "Remote host"})
        self.assertFalse(row["host"])
        with closing(readonly(path)) as db:
            record_row, = notebook.records(db, [row["id"]])
            self.assertTrue(relationship_keys.extract(record_row, "ip"))

    def test_ext4_and_decoded_offsets(self):
        image = self.root/"linux.raw"
        zipped = gzip.compress(PLAIN, mtime=0)
        raw = sample_ext4.image(directory=b"var/log", name=b"wtmp.1.gz", payload=zipped)
        image.write_bytes(raw)
        dest = self.root/"image.sqlite"
        case.build(image, dest)
        self.assertEqual(image.read_bytes(), raw)
        row, = investigation.scan([dest], "ip", HOST)["records"]
        self.assertEqual(row["sha256"], sha256(zipped).hexdigest())
        self.assertEqual(row["details"]["Decoded SHA-256"], sha256(PLAIN).hexdigest())
        self.assertEqual(row["details"]["Address byte offset"], "732")
        self.assertIn("Gzip · decoded log · Record 2", row["locator"])
        self.assertIn("Inode", row["details"])

    def test_corrupt_or_legacy_metadata_never_creates_binary_hits(self):
        path = self.build(record()*5)
        with closing(sqlite3.connect(path)) as db:
            raw, = db.execute("SELECT details FROM events LIMIT 1").fetchone()
            legacy = {k:v for k,v in json.loads(raw).items() if k not in linux_login.FIELDS}
            for i, change in enumerate(({"Address byte offset": 999}, {"IPv6 candidate":"::1"},
                                        {"Address comparison":""}, {"Address bytes":"ab"*16}), 1):
                original, = db.execute("SELECT details FROM events WHERE id=?", (i,)).fetchone()
                db.execute("UPDATE events SET details=? WHERE id=?",
                           (json.dumps({**json.loads(original), **change}), i))
            db.execute("UPDATE events SET details=? WHERE id=5", (json.dumps(legacy),))
            db.commit()
        before = path.read_bytes()
        with closing(readonly(path)) as db:
            self.assertEqual(timeline.page(db, {"principal": "River"})["total"], 5)
            self.assertFalse(timeline.page(db, {"ip": IP})["total"])
            self.assertFalse(timeline.page(db, {"activity": linux_login.MODE})["total"])
        self.assertFalse(investigation.scan([path], "ip", IP)["records"])
        self.assertEqual(path.read_bytes(), before)

    def test_combined_findings_undated_exports_and_masked_review(self):
        paths = fixtures(self.root)
        before = [p.read_bytes() for p in paths]
        book = notebook.Notebook(self.root/"notes")
        for path in paths:
            with closing(readonly(path)) as db:
                row, = timeline.page(db, FILTER)["records"]
                self.assertEqual(timeline.histogram(db, FILTER)["undated"], int(path == paths[1]))
            book.save(path, row["id"], "Check login discrepancy")
            html = report.render(book.report(path))
            for value in (IP, V6, HOST, "ut_addr_v6", row["sha256"], "Check login discrepancy"):
                self.assertIn(value.encode(), html)
            preview = json.dumps(assistant.preview(path, book, {"scope":"timeline", "filters":FILTER}))
            for value in (IP, HOST, V6, "River"):
                self.assertNotIn(value, preview)
        for scope in ("events", "findings"):
            query = dict(FILTER, scope=scope)
            page = combined.page(paths, query, lambda _: book)
            self.assertEqual(len(page["records"]), 2)
            bounded = combined.page(paths, dict(query, start="2024-01-01T00:00:00"), lambda _: book)
            self.assertEqual(len(bounded["records"]), 1)
            for fmt in ("csv", "json"):
                output = b"".join(combined.export(paths, query, lambda _: book, fmt, page["fingerprint"]))
                if fmt == "json":
                    records = json.loads(output)["records"]
                else:
                    records = list(csv.DictReader(io.StringIO(output.decode("utf-8-sig"))))
                    for r in records:
                        r["details"] = json.loads(r["details"])
                a, b = records
                self.assertEqual(a["locator"], "Record 2 · byte offset 384")
                self.assertEqual(a["sha256"], sha256(PLAIN).hexdigest())
                self.assertEqual(b["sha256"], sha256((self.root/"Other/var/log/btmp.1.gz").read_bytes()).hexdigest())
                self.assertEqual(b["details"]["Decoded SHA-256"], sha256(FAILED).hexdigest())
                self.assertEqual(b["details"]["Address byte offset"], 348)
                for r in records:
                    self.assertEqual(r["details"]["Address bytes"], V6)
                    self.assertEqual(r["details"]["Remote host"], HOST)
                    self.assertEqual(r["details"]["IPv6 candidate"], IP)
                    self.assertEqual(r.get("note"), "Check login discrepancy" if scope == "findings" else None)
        self.assertEqual([p.read_bytes() for p in paths], before)
