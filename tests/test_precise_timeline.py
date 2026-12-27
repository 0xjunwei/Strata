"""Synthetic instants straddling the seventh fractional digit and a UTC second."""
import csv
import io
import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import assistant, bridge, case, combined, instants, investigation, notebook, timeline, unix_artifacts
from strata.manager import readonly


SECOND = "2025-01-02T03:04:05"
NEXT = "2025-01-02T03:04:06"
TIMES = [SECOND+"."+f+"Z" for f in (
    "0000000", "000000001", "000000099", "0000001", "1234567", "123456701", "9999999", "999999999")]
LINE = " host sshd[31]: Accepted publickey for Taylor from 192.0.2.4 port 2222 ssh2\r\n"


def collection(root, name, stamps):
    folder = root / name
    folder.mkdir()
    (folder / "auth.log").write_bytes("".join(stamp+LINE for stamp in stamps).encode("ascii"))
    output = folder.with_suffix(".sqlite")
    case.build(folder, output)
    return output


class PreciseTimeline(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.note = notebook.Notebook(self.root / "library")
        self.mixed = collection(self.root, "mixed", [NEXT+"Z", *reversed(TIMES), SECOND])
        self.bounds = {"start": SECOND, "end": SECOND}

    def test_case_filters_inventory_and_frozen_preview(self):
        with closing(readonly(self.mixed)) as db:
            page = timeline.page(db, self.bounds)
            self.assertEqual([r["time"] for r in page["records"]], TIMES)
            self.assertEqual([r["last"] for r in case.search(db, "Taylor")][1:-1], TIMES[::-1])
            self.assertEqual(timeline.histogram(db, self.bounds)["dated"], len(TIMES))
            self.assertEqual(timeline.histogram(db, {"kind": unix_artifacts.AUTH})["undated"], 1)
            self.assertEqual(db.execute("SELECT first FROM source_totals").fetchone()[0], TIMES[0])
            self.assertEqual(db.execute("SELECT first FROM inventory_totals").fetchone()[0], TIMES[0])
            self.assertTrue(instants.order(db, "time").startswith("rtrim"))
            for row in page["records"]:
                self.note.save(self.mixed, row["id"], "Verify UTC")
        report = investigation.scan([self.mixed], "linux", "Taylor", **self.bounds)
        self.assertEqual([r["time"] for r in report["records"]], TIMES)
        snap = assistant.preview(self.mixed, self.note, {"scope": "findings", "citations": True})
        self.assertEqual([r["time"] for r in snap["records"]], TIMES)
        result = bridge._call("strata_search", {"start": TIMES[1], "end": TIMES[4]}, snap)
        self.assertEqual([r["time"] for r in result["records"]], TIMES[1:5])
        self.assertEqual(bridge._call("strata_search", {"end": SECOND+"Z"}, snap)["total"], len(TIMES))

    def test_legacy_width_and_ns_interleave_before_paging_and_export(self):
        coarse = collection(self.root, "coarse", (s for s in reversed(TIMES) if len(s) == 28))
        precise = collection(self.root, "precise", (s for s in reversed(TIMES) if len(s) == 30))
        paths = [precise, coarse]
        before = [p.read_bytes() for p in paths]
        with closing(readonly(coarse)) as db:
            self.assertEqual(instants.order(db, "time"), "time")
        for path in paths:
            with closing(readonly(path)) as db:
                for row in timeline.page(db, {})["records"]:
                    self.note.save(path, row["id"], "Order")
        for scope in ("events", "findings"):
            query = dict(scope=scope, **self.bounds)
            page = combined.page(paths, query, lambda _: self.note)
            self.assertEqual([r["time"] for r in page["records"]], TIMES)
            later = combined.page(paths, dict(query, offset=3), lambda _: self.note)
            self.assertEqual([r["time"] for r in later["records"]], TIMES[3:])
            for fmt in ("csv", "json"):
                content = b"".join(combined.export(paths, query, lambda _: self.note, fmt, page["fingerprint"]))
                rows = (json.loads(content)["records"] if fmt == "json" else
                        csv.DictReader(io.StringIO(content.decode("utf-8-sig"))))
                self.assertEqual([r["time"] for r in rows], TIMES)
        self.assertEqual([p.read_bytes() for p in paths], before)

    def test_offset_conversion_invalid_and_noncanonical(self):
        path = collection(self.root, "offset", ["2025-01-02T08:49:05.12345678+05:45",
                                                  SECOND+".123456700Z", SECOND+".123456789", SECOND+".1234567891Z"])
        with closing(readonly(path)) as db:
            records = timeline.page(db, {})["records"]
            self.assertEqual([r["time"] for r in records], [TIMES[4], SECOND+".123456780Z", None, None])
            self.assertEqual(json.loads(records[1]["details"])["Recorded timestamp"], "2025-01-02T08:49:05.12345678+05:45")
        for x in (SECOND+".12345678Z", SECOND+".123456700Z", SECOND+".1234567xxZ", SECOND+".000000001+00:00"):
            self.assertFalse(instants.canonical(x))
