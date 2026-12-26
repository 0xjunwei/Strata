"""End-to-end chronology checks using synthetic evidence from unrelated hosts."""
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import json
import sqlite3
import struct
import unittest

from strata import assistant, case, combined, readers, sample, timeline
from tests.test_evtx_context import CHILD, GUID, IMAGE, PARENT, source


def link(icon, arguments=""):
    flags = 0xC8 | (32 if arguments else 0)
    raw = readers.LINK + struct.pack("<I", flags) + bytes(52)
    for field in ([r".\review.txt"] + ([arguments] if arguments else []) + [icon]):
        body = field.encode("utf-16le")
        raw += struct.pack("<H", len(body)//2) + body
    return raw + bytes(4)


class Investigation(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "copy"
        self.folder.mkdir()

    def build(self, name, **opts):
        out = self.root / (name + ".sqlite")
        case.build(self.folder, out, title=name, **opts)
        return out

    def test_icon_padding_and_interior_null_are_distinct(self):
        unc = r"\\192.0.2.22\resources\blue.ico"
        for n, text in enumerate((unc + "\0" * 9, unc + "\0unrelated")):
            (self.folder / f"{n}.lnk").write_bytes(link(text, "private argument"))
        out = self.build("links")
        with closing(sqlite3.connect(out)) as db:
            args = {"activity": "shortcut", "ip": "192.0.2.22"}
            row, = timeline.page(db, args)["records"]
            fields = json.loads(row["details"])
            self.assertEqual(fields["Icon location"], unc)
            self.assertEqual(fields["Icon location trailing NULs"], 9)
            self.assertEqual(row["path"], r".\review.txt")
            self.assertEqual(timeline.histogram(db, args)["undated"], 1)
            self.assertEqual(sum(x[0] for x in db.execute("SELECT issues FROM sources")), 1)
        preview = assistant.preview(out, None, dict(scope="timeline", filters=args, details=True))
        self.assertNotIn("private argument", json.dumps(preview))

    def test_allow_local_command_search_without_sharing_commands(self):
        ev = source([("Image", IMAGE), ("ProcessGuid", GUID), ("CommandLine", CHILD),
                     ("ParentCommandLine", PARENT)])
        (self.folder / "Microsoft-Windows-Sysmon%4Operational.evtx").write_bytes(ev.getvalue())
        default = self.build("default")
        detailed = self.build("detailed", command_lines=True)
        with self.assertRaises(ValueError):
            self.build("invalid", command_lines="false")
        for path, count in ((default, 0), (detailed, 1)):
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(timeline.page(db, {"detail": "preview"})["total"], count)
            snapshot = assistant.preview(path, None, dict(scope="timeline", details=True, paths=True))
            row, = snapshot["records"]
            self.assertNotIn("CommandLine", row["details"])
            self.assertNotIn("ParentCommandLine", row["details"])
            self.assertNotIn("preview", json.dumps(snapshot))

    def test_client_transfer_import_and_scoped_combined_export(self):
        log = self.folder / "MEGAsync.log"
        log.write_bytes(sample.transfer_log())
        first = self.build("Local")
        (self.folder / "MEGAsync.log").write_bytes(sample.transfer_log().replace(b"Minutes", b"Agenda"))
        second = self.build("Remote")
        chooser = lambda _: None
        paths = [first, second]
        report = combined.page(paths, {"activity": "transfer"}, chooser)
        self.assertEqual([r["case_index"] for r in report["records"]], [0, 1, 0, 1])
        args = {"activity": "uploaded"}
        page = combined.page(paths, args, chooser)
        buf = b"".join(combined.export(paths, args, chooser, "json", page["fingerprint"]))
        rows = json.loads(buf)["records"]
        self.assertEqual([r["name"] for r in rows], ["Minutes.docx", "Agenda.docx"])
        self.assertEqual(rows[0]["sha256"], hashlib.sha256(sample.transfer_log()).hexdigest())
        for row in rows:
            self.assertEqual(row["time"], "2026-03-12T10:20:16.4090000Z")
            self.assertEqual(len(row["details"]["Year evidence"]), 2)
            self.assertIn("Client callback", row["details"])
