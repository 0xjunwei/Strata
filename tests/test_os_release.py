"""Synthetic version files, no host inspection."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import plistlib
from tempfile import TemporaryDirectory
import unittest

from strata import (assistant, case, combined, investigation, notebook, os_release,
                    sample_apfs, sample_ext4, sample_unix, timeline, unix_artifacts as ua)
from strata.manager import readonly

LINUX = (b'# comment\r\nID=example\r\nNAME="Example Linux"\r\nVERSION_ID="02.5"\r\n'
         b"VARIANT_ID='demo'\r\nBUILD_ID=2025.06\r\nHOME_URL=\"https://example.invalid/OMIT_TOKEN\"\n")
MAC = {"ProductName": "Example OS", "ProductVersion": "14.2", "ProductBuildVersion": "23X001",
       "ProductVersionExtra": "(a)", "ProductUserVisibleVersion": "14.2.1", "Other": ["OMIT_TOKEN"]}


class SystemVersions(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.notes = notebook.Notebook(self.root / "library")

    def parse(self, raw, reader=os_release.linux):
        rows, warnings = [], []
        reader(BytesIO(raw), lambda *args: rows.append(args), warnings.append, check=lambda: None)
        row, = rows
        return row, warnings

    def test_linux_offsets_duplicates_and_no_evaluation(self):
        (name, _, locator, data), warnings = self.parse(LINUX + b"ID=other\nVERSION_ID=\n")
        self.assertEqual(name, "Example Linux")
        self.assertEqual(data["Distribution ID"], "other")
        self.assertEqual(data["Variant ID"], "demo")
        self.assertNotIn("Version ID", data)
        self.assertEqual(len(warnings), 2)
        self.assertIn(f"ID line 8 · byte offset {len(LINUX)}", locator)
        self.assertNotIn("VERSION_ID", locator)
        self.assertNotIn("OMIT_TOKEN", str(data))
        (name, _, _, _), _ = self.parse(b'NAME="A \\"quoted\\" distro"\n')
        self.assertEqual(name, 'A "quoted" distro')
        for raw in (b"ID=EXAMPLE", b"#comment\n", b"ID=foo\nNAME=$(test)", b'ID=foo\nNAME="$HOME"',
                    b"ID=demo\nX='a'\x00", b"NAME=bad\xff", b"ID=demo\nX='open\nID=hidden\n",
                    b"ID=demo\nX=" + b"x"*131072):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                self.parse(raw)

    def test_plist_encodings_keys_and_invalid_input(self):
        for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
            (name, _, loc, fields), warnings = self.parse(plistlib.dumps(MAC, fmt=fmt), os_release.macos)
            self.assertFalse(warnings)
            self.assertEqual(name, "Example OS")
            self.assertEqual(fields["Product version"], "14.2")
            self.assertEqual(fields["User visible version"], "14.2.1")
            self.assertEqual(fields["Version extra"], "(a)")
            self.assertIn("ProductBuildVersion", loc)
            self.assertNotIn("OMIT_TOKEN", str(fields))
            raw = plistlib.dumps({"ProductVersion": "14.2", "ProductVersiox": "12.0"}, fmt=fmt)
            with self.assertRaises(ValueError):
                self.parse(raw.replace(b"ProductVersiox", b"ProductVersion"), os_release.macos)
        for raw in (b"bplist00", b"bplist00" + bytes(131072), plistlib.dumps([MAC]),
                    plistlib.dumps({"ProductVersion": 10}), plistlib.dumps({"ProductVersion": "unknown"}),
                    b"<!DOCTYPE plist [<!ENTITY test '14.2'>]><plist><dict><key>ProductVersion</key>"
                    b"<string>&test;</string></dict></plist>"):
            with self.assertRaises(ValueError):
                self.parse(raw, os_release.macos)

    def test_distinct_trees_and_conflicting_files(self):
        folder, dest = self.root / "folder", self.root / "case.sqlite"
        for path in ("os-release", "etc/os-release", "file/SystemVersion.plist", "usr/lib/os-release"):
            sample_unix.put(folder, path, LINUX if path.startswith("etc/") else b"ID=vendor\n")
        case.build(folder, dest)
        self.assertEqual(len(case.collect(folder)), 2)
        result = investigation.scan([dest], "releases")
        self.assertEqual({r["details"]["Distribution ID"] for r in result["records"]}, {"example", "vendor"})
        self.assertEqual(len(investigation.scan([dest], "linux", "02.5")["records"]), 1)
        self.assertFalse(investigation.scan([dest], "macos")["records"])
        self.assertFalse(investigation.scan([dest], "packages")["records"])
        self.assertFalse(investigation.scan([dest], "releases", start="2025-01-01T00:00")["records"])

    def test_disk_provenance_and_findings(self):
        binary = plistlib.dumps(MAC, fmt=plistlib.FMT_BINARY)
        fixtures = [(sample_ext4.image(payload=LINUX, name=b"os-release", directory=b"etc"), LINUX, 11, ua.RELEASE),
                    (sample_apfs.image(directory="System/Library/CoreServices", name="SystemVersion.plist",
                                       payload=binary), binary, "17", ua.SYSTEM_VERSION)]
        cases = []
        for i, (disk, payload, inode, kind) in enumerate(fixtures):
            raw, path = self.root / f"{i}.raw", self.root / f"{i}.sqlite"
            raw.write_bytes(disk)
            case.build(raw, path)
            cases.append(path)
            self.assertEqual(raw.read_bytes(), disk)
            self.assertNotIn(b"OMIT_TOKEN", path.read_bytes())
            with closing(readonly(path)) as db:
                query = {"kind": kind, "time_scope": "undated"}
                row, = timeline.page(db, query)["records"]
                self.assertEqual(json.loads(row["details"])["Inode"], inode)
                self.assertEqual(row["sha256"], sha256(payload).hexdigest())
                self.assertIsNone(row["time"])
                self.notes.save(path, row["id"], "Verify volume")
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, query, fmt))
                    self.assertIn(row["sha256"].encode(), data)
                    self.assertIn(row["locator"].encode(), data)
            preview = assistant.preview(path, self.notes, {"scope": "findings", "paths": True})
            self.assertNotIn("Example", json.dumps(preview))
        result = investigation.scan(cases, "releases")
        self.assertEqual(len(result["records"]), 2)
        for term in ("02.5", "2025.06", "23X001", "14.2.1", "Example OS"):
            self.assertEqual(len(investigation.scan(cases, "releases", term)["records"]), 1)
        self.assertFalse(investigation.scan(cases, "releases", "23x001")["records"])
        self.assertIn(b"23X001", investigation.export_csv(result))
        query = {"scope": "findings"}
        page = combined.page(cases, query, lambda _: self.notes)
        self.assertEqual(len(page["records"]), 2)
        for fmt in ("csv", "json"):
            export = b"".join(combined.export(cases, query, lambda _: self.notes, fmt, page["fingerprint"]))
            for marker in (b"23X001", b"02.5", b"Verify volume", b"Root dictionary", b"byte offset"):
                self.assertIn(marker, export)
            self.assertNotIn(b"OMIT_TOKEN", export)
