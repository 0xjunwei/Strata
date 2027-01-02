"""Synthetic settings, no lookup of a live host or network."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import plistlib
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import (assistant, case, combined, configured_names as names, hosts, indicators,
                    investigation, notebook, observables, report, sample_apfs, sample_ext4, sample_unix, timeline)
from strata.manager import readonly

PREFS = "Library/Preferences/SystemConfiguration/preferences.plist"
LINUX = b"# OMIT_TOKEN\r\n\tExample.com \r\n"
MAC = {"System": {"System": {"HostName": "Example.com", "ComputerName": "=Café Desk"},
                  "Network": {"HostNames": {"LocalHostName": "Lab-Desk"}, "Ignored": "OMIT_TOKEN"}},
       "NetworkServices": {"Ignored": "OMIT_TOKEN"}}


class NameSettings(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.root / "input"
        self.dest = self.root / "case.sqlite"
        self.notes = notebook.Notebook(self.root / "library")

    def parse(self, reader, data):
        rows, errors = [], []
        reader(BytesIO(data), lambda *row: rows.append(row), errors.append, check=lambda: None)
        return rows, errors

    def test_linux_literal_and_template(self):
        rows, errors = self.parse(names.linux, LINUX)
        self.assertFalse(errors)
        self.assertEqual(rows[0][:3], ("Example.com", names.ACTION, "Line 2 · byte offset 15"))
        rows, errors = self.parse(names.linux, b"node-????\n")
        self.assertEqual(rows[0][0], "node-????")
        self.assertEqual(rows[0][3]["Name role"], "Host name template")
        for bad in (b"", b"# empty", b"a\nb\n", b"x\0y", b"test.x\nOMIT_TOKEN", b"x"*65,
                    b"x"*65537, b"local name", b"-alpha", b"a..b", b"node_\xff", b"$(example)"):
            with self.subTest(size=len(bad)), self.assertRaises(ValueError):
                self.parse(names.linux, bad)

    def test_selected_plist_paths_xml_and_binary(self):
        for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
            rows, errors = self.parse(names.macos, plistlib.dumps(MAC, fmt=fmt))
            self.assertFalse(errors)
            self.assertEqual([row[2] for row in rows], ["System/System/ComputerName", "System/System/HostName",
                                                       "System/Network/HostNames/LocalHostName"])
            self.assertNotIn("OMIT_TOKEN", str(rows))
            mac = {"System": {"System": {"ComputerName": "Desk", "HostName": 12},
                              "Network": {"HostNames": {"LocalHostName": "lab.example"}}}}
            rows, errors = self.parse(names.macos, plistlib.dumps(mac, fmt=fmt))
            self.assertEqual([row[0] for row in rows], ["Desk"])
            self.assertEqual(len(errors), 2)
        pair = b"<key>HostName</key><string>alpha</string>"
        duplicate = (b"<plist><dict><key>System</key><dict><key>System</key><dict>" +
                     pair * 2 + b"</dict></dict></dict></plist>")
        for bad in (duplicate, plistlib.dumps(MAC, fmt=plistlib.FMT_BINARY)[:-1],
                    b"<!ENTITY x 'OMIT_TOKEN'><plist><dict/></plist>", b"x"*(2*1024*1024+1)):
            with self.assertRaises(ValueError):
                self.parse(names.macos, bad)

    def test_scoped_detection_exports_and_exclusions(self):
        src = sample_unix.put(self.folder, "etc/hostname", LINUX)
        sample_unix.put(self.folder, PREFS, plistlib.dumps(MAC))
        for filename in ("hostname", "unrelated/hostname", "Preferences/SystemConfiguration/preferences.plist",
                         "Library/Other/SystemConfiguration/preferences.plist", "etc/hostname.bak"):
            sample_unix.put(self.folder, filename, b"OMIT_TOKEN")
        with patch("socket.getaddrinfo", side_effect=AssertionError("DNS lookup")), \
                patch("socket.gethostname", side_effect=AssertionError("Live host lookup")):
            info = case.build(self.folder, self.dest)
        self.assertEqual(len(info["sources"]), 2)
        self.assertEqual(src.read_bytes(), LINUX)
        self.assertNotIn(b"OMIT_TOKEN", self.dest.read_bytes())
        original = sha256(self.dest.read_bytes()).digest()
        with closing(readonly(self.dest)) as db:
            args = {"scope": "configured", "q": "aMpLe"}
            page = hosts.page(db, args)
            self.assertEqual((page["total"], page["configuration_files"]), (2, 2))
            self.assertFalse(page["notices"])
            self.assertEqual(hosts.page(db, {})["total"], 0)
            self.assertEqual(hosts.page(db, {"scope": "changes"})["total"], 0)
            self.assertEqual(timeline.page(db, {"activity": "configured-name"})["total"], 4)
            self.assertEqual(timeline.page(db, {"time_scope": "dated"})["total"], 0)
            self.assertEqual(timeline.page(db, {"computer": "Example.com"})["total"], 0)
            for fmt in ("csv", "json"):
                data = b"".join(hosts.export(db, args, fmt))
                self.assertIn(sha256(LINUX).hexdigest().encode(), data)
                self.assertIn(b"System/System/HostName", data)
                self.assertNotIn(b"Lab-Desk", data)
                self.assertNotIn(b"OMIT_TOKEN", data)
            data = b"".join(hosts.export(db, {"scope": "configured"}, "csv"))
            rows = list(csv.DictReader(StringIO(data.decode("utf-8-sig"))))
            self.assertIn("'=Café Desk", [r["name"] for r in rows])
        result = indicators.scan([self.dest], observables.parse("filename,Example.com\ndomain,example.com"))
        self.assertTrue(all(r["count"] == 0 for r in result["cases"][0]["results"]))
        self.assertEqual(sha256(self.dest.read_bytes()).digest(), original)

    def test_volume_names_keep_separate_provenance(self):
        binary = plistlib.dumps(MAC, fmt=plistlib.FMT_BINARY)
        paths = []
        fixtures = [(sample_ext4.image(payload=LINUX, name=b"hostname", directory=b"etc"), LINUX, 11),
                    (sample_apfs.image(directory="Library/Preferences/SystemConfiguration",
                                       name="preferences.plist", payload=binary), binary, "17")]
        for i, (disk, payload, inode) in enumerate(fixtures):
            raw, dest = self.root / f"{i}.raw", self.root / f"{i}.sqlite"
            raw.write_bytes(disk)
            case.build(raw, dest)
            paths.append(dest)
            self.assertEqual(raw.read_bytes(), disk)
            self.assertNotIn(b"OMIT_TOKEN", dest.read_bytes())
            with closing(readonly(dest)) as db:
                rows = hosts.page(db, {"scope": "configured", "q": "example.com"})["records"]
                row, = rows
                self.assertEqual(row["sha256"], sha256(payload).hexdigest())
                self.assertEqual(row["source_layout"], "Volume root")
                selected = timeline.page(db, {"activity": "configured-name", "q": "Example.com"})
                event, = selected["records"]
                self.assertEqual(json.loads(event["details"])["Inode"], inode)
                self.assertEqual(row["id"], event["id"])
                self.notes.save(dest, row["id"], "Check origin")
            self.assertIn(b"Volume root", report.render(self.notes.report(dest)))
            for paths_flag in (False, True):
                args = {"scope": "findings", "paths": paths_flag}
                self.assertNotIn("Example.com", json.dumps(assistant.preview(dest, self.notes, args)))
                details = assistant.preview(dest, self.notes, dict(args, details=True))
                self.assertIn("Example.com", json.dumps(details))
        trace = investigation.scan(paths, "hostnames", "Example.com")
        self.assertEqual(len(trace["records"]), 2)
        self.assertTrue(all(not r["host"] and r["time"] is None and not r["stages"] for r in trace["records"]))
        self.assertTrue(all(not c["hosts"] for c in trace["cases"]))
        self.assertIn(b"System/System/HostName", investigation.export_csv(trace))
        for term in ("example.com", "Example", "etc/hostname"):
            self.assertFalse(investigation.scan(paths, "hostnames", term)["records"])
        self.assertFalse(investigation.scan(paths, "hostnames", start="2025-01-01T00:00")["records"])
        args = {"scope": "findings", "activity": "configured-name"}
        page = combined.page(paths, args, lambda _: self.notes)
        self.assertEqual(len(page["records"]), 2)
        self.assertTrue(all(json.loads(r["details"])["Source layout"] == "Volume root" for r in page["records"]))
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, args, lambda _: self.notes, fmt, page["fingerprint"]))
            for text in (b"Check origin", b"Volume root", b"System/System/HostName", b"byte offset 15", b"Example.com"):
                self.assertIn(text, data)
            self.assertNotIn(b"OMIT_TOKEN", data)

    def test_saved_layout_is_a_path_observation(self):
        for kind, path, expected in (
            (names.WINDOWS, r"\Windows\System32\config\SYSTEM", "Volume root"),
            (names.WINDOWS, "WINDOWS/SYSTEM32/CONFIG/System", "Collection root"),
            (names.WINDOWS, "SYSTEM", "Hive filename only"),
            (names.WINDOWS, "Windows.old/System32/config/SYSTEM", "Nested path"),
            (names.WINDOWS, "WINDOWſ/System32/config/SYSTEM", "Nested path"),
            (names.WINDOWS, r"\Windows/System32/config/SYSTEM", "Other path"),
            (names.WINDOWS, r"Windows\System32\config\SYSTEM", "Other path"),
            (names.WINDOWS, "$Recycle.Bin/old/Windows/System32/config/SYSTEM", "Trash layout"),
            (names.MACOS, ".Trashes/501/folder/"+PREFS, "Trash layout"),
            (names.MACOS, "users/demo/.Trash/old/"+PREFS, "Trash layout"),
            (names.MACOS, "/System/Volumes/Data/"+PREFS, "Nested path"),
            (names.LINUX, "/.Trash/123/files/old/etc/hostname", "Trash layout"),
            (names.LINUX, "profile/Trash/files/old/etc/hostname", "Trash layout"),
            (names.LINUX, ".Trash-42/info/old/etc/hostname", "Nested path"),
            (names.LINUX, "Trash/copy/etc/hostname", "Nested path"),
            (names.LINUX, "trash/files/etc/hostname", "Nested path"),
            (names.LINUX, "../etc/hostname", "Other path"),
            (names.LINUX, "//etc/hostname", "Other path"),
            (names.LINUX, "/etc/HostName", "Other path"),
            (names.LINUX, "copy\n/etc/hostname", "Other path"),
            (names.LINUX, None, "Other path"),
        ):
            with self.subTest(path=path):
                self.assertEqual(names.source_layout(kind, path), expected)

    def test_source_layout_filters_and_old_case_exports(self):
        paths = {"etc/hostname": "Collection root", "backup/etc/hostname": "Nested path",
                 ".Trash-42/files/old/etc/hostname": "Trash layout", "other/etc/hostname": "Nested path"}
        for source in paths:
            sample_unix.put(self.folder, source, LINUX)
        case.build(self.folder, self.dest)
        # A stored hint cannot promote a copy to a root configuration.
        with closing(sqlite3.connect(self.dest)) as db, db:
            db.execute("""UPDATE events SET details=replace(details,'{','{"Source layout":"Volume root",')""")
        before = self.dest.read_bytes()
        args = {"scope": "configured", "q": "example", "layout": "Nested path"}
        with closing(readonly(self.dest)) as db:
            with patch.object(hosts, "PAGE_SIZE", 1):
                page = hosts.page(db, args)
                self.assertEqual(page["total"], 2)
                self.assertEqual(page["layouts"]["Trash layout"], 1)
                self.assertEqual(page["layouts"]["Nested path"], 2)
                self.assertEqual(page["filters"], args)
                second = hosts.page(db, dict(args, offset=1))
                rows = page["records"] + second["records"]
                for fmt in ("csv", "json"):
                    payload = b"".join(hosts.export(db, dict(args, offset=1), fmt))
                    self.assertNotIn(b".Trash-42", payload)
                    if fmt == "json":
                        self.assertEqual(json.loads(payload)["records"], rows)
                    else:
                        data = list(csv.DictReader(StringIO(payload.decode("utf-8-sig"))))
                        self.assertEqual([r["source"] for r in data], [r["source"] for r in rows])
                        self.assertEqual({r["source_layout"] for r in data}, {"Nested path"})
            self.assertFalse(hosts.page(db, dict(args, q="other"))["records"])
            self.assertFalse(hosts.page(db, dict(args, layout="Volume root"))["records"])
            for query in ({"host_label": "EXAMPLE.COM."}, {"activity": "configured-name"}):
                events = timeline.page(db, query)["records"]
                self.assertEqual(len(events), 4)
                for row in events:
                    self.assertIsNone(row["time"])
                    self.assertEqual(json.loads(row["details"])["Source layout"], paths[row["source"]])
                for fmt in ("csv", "json"):
                    data = b"".join(timeline.export(db, query, fmt))
                    self.assertIn(b"Trash layout", data)
                    self.assertNotIn(b"Volume root", data)
        for mode in ("host-label", "hostnames"):
            result = investigation.scan([self.dest], mode, "Example.com")
            self.assertEqual(len(result["records"]), 4)
            for row in result["records"]:
                self.assertEqual(row["details"]["Source layout"], paths[row["source"]])
                self.assertIsNone(row["host"])
                self.assertEqual(row["sha256"], sha256(LINUX).hexdigest())
            self.assertNotIn(b"Volume root", investigation.export_csv(result))
        self.assertEqual(before, self.dest.read_bytes())

    def test_conflicting_case_fields_and_scan_limit(self):
        for i in range(3):
            sample_unix.put(self.folder, f"{i}/etc/hostname", LINUX)
        case.build(self.folder, self.dest)
        with closing(sqlite3.connect(self.dest)) as db:
            with patch.object(hosts, "MAX_ROWS", 1):
                part = hosts.page(db, {"scope": "configured"})
                self.assertEqual(part["total"], 1)
                self.assertIn("Partial", part["notices"][0])
            db.execute("UPDATE events SET path='changed' WHERE id=1")
            db.execute("UPDATE events SET locator='different' WHERE id=2")
            db.execute("""UPDATE events SET details=replace(details,'{','{"Setting":"other",') WHERE id=3""")
            db.commit()
            result = hosts.page(db, {"scope": "configured"})
            self.assertEqual(result["total"], 0)
            self.assertIn("3 invalid", result["notices"][0])
        self.assertFalse(investigation.scan([self.dest], "hostnames")["records"])
