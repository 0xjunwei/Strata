"""Compare synthetic Windows zone streams with Chromium downloads."""
from contextlib import closing
from hashlib import sha256
import json
import ntpath
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import case, origins, zone


HOST = "https://download.example.invalid/Report?token=Private#Copy"
REF = "https://portal.example.invalid/docs"
STAMP = "2026-12-10T11:12:13.1234567Z"
DEST = r"C:\Docs\Report.pdf"
SNAPSHOT = r"\Docs\Report.pdf"


class OriginTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        self.db.executescript(case.SCHEMA + "CREATE INDEX by_source ON events(source_id);")

    def insert(self, kind, path, locator, entity, action, stamp, data):
        sid = self.db.execute("""INSERT INTO sources(kind,path,sha256) VALUES(?,?,?)""",
                              (kind, f"Source {kind}", "b" * 64)).lastrowid
        return self.db.execute("""INSERT INTO events(source_id,action,name,path,entity,locator,time,details)
                                  VALUES (?,?,?,?,?,?,?,?)""",
                               (sid, action, ntpath.basename(path), path, entity, locator,
                                stamp, json.dumps(data))).lastrowid

    def stream(self, path=SNAPSHOT, storage="Resident", **fields):
        data = {"ZoneId": 3, "Zone": "Internet", "Stream storage": storage,
                "NTFS reference": "14:3", "Target path": path, **fields}
        return self.insert(case.ZONE, path, "FILE 14", "ntfs:14:3", zone.ACTION, None, data)

    def download(self, path=DEST, **fields):
        return self.insert(case.BROWSER, path, "downloads.id=3", "path:" + path.casefold(),
                           "Browser download", STAMP, fields)

    def page(self, key):
        return origins.page(self.db, {"record": str(key)})

    def test_real_export_and_history_remain_independent(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        inputs = folder / "export"
        inputs.mkdir()
        with closing(sqlite3.connect(inputs / "History")) as browser, browser:
            browser.executescript("""CREATE TABLE downloads(id,target_path,state);
                                     CREATE TABLE downloads_url_chains(id,chain_index,url)""")
            browser.execute("INSERT INTO downloads VALUES(7,?,1)", (DEST,))
            browser.execute("INSERT INTO downloads_url_chains VALUES(7,0,?)", (HOST,))
        payload = f"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl={HOST}".encode()
        (inputs / "Other.pdf.Zone.Identifier").write_bytes(payload)
        (inputs / "Memo.txt.Zone.Identifier").write_bytes(
            f"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl={DEST}\r\n".encode())
        output = folder / "case.sqlite"
        case.build(inputs, output)
        with closing(sqlite3.connect(output)) as db:
            db.execute("PRAGMA query_only=ON")
            events = dict(db.execute("SELECT name,id FROM events"))
            page = origins.page(db, {"record": events["Report.pdf"]})
            self.assertEqual(page["warnings"], [])
            self.assertEqual((page["scanned"], page["total"], page["skipped"]), (2, 2, 0))
            self.assertNotIn("Private", json.dumps(page))
            row, local = page["records"]
            self.assertTrue(local["local_reference"])
            self.assertEqual(local["id"], events["Memo.txt"])
            self.assertFalse(row["local_reference"])
            self.assertEqual(row["reasons"], ["HostUrl matches URL [0]"])
            self.assertEqual(row["differences"], ["No matching filename"])
            self.assertEqual(row["id"], events["Other.pdf"])
            self.assertEqual(row["name"], "Other.pdf")
            self.assertEqual(row["sha256"], sha256(payload).hexdigest())
            self.assertEqual((row["zone"], row["zone_id"], row["time"]), ("Internet", 3, None))
            reverse, = origins.page(db, {"record": row["id"]})["records"]
            self.assertEqual(reverse["reasons"], row["reasons"])
            self.assertEqual((reverse["state"], reverse["view"]), ("Complete", "Main database"))
            self.assertEqual((reverse["source"], reverse["locator"]), ("History", "downloads.id=7"))

    def test_role_specific_exact_urls_and_no_referrer_only_hits(self):
        selected = self.stream(HostUrl=HOST, ReferrerUrl=REF)
        expected = self.download("Renamed.pdf", **{"URL": HOST, "URL [2]": HOST, "URL [0]": REF,
                                                   "Referrer": REF, "Tab URL": REF,
                                                   "History view": "Rollback candidate"})
        self.download("Unrelated", **{"Tab URL": REF, "Referrer": REF})
        self.download("Different", **{"Tab URL": HOST, "URL [1]": REF})
        for near in (HOST.lower(), HOST[:-1], HOST.split("?")[0], HOST.replace("https", "http")):
            self.download("Unrelated", URL=near)
        self.db.execute("PRAGMA query_only=ON")
        row, = self.page(selected)["records"]
        self.assertEqual(row["id"], expected)
        self.assertEqual(row["reasons"], ["HostUrl matches URL, URL [2]", "ReferrerUrl matches Tab URL, Referrer"])
        self.assertEqual((row["time"], row["view"]), (STAMP, "Rollback candidate"))
        self.assertFalse(row["weak"])

    def test_non_web_and_malformed_urls_do_not_match(self):
        for value in (r"C:\Docs\A.zip", "file:///a.txt", "ftp://host/path", "https://",
                      " https://host/path", "https://host:65536/path", "https://host\\path",
                      "https://[invalid]/a", "https://host/a\tb", "https://host/a b", "https://host/\ud800"):
            with self.subTest(value=value):
                key = self.download("other.txt", URL=value)
                self.stream(HostUrl=value)
                self.assertEqual(self.page(key)["total"], 0)

    def test_no_comparable_url_is_distinct_from_no_location_match(self):
        selected = self.stream(HostUrl=r"C:\Downloads\Package.zip", ReferrerUrl=REF)
        self.download("Unrelated", **{"Tab URL": REF})
        page = self.page(selected)
        self.assertEqual(page["total"], 0)
        self.assertIn("No comparable HTTP(S) HostUrl", page["warnings"][0])

    def test_path_requires_ntfs_snapshot_and_ignores_only_drive_case_and_separator(self):
        selected = self.download("E:/docs/REPORT.pdf")
        match = self.stream(storage="Nonresident")
        # A stored Target path alone must never upgrade export evidence.
        exported = self.stream(storage="Export")
        wrong = self.stream(**{"NTFS reference": "14:4"})
        missing = self.stream(**{"Target path": None})
        other = self.stream(r"\Moved\Report.pdf")
        rows = self.page(selected)["records"]
        self.assertEqual([r["id"] for r in rows], [match, exported, wrong, missing, other])
        self.assertEqual(rows[0]["reasons"], ["Same path below drive letter"])
        self.assertTrue(all(r["weak"] for r in rows[1:]))
        self.assertIn("Paths differ below the drive letter", rows[-1]["differences"])
        for path in (r"\\server\Docs\Report.pdf", r"C:Docs\Report.pdf", r"C:\Docs\..\Docs\Report.pdf"):
            self.assertTrue(self.page(self.download(path))["records"][0]["weak"])

    def test_windows_path_keys_do_not_expand_unicode(self):
        selected = self.download(DEST.replace("Docs", "ß"))
        matching = self.stream(SNAPSHOT.replace("Docs", "ß"))
        similar = self.stream(SNAPSHOT.replace("Docs", "SS"))
        rows = self.page(selected)["records"]
        self.assertEqual([r["id"] for r in rows], [matching, similar])
        self.assertTrue(rows[1]["weak"])
        same_name = self.download(DEST.replace("Report", "ß"))
        literal = self.stream(SNAPSHOT.replace("Report", "ß"))
        self.stream(SNAPSHOT.replace("Report", "SS"))
        self.assertEqual([r["id"] for r in self.page(same_name)["records"]], [literal])

    def test_weak_name_and_explicit_conflicts(self):
        selected = self.stream(HostUrl=HOST, ReferrerUrl=REF)
        self.download("Report.pdf", URL=HOST.lower(), Referrer="https://other.example.invalid")
        self.download("Report.pdf", Referrer=REF)
        with_ref, only_name = self.page(selected)["records"]
        self.assertEqual(with_ref["reasons"], ["Same filename", "ReferrerUrl matches Referrer"])
        self.assertTrue(only_name["weak"])
        self.assertIn("HostUrl differs", only_name["differences"][0])
        self.assertIn("ReferrerUrl differs", only_name["differences"][1])

    def test_current_path_can_corroborate_a_renamed_target(self):
        selected = self.stream()
        self.download("Various.tmp", **{"Current path": DEST})
        item, = self.page(selected)["records"]
        self.assertEqual(item["reasons"], ["Same path below drive letter in Current path"])

    def test_exact_drive_reference_both_directions_without_filename_or_extension(self):
        path = r"R:\ΔData\2026 Q3\Index"
        stream = self.stream(ReferrerUrl=path)
        target = self.download(path)
        current = self.download("Intended.bin", **{"Current path": path})
        self.db.execute("PRAGMA query_only=ON")
        first, second = self.page(stream)["records"]
        self.assertEqual([first["id"], second["id"]], [target, current])
        for row, label in ((first, "the download path"), (second, "Current path")):
            self.assertTrue(row["local_reference"])
            self.assertFalse(row["weak"])
            self.assertEqual(row["reasons"], ["ReferrerUrl names " + label])
            self.assertEqual(row["differences"], ["Local reference only. Extraction and file identity are unverified."])
            back, = self.page(row["id"])["records"]
            self.assertEqual(back["id"], stream)
            self.assertTrue(back["local_reference"])
            self.assertEqual(back["reasons"], row["reasons"])

    def test_local_referrer_is_separate_from_host_and_target(self):
        key = self.download(DEST, URL=HOST)
        self.stream("Report.pdf", HostUrl=HOST, ReferrerUrl=DEST)
        self.stream("Other", HostUrl=DEST)
        self.stream("Other", ReferrerUrl=DEST.casefold())
        self.stream("Other", ReferrerUrl=DEST.replace("C:", "E:"))
        self.stream("Other", ReferrerUrl=DEST.replace("Docs", "docs"))
        self.stream("Other", ReferrerUrl="Report.pdf")
        row, = self.page(key)["records"]
        self.assertTrue(row["local_reference"])
        self.assertEqual(row["reasons"], ["ReferrerUrl names the download path",
                                          "HostUrl matches URL", "Same filename"])

    def test_no_reference_from_identical_but_ambiguous_paths(self):
        for value in (r"\\host\Docs\Input", r"\\?\D:\Docs\Input", r"\??\D:\Docs\Input",
                      r"\\.\C:\Docs\Input", r"\Device\HarddiskVolume1\Input", r"D:Docs\Input",
                      r"\Docs\Input", r"file:///C:/Docs/Input", "C:/Docs/Input", r"D:\Docs/Input",
                      r"D:\\Docs\Input", r"D:\.\Input", r"D:\..\Input", r"D:\Docs\NUL.dat",
                      r"D:\COM1\Input", r"D:\aux .txt", r"D:\Folder.\Input", r"D:\Folder \Input",
                      r"D:\ Input", "D:\\Input ", "D:\\Input.", r"D:\Input:stream", r"D:\In*put",
                      r"D:\In?put", "D:\\D\u0307ocs\\Input", "D:\\\u202eInput", "D:\\In\tput",
                      "D:\\" + "x" * 256, "D:\\" + "😀" * 128):
            with self.subTest(value=value):
                self.stream("Different.txt", ReferrerUrl=value)
                self.assertEqual(self.page(self.download(value))["total"], 0)

    def test_unknown_zone_zero_and_incorrectly_dated_stream(self):
        selected = self.download(URL=HOST)
        self.stream(HostUrl=HOST, ZoneId=0, Zone="Local machine")
        self.stream(HostUrl=HOST, ZoneId=13, Zone="Unknown")
        self.db.execute("UPDATE events SET time=?", (STAMP,))
        rows = self.page(selected)["records"]
        self.assertEqual([(r["zone_id"], r["time"]) for r in rows], [(0, None), (13, None)])

    def test_order_prefers_exact_web_then_path_even_after_display_limit(self):
        key = self.download(URL=HOST)
        for _ in range(origins.LIMIT + 1):
            self.stream("Report.pdf")
        path = self.stream()
        host = self.stream("Renamed", HostUrl=HOST)
        both = self.stream(HostUrl=HOST)
        page = self.page(key)
        self.assertEqual(page["total"], origins.LIMIT + 4)
        self.assertEqual(len(page["records"]), origins.LIMIT)
        self.assertEqual([r["id"] for r in page["records"][:3]], [both, host, path])
        self.assertTrue(page["warnings"])

    def test_empty_or_partial_coverage(self):
        selected = self.download()
        self.assertIn("Evidence coverage", self.page(selected)["warnings"][0])
        self.db.execute("INSERT INTO sources(kind,issues) VALUES (?,1)", (case.ZONE,))
        self.stream()
        self.assertIn("import warnings", self.page(selected)["warnings"][0])
        with patch.object(origins, "MAX_ROWS", 1):
            page = self.page(selected)
            self.assertEqual(page["scanned"], 0)
            self.assertIn("empty sources", page["warnings"][0])
        with patch.object(origins, "MAX_BYTES", 1):
            page = self.page(selected)
            self.assertEqual(page["scanned"], 0)
            self.assertIn("size limit", page["warnings"][0])

    def test_invalid_ambiguous_or_unverifiable_rows_do_not_join(self):
        key = self.download()
        self.stream(**{"ZoneId": True})
        bad = self.stream()
        self.db.execute("UPDATE events SET details=? WHERE id=?", ('{"ZoneId":4,"ZoneId":3,"Zone":"Internet"}', bad))
        self.stream()
        self.db.execute("UPDATE sources SET sha256='bad' WHERE id=4")
        self.stream()
        self.db.execute("UPDATE events SET name='unexpected' WHERE id=5")
        self.stream()
        result = self.page(key)
        self.assertEqual((result["total"], result["skipped"]), (1, 4))
        self.assertTrue(result["warnings"])
        for args in ({}, {"record": bad}, {"record": True}, {"record": f"0{key}"}, {"record": 2**53},
                     {"record": key, "source": 1}, {"record": "1 OR 1"}):
            with self.assertRaises(ValueError):
                origins.page(self.db, args)
