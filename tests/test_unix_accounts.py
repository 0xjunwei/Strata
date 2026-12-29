"""Synthetic local account declarations, byte citations and cross-source UID comparisons."""
from contextlib import closing
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import plistlib
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, investigation, manager, notebook, sample_apfs, sample_ext4
from strata import sample_unix, timeline, unix_accounts as accounts, unix_artifacts
from tests.test_unix_uid import fixtures


PASSWD = (b"# synthetic\r\nRiver:OMIT_TOKEN:00042:031:OMIT_FULL:/OMIT_HOME:/OMIT_SHELL\r\n"
          b"Brook:x:42:7:::\n42:x:0:42:::")
MAC = "private/var/db/dslocal/nodes/Default/users/fixture.plist"


def plist(fmt=plistlib.FMT_BINARY, **changes):
    fields = {"name": ["Creek", "OMIT_ALIAS"], "uid": ["42"], "gid": ["7"],
              "home": ["OMIT_HOME"], "ShadowHashData": [b"OMIT_TOKEN"], "realname": ["OMIT_FULL"]}
    return plistlib.dumps(dict(fields, **changes), fmt=fmt)


def build(root):
    linux, mac = fixtures()
    linux["etc/passwd"] = PASSWD
    mac[MAC] = plist()
    paths = []
    for label, sources in (("first", linux), ("second", mac)):
        folder = root / label
        for name, raw in sources.items():
            sample_unix.put(folder, name, raw)
        dest = folder.with_suffix(".sqlite")
        case.build(folder, dest, title=label)
        paths.append(dest)
    return paths


def parse(reader, raw):
    events, issues = [], []
    reader(BytesIO(raw), lambda *args, **kw: events.append((*args, kw["time"])), issues.append, check=lambda: None)
    return events, issues


class AccountTests(unittest.TestCase):
    def test_passwd_exact_bytes_roles_and_exclusions(self):
        events, issues = parse(accounts.passwd, PASSWD)
        self.assertFalse(issues)
        self.assertEqual([e[0] for e in events], ["River", "Brook", "42"])
        self.assertNotIn("OMIT_", str(events))
        for name, action, loc, data, time in events:
            self.assertIsNone(time)
            self.assertTrue(accounts.verified(accounts.PASSWD, action, time, loc, name, data))
            start = data["Byte offset"]
            self.assertEqual(PASSWD[start:start + data["Line bytes"]], PASSWD.splitlines(True)[data["Line number"]-1])
        name, action, loc, data, _ = events[0]
        self.assertEqual(loc, "Line 2 · byte offset 13")
        self.assertEqual((data["UID"], data["Recorded UID"], data["Primary GID"], data["Recorded GID"]),
                         (42, "00042", 31, "031"))
        for key, val in (("UID", True), ("Recorded UID", "43"), ("Primary GID", "31"), ("User", "Other"),
                         ("Byte offset", 0), ("Line bytes", 1), ("Context", "")):
            self.assertFalse(timeline._uid_match(accounts.PASSWD, action, json.dumps({**data, key: val}),
                                                 42, None, loc, name))
        self.assertFalse(timeline._uid_match(accounts.PASSWD, action, json.dumps(data), 42, "1970", loc, name))
        self.assertFalse(timeline._uid_match(accounts.PASSWD, action, json.dumps(data), 42, None, "other", name))

    def test_bad_entries_never_supply_fallbacks_or_break_siblings(self):
        raw = b"".join(b"OMIT_NAME:x:" + uid + b":0:::\n"
                       for uid in (b"-2", b"", b"1e2", b"4294967295", b"1\x00", b"\xff", b"0:0"))
        raw += b"OMIT_NAME:x:42:1:::" + b"Z" * accounts.MAX_LINE + b"Follow:x:1:1:::\n"
        raw += b"_svc:*:4294967294:0:::\n"
        events, issues = parse(accounts.passwd, raw)
        self.assertEqual(len(issues), 8)
        self.assertEqual([e[0] for e in events], ["_svc"])
        self.assertNotIn("OMIT_", str(issues))
        with patch.object(accounts, "MAX_LINES", 1):
            rows, issues = parse(accounts.passwd, PASSWD)
            self.assertFalse(rows)
            self.assertIn("line limit", issues[0])
        with patch.object(accounts, "MAX_BYTES", 4):
            self.assertFalse(parse(accounts.passwd, PASSWD)[0])
        for path in ("passwd", "other/passwd", "etc/shadow", "other/users/fixture.plist", MAC + ".bak"):
            self.assertNotIn(unix_artifacts.identify(path.split("/")), accounts.KINDS)

    def test_local_plist_strict_selected_fields(self):
        for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
            (event,), issues = parse(accounts.dslocal, plist(fmt))
            self.assertFalse(issues)
            self.assertNotIn("OMIT_", str(event))
            name, action, loc, data, time = event
            self.assertEqual((name, data["Name count"], data["UID"], data["Primary GID"]), ("Creek", 2, 42, 7))
            self.assertTrue(accounts.verified(accounts.DSLOCAL, action, time, loc, name, data))
            for change in (dict(uid=["42", "7"]), dict(gid=["-2"]), dict(name=[]), dict(uid=[42]),
                           dict(name=["OMIT_ name"]), dict(name=["OMIT_NAME"] * 65), dict(gid="7")):
                rows, issues = parse(accounts.dslocal, plist(fmt, **change))
                self.assertFalse(rows)
                self.assertEqual(len(issues), 1)
                self.assertNotIn("OMIT_", str(issues))
        for bad in (b"bplist00", b"not XML", plist(plistlib.FMT_XML).replace(b"<key>gid", b"<key>uid"),
                    b"X" * (accounts.MAX_PLIST + 1)):
            events, issues = parse(accounts.dslocal, bad)
            self.assertFalse(events)
            self.assertTrue(issues)

    def test_cases_filters_citations_findings_and_privacy(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        paths = build(root)
        original = [p.read_bytes() for p in paths]
        notes = notebook.Notebook(root / "library")
        query = {"uid": "00042"}
        for p, raw in zip(paths, original):
            self.assertNotIn(b"OMIT_", raw)
            with closing(manager.readonly(p)) as db:
                subset = dict(query, principal="River" if p == paths[0] else "Creek", time_scope="undated",
                              kind=accounts.PASSWD if p == paths[0] else accounts.DSLOCAL)
                result = json.loads(b"".join(timeline.export(db, subset, "json")))
                row, = result["records"]
                self.assertEqual(row["sha256"], sha256(PASSWD if p == paths[0] else plist()).hexdigest())
                self.assertIsNone(row["time"])
                csvrow, = csv.DictReader(StringIO(b"".join(timeline.export(db, subset, "csv")).decode("utf-8-sig")))
                self.assertEqual(csvrow["locator"], row["locator"])
                self.assertEqual(timeline.histogram(db, subset)["undated"], 1)
                self.assertEqual(timeline.page(db, dict(query, principal="42"))["total"], 0)
                preview = assistant.preview(p, notes, {"scope": "timeline", "filters": subset})
                self.assertEqual(preview["matched"], 1)
                self.assertNotIn(row["path"], json.dumps(preview))
                notes.save(p, row["id"], "Check source")

        def book(_):
            return notes

        self.assertEqual(len(combined.page(paths, query, book)["records"]), 8)
        query["scope"] = "findings"
        page = combined.page(paths, query, book)
        for fmt in ("csv", "json"):
            body = b"".join(combined.export(paths, query, book, fmt, page["fingerprint"]))
            self.assertEqual(body.count(b"Check source"), 2)
            self.assertNotIn(b"OMIT_", body)
        self.assertEqual({r["path"] for r in json.loads(body)["records"]}, {"Creek", "River"})
        self.assertEqual([p.read_bytes() for p in paths], original)

    def test_cross_case_comparison_preserves_roles_and_time_scope(self):
        paths = build(Path(self.enterContext(TemporaryDirectory())))
        report = investigation.scan(paths, "unix-uid", "00042")
        first, second = report["cases"]
        self.assertEqual((first["listed_names"], second["listed_names"]), (2, 1))
        self.assertEqual(first["uid_roles"], {"Listed account UID": 2, "PAM session UID": 2,
                                              "Task UID": 1, "Last login slot UID": 1})
        self.assertEqual(second["uid_roles"], {"Process UID": 1, "Listed account UID": 1})
        self.assertNotIn("OMIT_", json.dumps(report))
        csvrows = list(csv.DictReader(StringIO(investigation.export_csv(report).decode("utf-8-sig"))))
        self.assertEqual(len(csvrows), 8)
        self.assertEqual([json.loads(r["matches"]) for r in csvrows if r["path"] == "Brook"],
                         [{"Listed account UID": "42"}])
        bounded = investigation.scan(paths, "unix-uid", "42", start="2025-01-01T00:00:00")
        self.assertEqual(len(bounded["records"]), 2)
        self.assertTrue(all(r["time"] for r in bounded["records"]))
        for mode, key, name in (("linux", "River", "River"), ("macos", "UID 42", "Creek")):
            records = investigation.scan(paths, mode, key)["records"]
            self.assertEqual([r["path"] for r in records if r["kind"] in accounts.KINDS], [name])
        for bad in ("", "-1", "4294967295", "0x2a", "UID 42"):
            with self.assertRaises(ValueError):
                investigation.scan(paths, "unix-uid", bad)

    def test_ext4_and_apfs_records_retain_disk_provenance(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        paths = []
        for label, payload in (("linux", sample_ext4.image(directory=b"etc", name=b"passwd", payload=PASSWD)),
                               ("mac", sample_apfs.image(directory=MAC.rsplit("/", 1)[0], name="fixture.plist",
                                                         payload=plist()))):
            disk = root / (label + ".raw")
            disk.write_bytes(payload)
            path = disk.with_suffix(".sqlite")
            case.build(disk, path)
            self.assertEqual(disk.read_bytes(), payload)
            paths.append(path)
        records = investigation.scan(paths, "unix-uid", "42")["records"]
        self.assertEqual({r["path"] for r in records}, {"River", "Brook", "Creek"})
        for row in records:
            self.assertTrue(row["details"]["Inode"])
            self.assertTrue(row["locator"])
            self.assertIn("Container UUID" if row["path"] == "Creek" else "Filesystem UUID", row["details"])
