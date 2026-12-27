"""Synthetic Zone.Identifier sources across the timeline, indicators and relationships."""
import csv
import hashlib
import io
import json
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, indicator_fields, indicator_report, indicators, observables
from strata import relationship_keys, relationship_report, relationships, report, timeline


TARGET = r"\Users\Example\Downloads\Plan.pdf"
MFT = "a" * 64
RAW = (b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://name:secret@Files.Example:8443/x?a=private\r\n"
       b"ReferrerUrl=http://[2001:db8::7]:80/path/192.0.2.24\r\n")
DIGEST = hashlib.sha256(RAW).hexdigest()
META = {"NTFS reference": "19:8", "Stream storage": "Resident", "Target path": TARGET,
        "MFT source": r"\$MFT", "MFT SHA-256": MFT, "Hash scope": "Zone.Identifier stream"}


class ZoneKeys(unittest.TestCase):
    def test_url_roles_validate_authority_and_ignore_non_web_urls(self):
        for value in ("file://bad.example/path", "ftp://bad.example", "data:text/plain",
                      " javascript://bad.example", " http://bad.example", "http://bad.example:70000",
                      "https://bad.example:", "https://bad.example:0", "https://bad.example:wrong",
                      "http://123.456", "http://unclosed[", "http://[::1]bad.example", "https://[v1.foo]",
                      "http://a@b@bad.example", r"http://good.example\@bad.example", "http://a\nb.example",
                      "https://bad.example\0path", r"\\share\path", None, 1):
            with self.subTest(value=value):
                data = {"HostUrl": value, "ReferrerUrl": value, "URL": "https://ignored.example",
                        "Site URL": "https://ignored.example", "LastWriterPackageFamilyName": "bad.example"}
                self.assertFalse(list(indicator_fields.url_hosts({"ip", "domain"}, data, zone=True)))
        self.assertEqual(indicator_fields.url_host("HTTPS://name:secret@Cdn.Example:443/?a=1"), "Cdn.Example")
        self.assertEqual(indicator_fields.url_host("ftp://Files.Example"), "Files.Example")

    def test_filename_is_not_a_verified_path_or_ntfs_reference(self):
        row = dict(kind=case.ZONE, name="Plan.pdf", entity="ntfs:19:8", path=TARGET,
                   details={**META, "HostUrl": "https://Files.example/q",
                            "ReferrerUrl": "http://files.EXAMPLE", "File SHA-256": DIGEST})
        keys = {item.kind: item for item in relationship_keys.extract(row)}
        self.assertEqual(set(keys), {"ntfs", "filename", "path", "domain"})
        self.assertEqual(keys["ntfs"].key, "19:8")
        self.assertFalse(keys["ntfs"].portable)
        self.assertEqual(keys["domain"].fields, ("HostUrl", "ReferrerUrl"))
        self.assertEqual(keys["path"].key, TARGET.casefold())
        for entity, patch in (("zone:1:0", {}), ("ntfs:19:9", {}), ("ntfs:19:8", {"Stream storage": "Export"}),
                              ("ntfs:19:0", {"NTFS reference": "19:0"})):
            changed = dict(row, entity=entity, details={**META, **patch})
            self.assertEqual([k.kind for k in relationship_keys.extract(changed)], ["filename"])
        for path in (None, "", "Plan.pdf", "C:" + TARGET, r"\\remote\Plan.pdf", r"\..\Plan.pdf",
                     r"\Other.pdf", r"\dir\\Plan.pdf"):
            changed = dict(row, details={**META, "Target path": path})
            self.assertEqual([k.kind for k in relationship_keys.extract(changed)], ["ntfs", "filename"])


class ZoneCase(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "test.sqlite"
        db = self.db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        db.executescript(case.SCHEMA)
        db.execute("INSERT INTO info VALUES ('Example',0)")
        case.build_paths(db)
        case.ingest(db, case.ZONE, TARGET + ":Zone.Identifier", lambda: io.BytesIO(RAW),
                    dict(target=TARGET, identity="19:8", context=META, locator="FILE 19 · [ZoneTransfer]"))
        for i in (0, 4, 42, 4294967295):
            prefix = f"[ZoneTransfer]\nZoneId={i}\nAppDefinedZoneId=3\n"
            data = (prefix + "HostUrl=https://192.0.2.9/Files.Example?ZoneId=3").encode()
            case.ingest(db, case.ZONE, f"Export/{i}.zip.Zone.Identifier", lambda: io.BytesIO(data))
        for i, (kind, entity, action, details) in enumerate((
                ("MFT", "ntfs:19:8", "File record snapshot", {"ZoneId": 3}),
                ("MFT", "ntfs:19:9", "File record snapshot", {}),
                (case.BROWSER, "browser:8", "Browser download", {"URL [0]": "https://192.0.2.9/"}),
                (case.VISITS, "visit:9", "Browser visit", {"URL": "https://[::ffff:192.0.2.9]/"}),
                (case.VISITS, "visit:10", "Browser visit", {"Title": "192.0.2.9", "HostUrl": "https://192.0.2.9/"}),
        ), 6):
            db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (?,?,?,?)", (i, kind, kind, MFT))
            db.execute("INSERT INTO events VALUES(?,?,?,'Other','other','Other',?,NULL,'example',?)",
                       (i, i, entity, action, json.dumps(details)))
        db.create_function("fold", 1, str.casefold, deterministic=True)
        db.executescript(case.INDEXES)

    def ids(self, **args):
        return [r["id"] for r in timeline.page(self.db, args)["records"]]

    def test_source_citations_preserve_paths_and_warn_about_incomplete_names(self):
        path = ("\\資料" * 320) + TARGET
        context = report.zone_citation(case.ZONE, {**META, "Target path": path})
        self.assertEqual(context["Target path"], path)
        self.assertGreaterEqual(indicators._sample_size({"zone": context}), len(path))
        limitation = "Several MFT names. Showing the first name only."
        fields = report.zone_citation(case.ZONE, {**META, "Target path": None, "Path limitation": limitation})
        self.assertEqual(fields["Path limitation"], limitation)
        self.assertNotIn("Target path", fields)
        oversized = report.zone_citation(case.ZONE, {**META, "Target path": path * 40})
        self.assertNotIn("Target path", oversized)
        self.assertIn("Citation limit", dict(report.citation_fields({"kind": case.ZONE, "zone": oversized})))

    def test_zone_filters_match_parsed_numbers_only_including_zero(self):
        self.assertEqual(self.ids(activity="zone"), [1, 2, 3, 4, 5])
        self.assertEqual(self.ids(zone_id="3", reference="19:8"), [1])
        self.assertEqual(self.ids(zone_id="3", q=r"\Downloads\Plan.pdf"), [1])
        self.assertEqual(self.ids(zone_id="3", kind="MFT"), [])
        self.assertEqual(self.ids(zone_id="3", start="2026-01-01T00:00:00"), [])
        self.assertEqual(self.ids(zone_id="0"), [2])
        self.assertEqual(self.ids(zone_id="other"), [4, 5])
        self.assertEqual(self.ids(zone_id="4294967295"), [5])
        for invalid in (None, False, 0, 3, "", " ", "1.0", "3,4", "-1", "4294967296", "0x3", "any", "３"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.ids(zone_id=invalid)
        self.db.execute("""UPDATE events SET details='{"ZoneId":"3"}' WHERE id=1""")
        self.db.execute("""UPDATE events SET details='{' WHERE id=2""")
        self.assertEqual(self.ids(zone_id="3"), [])
        self.assertEqual(self.ids(zone_id="other"), [4, 5])

    def test_url_ip_is_a_mention_not_a_network_event(self):
        self.assertEqual(self.ids(ip="2001:db8::7"), [1])
        self.assertEqual(self.ids(ip="192.0.2.24"), [])
        self.assertEqual(self.ids(ip="192.0.2.9"), [2, 3, 4, 5, 8, 9])
        self.assertEqual(self.ids(ip="192.0.2.9", zone_id="0"), [2])
        self.assertEqual(self.ids(ip="192.0.2.9", activity="network"), [])
        self.assertEqual(self.ids(ip="192.0.2.9", principal="Example"), [])
        self.assertEqual(timeline.histogram(self.db, {"ip": "192.0.2.9"})["undated"], 6)

    def test_timeline_exports_and_findings(self):
        args = {"zone_id": "3", "activity": "zone"}
        self.assertEqual(timeline.histogram(self.db, {"activity": "zone"})["undated"], 5)
        self.assertEqual(timeline.histogram(self.db, args)["undated"], 1)
        data = json.loads(b"".join(timeline.export(self.db, args, "json")))
        self.assertEqual(data["filters"], args)
        row, = data["records"]
        self.assertEqual(row["sha256"], DIGEST)
        self.assertEqual(row["details"]["MFT SHA-256"], MFT)
        data.update(case_sha256="0" * 64, findings=[dict(saved_utc="", note="", record=row)])
        html = report.render(data).decode()
        self.assertIn("Zone.Identifier stream SHA-256", html)
        self.assertIn("editable, undated metadata", html)
        raw = b"".join(timeline.export(self.db, args, "csv")).decode("utf-8-sig")
        entry, = csv.DictReader(io.StringIO(raw))
        self.assertEqual(entry["sha256"], DIGEST)
        self.assertEqual(json.loads(entry["details"]), row["details"])

    def test_indicator_sweep_matches_fields_not_urls_or_metadata_hashes(self):
        items = observables.parse("\n".join(["domain,files.example", "2001:db8::7", "192.0.2.24",
                                             "filename,Plan.pdf", "path," + TARGET, "path,C:" + TARGET,
                                             "tcp,[2001:db8::7]:80", DIGEST, MFT]))
        result = indicators.scan([self.path], items)
        rows = result["cases"][0]["results"]
        self.assertEqual([r["count"] for r in rows], [1, 1, 0, 1, 1, 0, 0, 0, 0])
        self.assertEqual([r["samples"][0]["field"] for r in rows if r["count"]],
                         ["HostUrl", "ReferrerUrl", "Name", "Target path"])
        sample, = rows[0]["samples"]
        self.assertEqual(sample["sha256"], DIGEST)
        self.assertEqual(sample["zone"]["MFT SHA-256"], MFT)
        self.assertNotIn("private", json.dumps(result))
        html = indicator_report.render(result)
        for expected in ("Zone.Identifier stream SHA-256", "MFT SHA-256", "Resident", "Internet"):
            self.assertIn(expected, html)

    def test_follow_in_both_directions_preserves_references_and_scope(self):
        explorer = relationships.Explorer()
        for a, b in ((1, 6), (6, 1)):
            first = explorer.action("test", self.path, dict(action="open", id=a))
            index, = [i for i, k in enumerate(first["keys"]) if k["kind"] == "ntfs"]
            params = dict(action="follow", reviewed=first["reviewed"], target=0, field=index)
            with self.assertRaises(ValueError):
                explorer.action("test", self.path, dict(params, id=7))
            next_step = explorer.action("test", self.path, dict(params, id=b))
            data = explorer.report("test", next_step["reviewed"])
            link, = data["links"]
            self.assertIn("Zone.Identifier", link["caution"])
            self.assertEqual(link["canonical"], "19:8")
            self.assertNotIn("secret", json.dumps(data))
            marked, = [r for r in data["records"] if r["kind"] == case.ZONE]
            self.assertEqual(marked["zone"]["NTFS reference"], "19:8")
            marked["zone"]["<script>"] = "omitted"
            html = relationship_report.render(data)
            self.assertNotIn("<script>", html)
            for expected in ("Zone.Identifier stream SHA-256", "MFT SHA-256", DIGEST, MFT, "Resident", "Internet"):
                self.assertIn(expected, html)
