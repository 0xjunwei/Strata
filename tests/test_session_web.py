"""Exercise logon session review through the manager and read-only viewer."""
from contextlib import closing
import csv
from hashlib import sha256
from http.client import HTTPConnection
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from urllib.parse import urlencode, urlsplit

from strata import case, sample_evtx
from strata.manager import Manager, readonly
from strata.web import server


ROUTES = ("sessions", "sessions.json", "sessions.csv")


def security_log():
    def identity(name, number, role="Target"):
        return ((role+"UserName", name), (role+"DomainName", "EXAMPLE"),
                (role+"UserSid", f"S-1-5-21-111-222-333-{number}"), (role+"LogonId", hex(number)))

    network = identity("Ada", 3001) + (("LogonType", "3"),)
    remote = identity("Rey", 3002) + (("LogonType", "10"),)
    orphan = identity("Kim", 3003) + (("LogonType", "2"),)
    return sample_evtx.generate([
        (70, 4608, (), "2026-03-12T08:00:00.0000001Z"),
        (71, 4624, network + (("IpAddress", "192.0.2.10"),), "2026-03-12T08:01:00.0000002Z"),
        (72, 4672, identity("Ada", 3001, "Subject"), "2026-03-12T08:01:01.0000003Z"),
        (73, 4625, (("TargetUserName", "Rey"), ("LogonType", "10")), "2026-03-12T08:02:00.0000004Z"),
        (74, 4634, network, "2026-03-12T08:03:00.0000005Z"),
        (75, 4624, remote + (("IpAddress", "192.0.2.11"),), "2026-03-12T08:04:00.0000006Z"),
        (76, 4634, orphan, "2026-03-12T08:05:00.0000007Z"),
    ])


class SessionWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(TemporaryDirectory()))
        inputs, database = root / "inputs", root / "sessions.sqlite"
        inputs.mkdir()
        raw = security_log()
        (inputs / "Security.evtx").write_bytes(raw)
        cls.digest = sha256(raw).hexdigest()
        case.build(inputs, database, demo=True)
        with closing(readonly(database)) as db:
            cls.ids = {json.loads(fields)["Record ID"]: key
                       for key, fields in db.execute("SELECT id, details FROM events")}
        manager = cls.enterClassContext(closing(Manager(root / "library")))
        view = manager.register(database, remember=False)
        cls.surfaces = {}
        for mode, prefix, args in (("manager", view, {"manager": manager}),
                                   ("viewer", "", {"path": database})):
            try:
                http, url = server(**args)
            except PermissionError as exc:
                raise unittest.SkipTest(f"Loopback bind denied: {exc}") from exc
            cls.addClassCleanup(http.server_close)
            worker = threading.Thread(target=http.serve_forever, args=(0.02,))
            worker.start()
            cls.addClassCleanup(worker.join)
            cls.addClassCleanup(http.shutdown)
            cls.surfaces[mode] = http.server_port, urlsplit(url).path + prefix
            if mode == "manager":
                cls.home = http.server_port, urlsplit(url).path

    def get(self, mode, route="sessions", *, status=200, **filters):
        port, base = self.home if mode == "home" else self.surfaces[mode]
        with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            client.request("GET", base + route + ("?" + urlencode(filters) if filters else ""))
            response = client.getresponse()
            body = response.read()
            self.assertEqual(response.status, status, (mode, route, filters, body[:150]))
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            if status != 200:
                self.assertIsNone(response.getheader("Content-Disposition"))
                self.assertEqual(json.loads(body), {})
                return
            if route in ("", "sessions.js", "sessions.css"):
                return body
            if route.endswith((".csv", ".json")):
                self.assertEqual(response.getheader("Content-Disposition"), f'attachment; filename="STRATA-{route}"')
            if route.endswith(".csv"):
                return list(csv.DictReader(io.StringIO(body.decode("utf-8-sig"), newline="")))
            return json.loads(body)

    def test_app_assets_and_case_isolation(self):
        for mode in self.surfaces:
            page = self.get(mode, "")
            for asset in ("sessions.js", "sessions.css"):
                with self.subTest(mode=mode, asset=asset):
                    self.assertIn(asset.encode(), page)
                    self.assertTrue(self.get(mode, asset))
        for route in ROUTES:
            self.get("home", route, status=404)
            self.get("home", "view/unknown/" + route, status=404)

    def test_outcomes_and_exact_computer(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                page = self.get(mode)
                self.assertEqual(page["total"], 3)
                self.assertIsNone(page["group"])
                self.assertIsNone(page["anchor"])
                self.assertEqual(self.get(mode, computer="DEMO.INVALID")["records"], page["records"])
                self.assertEqual(self.get(mode, computer="DEMO")["total"], 0)
                ended, = self.get(mode, scope="ended")["records"]
                self.assertEqual((ended["observations"], ended["privileges"]), (3, 1))
                self.assertEqual((ended["starts"], ended["ends"]), (1, 1))
                self.assertEqual(self.get(mode, logon_type="3", q="Ada")["records"], [ended])
                opened, = self.get(mode, scope="no_end")["records"]
                orphan, = self.get(mode, scope="no_start")["records"]
                self.assertEqual((opened["starts"], opened["ends"]), (1, 0))
                self.assertEqual((orphan["starts"], orphan["ends"]), (0, 1))
                self.assertEqual(self.get(mode, q="Rey")["records"], [opened])
                failed = self.get(mode, anchor=self.ids[73])
                self.assertEqual(failed["records"], [])
                self.assertTrue(failed["notices"])

    def test_privilege_anchor_opens_the_same_group_and_record_citations(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                anchored = self.get(mode, anchor=self.ids[72])
                self.assertEqual(anchored["anchor"], self.ids[72])
                group, = anchored["records"]
                self.assertEqual(self.get(mode, anchor=self.ids[71])["records"], [group])
                detail = self.get(mode, group=group["id"])
                self.assertEqual(detail["group"], group)
                self.assertEqual({r["id"] for r in detail["records"]}, {self.ids[n] for n in (71, 72, 74)})
                for row in detail["records"]:
                    record = self.get(mode, "record", id=row["id"])
                    fields = json.loads(record["details"])
                    self.assertEqual(row["record_id"], str(fields["Record ID"]))
                    self.assertEqual(row["event_id"], fields["Event ID"])
                    self.assertEqual(row["source"], "Security.evtx")
                    self.assertEqual(row["sha256"], self.digest)
                    self.assertEqual(row["time"], record["time"])
                    self.assertEqual(row["field"], "SubjectLogonId" if row["event_id"] == 4672 else "TargetLogonId")

    def test_exports_ignore_page_offset_and_preserve_selection(self):
        for mode in self.surfaces:
            with self.subTest(mode=mode):
                group, = self.get(mode, logon_type="3")["records"]
                for filters in ({"computer": "demo.invalid"}, {"anchor": self.ids[72]}, {"group": group["id"]}):
                    page = self.get(mode, **filters)
                    self.assertEqual(self.get(mode, offset=1, **filters)["records"], page["records"][1:])
                    report = self.get(mode, "sessions.json", offset=page["total"], **filters)
                    self.assertEqual(report["records"], page["records"])
                    self.assertEqual(report["group"], page["group"])
                rows = self.get(mode, "sessions.csv", group=group["id"], offset=2)
                self.assertEqual({r["record_id"] for r in rows}, {"71", "72", "74"})
                self.assertEqual({r["sha256"] for r in rows}, {self.digest})
                self.assertEqual(len(self.get(mode, "sessions.csv", offset=3)), 3)
                self.assertEqual(len(self.get(mode, "sessions.csv", anchor=self.ids[72], offset=1)), 1)
                self.assertEqual(self.get(mode, "sessions.csv", computer="DEMO"), [])
                self.assertEqual(self.get(mode, "sessions.json", computer="DEMO")["records"], [])

    def test_malformed_or_conflicting_queries_never_expand_the_export(self):
        invalid = ("group", "anchor=", "group=+", "group=0", "anchor=-1", "group=0.5", "anchor=1.0",
                   "anchor=text", "group=1&group=2", "anchor=999999", "group=999999",
                   "computer=", "q=%ff", "q=", "scope=all&s%63ope=ended", "scope=other", "logon_type=",
                   "logon_type=3.2", "logon_type=1000", "offset=-1", "offset=", "unknown=1", "unknown=")
        for mode in self.surfaces:
            group, = self.get(mode, anchor=self.ids[72])["records"]
            pivot = f"anchor={self.ids[72]}"
            detail = f"group={group['id']}"
            conflicts = (pivot+"&"+detail, detail+"&scope=all", pivot+"&q=Ada", detail+"&logon_type=3",
                         pivot+"&computer=demo.invalid")
            for route in ROUTES:
                for params in invalid + conflicts:
                    with self.subTest(mode=mode, route=route, params=params):
                        self.get(mode, route + "?" + params, status=400)
