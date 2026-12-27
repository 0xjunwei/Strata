import csv
import io
import json
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from strata.manager import Manager
from strata.web import server


class TransportTests(unittest.TestCase):
    def setUp(self):
        manager = Manager(self.enterContext(TemporaryDirectory()))
        self.addCleanup(manager.close)
        try:
            self.http, url = server(manager=manager)
        except PermissionError as error:
            self.skipTest(f"Loopback bind denied: {error}")
        self.addCleanup(self.http.server_close)
        self.base = urlsplit(url).path
        self.thread = threading.Thread(target=self.http.serve_forever, args=(0.02,))
        self.thread.start()
        self.addCleanup(self.thread.join)
        self.addCleanup(self.http.shutdown)

    def request(self, route, status=200, *, body=None, headers=None):
        path = route if route.startswith("/") else self.base + route
        fields = {} if body is None else {"Content-Type": "application/json", "X-STRATA": "1"}
        fields.update(headers or {})
        # The first demo request builds a complete synthetic case synchronously.
        # Allow for slower filesystem writes on hosted Windows runners.
        timeout = 30 if route == "api/demo" else 5
        client = HTTPConnection("127.0.0.1", self.http.server_port, timeout=timeout)
        try:
            client.request("GET" if body is None else "POST", path, body, fields)
            response = client.getresponse()
            data = response.read()
            self.assertEqual(response.status, status, (route, data[:200]))
            return data
        finally:
            client.close()

    def test_zone_review_and_strict_selection(self):
        route = json.loads(self.request("api/demo", body=b"{}"))["url"]
        zone, = json.loads(self.request(route+"timeline.json?zone_id=3&q=Travel.pdf"))["records"]
        self.assertEqual(zone["kind"], "Zone.Identifier")
        self.assertIsNone(zone["time"])
        get = lambda key: json.loads(self.request(route+"origins?record="+str(key)))["records"]
        download, = get(zone["id"])
        self.assertIn("HostUrl matches URL [0]", download["reasons"])
        self.assertTrue(download["differences"])
        reverse, = get(download["id"])
        self.assertEqual(reverse["id"], zone["id"])
        anchor = str(zone["id"])
        raw = self.request(route+"zone-groups?record="+anchor)
        self.assertNotIn(b"https://", raw)
        groups = json.loads(raw)["groups"]
        self.assertEqual({g["key"]: g["count"] for g in groups}, {"host": 1, "referrer": 2, "digest": 1})
        scope = "?zone_anchor="+anchor+"&zone_key=referrer"
        self.assertEqual(json.loads(self.request(route+"timeline"+scope))["total"], 2)
        self.assertEqual(json.loads(self.request(route+"histogram"+scope))["dated"], 0)
        rows = json.loads(self.request(route+"timeline.json"+scope))["records"]
        self.assertEqual({row["name"] for row in rows}, {"Travel.pdf", "Receipts.zip"})
        for suffix in ("zone-groups", "zone-groups?record=", "zone-groups?record=1&record=2",
                       "timeline.csv?zone_anchor=&zone_key=host", "histogram?zone_key=host",
                       "timeline.json?zone_anchor="+anchor, "timeline"+scope+"&zone_key=host",
                       "timeline?zone_id=", "timeline.csv?zone_id=-1", "timeline.json?zone_id=3&zone_id=0",
                       "origins", "origins?record=", "origins?record=0", "origins?record=2&record=3"):
            self.request(route+suffix, 400)

    def test_demo_and_filtered_exports(self):
        self.assertIn(b"Case manager", self.request(""))
        self.assertTrue(self.request("manager.js"))
        view = json.loads(self.request("api/demo", body=b"{}"))["url"]
        self.assertTrue(view.startswith("view/"))
        self.assertIn(b"File history", self.request(view))
        self.assertTrue(self.request(view + "timeline.js"))
        timeline = view + "timeline"
        page = json.loads(self.request(timeline + "?activity=rename"))
        ids = [row["id"] for row in page["records"]]
        self.assertEqual(len(ids), 4)
        counts = json.loads(self.request(view + "histogram?activity=rename"))
        self.assertEqual(counts["dated"] + counts["undated"], len(ids))
        # Downloads must include every matching row, even when viewing a later page.
        filters = "?activity=rename&offset=1"
        exported = json.loads(self.request(timeline + ".json" + filters))
        self.assertEqual(exported["filters"], {"activity": "rename"})
        self.assertEqual([row["id"] for row in exported["records"]], ids)
        data = self.request(timeline + ".csv" + filters)
        rows = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
        self.assertEqual([int(row["id"]) for row in rows], ids)
        self.request(timeline + ".csv?start=invalid", 400)
        self.request(timeline + ".json?kind=unknown", 400)

    def test_access_checks_and_quit(self):
        self.request("/state", 404)
        self.request("state", 404, headers={"Host": "other.invalid"})
        self.request("view/missing/summary", 404)
        for headers in ({"Origin": "https://other.invalid"}, {"X-STRATA": ""},
                        {"Content-Type": "text/plain"}):
            with self.subTest(headers=headers):
                self.request("api/quit", 403, body=b"{}", headers=headers)
        self.request("api/quit", 400, body=b"[]")
        self.assertEqual(json.loads(self.request("api/quit", body=b"{}")), {"closed": True})
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive())

    def test_session_comparison_and_process_tree(self):
        from tests.test_connections import CLIENT, SERVER, winrm, write_case
        base = Path(self.enterContext(TemporaryDirectory()))
        client, server_events = winrm()
        a = write_case(base / "ws.sqlite", CLIENT, client)
        b = write_case(base / "srv.sqlite", SERVER, server_events)
        before = a.read_bytes(), b.read_bytes()

        def register(action, case):
            return json.loads(self.request("api/" + action, body=json.dumps({"path": str(case)})))["url"]

        view, peer = register("open", a), register("peer", b)
        library = json.loads(self.request("library"))
        self.assertEqual([item["status"] for item in library], ["external"])
        for asset in ("workspace.js", "bench.css", "library.js"):
            self.assertTrue(self.request(asset))
        self.assertEqual(json.loads(self.request(view + "partners")), [])
        self.assertIn(b"Processes", self.request(view))
        self.assertIn(b"Connections", self.request(view))
        for asset in ("connections.js", "connections.css", "lineage.js", "lineage.css",
                      "choices.js", "choices.css", "activity.js", "workspace.css", "bench.css"):
            self.assertTrue(self.request(view + asset))
        tree = json.loads(self.request(peer + "lineage?q=wsmprovhost"))
        self.assertEqual(tree["selected"]["id"], 42)
        self.request("connections", 404)
        self.request(view + "connections?peer=unregistered", 404)
        self.request(view + "connections?peer=" + view.split("/")[1], 400)
        params = "?peer=" + peer.split("/")[1]
        self.request(view + "connections" + params + "&window=61", 400)
        self.request(view + "connections" + params, 404, headers={"Origin": "https://other.invalid"})
        preview = json.loads(self.request(view + "connections" + params))
        self.assertEqual(preview["matches"][0]["server_id"], 43)
        reviewed = params + "&reviewed=" + preview.pop("fingerprint")
        self.assertEqual(preview, json.loads(self.request(view + "connections.json" + reviewed)))
        self.assertIn(b"wsmprovhost", self.request(view + "connections.html" + reviewed))
        self.request(view + "connections.json" + reviewed + "&window=1", 409)
        self.assertEqual(before, (a.read_bytes(), b.read_bytes()))

    def test_indicator_search_exports_are_frozen_and_scoped_to_starting_case(self):
        import time
        from unittest.mock import patch
        view = json.loads(self.request("api/demo", body=b"{}"))["url"]
        other = json.loads(self.request("api/demo", body=b"{}"))["url"]
        for asset in ("indicators.js", "indicators.css"):
            self.assertTrue(self.request(view + asset))
        self.assertIn(b"Indicators", self.request(view))

        def action(operation, expected=200, owner=view, **args):
            return json.loads(self.request(owner + "indicators", expected,
                                           body=json.dumps(dict(action=operation, **args))))

        action("start", 400, text="badtype,value")
        action("start", 400, text="Travel.pdf", peer="not-registered")
        self.request(view + "indicators", 404)
        self.request(view + "indicators", 403, body=b"{}", headers={"X-STRATA": ""})
        self.request(view + "indicators", 403, body=b"{}", headers={"Origin":"https://other.invalid"})
        job = action("start", text="Travel.pdf\nno-such-file.xyz\ndomain,example.org")["job"]
        action("status", 400, owner=other, job=job)
        query = "?job=" + job
        self.request(other + "indicators.json" + query, 409)
        for _ in range(300):
            status = action("status", job=job)
            if status["status"] != "running":
                break
            time.sleep(.01)
        self.assertEqual(status["status"], "complete", status.get("error"))
        result = status["result"]
        hits = result["cases"][0]["results"]
        self.assertGreater(hits[0]["count"], 0)
        self.assertEqual(hits[1]["count"], 0)
        self.assertEqual(hits[2]["count"], 2)  # Browser download and NTFS zone stream
        for row in hits:
            self.assertEqual(row["count"], sum(row["by_field"].values()))
        with patch("strata.indicators.scan", side_effect=AssertionError("Unexpected re-scan")):
            self.assertEqual(json.loads(self.request(view + "indicators.json" + query)), result)
            self.assertIn(b"Travel.pdf", self.request(view + "indicators.html" + query))
        self.assertEqual(action("clear", job=job)["status"], "cleared")
        self.request(view + "indicators.html" + query, 409)
        action("status", 400, job=job)


    def test_lead_jobs_preserve_view_boundary_and_export(self):
        import time
        view = json.loads(self.request("api/demo", body=b"{}"))["url"]
        other = json.loads(self.request("api/demo", body=b"{}"))["url"]
        for filename in ("leads.css", "leads.js"):
            self.assertTrue(self.request(view+filename))
        self.request(view+"leads", 403, body=b"{}", headers={"Origin": "https://other.invalid"})
        started = json.loads(self.request(view+"leads", body=b'{"action":"start"}'))
        job = started["job"]
        self.assertEqual(started["status"], "running")
        query = json.dumps({"action":"status", "job": job})
        self.request(other+"leads", 400, body=query)
        self.request(view+"indicators", 400, body=query)
        for _ in range(300):
            state = json.loads(self.request(view+"leads", body=query))
            if state["status"] != "running":
                break
            time.sleep(.01)
        self.assertEqual(state["status"], "complete", state.get("error"))
        report = state["result"]
        self.assertEqual(report["indexed"], report["version"])
        self.assertGreaterEqual(len(report["groups"]), 5)
        self.assertEqual(sum(g["count"] for g in report["groups"]), report["total"])
        self.assertTrue(all(not group.get("skipped") for group in report["groups"]))
        url = "leads.json?job="+job
        self.assertEqual(json.loads(self.request(view + url)), report)
        self.assertIn(b"Investigation leads", self.request(view+"leads.html?job="+job))
        self.request(other+url, 409)
        self.request(view+"indicators.json?job="+job, 409)

    def test_relationships_use_only_registered_cases_and_rederive_the_links(self):
        import time
        from tests.test_relationships import fixture
        root = Path(self.enterContext(TemporaryDirectory()))
        urls = []
        for i in range(2):
            path = root / f"part-{i}.sqlite"
            fixture(path, peer=bool(i))
            urls.append(json.loads(self.request("api/peer", body=json.dumps({"path": str(path)})))["url"])
        first, second = urls
        route = first + "relationships"
        for asset in ("strata.svg", "relationships.css", "relationships.js"):
            self.assertTrue(self.request(first + asset))
        self.assertTrue(self.request("strata.svg"))
        self.request(route, 403, body="{}", headers={"X-STRATA": ""})
        self.request(route, 403, body="{}", headers={"Origin": "https://unrelated.example"})

        def action(name, status=200, **args):
            return json.loads(self.request(route, status, body=json.dumps(dict(action=name, **args))))

        opened = action("open", id=2)
        action("attach", 400, reviewed=opened["reviewed"], peer=str(path))
        loaded = action("attach", reviewed=opened["reviewed"], peer=second.split("/")[1])
        field = next(i for i, k in enumerate(loaded["keys"]) if k["kind"] == "tcp" and k["value"].endswith(":8443"))
        args = dict(reviewed=loaded["reviewed"], target=1, field=field)
        job = action("search", **args)["job"]
        for _ in range(300):
            state = action("status", reviewed=args["reviewed"], job=job)
            if state["status"] != "running":
                break
            time.sleep(.01)
        self.assertEqual(state, {"status": "complete"})
        results = action("page", reviewed=args["reviewed"], job=job)
        self.assertIn(2, [r["id"] for r in results["rows"]])
        action("follow", 400, id=6, **args)
        step = action("follow", id=2, label="forged label", **args)
        query = "?reviewed=" + step["reviewed"]
        self.request(second + "relationships.json" + query, 409)
        report = json.loads(self.request(route + ".json" + query))
        self.assertEqual(report["links"][0]["label"], "TCP endpoint")
        self.assertEqual([r["case"] for r in report["records"]], [0, 1])
        self.assertNotIn("reviewed", report)
        self.assertIn(b"TCP endpoint", self.request(route + ".html" + query))
