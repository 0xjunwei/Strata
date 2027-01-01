"""Synthetic combined timeline selections, isolated from all model providers."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, bridge, case, combined, notebook, timeline
from tests.test_bridge import request


DATED = (b"2025-01-02T00:15:01.123456789+05:45 labhost sshd[11]: Accepted publickey "
         b"for River from 192.0.2.9 port 2134 ssh2: OMIT_TOKEN\r\n")
UNDATED = (b"Feb  3 13:12:11 labhost sshd[11]: pam_unix(sshd:session): "
           b"session opened for user River(uid=1001) by (uid=0)\n")


class CombinedMCP(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.app = assistant.Assistant()
        self.notes = notebook.Notebook(self.root / "library")
        self.paths = [self.build(name, DATED + UNDATED) for name in ("one", "two")]

    def build(self, name, data):
        folder = self.root / name
        folder.mkdir()
        (folder / "auth.log").write_bytes(data)
        db = self.root / (name + ".sqlite")
        case.build(folder, db, title="OMIT_TITLE " + name)
        return db

    def book(self, path):
        self.assertIn(path, self.paths)
        return self.notes

    def review(self, **options):
        page = combined.page(self.paths, options, self.book)
        return {"filters": dict(options, reviewed=page["fingerprint"], offset=page["offset"]),
                "peers": ["other"], "rows": [[r["case_index"], r["id"]] for r in page["records"]]}

    def preview(self, args):
        return assistant.combined_preview(self.paths, self.book, args)

    def action(self, name, view="local", **args):
        return self.app.action(view, self.paths[0], self.notes, name, args)

    def call(self, token, name="strata_search", error=False, **args):
        payload = request("tools/call", name=name, arguments=args)
        with patch.object(combined, "page", side_effect=AssertionError("Rebuilt case page")), \
                patch.object(assistant, "readonly", side_effect=AssertionError("Reopened case")):
            status, body = bridge.dispatch(payload, self.app.access(token, called=True))
        self.assertEqual(status, 200)
        self.assertEqual(body["result"]["isError"], error)
        if not error:
            return json.loads(body["result"]["content"][0]["text"])

    def test_masked_groups_and_case_local_ids(self):
        snap = self.preview(self.review())
        digest = hashlib.sha256(DATED + UNDATED).hexdigest()
        for hidden in ("labhost", "River", "192.0.2.9", "auth.log", "OMIT", "ssh", digest,
                       str(self.root), "locator", "fingerprint", "details", "action"):
            self.assertNotIn(hidden, json.dumps(snap))
        self.assertEqual(snap["combined"]["case_counts"], {"A": 2, "B": 2})
        self.assertEqual([(r["case"], r["id"]) for r in snap["records"]],
                         [("A", 1), ("B", 1), ("A", 2), ("B", 2)])
        for row in snap["records"]:
            self.assertEqual(set(row), {"case", "id", "kind", "time", "source_group", "host_group"})
            self.assertEqual((row["source_group"], row["host_group"]), ("S1", "H1"))
        ticket = self.app.remember("local", snap)["ticket"]
        token = self.action("attach", client="mcp", acknowledged=True, ticket=ticket)["token"]
        self.assertTrue(self.action("status")["combined"])
        self.assertEqual(self.call(token, "strata_summary")["combined"], snap["combined"])
        self.call(token, "strata_record", error=True, id=1)
        self.call(token, "strata_record", error=True, id=1, case="C")
        self.call(token, error=True, case="a")
        self.call(token, error=True, source_group="H1")
        self.call(token, error=True, host_group="H01")
        self.assertEqual(self.call(token, "strata_record", id=1, case="B"), snap["records"][1])
        result = self.call(token, case="B", host_group="H1", source_group="S1", start="2025-01-01T18:30:01.123456789Z",
                           citations=True)
        self.assertEqual(result["records"], [snap["records"][1]])
        self.assertEqual(result["records"][0]["time"], "2025-01-01T18:30:01.123456789Z")
        self.assertEqual(self.call(token, time_scope="undated")["records"], snap["records"][2:])
        for hidden in (dict(query="River"), dict(reference="1:2"), dict(memory_pid=11),
                       dict(inode="1"), dict(source_sha256=digest)):
            self.assertEqual(self.call(token, **hidden)["total"], 0)

    def test_opt_in_citation_labels_are_frozen_and_never_disclose_coordinates(self):
        args = self.review()
        original = self.preview(args)
        self.assertEqual(original, self.preview(dict(args, compare_citations=False)))
        self.assertNotIn("citation_review", original["combined"])
        for invalid in (0, 1, "true", {}, [], None):
            with self.assertRaises(ValueError):
                self.preview(dict(args, compare_citations=invalid))
        with self.assertRaises(ValueError):
            self.preview(dict(args, compare_citations=True, locator="OMIT"))
        snap = self.preview(dict(args, compare_citations=True))
        rows = snap["records"]
        self.assertEqual([r["citation_group"] for r in rows], ["L1", "L1", "L2", "L2"])
        self.assertEqual([r["source_group"] for r in rows], ["S1"]*4)
        groups = snap["combined"]["citation_review"]["groups"]
        self.assertEqual(groups, [
            dict(label="L1", kind="Linux authentication", records=2, cases=2, utc_readings=1, undated=0),
            dict(label="L2", kind="Linux authentication", records=2, cases=2, utc_readings=0, undated=2)])
        ticket = self.app.remember("local", snap)["ticket"]
        self.assertFalse(self.action("status")["active"])
        with self.assertRaises(ValueError):
            self.action("attach", client="mcp", ticket=ticket)
        with patch.object(assistant.providers, "complete", side_effect=AssertionError("Contacted provider")):
            with self.assertRaises(ValueError):
                self.action("ask", ticket=ticket, acknowledged=True)
        token = self.action("attach", ticket=ticket, client="mcp", acknowledged=True)["token"]
        self.assertEqual(self.call(token, "strata_summary")["combined"], snap["combined"])
        self.assertEqual(self.call(token, citation_group="L1", source_group="S1", case="B",
                                   citations=True)["records"], [rows[1]])
        self.assertEqual(self.call(token, citation_group="L2", time_scope="undated")["records"], rows[2:])
        self.assertEqual(self.call(token, citation_group="L2", time_scope="dated")["total"], 0)
        self.assertEqual(self.call(token, citation_group="L3")["total"], 0)
        for label in ("L01", "S1", "l1", "L0", "L1\n", True):
            self.call(token, error=True, citation_group=label)
        nearby = self.call(token, "strata_nearby", case="A", id=1, radius_seconds=0)
        self.assertEqual(nearby["anchor"]["citation_group"], "L1")
        self.assertEqual(nearby["records"][0]["citation_group"], "L1")
        emitted = json.dumps([snap, nearby, self.call(token, citations=True)])
        for private in (hashlib.sha256(DATED+UNDATED).hexdigest(), "byte offset", "auth.log", "River",
                        "labhost", "192.0.2.9", "OMIT", str(self.root), '"locator"', '"details"'):
            self.assertNotIn(private, emitted)
        self.action("disconnect")
        with self.assertRaises(PermissionError):
            self.app.access(token)

    def test_narrow_citation_groups_rebuilt_without_removed_peers(self):
        snap = self.preview(dict(self.review(), compare_citations=True))
        with patch.object(assistant.time, "monotonic", return_value=0):
            ticket = self.app.remember("local", snap)["ticket"]
        with patch.object(assistant.time, "monotonic", return_value=assistant.TTL-1):
            with patch.object(combined, "page", side_effect=AssertionError("Reopened selection")):
                kept = self.action("subset", ticket=ticket, indexes=[0, 2, 3])
                single = self.action("subset", ticket=kept["ticket"], indexes=[1])
            with self.assertRaises(ValueError):
                self.action("attach", ticket=ticket, client="mcp", acknowledged=True)
        with patch.object(assistant.time, "monotonic", return_value=assistant.TTL):
            with self.assertRaises(ValueError):
                self.action("attach", ticket=single["ticket"], client="mcp", acknowledged=True)
        self.assertEqual([r.get("citation_group") for r in kept["snapshot"]["records"]], [None, "L1", "L1"])
        group, = kept["snapshot"]["combined"]["citation_review"]["groups"]
        self.assertEqual((group["label"], group["undated"], group["records"]), ("L1", 2, 2))
        self.assertEqual(snap["records"][-1]["citation_group"], "L2")
        final = single["snapshot"]
        self.assertEqual(final["combined"]["citation_review"]["groups"], [])
        self.assertEqual(final["combined"]["case_counts"], {"A": 1})
        for field in ("citation_group", "source_group", "host_group"):
            self.assertNotIn(field, final["records"][0])

    def test_citation_groups_require_exact_usable_coordinates_across_cases(self):
        args = dict(self.review(), compare_citations=True)
        page = combined.page(self.paths, args["filters"], self.book)
        first, peer, other, _ = page["records"]
        peer["sha256"] = first["sha256"].upper()
        peer["time"] = "2025-01-01T18:30:01.123456788Z"
        with patch.object(combined, "page", return_value=page):
            groups = self.preview(args)["combined"]["citation_review"]["groups"]
            self.assertEqual(groups[0]["utc_readings"], 2)
            for field, invalid in (("locator", first["locator"].lower()), ("locator", first["locator"]+" "),
                                   ("kind", case.EVENTS), ("sha256", "b"*64)):
                with patch.dict(peer, {field: invalid}):
                    a, b, c, d = self.preview(args)["records"]
                    self.assertNotIn("citation_group", a)
                    self.assertNotIn("citation_group", b)
                    self.assertEqual((c["citation_group"], d["citation_group"]), ("L1", "L1"))
            for field, invalid in (("sha256", None), ("sha256", "0"*64), ("sha256", "a"*63),
                                   ("locator", ""), ("locator", " "), ("locator", "—"), ("locator", None),
                                   ("locator", 2), ("locator", "bad\nfield"), ("locator", "x"*4097)):
                with patch.dict(first, {field: invalid}), patch.dict(peer, {field: invalid}):
                    a, b, *_ = self.preview(args)["records"]
                    self.assertNotIn("citation_group", a)
                    self.assertNotIn("citation_group", b)
            with patch.dict(other, locator=first["locator"]):
                g, = self.preview(args)["combined"]["citation_review"]["groups"]
                self.assertEqual((g["records"], g["cases"], g["undated"]), (3, 2, 1))

    def test_repeated_transcript_citations_retain_different_and_unresolved_clocks(self):
        from tests.test_transcript_zones import FILENAME, transitions
        folder = self.root / "transcripts"
        folder.mkdir()
        raw = transitions()
        (folder / FILENAME).write_bytes(raw)
        self.paths = []
        for i, offset in enumerate(("-05:00", "-04:00", None)):
            path = self.root / f"clock{i}.sqlite"
            case.build(folder, path, transcript_offset=offset)
            self.paths.append(path)
        before = [p.read_bytes() for p in self.paths]
        snap = self.preview(dict(self.review(activity="transcript"), compare_citations=True))
        groups = snap["combined"]["citation_review"]["groups"]
        self.assertEqual(len(groups), 6)
        for group in groups:
            self.assertEqual((group["utc_readings"], group["undated"], group["cases"]), (2, 1, 3))
        for hidden in ("Avery", FILENAME, "OMIT", hashlib.sha256(raw).hexdigest(), "Session offset"):
            self.assertNotIn(hidden, json.dumps(snap))
        undated = self.preview(dict(self.review(time_scope="undated"), compare_citations=True))
        self.assertEqual(undated["combined"]["citation_review"]["groups"], [])
        self.assertEqual([p.read_bytes() for p in self.paths], before)

    def test_clock_coverage_reuses_only_the_frozen_selection(self):
        snap = self.preview(self.review())
        with patch.object(assistant.time, "monotonic", return_value=0):
            ticket = self.app.remember("local", snap)["ticket"]
        query = dict(ticket=ticket, offset=0)
        with patch.object(assistant.time, "monotonic", return_value=assistant.TTL-1):
            for change in ({"ticket": []}, {"view": "other"}, {"offset": -1}, {"offset": False},
                           {"limit": 100}, {"fields": ["action"]}, {"config": {}}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    self.action("clocks", **{**query, **change})
            with patch.object(assistant, "readonly", side_effect=AssertionError("Reopened case")), \
                    patch.object(assistant.providers, "complete", side_effect=AssertionError("Contacted provider")):
                result = self.action("clocks", **query)
            self.assertEqual(self.action("status"), {"active": False})
        with patch.object(assistant.time, "monotonic", return_value=assistant.TTL):
            with self.assertRaises(ValueError):
                self.action("clocks", **query)
        self.assertEqual((result["cross_case_ties"], result["tied_instants"]), (1, 1))
        self.assertEqual(result["tie_example"], dict(case="A", id=1, time=snap["records"][0]["time"], count=2))
        for letter, group in zip("AB", result["groups"], strict=True):
            self.assertEqual(group["first"], group["last"])
            self.assertEqual(group["first"]["case"], letter)
            self.assertEqual(group["unresolved_example"], dict(case=letter, id=2))
        for hidden in ("labhost", "auth.log", "OMIT", "source_group", "host_group", "S1", "H1"):
            self.assertNotIn(hidden, json.dumps(result))
        query["ticket"] = self.app.remember("local", snap)["ticket"]
        token = self.action("attach", client="mcp", acknowledged=True, ticket=query["ticket"])["token"]
        self.assertEqual(self.call(token, "strata_clock_coverage"), result)
        self.action("disconnect")
        with self.assertRaises(ValueError):
            self.action("clocks", **query)
        with self.assertRaises(PermissionError):
            self.app.access(token)

    def test_clock_example_prioritizes_cross_case_ties(self):
        snap = self.preview(self.review())
        early = dict(snap["records"][0], time="1970-01-01T00:00:00.0000000Z", id=3)
        snap["records"].extend([early, dict(early, id=4)])
        result = bridge.preview_clocks(snap, 0)
        self.assertEqual((result["tied_instants"], result["cross_case_ties"]), (2, 1))
        self.assertEqual(result["tie_example"]["id"], 1)
        self.assertEqual(result["groups"][0]["first"]["id"], 3)

    def test_nearby_local_and_shared_views_keep_approval_boundaries(self):
        snap = self.preview(self.review())
        ticket = self.app.remember("local", snap)["ticket"]
        query = dict(ticket=ticket, index=1, radius=0, offset=0)
        for change in ({"ticket": []}, {"index": True}, {"index": -1}, {"index": 4}, {"index": 2},
                       {"view": "other"}, {"radius": 86401}, {"client": "mcp"}, {"config": {}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.action("nearby", **{**query, **change})
        with patch.object(assistant, "readonly", side_effect=AssertionError("Reopened case")), \
                patch.object(assistant.providers, "complete", side_effect=AssertionError("Contacted provider")):
            local = self.action("nearby", **query)
        self.assertEqual(self.action("status"), {"active": False})
        self.assertEqual(local["anchor"], snap["records"][1])
        self.assertEqual(local["unresolved"], 2)
        self.assertEqual(local["records"], [dict(snap["records"][0], difference_seconds="0.000000000")])
        with self.assertRaises(ValueError):
            self.action("attach", client="mcp", ticket=ticket)
        token = self.action("attach", client="mcp", ticket=ticket, acknowledged=True)["token"]
        self.assertEqual(self.call(token, "strata_nearby", case="B", id=1, radius_seconds=0), local)
        for args in ({"id": 1}, {"id": 1, "case": "C"}, {"id": 2, "case": "A"}):
            self.call(token, "strata_nearby", error=True, radius_seconds=0, **args)
        self.action("disconnect")
        with self.assertRaises(ValueError):
            self.action("nearby", **query)
        with self.assertRaises(PermissionError):
            self.app.access(token)
        with patch.object(assistant.time, "monotonic", return_value=0):
            query["ticket"] = self.app.remember("local", snap)["ticket"]
        with patch.object(assistant.time, "monotonic", return_value=assistant.TTL):
            with self.assertRaises(ValueError):
                self.action("nearby", **query)

    def test_only_reviewed_findings_and_frozen_access(self):
        self.notes.save(self.paths[1], 1, "OMIT_NOTE")
        reviewed = self.review(scope="findings", time_scope="dated")
        snap = self.preview(reviewed)
        self.assertEqual(snap["combined"]["case_counts"], {"A": 0, "B": 1})
        self.assertEqual(set(snap["records"][0]), {"case", "id", "kind", "time"})
        self.assertNotIn("OMIT", json.dumps(snap))
        ticket = self.app.remember("local", snap)["ticket"]
        approval = dict(client="mcp", acknowledged=True, ticket=ticket)
        with self.assertRaises(ValueError):
            self.action("attach", ticket=ticket, client="mcp")
        with self.assertRaises(ValueError):
            self.action("attach", view="other", **approval)
        with patch.object(assistant.providers, "complete", side_effect=AssertionError("Sent data")):
            with self.assertRaisesRegex(ValueError, "local MCP"):
                self.action("ask", question="What happened?", **approval)
        token = self.action("attach", **approval)["token"]
        self.notes.save(self.paths[0], 1, "Another finding")
        with self.assertRaises(ValueError):
            self.preview(reviewed)
        self.assertEqual(self.call(token)["records"], snap["records"])
        self.action("disconnect")
        with self.assertRaises(PermissionError):
            self.app.access(token)
        with self.assertRaises(ValueError):
            self.action("attach", **approval)

    def test_scope_and_row_binding(self):
        args = self.review()
        for altered in (dict(args, paths=True), dict(args, filters={"offset": 0}),
                        dict(args, filters=dict(args["filters"], offset=1)),
                        dict(args, filters=dict(args["filters"], q="River")),
                        dict(args, rows=args["rows"][::-1]), dict(args, rows=[[False, 1]]),
                        dict(args, rows=[]), dict(args, rows=args["rows"] * 20)):
            with self.assertRaises(ValueError):
                self.preview(altered)
        self.paths.reverse()
        with self.assertRaises(ValueError):
            self.preview(args)

    def test_page_boundary_and_expiry(self):
        self.paths[1] = self.build("many", DATED * (timeline.PAGE_SIZE + 2))
        first = self.preview(self.review(time_scope="dated"))
        self.assertTrue(first["combined"]["more"])
        self.assertEqual(len(first["records"]), timeline.PAGE_SIZE)
        self.assertTrue(all(r["host_group"] == "H1" and "source_group" not in r for r in first["records"]))
        later = self.preview(self.review(time_scope="dated", offset=timeline.PAGE_SIZE))
        self.assertEqual(later["combined"]["first"], timeline.PAGE_SIZE + 1)
        self.assertFalse(later["combined"]["more"])
        self.assertEqual(len(later["records"]), 3)
        self.assertTrue(all(r["case"] == "B" and "host_group" not in r for r in later["records"]))
        ticket = self.app.remember("local", first)["ticket"]
        token = self.action("attach", client="mcp", acknowledged=True, ticket=ticket)["token"]
        self.call(token, "strata_record", case="B", id=later["records"][0]["id"], error=True)
        with patch.object(assistant.time, "monotonic", return_value=self.app.active["deadline"]):
            with self.assertRaises(PermissionError):
                self.app.access(token)
            with self.assertRaises(ValueError):
                self.action("attach", client="mcp", acknowledged=True, ticket=ticket)

    def test_only_unambiguous_recorded_computer_fields(self):
        def host(details, kind=case.EVENTS):
            return assistant._host(dict(details=details, kind=kind))
        self.assertEqual(host('{"Computer":"Lab.01"}'), "Lab.01")
        self.assertEqual(host('{"Machine":"Lab.01"}', case.TRANSCRIPTS), "Lab.01")
        self.assertIsNone(host('{"Computer":"Lab.01"}', case.TRANSCRIPTS))
        for details in ('{"Computer":"A","Computer":"B"}', '{"Computer":"localhost"}',
                        '{"Computer":22}', '{"Computer":"test host"}', '{"Target":"Lab.01"}', '[]'):
            self.assertIsNone(host(details))
