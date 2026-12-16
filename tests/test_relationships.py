"""Exercise the relationship explorer through its public action and report APIs."""
import json
import ntpath
import sqlite3
import time
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, evtx
from strata.relationships import Explorer
from tests.test_connections import event


GUID = "{AC18938A-09CF-4F7B-B49F-4C2BD3998EC1}"
OTHER = "{85D868F8-0C4E-4A64-B937-2762EB75E568}"
DIGEST = "abcd0123" * 8
ADDRESS = "192.0.2.36"
DESTINATION = "DestinationIp + DestinationPort"
SOURCE = "SourceIp + SourcePort"


def fixture(path, peer=False):
    """Two case files with overlapping row IDs, NTFS references and process GUIDs."""
    host = "vault.example" if peer else "desk.example"
    image = r"C:\Tools\Viewer.exe"
    network = dict(SourceIp="198.51.100.5", SourcePort=50102, DestinationIp=ADDRESS,
                   DestinationPort=8443, Protocol="tcp", ProcessGuid=GUID.lower(), Image=image)
    reverse = dict(network, SourceIp=ADDRESS, SourcePort=8443,
                   DestinationIp="198.51.100.5", DestinationPort=50102)
    rows = {
        1: event("Sysmon", 1, 0, ProcessGuid=GUID, ProcessId=802, Image=image,
                 Hashes="SHA256=" + DIGEST.upper()),
        2: event("Sysmon", 3, -10 if peer else 3, **(reverse if peer else network)),
        3: event("Sysmon", 1, 5, ProcessGuid=OTHER, ParentProcessGuid=GUID, Image=r"C:\Tools\Child.exe"),
        4: event("Sysmon", 5, 7, ProcessGuid=OTHER, ProcessId=802, Image=image),
    }
    if peer:
        rows.update({
            5: event("Sysmon", 3, 8, **dict(network, DestinationPort=50102, SourcePort=8443)),
            6: event("Sysmon", 3, 9, **dict(network, Protocol="udp")),
            7: event("Sysmon", 3, 10, **network),
            8: event("Sysmon", 3, 11, **dict(network, SourceIp=ADDRESS, SourcePort=8443)),
        })
    else:
        rows[5] = event("Sysmon", 5, 9, ProcessGuid=GUID, ProcessId=802, Image=image)
    with closing(sqlite3.connect(path)) as db:
        db.executescript(case.SCHEMA)
        db.execute("INSERT INTO info VALUES ('Review', 0)")
        # Every source digest is also the target value. Only *file* digests should match.
        db.executemany("INSERT INTO sources(id, kind, path, sha256) VALUES(?,?,?,?)",
                       [(1, case.EVENTS, "Sysmon.evtx", DIGEST), (2, "MFT", "$MFT", DIGEST)])
        for rid, raw in rows.items():
            computer = "other.example" if not peer and rid == 5 else host
            observation = evtx.compact(dict(raw, computer=computer, record_id=rid + 100))
            target = observation["path"]
            name = ntpath.basename(target)
            db.execute("INSERT INTO events VALUES(?,1,?,?,?,?,?,?,?,?)",
                       (rid, "event:" + target, name, name.casefold(), target, observation["action"],
                        observation["time"], observation["locator"], json.dumps(observation["meta"])))
        for rid, sequence, digest in ((11, 3, DIGEST), (12, 4, "f" * 64)):
            meta = {"File SHA-256": digest, "In use": True, "Directory": False, "Parent reference": "5:1"}
            db.execute("INSERT INTO events VALUES(?,2,?,'Copy.exe','copy.exe','Copy.exe',"
                       "'File record snapshot',NULL,'FILE 80',?)",
                       (rid, f"ntfs:80:{sequence}", json.dumps(meta)))
        case.build_paths(db)
        db.create_function("fold", 1, str.casefold, deterministic=True)
        db.executescript(case.INDEXES)
    return path


class RelationshipTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.first = fixture(self.root / "first.sqlite")
        self.second = fixture(self.root / "second.sqlite", peer=True)
        self.explorer = Explorer()

    def action(self, action, *, peer=None, **params):
        return self.explorer.action("desk", self.first, dict(action=action, **params), peer)

    def attached(self, rid=1):
        initial = self.action("open", id=rid)
        return self.action("attach", reviewed=initial["reviewed"], peer=self.second)

    def field(self, state, kind, role=None):
        indexes = [i for i, key in enumerate(state["keys"])
                   if key["kind"] == kind and (role is None or role in key["fields"])]
        self.assertEqual(len(indexes), 1, state["keys"])
        return indexes[0]

    def search(self, state, field, target):
        review = state["reviewed"]
        start = self.action("search", reviewed=review, field=field, target=target)
        self.assertEqual(start["status"], "running")
        params = dict(reviewed=review, job=start["job"])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status = self.action("status", **params)
            if status["status"] == "complete":
                return params
            self.assertEqual(status["status"], "running", status)
            time.sleep(0.01)
        self.fail("Timed out waiting for the relationship search")

    def test_follow_between_two_cases_with_equal_ids_and_reverse_times(self):
        initial = self.attached()
        step = self.action("follow", reviewed=initial["reviewed"],
                           field=self.field(initial, "process"), target=0, id=2)
        across = self.action("follow", reviewed=step["reviewed"],
                             field=self.field(step, "tcp", DESTINATION), target=1, id=2)
        last = self.action("follow", reviewed=across["reviewed"],
                           field=self.field(across, "process"), target=1, id=3)
        report = self.explorer.report("desk", last["reviewed"])
        for key in ("keys", "reviewed", "job"):
            self.assertNotIn(key, report)
        self.assertEqual(len(report["cases"]), 2)
        self.assertEqual([(r["case"], r["id"]) for r in report["records"]],
                         [(0, 1), (0, 2), (1, 2), (1, 3)])
        self.assertEqual([str(r["record"]) for r in report["records"]], ["101", "102", "102", "103"])
        self.assertEqual([link["kind"] for link in report["links"]], ["process", "tcp", "process"])
        self.assertEqual(report["links"][1]["from_fields"], [DESTINATION])
        self.assertEqual(report["links"][1]["to_fields"], [SOURCE])
        self.assertEqual(report["links"][2]["to_fields"], ["ParentProcessGuid"])
        self.assertEqual(report["records"], last["records"])
        self.assertEqual(report["links"], last["links"])
        self.assertNotIn(str(self.root), json.dumps(report))
        back = self.action("back", reviewed=last["reviewed"], index=1)
        self.assertEqual(back["records"], step["records"])
        self.assertEqual(back["links"], step["links"])
        self.assertEqual(back["keys"], step["keys"])
        self.assertNotEqual(back["reviewed"], last["reviewed"])
        self.assertEqual(self.explorer.report("desk", last["reviewed"]), report)

    def test_process_role_scope_and_reused_pid(self):
        state = self.attached()
        field = self.field(state, "process")
        args = dict(field=field, reviewed=state["reviewed"])
        self.assertFalse(state["keys"][field]["portable"])
        for target, rid in ((0, 1), (0, 4), (0, 5), (1, 2), (0, 999)):
            with self.subTest(target=target, rid=rid), self.assertRaises(ValueError):
                self.action("follow", **args, target=target, id=rid)
        with self.assertRaises(ValueError):
            self.action("search", **args, target=1)
        job = self.search(state, field, 0)
        page = self.action("page", **job)
        self.assertEqual(page["total"], 2)
        self.assertEqual({r["id"]: r["fields"] for r in page["rows"]},
                         {2: ["ProcessGuid"], 3: ["ParentProcessGuid"]})
        parents = self.action("page", **job, role="ParentProcessGuid")
        self.assertEqual(parents["total"], 1)
        self.assertEqual([r["id"] for r in parents["rows"]], [3])

    def test_endpoint_keeps_port_with_address_and_coalesces_roles(self):
        state = self.attached(2)
        field = self.field(state, "tcp", DESTINATION)
        for rid in (5, 6):
            with self.subTest(rid=rid), self.assertRaises(ValueError):
                self.action("follow", reviewed=state["reviewed"], field=field, target=1, id=rid)
        job = self.search(state, field, 1)
        page = self.action("page", **job)
        self.assertEqual(page["total"], 3)
        self.assertEqual(page["undated"], 0)
        self.assertEqual(page["roles"], {SOURCE: 2, DESTINATION: 2})
        self.assertEqual({r["id"]: sorted(r["fields"]) for r in page["rows"]},
                         {2: [SOURCE], 7: [DESTINATION], 8: sorted([SOURCE, DESTINATION])})
        source = self.action("page", **job, role=SOURCE)
        self.assertEqual(source["total"], 2)
        self.assertEqual({r["id"] for r in source["rows"]}, {2, 8})
        page2 = self.action("page", **job, offset=1)
        self.assertEqual(page2["total"], 3)
        self.assertEqual(page2["rows"], page["rows"][1:])
        for filters in (dict(offset=-1), dict(offset=True), dict(kind=1), dict(role=[])):
            with self.subTest(filters=filters), self.assertRaises(ValueError):
                self.action("page", **job, **filters)
        ip = self.search(state, self.field(state, "ip", "DestinationIp"), 1)
        self.assertEqual(self.action("page", **ip)["total"], 5)
        with self.assertRaises(ValueError):
            self.action("page", **job)

    def test_file_hash_excludes_artifact_digests_and_counts_undated_rows(self):
        state = self.attached()
        field = self.field(state, "sha256")
        job = self.search(state, field, 1)
        page = self.action("page", **job)
        self.assertEqual((page["total"], page["undated"]), (2, 1))
        self.assertEqual([r["id"] for r in page["rows"]], [1, 11])
        self.assertEqual(page["kinds"], {case.EVENTS: 1, "MFT": 1})
        self.assertEqual(page["first"], page["last"])
        mft = self.action("page", **job, kind="MFT", role="File SHA-256")
        self.assertEqual((mft["total"], mft["undated"]), (1, 1))
        self.assertIsNone(mft["first"])
        self.assertIsNone(mft["last"])
        self.assertEqual([r["id"] for r in mft["rows"]], [11])
        self.assertEqual(self.action("page", **job, kind=case.EVENTS)["undated"], 0)
        with self.assertRaises(ValueError):
            self.action("follow", reviewed=state["reviewed"], field=field, target=1, id=12)
        step = self.action("follow", reviewed=state["reviewed"], field=field, target=1, id=11)
        self.assertEqual(step["links"][0]["to_fields"], ["File SHA-256"])
        self.assertIsNone(step["records"][-1]["time"])
        ntfs = self.field(step, "ntfs")
        for target, rid in ((0, 11), (1, 12)):
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.action("follow", reviewed=step["reviewed"], field=ntfs, target=target, id=rid)
        with self.assertRaises(ValueError):
            self.action("page", reviewed=step["reviewed"], job=job["job"])
        self.assertEqual(self.action("page", **job), page)
        local = self.search(step, ntfs, 1)
        self.assertEqual(self.action("page", **local)["total"], 0)

    def test_invalid_view_case_and_parameters(self):
        state = self.action("open", id=1)
        review = state["reviewed"]
        with self.assertRaises(ValueError):
            self.action("attach", reviewed=review, peer=self.first)
        with self.assertRaises(ValueError):
            self.explorer.report("another", review)
        with self.assertRaises(ValueError):
            self.explorer.action("another", self.first, dict(action="back", reviewed=review, index=0))
        with self.assertRaises(ValueError):
            self.explorer.action("desk", self.second, dict(action="back", reviewed=review, index=0))
        args = dict(reviewed=review, field=self.field(state, "process"), target=0, id=2)
        for changes in (dict(field=-1), dict(field=True), dict(field=len(state["keys"])),
                        dict(target=-1), dict(target=1), dict(target=2), dict(id=True), dict(reviewed="other")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.action("follow", **{**args, **changes})
        for index in (-1, 1):
            with self.assertRaises(ValueError):
                self.action("back", reviewed=review, index=index)

    def test_case_replacement_invalidates_frozen_search_and_report(self):
        state = self.attached()
        job = self.search(state, self.field(state, "sha256"), 1)
        fixture(self.root / "replacement.sqlite", peer=True).replace(self.second)
        with self.assertRaises(ValueError):
            self.action("page", **job)
        with self.assertRaises(ValueError):
            self.explorer.report("desk", state["reviewed"])

    def test_new_sidecar_blocks_follow_and_report(self):
        state = self.attached()
        Path(str(self.first) + "-wal").touch()
        with self.assertRaises(ValueError):
            self.action("follow", reviewed=state["reviewed"], field=self.field(state, "process"),
                        target=0, id=2)
        with self.assertRaises(ValueError):
            self.explorer.report("desk", state["reviewed"])
