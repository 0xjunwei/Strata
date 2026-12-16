"""A clock change and a Sysmon process start can share an ID, time and program."""
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import assistant, case, indicators, leads, lineage, notebook, observables, programs
from strata import relationship_keys, sample_evtx, timeline
from strata.manager import readonly
from tests.test_evtx_visibility import GUID_A, SECURITY, SYSMON


KERNEL = "Microsoft-Windows-Kernel-General"
PREVIOUS = "2026-03-12T12:00:00.0000001Z"
NEW = "2026-03-12T10:00:00.0000001Z"
RECORDED = "2026-03-12T10:00:03.0000000Z"
IMAGE = r"C:\Tools\SyncExample.exe"


class EventFamilyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(TemporaryDirectory()))
        inputs = root / "logs"
        inputs.mkdir()
        cls.path = root / "case.sqlite"

        def write(channel, provider, code, *records):
            entries = [(n, code, data.items(), RECORDED) for n, data in enumerate(records, 1)]
            content = sample_evtx.generate(entries, provider=provider, channel=channel)
            (inputs / (channel.replace("/", "%4") + ".evtx")).write_bytes(content)

        write("Security", SECURITY, 4616,
              dict(PreviousTime=PREVIOUS, NewTime=NEW, ProcessName=IMAGE, ProcessId="0x28",
                   SubjectUserName="Ada", SubjectDomainName="EXAMPLE", SubjectLogonId="0x12",
                   SubjectUserSid="S-1-5-21-1-2-3-1001"))
        write("System", KERNEL, 1,
              dict(OldTime=PREVIOUS, NewTime=NEW, ProcessName=IMAGE, ProcessID=40),
              dict(OldTime=PREVIOUS, NewTime=NEW, ProcessName="System", ProcessID=4))
        write(SYSMON + "/Operational", SYSMON, 1,
              dict(Image=IMAGE, ProcessId=40, ProcessGuid=GUID_A))
        case.build(inputs, cls.path)
        cls.db = readonly(cls.path)
        cls.addClassCleanup(cls.db.close)

    def test_time_filter_and_offline_preview_keep_the_event_timestamp(self):
        filters = dict(family="Clock", start=RECORDED[:19], end=RECORDED[:19])
        self.assertEqual(timeline.histogram(self.db, filters)["dated"], 3)
        self.assertEqual(timeline.page(self.db, dict(family="Clock", start=PREVIOUS[:19]))["total"], 0)
        self.assertEqual(timeline.page(self.db, dict(family="Clock", event_id="1"))["total"], 2)
        actor = dict(filters, principal=r"EXAMPLE\Ada")
        selection = dict(scope="timeline", filters=actor)
        record, = assistant.preview(self.path, None, dict(selection, details=True))["records"]
        self.assertEqual(record["time"], RECORDED)
        self.assertEqual(record["details"]["PreviousTime"], PREVIOUS)
        self.assertEqual(record["details"]["NewTime"], NEW)
        self.assertEqual(record["details"]["Event ID"], 4616)
        brief, = assistant.preview(self.path, None, selection)["records"]
        self.assertNotIn("details", brief)
        self.assertNotIn("Ada", json.dumps(brief))

    def test_kernel_event_one_does_not_count_as_a_process_start(self):
        self.assertEqual(timeline.page(self.db, {"event_id": "1"})["total"], 3)
        row, = timeline.page(self.db, {"family": "Process", "event_id": "1"})["records"]
        self.assertEqual(json.loads(row["details"])["Provider"], SYSMON)
        self.assertEqual(timeline.page(self.db, {"activity": "launch"})["records"], [row])
        process, = lineage.page(self.db, {})["matches"]
        self.assertEqual(process["id"], row["id"])
        self.assertEqual(programs.page(self.db, {})["observations"], 1)
        telemetry = leads.scan(self.path)["telemetry"]
        start, = [r for r in telemetry if r["provider"] == "Sysmon" and r["code"] == 1]
        self.assertEqual(start["count"], 1)

    def test_relationships_keep_account_and_program_roles(self):
        wanted = observables.parse("filename,SyncExample.exe\nfilename,System\naccount,EXAMPLE\\Ada")
        result, = indicators.scan([self.path], wanted)["cases"]
        image, system, user = result["results"]
        self.assertEqual(image["by_field"], {"ProcessName": 2, "Image": 1})
        self.assertEqual(system["count"], 0)
        self.assertEqual(user["count"], 1)
        rows = timeline.page(self.db, {"family": "Clock"})["records"]
        for row in notebook.records(self.db, [r["id"] for r in rows]):
            keys = relationship_keys.extract(row)
            self.assertFalse(any(k.kind == "process" for k in keys))
            if row["details"]["Provider"] == SECURITY:
                session, = [k for k in keys if k.kind == "session"]
                self.assertEqual((session.key, session.scope), ("18", "demo.invalid"))
            elif row["details"]["ProcessName"] == "System":
                self.assertFalse(any(k.kind in {"filename", "path"} for k in keys))
