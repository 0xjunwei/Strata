"""Synthetic task schedules. No live Task Scheduler or external data."""
from contextlib import closing
import csv
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import case, combined, notebook, report, tasks, task_xml, timeline
from strata.manager import readonly


def definition(body):
    return b"\xff\xfe" + f"""<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" version="1.3">
        <Triggers>{body}</Triggers>
        <Settings><Enabled>true</Enabled><Hidden>false</Hidden></Settings>
        <Actions><Exec><Command>example.exe</Command><Arguments>private-value</Arguments></Exec></Actions>
    </Task>""".encode("utf-16-le")


WEEKLY = """
  <CalendarTrigger id="private-value">
    <StartBoundary>2032-03-01T01:40:00.7654321+05:45</StartBoundary>
    <EndBoundary>2032-04-15T08:15:00Z</EndBoundary>
    <Enabled>0</Enabled>
    <Repetition>
      <Interval>PT2H25M</Interval><Duration>P1DT2H</Duration>
      <StopAtDurationEnd>true</StopAtDurationEnd>
    </Repetition>
    <RandomDelay>PT3M</RandomDelay>
    <ScheduleByWeek>
      <WeeksInterval>2</WeeksInterval><DaysOfWeek><Friday/><Monday/></DaysOfWeek>
    </ScheduleByWeek>
  </CalendarTrigger>"""


MONTHLY = """
  <CalendarTrigger>
    <StartBoundary>2032-02-12T08:30:00.1234567+05:45</StartBoundary>
    <ScheduleByMonth>
      <Months><December/><February/></Months>
      <DaysOfMonth><Day>31</Day><Day>1</Day><Day>Last</Day></DaysOfMonth>
    </ScheduleByMonth>
  </CalendarTrigger>
  <CalendarTrigger>
    <StartBoundary>2032-02-12T09:00:00</StartBoundary>
    <Enabled>false</Enabled>
    <ScheduleByMonthDayOfWeek>
      <Weeks><Week>2</Week><Week>Last</Week></Weeks>
      <DaysOfWeek><Friday/><Tuesday/></DaysOfWeek>
      <Months><September/></Months>
    </ScheduleByMonthDayOfWeek>
  </CalendarTrigger>"""


class TaskScheduleTests(unittest.TestCase):
    def parse(self, body):
        data = definition(body)
        rows, warnings = [], []

        def emit(name, action, where, details):
            self.assertEqual((name, action, where), (r"\Test", "Scheduled task definition", "Task"))
            rows.append(details)

        task_xml.read(io.BytesIO(data), emit, warnings.append, task_name=r"\Test")
        row, = rows
        self.assertNotIn("private-value", json.dumps([row, warnings]))
        self.assertEqual(row["Triggers"], [t["type"] for t in row["Trigger schedules"]])
        return row["Trigger schedules"], warnings

    def test_numbered_independent_triggers_and_explicit_utc(self):
        (first, second, third), issues = self.parse(WEEKLY + """
          <TimeTrigger><StartBoundary>2032-01-01T23:15:00-04:00</StartBoundary>
            <Enabled>true</Enabled><Repetition><Interval>PT1H</Interval></Repetition>
          </TimeTrigger>
          <CalendarTrigger>
            <StartBoundary>2032-11-07T01:30:00</StartBoundary>
            <ScheduleByDay><DaysInterval>3</DaysInterval></ScheduleByDay>
          </CalendarTrigger>""")
        self.assertEqual(issues, [])
        self.assertEqual(first, {
            "number": 1, "type": "CalendarTrigger", "enabled": False,
            "start": "2032-03-01T01:40:00.7654321+05:45", "start_basis": "Offset",
            "start_utc": "2032-02-29T19:55:00.7654321Z", "end": "2032-04-15T08:15:00Z",
            "end_basis": "UTC", "end_utc": "2032-04-15T08:15:00Z",
            "interval": "PT2H25M", "interval_seconds": 8700,
            "duration": "P1DT2H", "duration_seconds": 93600, "stop_at_end": True,
            "random_delay": "PT3M", "random_delay_seconds": 180,
            "pattern": "Weekly", "every": 2, "weekdays": ["Friday", "Monday"]})
        self.assertEqual(second, {
            "number": 2, "type": "TimeTrigger", "enabled": True,
            "start": "2032-01-01T23:15:00-04:00", "start_basis": "Offset",
            "start_utc": "2032-01-02T03:15:00Z",
            "interval": "PT1H", "interval_seconds": 3600, "duration_omitted": True})
        self.assertEqual(third, {
            "number": 3, "type": "CalendarTrigger", "start": "2032-11-07T01:30:00",
            "start_basis": "Local", "pattern": "Daily", "every": 3})

    def test_boundaries_and_interpretation(self):
        for bad in ("private-value", "2031-02-29T11:00:00", "2024-02-01T09:61:01",
                    "2032-01-01T00:00:00+14:01", "2031-01-01T00:00:00.12345678Z",
                    "2031-01-01T00:00:00+01:60", "0001-01-01T00:00:00+01:00",
                    "9999-12-31T23:59:59-10:30"):
            with self.subTest(bad=bad):
                (entry,), issues = self.parse(
                    f"<TimeTrigger><StartBoundary>{bad}</StartBoundary><Enabled>1</Enabled></TimeTrigger>")
                self.assertTrue(issues)
                self.assertNotIn("start", entry)
                self.assertTrue(entry["enabled"])
        (subtick, conflicting, mixed), issues = self.parse("""
            <TimeTrigger><StartBoundary>2031-01-01T00:00:00Z</StartBoundary>
              <EndBoundary>2031-01-01T00:00:00.0000001Z</EndBoundary></TimeTrigger>
            <TimeTrigger><StartBoundary>2031-01-01T09:00:00Z</StartBoundary>
              <EndBoundary>2031-01-01T10:00:00+02:00</EndBoundary></TimeTrigger>
            <TimeTrigger><StartBoundary>2031-01-01T09:00:00</StartBoundary>
              <EndBoundary>2031-01-01T10:00:00Z</EndBoundary></TimeTrigger>""")
        self.assertEqual(len(issues), 1)
        self.assertNotIn("notes", subtick)
        self.assertIn("not later", conflicting["notes"][0])
        self.assertIn("Mixed local", mixed["notes"][0])
        self.assertNotIn("start_utc", mixed)

    def test_repetition_limits_precision_and_calendar_durations(self):
        for interval, seconds in [("PT60S", 60), ("P31D", 31*86400), ("PT1M0.01S", None)]:
            (entry,), warnings = self.parse(f"""<BootTrigger><Delay>PT0S</Delay><Repetition>
                <Duration>P1M</Duration><Interval>{interval}</Interval>
                <StopAtDurationEnd>0</StopAtDurationEnd></Repetition></BootTrigger>""")
            self.assertFalse(warnings)
            self.assertEqual(entry["interval"], interval)
            self.assertEqual(entry.get("interval_seconds"), seconds)
            self.assertEqual(entry["duration"], "P1M")
            self.assertNotIn("duration_seconds", entry)
            self.assertEqual(entry["delay_seconds"], 0)
            self.assertFalse(entry["stop_at_end"])
        for invalid in ("P", "PT", "P1DT", "PT-1M", "P31DT1S", "P31DT0.1S", "PT59.9S",
                        "P1M", "T1M", "P1W", "", "private-value", "PT" + "9"*400 + "S"):
            with self.subTest(invalid=invalid):
                (entry,), warnings = self.parse(f"""<LogonTrigger><Repetition>
                    <Interval>{invalid}</Interval></Repetition></LogonTrigger>""")
                self.assertTrue(warnings)
                self.assertNotIn("interval", entry)
                self.assertNotIn("duration_omitted", entry)

    def test_duration_comparison_uses_all_seven_fractional_digits(self):
        for duration, shorter in (("PT60.1S", True), ("PT60.1000001S", False), ("PT60.11S", False),
                                  ("P1M", False)):
            with self.subTest(duration=duration):
                (entry,), warnings = self.parse(f"""<BootTrigger><Repetition>
                    <Interval>PT1M0.1000001S</Interval><Duration>{duration}</Duration>
                    </Repetition></BootTrigger>""")
                self.assertFalse(warnings)
                self.assertEqual(entry["duration"], duration)
                self.assertNotIn("interval_seconds", entry)
                self.assertEqual(any("shorter than" in note for note in entry.get("notes", [])), shorter)

    def test_invalid_repetition_does_not_imply_indefinite(self):
        (malformed, repeated, omitted), issues = self.parse("""
          <BootTrigger><Repetition><Interval>PT1H</Interval><Duration>PT10S</Duration>
              <StopAtDurationEnd>private-value</StopAtDurationEnd></Repetition></BootTrigger>
          <BootTrigger><Repetition><Interval>PT1H</Interval></Repetition>
              <Repetition><Interval>PT2H</Interval></Repetition></BootTrigger>
          <BootTrigger><Repetition><Duration>PT3H</Duration></Repetition></BootTrigger>""")
        self.assertTrue(issues)
        self.assertEqual(malformed["interval"], "PT1H")
        for field in ("duration", "duration_omitted", "stop_at_end"):
            self.assertNotIn(field, malformed)
        self.assertNotIn("interval", repeated)
        self.assertNotIn("interval", omitted)
        self.assertIn("no interval", omitted["notes"][0])

    def test_monthly_rules_preserve_xml_order_and_independent_clocks(self):
        (dates, positions), issues = self.parse(MONTHLY)
        self.assertFalse(issues)
        self.assertEqual(dates["months"], ["December", "February"])
        self.assertEqual(dates["days_of_month"], ["31", "1", "Last"])
        self.assertEqual(dates["start_utc"], "2032-02-12T02:45:00.1234567Z")
        self.assertNotIn("weeks_of_month", dates)
        self.assertFalse(positions["enabled"])
        self.assertNotIn("start_utc", positions)
        self.assertEqual(positions["start_basis"], "Local")
        self.assertEqual(positions["months"], ["September"])
        self.assertEqual(positions["weekdays"], ["Friday", "Tuesday"])
        self.assertEqual(positions["weeks_of_month"], ["2", "Last"])
        self.assertNotIn("days_of_month", positions)
        for item in (dates, positions):
            self.assertNotIn("notes", item)

    def test_monthly_lists_fail_independently_without_defaults_or_private_values(self):
        for tag, key, bad in (
                ("DaysOfMonth", "days_of_month", ["<Day>0</Day>", "<Day>32</Day>", "<Day>01</Day>",
                 "<Day>1</Day><Day>1</Day>", "<Day>Last</Day><Day>private-value</Day>", "<Day><Last/></Day>"]),
                ("Weeks", "weeks_of_month", ["<Week>5</Week>", "<Week>last</Week>", "<Week id='a'>2</Week>",
                                             "<Week>Last</Week>"*6, "<Week>1</Week>private-value"]),
                ("DaysOfWeek", "weekdays", ["<Monday/><Monday/>", "<Sunday>private-value</Sunday>"]),
                ("Months", "months", ["<May/><May/>", "<June id='private-value'/>", "<May/><Other/>",
                                      "<May xmlns='urn:private-value'/>", "<April><June/></April>"])):
            pattern = "ScheduleByMonth" if tag == "DaysOfMonth" else "ScheduleByMonthDayOfWeek"
            valid = "<Months><June/></Months>" if tag != "Months" else "<Weeks><Week>1</Week></Weeks>"
            for body in [f"<{tag}>{v}</{tag}>" for v in bad] + [f"<{tag}/>", f"<{tag}/><{tag}/>"]:
                with self.subTest(tag=tag, body=body):
                    (entry,), warnings = self.parse(
                        f"<CalendarTrigger><{pattern}>{valid}{body}</{pattern}></CalendarTrigger>")
                    self.assertTrue(warnings)
                    self.assertNotIn(key, entry)
                    self.assertEqual(entry["months"] if tag != "Months" else entry["weeks_of_month"],
                                     ["June"] if tag != "Months" else ["1"])
        (empty,), warnings = self.parse("<CalendarTrigger><ScheduleByMonth/></CalendarTrigger>")
        self.assertFalse(warnings)
        self.assertNotIn("months", empty)
        self.assertNotIn("days_of_month", empty)
        self.assertIn("No Months recorded.", empty["notes"])

    def test_monthly_search_findings_and_exports_are_configuration_only(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        paths = []
        notes = notebook.Notebook(root / "library")
        for name, body in (("first", MONTHLY), ("second", WEEKLY)):
            source = root / name / "Windows" / "System32" / "Tasks" / "Snapshot"
            source.parent.mkdir(parents=True)
            source.write_bytes(definition(body))
            paths.append(root / (name + ".sqlite"))
            case.build(root / name, paths[-1])
        initial = [p.read_bytes() for p in paths]
        digest = hashlib.sha256(definition(MONTHLY)).hexdigest()
        with closing(readonly(paths[0])) as db:
            for term in ("Month September", "February", "Day Last", "Week Last", "Tuesday", "Day 31"):
                group, = tasks.page(db, {"q": term})["items"]
                self.assertEqual((group["starts"], group["events"]), (0, 0))
            self.assertEqual(tasks.page(db, {"q": "Week 5"})["total"], 0)
            filters = {"activity": "tasks", "time_scope": "undated"}
            hit, = timeline.page(db, filters)["records"]
            self.assertIsNone(hit["time"])
            self.assertFalse(timeline.page(db, {"activity": "tasks", "start": "2032-01-01T00:00"})["total"])
            notes.save(paths[0], hit["id"], "Verify logged starts")
            for fmt in ("csv", "json"):
                for data in (tasks.export(db, {"q": "Day Last"}, fmt), timeline.export(db, filters, fmt)):
                    payload = b"".join(data)
                    for item in ("days_of_month", "weeks_of_month", "September", "Last", digest):
                        self.assertIn(item.encode(), payload)
                    self.assertNotIn(b"private-value", payload)
        html = report.render(notes.report(paths[0]))
        for value in ("Configured trigger 2", "Week positions", "Days of month", "Verify logged starts", digest):
            self.assertIn(value.encode(), html)
        args = dict(filters, scope="findings")
        page = combined.page(paths, args, lambda _: notes)
        record, = page["records"]
        self.assertIsNone(record["time"])
        for fmt in ("csv", "json"):
            data = b"".join(combined.export(paths, args, lambda _: notes, fmt, page["fingerprint"]))
            self.assertIn(b"Verify logged starts", data)
            self.assertIn(b"September", data)
            self.assertNotIn(b"private-value", data)
        self.assertEqual(initial, [p.read_bytes() for p in paths])

    def test_invalid_calendar_and_weekday_combinations(self):
        for body in ("<ScheduleByDay/><ScheduleByWeek/>", "<ScheduleByDay/><ScheduleByDay/>",
                     "<ScheduleByDay><DaysInterval>366</DaysInterval></ScheduleByDay>",
                     "<ScheduleByWeek><WeeksInterval>53</WeeksInterval></ScheduleByWeek>",
                     "<ScheduleByWeek><DaysOfWeek><Tuesday/><Tuesday/></DaysOfWeek></ScheduleByWeek>",
                     "<ScheduleByWeek><DaysOfWeek><Tuesday/><Other/></DaysOfWeek></ScheduleByWeek>",
                     "<ScheduleByWeek><DaysOfWeek><Sunday>private-value</Sunday></DaysOfWeek></ScheduleByWeek>"):
            with self.subTest(body=body):
                (entry,), issues = self.parse(f"<CalendarTrigger>{body}</CalendarTrigger>")
                self.assertTrue(issues)
                self.assertNotIn("every", entry)
                self.assertNotIn("weekdays", entry)
                if body.count("<ScheduleBy") > 1:
                    self.assertNotIn("pattern", entry)

    def test_untrusted_extensions_conditions_duplicates_and_omissions(self):
        (custom, monthly, event, logon, timed), issues = self.parse("""
          <private-value><Enabled>true</Enabled><Delay>PT1M</Delay></private-value>
          <CalendarTrigger><ScheduleByMonth><DaysOfMonth>private-value</DaysOfMonth>
             </ScheduleByMonth></CalendarTrigger>
          <EventTrigger><Subscription>private-value</Subscription>
             <Enabled xmlns="urn:private-value">true</Enabled>
             <Delay><Nested>private-value</Nested></Delay></EventTrigger>
          <LogonTrigger><UserId>private-value</UserId><Enabled>false</Enabled><Enabled>1</Enabled></LogonTrigger>
          <TimeTrigger><StartBoundary>2030-01-01T12:30:00Z</StartBoundary>
             <StartBoundary>2031-01-01T12:30:00Z</StartBoundary></TimeTrigger>""")
        self.assertTrue(issues)
        self.assertEqual(custom["type"], "Unknown")
        self.assertEqual(monthly["pattern"], "Monthly")
        self.assertNotIn("start", timed)
        self.assertNotIn("delay", event)
        for item in (custom, monthly, event, logon, timed):
            self.assertNotIn("enabled", item)
            self.assertTrue(item["notes"])

    def test_unsupported_and_foreign_intervals_cannot_supply_a_schedule(self):
        (first, second, third), warnings = self.parse("""
            <BootTrigger><Repetition><Interval>PT2H</Interval>
              <Duration xmlns="urn:extension">P2D</Duration></Repetition></BootTrigger>
            <CalendarTrigger><ScheduleByWeek><WeeksInterval xmlns="urn:extension">3</WeeksInterval>
              <DaysOfWeek><Saturday/></DaysOfWeek></ScheduleByWeek></CalendarTrigger>
            <TimeTrigger><private-value><StartBoundary>2031-06-01T00:00:00Z</StartBoundary>
              </private-value></TimeTrigger>""")
        self.assertFalse(warnings)
        self.assertEqual(first["interval"], "PT2H")
        self.assertNotIn("duration", first)
        self.assertNotIn("duration_omitted", first)
        self.assertNotIn("every", second)
        self.assertEqual(second["weekdays"], ["Saturday"])
        self.assertNotIn("start", third)
        for entry in (first, second, third):
            self.assertTrue(entry["notes"])

    def test_searchable_definition_always_undated_and_cited(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        folder = root / "input" / "Windows" / "System32" / "Tasks"
        folder.mkdir(parents=True)
        evidence = folder / "Snapshot"
        raw = definition(WEEKLY)
        evidence.write_bytes(raw)
        index = root / "case.sqlite"
        case.build(root / "input", index)
        with closing(readonly(index)) as db:
            for term in ("PT2H25M", "Weekly", "Friday", "2032-02-29T19:55:00.7654321Z"):
                output = tasks.page(db, {"q": term})
                group, = output["items"]
                self.assertEqual((group["starts"], group["events"], group["xml"]), (0, 0, 1))
            self.assertFalse(tasks.page(db, {"q": "private-value"})["total"])
            self.assertEqual(timeline.histogram(db, {"activity": "tasks"})["undated"], 1)
            self.assertFalse(timeline.page(db, {"start": "2032-01-01T00:00"})["total"])
            query = {"q": "PT2H25M"}
            record, = json.loads(b"".join(tasks.export(db, query, "json")))["records"]
            self.assertIsNone(record["time"])
            self.assertEqual(record["locator"], "Task")
            self.assertEqual(record["sha256"], hashlib.sha256(raw).hexdigest())
            encoded = b"".join(tasks.export(db, query, "csv")).decode("utf-8-sig")
            row, = csv.DictReader(io.StringIO(encoded))
            self.assertEqual(json.loads(row["details"]), record["details"])
            self.assertFalse(record["details"]["Trigger schedules"][0]["enabled"])
            self.assertTrue(record["details"]["Enabled"])
        self.assertEqual(evidence.read_bytes(), raw)
