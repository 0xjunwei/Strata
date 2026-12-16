"""Offline IOC report checks with synthetic, independent case results."""
import unittest
from copy import deepcopy

from strata.indicator_report import render
from tests.test_report import Document


FIRST = "2026-05-11T05:11:12.1234567Z"
LAST = "2026-05-11T06:48:40.0000000Z"


def no_hits():
    return dict(count=0, first=None, last=None, undated=0, by_source={}, samples=[])


def sweep():
    event = dict(id=83, time=FIRST, action="Network connection recorded", kind="Windows events",
                 source="Sysmon.evtx", sha256="a" * 64, locator="Record 2105 · offset 45120",
                 name="example.exe", path=r"C:\Programs\example.exe", field="DestinationIp",
                 observed="192.0.2.70", record="2105")
    hit = dict(count=8, first=FIRST, last=LAST, undated=2,
               by_source={"Windows events": 6, "Shortcuts": 2}, samples=[event])
    return dict(version="0.6.0", generated="2026-05-12T08:00:00Z", limit=1,
                indicators=[dict(kind="ip", value="192.0.2.70", label="Review endpoint", key="internal-only"),
                            dict(kind="filename", value="pending.xlsx", label="")],
                cases=[dict(title="Workspace", total=12500, warnings=["Journal incomplete"],
                            results=[hit, no_hits()])])


class IndicatorReportTests(unittest.TestCase):
    def setUp(self):
        self.data = sweep()
        self.case = self.data["cases"][0]
        self.hit = self.case["results"][0]
        self.event = self.hit["samples"][0]

    def page(self):
        before = deepcopy(self.data)
        page = render(self.data)
        self.assertIsInstance(page, str)
        self.assertEqual(before, self.data)
        page.encode("utf-8")
        doc = Document(page)
        links, ids = [], []
        for tag, attrs in doc.tags:
            self.assertNotIn(tag, {"script", "iframe", "link", "form", "img", "object", "base", "embed"})
            for key, value in attrs:
                self.assertFalse(key.startswith("on") or key in {"src", "srcdoc", "action"})
                if key == "href":
                    self.assertEqual(tag, "a")
                    self.assertTrue(value.startswith("#"))
                    links.append(value[1:])
                if key == "id":
                    ids.append(value)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertFalse(set(links) - set(ids))
        self.assertIn("default-src 'none'", page)
        self.assertIn("@media print", page)
        return page

    def test_single_case_counts_time_span_and_evtx_provenance(self):
        page = self.page()
        for value in (self.data["version"], self.data["generated"], "Workspace", "12,500",
                      "Journal incomplete", "Review endpoint", "pending.xlsx", "Showing 1 of 8",
                      FIRST, LAST, "2 undated", "Windows events", "Shortcuts", "Case row ID",
                      "EVTX EventRecordID", *self.event.values()):
            self.assertIn(str(value), page)
        self.assertNotIn("internal-only", page)
        self.assertNotIn('href="#indicator-2"', page)
        self.assertIn("once per indicator", page)
        self.assertIn("unique executions", page)
        self.assertIn("compromise", page)
        self.assertIn("cannot prove", page)

    def test_cases_share_indicator_order_and_titles_can_repeat(self):
        other = dict(self.event, id=14, time=None, name="pending.xlsx", action="File record snapshot",
                     kind="MFT", source="$MFT", path=None, locator="FILE 14 · offset 14336",
                     sha256=None, record=None, field="Name", observed="Pending.xlsx")
        second = dict(count=1, first=None, last=None, undated=1, by_source={"MFT": 1}, samples=[other])
        self.data["cases"].append(dict(title="Workspace", total=110, warnings=[], results=[no_hits(), second]))
        page = self.page()
        table = page.split("<tbody>")[1].split("</tbody>")[0]
        self.assertIn("<strong>8</strong><small>2 undated</small></td><td><strong>0</strong>", table)
        self.assertIn("<strong>0</strong></td><td><strong>1</strong>", table)
        detail = page.split('id="indicator-2"')[1]
        self.assertLess(detail.index("No matching records."), detail.index("Case 2"))
        self.assertIn("No dated matches", detail)
        self.assertIn("Pending.xlsx", detail)
        self.assertIn("Unavailable", detail)
        self.assertNotIn("EVTX EventRecordID", detail)
        self.assertNotIn("None", detail)

    def test_zero_and_limited_samples_preserve_counts(self):
        self.hit["samples"].append(dict(self.event, locator="extra-sample"))
        self.assertNotIn("extra-sample", self.page())
        self.data["limit"] = 0
        page = self.page()
        self.assertIn("Showing 0 of 8", page)
        self.assertNotIn("Sysmon.evtx", page)
        self.case["results"][0] = no_hits()
        self.assertIn("No matching records to display.", self.page())

    def test_untrusted_text_and_bidi_controls_cannot_change_html(self):
        payload = '</style></a><script>x()</script><a href="https://example.invalid"><img src="file:///x">'
        original = Document(self.page())
        self.data.update(version=payload, generated=payload)
        self.case.update(title=payload, warnings=[payload])
        self.data["indicators"][0].update(kind=payload, value=payload, label=payload)
        self.hit.update(first=payload, last=payload, by_source={payload: 6, "Shortcuts": 2})
        self.event.update({k: payload for k in self.event})
        self.event["path"] = "Büro\u202eexe\u2066\u0000\n\ud800"
        page = self.page()
        parsed = Document(page)
        self.assertEqual(original.tags, parsed.tags)
        self.assertIn(payload, parsed.words)
        self.assertIn(r"Büro\u202eexe\u2066\u0000\u000a\ud800", page)
        self.assertNotIn("\u202e", page)

    def test_misaligned_results_fail_instead_of_attributing_to_wrong_indicator(self):
        self.case["results"].pop()
        with self.assertRaises(ValueError):
            render(self.data)
