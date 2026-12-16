"""Synthetic evidence for an offline investigation path."""
from copy import deepcopy
import unittest

from strata.relationship_report import render
from tests.test_report import Document


class RelationshipReportTests(unittest.TestCase):
    def setUp(self):
        self.first = dict(case=1, id=73, time="2026-03-10T12:01:55.1234567Z", kind="Windows events",
                          action="Connection observed", name="reader.exe", path=r"C:\Apps\reader.exe",
                          source="Client.evtx", sha256="b" * 64, locator="Chunk 12 · offset 8000", record=1918)
        self.second = dict(case=0, id=73, time="2026-03-10T12:01:49Z", kind="Windows events",
                           action="Logon succeeded", name="Logon", path=None, source="Server.evtx",
                           sha256="a" * 64, locator="Chunk 2 · offset 1337", record="0452")
        self.link = dict(kind="ip", label="Network address", value="192.0.2.30", scope="Across cases",
                         from_fields=["DestinationIp", "Peer address"], to_fields=["IpAddress"],
                         caution="Check address reuse and clocks.")
        self.data = dict(version="1.3.0", generated="2026-03-11T00:01:00Z",
                         cases=[dict(title="Archive"), dict(title="Archive")],
                         records=[self.first, self.second], links=[self.link])

    def page(self):
        before = deepcopy(self.data)
        html = render(self.data)
        self.assertEqual(self.data, before)
        self.assertIsInstance(html, str)
        html.encode("utf-8")
        self.assertIn("default-src 'none'", html)
        self.assertIn("@media print", html)
        doc = Document(html)
        for tag, attrs in doc.tags:
            self.assertNotIn(tag, {"script", "a", "link", "img", "iframe", "form", "base", "embed", "object"})
            for name, _ in attrs:
                self.assertFalse(name.startswith("on") or name in {"src", "srcdoc", "href", "action"})
        return html

    def test_reversed_times_duplicate_titles_same_case_row_id(self):
        html = self.page()
        before, after = html.split("<aside>")
        edge, following = after.split("</aside>")
        self.assertEqual(before.count("Archive"), 2)
        self.assertIn("2 records · 1 link", before)
        for value in (self.data["generated"], self.data["version"], "selection order", "chronology",
                      "causation", "transfer", "identity"):
            self.assertIn(value, before)
        for section, number, case, row in ((before.split("<article>")[1], "01", "B", self.first),
                                           (following, "02", "A", self.second)):
            for text in (f"Step {number}", f"Case {case}", "UTC", "Case row ID", "EVTX EventRecordID",
                         "Record locator", "Source SHA-256"):
                self.assertIn(text, section)
            for name, value in row.items():
                if value is not None and name != "case":
                    self.assertIn(str(value), section)
        for name in ("kind", "label", "value", "scope", "caution"):
            self.assertIn(self.link[name], edge)
        self.assertIn("Link between steps 01 and 02", edge)
        roles = ["Step 01 · Case B", "DestinationIp", "Peer address", "Step 02 · Case A", "IpAddress"]
        self.assertEqual([edge.index(x) for x in roles], sorted(edge.index(x) for x in roles))

    def test_single_undated_row_is_self_contained(self):
        self.second.update(time=None, kind="MFT", name="report.txt", action="File record snapshot",
                           record=None, path=None, sha256=None)
        self.data.update(cases=self.data["cases"][:1], records=[self.second], links=[])
        html = self.page()
        for text in ("1 record · 0 links", "Case A", "Undated", "report.txt", "Unavailable"):
            self.assertIn(text, html)
        for text in ("Case B", "<aside>", "EVTX EventRecordID", "None"):
            self.assertNotIn(text, html)

    def test_maximum_path_preserves_specific_adjacent_pairs(self):
        self.data.update(records=[dict(self.second, id=n) for n in range(1, 25)],
                         links=[dict(self.link, value=f"pair-{n:02d}", scope="") for n in range(1, 24)])
        html = self.page()
        self.assertEqual(html.count("<article>"), 24)
        self.assertEqual(html.count("<aside>"), 23)
        self.assertNotIn("<dt>Scope</dt>", html)
        for n, part in enumerate(html.split("<aside>")[1:], 1):
            self.assertIn(f"Link between steps {n:02d} and {n + 1:02d}", part)
            self.assertIn(f"pair-{n:02d}", part)
            self.assertIn(f"Step {n + 1:02d}", part.split("</aside>")[1])

    def test_malicious_metadata_is_inert_and_extra_fields_are_omitted(self):
        attack = '</bdi><script src="//invalid">x</script><img onerror="x">\n\u202e\u2066\x00\ud800'
        self.data.update(version=attack, generated=attack)
        self.data["cases"][1]["title"] = attack
        for key in self.first.keys() - {"case", "id"}:
            self.first[key] = attack
        self.first["details"] = {"ScriptBlockText": "private-body-placeholder"}
        self.link.update({k: [attack] if k.endswith("_fields") else attack for k in self.link})
        html = self.page()
        self.assertNotIn("private-body-placeholder", html)
        self.assertNotIn("\u202e", html)
        self.assertNotIn("\u2066", html)
        self.assertNotIn("\x00", html)
        self.assertIn("&lt;/bdi&gt;&lt;script", html)
        self.assertIn(r"\u000a\u202e\u2066\u0000\ud800", html)

    def test_invalid_paths_cannot_mislabel_or_drop_a_step(self):
        for changes in (dict(records=[], links=[]), dict(links=[]), dict(records=[self.first] * 25,
                        links=[self.link] * 24), dict(cases=self.data["cases"][:1]),
                        dict(records=[dict(self.first, case=-1), self.second])):
            with self.subTest(keys=list(changes)), self.assertRaises(ValueError):
                render(dict(self.data, **changes))
