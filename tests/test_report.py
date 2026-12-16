import json
import unittest
from contextlib import closing
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, report, sample, timeline
from strata.manager import readonly


class Document(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.tags = []
        self.words = []
        self.feed(source)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, attrs))

    def handle_data(self, data):
        self.words.append(data)


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            sample.generate(root / "sample")
            path = root / "demo.sqlite"
            case.build(root / "sample", path, demo=True)
            with closing(readonly(path)) as db:
                cls.export = b"".join(timeline.export(db, {"reference": "8:3"}, "json"))

    def setUp(self):
        self.data = json.loads(self.export)
        self.data["case_sha256"] = "d" * 64
        self.data["findings"] = [
            {"saved_utc": "2026-03-12T17:12:41Z", "note": "Check the parent\nCompare both names",
             "record": self.data["records"][2]},
            {"saved_utc": "2026-03-12T17:12:42Z", "note": "", "record": self.data["records"][-1]},
        ]
        self.record = self.data["findings"][0]["record"]

    def render(self):
        content = report.render(self.data)
        self.assertIsInstance(content, bytes)
        return content.decode("utf-8")

    def test_selected_observations_undated_snapshot_and_notes(self):
        page = self.render()
        self.assertEqual(page.count("<article>"), 2)
        self.assertIn("2 selected findings", page)
        self.assertIn("Synthetic evidence", page)
        self.assertIn("@media print", page)
        note = page.split("<aside>", 1)[1].split("</aside>", 1)[0]
        self.assertIn("Check the parent\nCompare both names", note)
        self.assertIn("2026-03-12T17:12:41Z", note)
        self.assertIn("No note recorded.", page)
        for key in ("time", "entity", "historical_path", "path_status", "path_explanation", "locator", "sha256"):
            self.assertIn(self.record[key], page)
        self.assertIn(self.record["details"]["FILETIME"], page)
        self.assertIn("Undated", page)
        self.assertIn("d" * 64, page)
        self.assertIn(self.data["exported_utc"], page)
        self.assertNotIn(self.data["records"][0]["locator"], page)

    def test_fields_cannot_add_markup_links_attributes_or_direction_controls(self):
        self.record["details"] = {"safe": ["value"]}
        original = Document(self.render())
        payload = '</title></style></bdi><script>bad()</script><a href="https://example.org">link</a>&'
        self.data["case"]["title"] = self.data["strata"] = self.data["case_sha256"] = payload
        self.data["findings"][0]["note"] = payload
        self.record.update(path=payload, name="Résumé\u202exe\x00", source=payload, locator=payload,
                           path_explanation=payload, time=payload, details={payload: [payload]})
        page = self.render()
        parsed = Document(page)
        self.assertEqual(parsed.tags, original.tags)
        self.assertIn(payload, parsed.words)
        self.assertIn(r"Résumé\u202exe\u0000", parsed.words)
        self.assertNotIn("\u202e", page)
        self.assertNotIn("\0", page)
        self.assertIn("default-src 'none'", page)
        for tag, attrs in parsed.tags:
            self.assertNotIn(tag, {"script", "iframe", "a", "link", "img", "object", "base", "form"})
            self.assertFalse(any(k in {"src", "href"} or k.startswith("on") for k, v in attrs))

    def test_image_components_coverage_and_partial_parser_warnings(self):
        case_info = self.data["case"]
        case_info["demo"] = False
        case_info["kinds"].append("Other inputs")
        case_info["image"] = {"format": "E01", "serial": "00ABCDE0", "scheme": "GPT",
                              "offset": 1048576, "volume": 2, "size": 20000000, "disk_size": 23000000,
                              "parts": [{"name": "disk.E01", "bytes": 3700, "sha256": "b" * 64},
                                        {"name": "disk.E02", "bytes": 300, "sha256": "c" * 64}],
                              "warnings": ["Image <issue>"]}
        case_info["sources"][0].update(path="a & b", issues=8, warnings='["truncated <input>"]')
        page = self.render()
        self.assertNotIn("Synthetic evidence", page)
        coverage = page.split("<h2>Evidence coverage</h2>", 1)[1]
        self.assertIn("No input", coverage)
        journal = next(s for s in case_info["sources"] if s["kind"] == "USN Journal")
        self.assertIn(journal["first"], coverage)
        self.assertIn(journal["last"], coverage)
        for text in ("00ABCDE0", "1048576", "23000000", "20000000", "disk.E01", "disk.E02",
                     "b" * 64, "c" * 64, "Image &lt;issue&gt;", "a &amp; b", "truncated &lt;input&gt;",
                     "7 additional issues", *case_info["kinds"]):
            self.assertIn(text, page)

    def test_browser_record_and_no_volume_path(self):
        self.data["findings"] = self.data["findings"][:1]
        self.record.update(kind="Browser downloads", action="Browser download", historical_path=None,
                           path_status=None, path_explanation=None, details={"URL": "https://example.org"})
        page = self.render()
        self.assertIn("1 selected finding ·", page)
        self.assertIn("download start", page)
        self.assertIn("https://example.org", page)
        self.assertNotIn("Volume path", page)
        self.assertNotIn("Disk image", page)
