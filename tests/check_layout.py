"""Optional browser checks. Run python -m tests.check_layout with Playwright and Chromium."""
from contextlib import closing
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from playwright.sync_api import sync_playwright

from strata import case, manager, notebook, sample, web


class WorkbenchLayout(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        sample.generate(root / "inputs")
        self.usn = 2**53 + 1
        with (root / "inputs" / "$J").open("ab") as journal:
            journal.write(sample.usn("precision.txt", 42, 256, "08:01:30", self.usn))
        self.title = "資料 <synthetic> " + "LongCaseName" * 6 + " Ω"
        case.build(root / "inputs", root / "case.sqlite", title=self.title)
        with closing(manager.readonly(root / "case.sqlite")) as db:
            self.record = db.execute("SELECT id FROM events WHERE name='precision.txt'").fetchone()[0]
        notebook.Notebook(root).save(root / "case.sqlite", self.record, "Check the locator")
        self.other = root / "second.sqlite"
        case.build(root / "inputs", self.other, title="Second case")
        app = manager.Manager(root, recent_limit=0)
        self.addCleanup(app.close)
        http, base = web.server(manager=app)
        self.addCleanup(http.server_close)
        Thread(target=http.serve_forever, daemon=True).start()
        self.addCleanup(http.shutdown)
        self.base = base
        self.url = base + app.register(root / "case.sqlite")
        driver = sync_playwright().start()
        self.addCleanup(driver.stop)
        self.browser = driver.chromium.launch(executable_path=which("chromium"))
        self.addCleanup(self.browser.close)

    def navigate(self, page, tab):
        if not page.locator("#ftRail").is_visible():
            page.click("#ftToggle")
        page.click("#" + tab)

    def test_journal_digits(self):
        with closing(self.browser.new_page()) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url + "#record=" + str(self.record))
            for view in ("record", "findings", "relationships"):
                if view == "findings":
                    self.navigate(page, "findings")
                    page.click(".findingEvidence")
                elif view == "relationships":
                    self.navigate(page, "relationships")
                    page.fill("#relID", str(self.record))
                    page.click("#relForm button[type=submit]")
                    page.click("#relFocus [data-focus]")
                dialog = page.locator("dialog[open]")
                field = dialog.locator("dt").get_by_text("USN", exact=True).locator("../..")
                value = field.locator("dd").inner_text()
                with self.subTest(view=view):
                    self.assertEqual(value, str(self.usn))
                    self.assertIn(f"USN {self.usn} · offset", dialog.inner_text())
                page.keyboard.press("Escape")

            self.navigate(page, "combined")
            page.fill("#combinedPath", str(self.other))
            page.click("#combinedAdd")
            page.fill("#combinedForm input[name=q]", "precision.txt")
            page.click("#combinedRun")
            rows = page.locator("#combinedRows details")
            rows.first.wait_for()
            self.assertEqual(rows.count(), 2)
            for row in rows.all():
                row.locator("summary").click()
                self.assertEqual(row.locator("dt").get_by_text("USN", exact=True)
                                 .locator("xpath=following-sibling::dd[1]").inner_text(), str(self.usn))

    def test_workbench(self):
        for width in (320, 390, 1100, 1440):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 750})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.goto(self.url)
                page.locator("#case strong").wait_for()
                page.focus("#caseTitle")
                page.keyboard.press("Enter")
                name = page.locator("#fullCaseName")
                name.wait_for()
                self.assertEqual(name.text_content(), self.title)
                self.assertTrue(name.evaluate("e => e.scrollWidth <= e.clientWidth"))
                page.keyboard.press("Escape")
                self.assertTrue(page.locator("#caseTitle").evaluate("e => document.activeElement === e"))

                self.navigate(page, "timeline")
                row = page.locator("#results .event").first
                row.wait_for()
                row.locator(".event-path").evaluate("e => e.textContent = '資料' + 'x'.repeat(200)")
                self.assertTrue(page.locator("#filters .apply").evaluate("e => e.scrollWidth <= e.clientWidth"))
                self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), width)
                if width <= 390:
                    time = row.locator("time").bounding_box()
                    action = row.locator(".action").bounding_box()
                    self.assertLessEqual(time["y"] + time["height"], action["y"] + 1)
                    self.assertGreater(action["width"], width * .7)

                self.navigate(page, "leads")
                citation = page.locator(".leadEvidence small").first
                citation.wait_for()
                self.assertTrue(citation.evaluate("e => e.scrollWidth <= e.clientWidth"))

                self.navigate(page, "combined")
                page.locator("#combinedControls").wait_for()
                states = page.evaluate("""() => {
                    const outer = document.querySelector('#combinedControls');
                    const inner = document.querySelector('#combinedMore');
                    const sign = e => getComputedStyle(e.querySelector(':scope > summary'), '::after').content;
                    return [[false,false],[false,true],[true,true],[true,false]].map(([a,b]) => {
                        outer.open = a;
                        inner.open = b;
                        return [sign(outer), sign(inner)];
                    });
                }""")
                plus, minus = '"+"', '"−"'
                self.assertEqual(states, [[plus, plus], [plus, minus], [minus, minus], [minus, plus]])


if __name__ == "__main__":
    unittest.main()
