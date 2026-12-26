"""Optional browser checks. Run python -m tests.check_layout with Playwright and Chromium."""
from contextlib import closing
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from playwright.sync_api import sync_playwright

from strata import case, manager, sample, web


class WorkbenchLayout(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        sample.generate(root / "inputs")
        self.title = "資料 <synthetic> " + "LongCaseName" * 6 + " Ω"
        case.build(root / "inputs", root / "case.sqlite", title=self.title)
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

    def test_workbench(self):
        for width in (320, 390, 1100, 1440):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 750})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.goto(self.url)
                page.locator("#case strong").wait_for()
                if not page.locator("#ftRail").is_visible():
                    page.click("#ftToggle")
                page.click("#combined")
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
