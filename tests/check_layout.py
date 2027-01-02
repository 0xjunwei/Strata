"""Optional browser checks. Run python -m tests.check_layout with Playwright and Chromium."""
from contextlib import closing
import csv
import io
import json
import os
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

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
        self.case_file = root / "case.sqlite"
        with closing(manager.readonly(self.case_file)) as db:
            self.record, self.record_time = db.execute(
                "SELECT id, time FROM events WHERE name='precision.txt'").fetchone()
            self.bounds = db.execute(
                "SELECT first, last FROM inventory_totals WHERE kind='USN Journal'").fetchone()
        notebook.Notebook(root).save(root / "case.sqlite", self.record, "Check the locator")
        self.other = root / "second.sqlite"
        case.build(root / "inputs", self.other, title="Second case")
        self.app = app = manager.Manager(root, recent_limit=1)
        self.addCleanup(app.close)
        http, base = web.server(manager=app)
        self.addCleanup(http.server_close)
        Thread(target=http.serve_forever, daemon=True).start()
        self.addCleanup(http.shutdown)
        self.base = base
        self.url = base + app.register(root / "case.sqlite")
        driver = sync_playwright().start()
        self.addCleanup(driver.stop)
        executable = None if os.environ.get("STRATA_PLAYWRIGHT_CHROMIUM") == "1" else which("chromium")
        self.browser = driver.chromium.launch(executable_path=executable)
        self.addCleanup(self.browser.close)

    def navigate(self, page, tab):
        # Both screens have a sidebar. After View case, the new tab buttons
        # can be visible before the deferred scripts register their handlers.
        page.locator("#caseTitle").wait_for()
        if not page.locator("#ftRail").is_visible():
            page.click("#ftToggle")
        page.click("#" + tab)

    def open_disk_source(self, page):
        # The disk summary may be attached before coverage is visible. A GPT
        # image also has its own, separate disclosure in the same panel.
        panel = page.locator("#provenance")
        heading = panel.locator(":scope > details:first-child > summary")
        heading.wait_for()
        heading.press("Enter")
        panel.locator(":scope > details[open] > .sources").wait_for()
        return panel

    def enter_memory_path(self, page, source):
        # The library appears after the initial state request. A hidden button
        # can already match a key press selector without receiving focus.
        page.locator("#libNew").wait_for(state="visible")
        for button in ("libNew", "memory", "typePath"):
            page.press("#"+button, "Enter")
        page.fill("#sourcePath", str(source))

    def test_ext4_duplicate_names(self):
        from strata import sample_ext4

        image = self.case_file.parent / "duplicates.raw"
        image.write_bytes(sample_ext4.duplicate_name_image())
        dest = image.with_suffix(".sqlite")
        case.build(image, dest)
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "timeline")
                rows = page.locator("#results button.event").filter(has_text="Duplicate name")
                rows.nth(7).wait_for()
                self.assertEqual(rows.count(), 8)
                for entry, inode in ((24, 11), (40, 12)):
                    group = rows.filter(has_text="Entry +"+str(entry))
                    self.assertEqual(group.count(), 4)
                    self.assertIn("inode "+str(inode), group.first.inner_text())
                    group.first.press("Enter")
                    record = page.locator("#record[open]")
                    for text in ("Directory status", "Observed name entries", "Directory entry offset",
                                 "STRATA kept only metadata", "Inode clock"):
                        self.assertIn(text, record.inner_text())
                    self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                    page.keyboard.press("Escape")
                    record.wait_for(state="hidden")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#combinedMore > summary", "Enter")
                page.fill("#combinedForm input[name=detail]", "Duplicate name")
                page.press("#combinedRun:enabled", "Enter")
                results = page.locator("#combinedRows details")
                results.nth(7).wait_for()
                self.assertEqual(results.count(), 8)
                self.assertEqual(results.filter(has_text="Entry +40").count(), 4)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_recycle_path_review(self):
        from hashlib import sha256
        from tests.test_recycle_paths import fixtures, item, BAD, SIZE, TICKS

        first, second = fixtures(self.case_file.parent/"bin-review")
        url = self.base + self.app.register(first)
        digest = sha256(item(BAD)).hexdigest()
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 950})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)

                page.locator("#files button.file").filter(has_text="Unresolved Recycle Bin path").press("Enter")
                page.locator("#detail .event").filter(has_text="Early path terminator").wait_for()
                self.assertIn("Recycle Bin metadata · source", page.inner_text("#files"))
                self.assertNotIn("Possible matches", page.inner_text("#detail"))

                def select(form):
                    page.press(form+" [name=activity]+.ftChoice", "Enter")
                    page.keyboard.type("recycle")
                    page.keyboard.press("Enter")
                    self.assertEqual(page.input_value(form+" [name=activity]"), "bin-unresolved")

                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Recycle Bin").press("Enter")
                self.assertIn("Early path terminator", page.inner_text("#families"))
                self.navigate(page, "timeline")
                select("#filters")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=bin-unresolved"]')
                button = page.locator("#results button.event")
                self.assertEqual(button.count(), 1)
                for value in ("Original path unresolved", "Early path terminator", "Paired size differs"):
                    self.assertIn(value, button.inner_text())
                button.press("Enter")
                dialog = page.locator("#record[open]")
                for text in ("Recycle Bin header", "Path field offset", "Early path terminator", "$I v2 · offset 16",
                             str(SIZE), str(TICKS), digest, "$R000001.txt"):
                    self.assertIn(text, dialog.inner_text())
                self.assertNotIn("OMIT_", dialog.inner_text())
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for key in ("#pivot", "#programPivot"):
                    self.assertTrue(page.is_hidden(key))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedAdd", "Enter")
                page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                select("#combinedForm")
                page.press("#combinedRun:enabled", "Enter")
                rows = page.locator("#combinedRows details[data-result]")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                self.assertIn("Early path terminator", rows.first.inner_text())
                self.assertIn("Invalid UTF-16LE", rows.last.inner_text())
                self.assertIn("Zero FILETIME", rows.last.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.locator("summary").press("Enter")
                rows.first.locator(".mergeEvidence").wait_for()
                self.assertIn(digest, rows.first.inner_text())
                self.assertTrue(rows.first.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_ntfs_reparse_points(self):
        from tests.test_ntfs_links import build, link, TARGET, LABEL, DIGEST as digest
        from strata.sample import wide

        root = self.case_file.parent
        first = build(root, "reparse", link(reverse=True))
        second = build(root, "mount", link(mount=True, label="Other"))
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.type("ntfs")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#filters [name=activity]"), "ntfs-links")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=ntfs-links"]')
                button = page.locator("#results button.event")
                self.assertIn(TARGET, button.inner_text())
                button.press("Enter")
                record = page.locator("#record[open]")
                for label in ("NTFS reparse point", "Path buffer offset", LABEL, "Print name", digest):
                    self.assertIn(label, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedAdd", "Enter")
                page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("junction")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "ntfs-links")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(1).wait_for()
                self.assertIn(LABEL, rows.first.inner_text())
                self.assertIn("Mount point / junction", rows.last.inner_text())
                self.assertIn("2 rows with same bytes", rows.last.inner_text())
                for item in rows.locator("summary").all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.first.locator("summary").press("Enter")
                for term in (digest, "A × 1 · B × 1", "Reparse SHA-256", "MFT stream"):
                    self.assertIn(term, rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.get_by_role("button", name="Filter by target SHA-256").press("Enter")
                self.assertEqual(page.input_value("#traceValue"), digest)
                page.wait_for_selector("#inventoryTitle:has-text('2 records')")
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#trace"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    for value in (wide(TARGET).hex().encode(), digest.encode(), b"Path buffer offset", b"Reparse SHA-256"):
                        self.assertIn(value, data)
                rows.first.locator("summary").press("Enter")
                rows.first.get_by_role("button", name="Open record in case A").press("Enter")
                record.wait_for()
                self.assertIn("Reparse SHA-256", record.inner_text())

    def test_apfs_symbolic_links(self):
        from hashlib import sha256
        from tests.test_apfs_links import build, sample, sample_ext4, TARGET

        root = self.case_file.parent
        first = build(root, sample.symlink(), "apfs-links")
        second = build(root, sample_ext4.symlink(), "linux-links")
        digest = sha256(TARGET).hexdigest()
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.type("symbolic")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#filters [name=activity]"), "disk-links")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=disk-links"]')
                button = page.locator("#results button.event")
                self.assertIn(TARGET.decode(), button.inner_text())
                button.press("Enter")
                record = page.locator("#record[open]")
                for label in ("APFS attribute", "Target container byte", "NUL", "Checkpoint XID", digest):
                    self.assertIn(label, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedAdd", "Enter")
                page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("apfs symlink")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "disk-links")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(1).wait_for()
                self.assertIn("Embedded xattr", rows.first.inner_text())
                self.assertIn("2 rows with same bytes", rows.last.inner_text())
                for item in rows.locator("summary").all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.first.locator("summary").press("Enter")
                for term in (digest, "A × 1 · B × 1", "Attribute SHA-256", "APFS container partition"):
                    self.assertIn(term, rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.get_by_role("button", name="Filter by target SHA-256").press("Enter")
                self.assertEqual(page.input_value("#traceValue"), digest)
                page.wait_for_selector("#inventoryTitle:has-text('2 records')")
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#trace"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    for value in (TARGET, digest.encode(), b"Target container byte", b"Target volume byte"):
                        self.assertIn(value, data)
                rows.first.locator("summary").press("Enter")
                rows.first.get_by_role("button", name="Open record in case A").press("Enter")
                record.wait_for()
                self.assertIn("com.apple.fs.symlink", record.inner_text())

    def test_ext4_symbolic_links(self):
        from hashlib import sha256
        from tests.test_ext4_links import build, sample, LONG, LINK

        root = self.case_file.parent
        first = build(root, "short-link", sample.symlink(b"../<local>\xff%"))
        second = build(root, "block-link", sample.symlink(LONG))
        digest = sha256(LONG).hexdigest()
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)

                def select(form):
                    page.press(form+" [name=activity]+.ftChoice", "Enter")
                    page.keyboard.type("ext4")
                    page.keyboard.press("Enter")
                    self.assertEqual(page.input_value(form+" [name=activity]"), "ext4-links")

                self.navigate(page, "timeline")
                select("#filters")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=ext4-links"]')
                button = page.locator("#results button.event")
                self.assertIn("Escaped target", button.inner_text())
                self.assertIn("../%3Clocal%3E%FF%25", button.inner_text())
                button.press("Enter")
                record = page.locator("#record[open]")
                for label in ("Symbolic link", "Relative", "Target volume byte", "18984", "Percent-escaped bytes"):
                    self.assertIn(label, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedAdd", "Enter")
                page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                select("#combinedForm")
                page.press("#combinedRun:enabled", "Enter")
                items = page.locator("#combinedRows details[data-result]")
                items.nth(1).wait_for()
                self.assertEqual(items.count(), 2)
                self.assertIn("Absolute target", page.inner_text("#combinedRows"))
                if not page.locator("#combinedControls").evaluate("e=>e.open"):
                    page.press("#combinedControls > summary", "Enter")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "ext4-links")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(1).wait_for()
                self.assertIn("Inode i_block", rows.first.inner_text())
                self.assertIn(LONG.decode(), rows.last.inner_text())
                for item in rows.locator("summary").all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.last.locator("summary").press("Enter")
                for term in (digest, LINK, LONG.hex(), "24576"):
                    self.assertIn(term, rows.last.inner_text())
                rows.last.get_by_role("button", name="Filter by target SHA-256").press("Enter")
                page.wait_for_selector("#inventoryTitle:has-text('1 record')")
                self.assertEqual(page.input_value("#traceValue"), digest)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#trace"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    for value in (LONG, digest.encode(), b"Target volume byte", b"Single extent"):
                        self.assertIn(value, data)
                    self.assertNotIn(b"local%3E", data)
                rows.first.locator("summary").press("Enter")
                rows.first.get_by_role("button", name="Open record in case B").press("Enter")
                record.wait_for()
                self.assertIn(digest, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_ext4_byte_names(self):
        from strata import sample_ext4

        image = self.case_file.parent / "byte-names.raw"
        image.write_bytes(sample_ext4.byte_name_image())
        dest = image.with_suffix(".sqlite")
        source, = case.build(image, dest)["sources"]
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 870})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "timeline")
                rows = page.locator("#results button.event")
                escaped = rows.filter(has_text="Escaped path")
                escaped.nth(3).wait_for()
                self.assertEqual(escaped.count(), 4)
                self.assertIn("bytes /%FF.log", escaped.first.inner_text())
                self.assertEqual(rows.filter(has_text="%FF.log").count(), 8)
                escaped.first.press("Enter")
                record = page.locator("#record[open]")
                for value in ("Directory name", "Non-UTF-8", "Name offset in directory", "ff2e6c6f67",
                              "Inode clock", "Percent-escaped bytes", source["sha256"]):
                    self.assertIn(value, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                record.get_by_label("Filter record fields").fill("ff2e6c6f67")
                self.assertIn("Name bytes (hex)", record.inner_text())
                record.get_by_label("Filter record fields").fill("")
                page.keyboard.press("Escape")
                record.wait_for(state="hidden")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.fill("#combinedForm input[name=q]", "bytes /%FF.log")
                page.press("#combinedRun:enabled", "Enter")
                results = page.locator("#combinedRows details")
                results.nth(3).wait_for()
                self.assertEqual(results.count(), 4)
                self.assertIn("Escaped path", results.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_ext4_clock_review(self):
        from strata import sample_ext4

        image = self.case_file.parent / "clock.raw"
        image.write_bytes(sample_ext4.clock_image())
        dest = image.with_suffix(".sqlite")
        case.build(image, dest)
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "timeline")
                rows = page.locator("#results button.event")
                creation = rows.filter(has_text="Whole seconds")
                creation.first.press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for value in ("Inode clock", "On-disk clock words", "Seconds word", "i_extra_isize", "field +144",
                              "2024-07-03T09:46:39Z", "Source SHA-256"):
                    self.assertIn(value, record.inner_text())
                self.assertNotIn("Extra word", record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                page.press("#eventFilters summary", "Enter")
                page.press("#filters [name=time_scope]+.ftChoice", "Enter")
                page.keyboard.press("End")
                page.keyboard.press("Enter")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="time_scope=undated"]')
                self.assertEqual(rows.count(), 3)
                self.assertEqual(rows.filter(has_text="All-zero creation field").count(), 1)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.filter(has_text="Invalid nanoseconds").first.press("Enter")
                record.wait_for()
                self.assertIn("0xee6b2800", record.inner_text())
                self.assertIn("extra +136", record.inner_text())
                record.get_by_label("Filter record fields").fill("epoch bits")
                self.assertIn("Epoch bits", record.inner_text())
                self.assertNotIn("Extra word", record.inner_text())
                record.get_by_label("Filter record fields").fill("")
                page.keyboard.press("Escape")
                record.wait_for(state="hidden")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.fill("#combinedForm input[name=q]", "/auth.log")
                page.press("#combinedRun:enabled", "Enter")
                results = page.locator("#combinedRows")
                results.get_by_text("Invalid nanoseconds", exact=True).first.wait_for()
                self.assertIn("Whole seconds", results.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_usn_v3_scoped_file_history(self):
        from tests.test_usn_v3 import FILE, PARENT, OTHER, USN, rename

        folder = self.case_file.parent / "journal"
        folder.mkdir()
        (folder / "$J").write_bytes(rename() + sample.usn3("other.txt", OTHER, FILE, USN+300))
        dest = folder.with_suffix(".sqlite")
        source, = case.build(folder, dest)["sources"]
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#eventFilters summary", "Enter")
                field = page.locator("#filters [name=usn_file_id]")
                field.fill(FILE.hex().upper())
                field.press("Enter")
                page.wait_for_selector('#json[href*="usn_file_id="]')
                rows = page.locator("#results button.event")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                self.assertIn("USN v3.0", rows.first.inner_text())
                self.assertIn(PARENT.hex(), rows.first.inner_text())
                self.assertTrue(rows.first.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.first.press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for text in (str(USN), FILE.hex(), PARENT.hex(), "stored byte order", source["sha256"]):
                    self.assertIn(text, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                record.locator("#pivot").press("Enter")
                page.wait_for_selector("#scopeFile")
                self.assertIn(FILE.hex(), page.locator("#detail .subject").inner_text())
                self.assertIn("one journal", page.locator("#detail .notice").inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#combinedMore summary", "Enter")
                page.fill("#combinedForm [name=usn_file_id]", FILE.hex())
                page.press("#combinedRun:enabled", "Enter")
                merged = page.locator("#combinedRows details")
                merged.nth(1).wait_for()
                self.assertEqual(merged.count(), 2)
                merged.first.locator("summary").first.press("Enter")
                merged.first.locator(".mergeEvidence").wait_for()
                for text in (FILE.hex(), PARENT.hex(), str(USN)):
                    self.assertIn(text, merged.first.inner_text())
                self.assertTrue(merged.first.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_disk_input_verification(self):
        import zipfile
        from hashlib import sha256
        from tests.test_images import mbr, ntfs

        root = self.case_file.parent
        raw = mbr(ntfs())
        archive = root / "archive.zip"
        member = root / "copy.dd"
        member.write_bytes(raw)
        wrong = root / "changed.dd"
        wrong.write_bytes(b"X"+raw[1:])
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("folder/disk.raw", raw)
        dest = root / "disk-check.sqlite"
        case.build(archive, dest)
        url = self.base+self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 840})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                self.open_disk_source(page)
                button = page.get_by_role("button", name="Verify extracted member…")
                button.press("Enter")
                dialog = page.locator("#diskCheck[open]")
                self.assertTrue(dialog.locator("#diskPath").evaluate("e=>document.activeElement===e"))
                self.assertEqual(page.input_value("#diskPath"), "")
                self.assertEqual(page.inner_text("#diskExpected"), sha256(raw).hexdigest())
                page.fill("#diskPath", str(member))
                page.press("#diskPath", "Enter")
                page.wait_for_selector("#diskStatus.matched")
                self.assertEqual(page.inner_text("#diskActual"), sha256(raw).hexdigest())
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("JSON", "CSV"):
                    with page.expect_download() as event:
                        page.press("#disk"+fmt, "Enter")
                    data = event.value.path().read_bytes()
                    self.assertIn(b"Extracted ZIP member", data)
                    self.assertNotIn(member.name.encode(), data)
                page.fill("#diskPath", str(wrong))
                self.assertTrue(page.locator("#diskResults").is_hidden())
                self.assertIsNone(page.get_attribute("#diskJSON", "href"))
                page.press("#diskRun", "Enter")
                page.wait_for_selector("#diskStatus.warning")
                self.assertIn("SHA-256 differs", page.inner_text("#diskStatus"))
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.assertTrue(button.evaluate("e=>document.activeElement===e"))
                page.get_by_role("button", name="Verify input 1…").press("Enter")
                self.assertEqual(page.input_value("#diskPath"), "")
                self.assertEqual(page.inner_text("#diskScope"), "Physical input 1 of 1")
                page.fill("#diskPath", str(archive))
                page.press("#diskRun", "Enter")
                page.wait_for_selector("#diskStatus.matched")
                self.assertEqual(page.inner_text("#diskActual"), sha256(archive.read_bytes()).hexdigest())
                page.press("#diskClose", "Enter")
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_history_switch_hides_stale_record_and_export(self):
        with closing(self.browser.new_page(viewport={"width": 1366, "height": 850})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(8000)
            page.goto(self.url)
            page.wait_for_selector("#scopeFile")
            pending = []
            page.route("**/history?*", lambda r: pending.append(r))
            files = page.locator("#files button.file")
            with page.expect_request("**/history?*"):
                files.nth(1).press("Enter")
            self.assertEqual(page.locator("#detail .subject, #detail [data-record], #scopeFile").count(), 0)
            page.wait_for_selector("#detail [role=status]")
            self.assertEqual(len(pending), 1)
            with page.expect_request("**/history?*"):
                files.nth(2).press("Enter")
            page.wait_for_selector("#detail [role=status]")
            self.assertEqual(len(pending), 2)
            pending[1].continue_()
            page.wait_for_selector("#scopeFile")
            expected = page.inner_text("#detail .subject")
            self.assertIn(files.nth(2).locator("strong").inner_text(), expected)
            with page.expect_response("**/history?*"):
                pending[0].continue_()
            page.evaluate("()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))")
            self.assertEqual(page.inner_text("#detail .subject"), expected)
            with page.expect_request("**/history?*"):
                files.first.press("Enter")
            page.wait_for_selector("#detail [role=status]")
            pending[2].abort()
            page.wait_for_selector("#detail [role=alert]")
            self.assertEqual(page.locator("#detail .subject, #detail [data-record], #scopeFile").count(), 0)

    def test_window_source_counts(self):
        from strata import sample_unix

        root = self.case_file.parent
        src, dest = root / "unix", root / "window.sqlite"
        for i in range(12):
            seconds = ("00:00.000000001", "02:00") if not i else ("03:00",)
            sample_unix.put(src, f"OMIT_{i}/auth.log", b"".join(
                f"2025-01-01T12:{s}Z lab sshd[11]: Accepted publickey for River from 192.0.2.9 port 2134 ssh2\n"
                .encode("ascii") for s in seconds))
        case.build(src, dest)
        url = self.base+self.app.register(dest)
        start, end = "2025-01-01T12:00", "2025-01-01T12:01"
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 870})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                self.assertEqual(page.inner_text("#assessment"), "")
                page.fill("#from", start)
                self.assertTrue(page.is_disabled("#countWindow"))
                page.fill("#to", end)
                page.press("#countWindow", "Enter")
                results = page.locator("#windowResults")
                results.wait_for()
                self.assertIn("1 record in 1 of 12 sources", page.inner_text("#windowStatus"))
                self.assertIn("12:00:00.000000001Z", results.inner_text())
                self.assertEqual(page.locator("#windowRows article").count(), 10)
                self.assertTrue(results.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                page.press("#windowNext", "Enter")
                self.assertEqual(page.locator("#windowRows article").count(), 2)
                self.assertEqual(page.evaluate("document.activeElement.id"), "windowStatus")
                page.press("#windowPrev", "Enter")
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#window"+fmt, "Enter")
                    body = saved.value.path().read_bytes()
                    self.assertNotIn(b"OMIT_", body)
                    self.assertNotIn(b"River", body)
                    rows = (json.loads(body)["sources"] if fmt == "JSON" else
                            list(csv.DictReader(io.StringIO(body.decode("utf-8-sig")))))
                    self.assertEqual(len(rows), 12)
                    self.assertEqual(sum(int(r["count"]) for r in rows), 1)
                action = page.locator("#windowRows button")
                sid = action.get_attribute("data-window-source")
                action.press("Enter")
                page.wait_for_selector(f'#json[href*="source_id={sid}"]')
                self.assertEqual(page.input_value("#start"), start)
                self.assertEqual(page.input_value("#end"), end)
                self.assertEqual(page.locator("#results button.event").count(), 1)
                with page.expect_download() as saved:
                    page.press("#json", "Enter")
                row, = json.loads(saved.value.path().read_bytes())["records"]
                self.assertEqual(row["source_id"], sid)
                self.assertEqual(row["sha256"], rows[0]["sha256"])
                self.assertTrue(row["locator"])
                page.press("#backToInput", "Enter")
                self.assertTrue(action.evaluate("e=>document.activeElement===e"))
                page.fill("#from", end)
                self.assertTrue(results.is_hidden())
                self.assertIsNone(page.get_attribute("#windowCSV", "href"))
                page.press("#countWindow", "Enter")
                results.wait_for()
                self.assertIn("Gap between observations", results.inner_text())
                self.assertIn("0 records", page.inner_text("#windowStatus"))
                page.fill("#to", start)
                self.assertTrue(page.is_disabled("#countWindow"))
                self.assertTrue(page.is_disabled("#viewWindow"))
                self.assertIn("end of the window", page.inner_text("#assessment"))
                page.press("#clear", "Enter")
                self.assertTrue(page.is_enabled("#viewWindow"))
                self.assertTrue(page.is_disabled("#countWindow"))
                self.assertEqual(page.inner_text("#assessment"), "")

    def test_review_one_indexed_source(self):
        import csv
        from io import StringIO

        with closing(manager.readonly(self.case_file)) as db:
            sid, = db.execute("SELECT source_id FROM events WHERE id=?", (self.record,)).fetchone()
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="USN Journal").first.press("Enter")
                action = page.locator(f'button[data-review-source="{sid}"]')
                action.focus()
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                action.press("Enter")
                scope = page.locator("#sourceScope")
                page.wait_for_selector(f'#json[href*="source_id={sid}"]')
                self.assertIn(f"Source {sid} ·", scope.inner_text())
                self.assertTrue(page.is_disabled("#kind"))
                self.assertTrue(page.locator("#match").evaluate("e=>document.activeElement===e"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.fill("#match", "precision.txt")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector("#results button.event:only-of-type")
                self.assertEqual(page.locator("#results button.event").count(), 1)
                for fmt in ("csv", "json"):
                    with page.expect_download() as download:
                        page.press("#"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    if fmt == "csv":
                        row, = csv.DictReader(StringIO(data.decode("utf-8-sig")))
                    else:
                        export = json.loads(data)
                        self.assertEqual(export["filters"]["source_id"], str(sid))
                        row, = export["records"]
                    self.assertEqual((str(row["id"]), row["source_id"]), (str(self.record), str(sid)))
                page.press("#results button.event", "Enter")
                self.assertIn("Case source ID", page.inner_text("#record[open]"))
                page.keyboard.press("Escape")
                page.press("#reviewPage", "Enter")
                page.wait_for_selector("#aiRows button")
                self.assertIn(f"Case source {sid}.", page.inner_text("#aiSummary"))
                preview, = json.loads(page.text_content("#aiJSON"))["records"]
                self.assertEqual(preview["id"], self.record)
                self.assertNotIn("source_id", preview)
                self.assertTrue(page.is_disabled("#aiSubmit"))
                self.navigate(page, "timeline")
                self.assertEqual(page.locator("#selectedFilters button").count(), 1)
                page.press('[data-remove-filter="q"]', "Enter")
                page.wait_for_selector(f'#json[href*="source_id={sid}"]:not([href*="q="])')
                self.assertTrue(page.is_disabled("#kind"))
                self.assertTrue(page.is_hidden("#timelineSelection"))
                page.press("#backToInput", "Enter")
                self.assertTrue(action.evaluate("e=>document.activeElement===e"))
                action.press("Enter")
                page.wait_for_selector(f'#json[href*="source_id={sid}"]')
                page.press("#removeLogScope", "Enter")
                page.wait_for_selector('#json:not([href*="source_id="])')
                self.assertTrue(scope.is_hidden())
                self.assertEqual(page.input_value("#kind"), "")
                self.assertTrue(page.is_enabled("#kind"))

    def test_folder_scan_review(self):
        from tests.test_folder_coverage import mixed
        import csv
        source = self.case_file.parent / "mixed"
        mixed(source)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 840})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.base)
                page.locator("#libNew").wait_for(state="visible")
                for selector in ("#libNew", "#folder", "#typePath"):
                    page.press(selector, "Enter")
                page.fill("#sourcePath", str(source))
                page.press("#inspect", "Enter")
                status = page.locator("#volumes")
                status.locator(".folderNotice").first.wait_for()
                self.assertIn("3 unrecognized", status.inner_text())
                self.assertIn("FSEvents", status.inner_text())
                self.assertNotIn("OMIT_", status.inner_text())
                self.assertTrue(status.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#name", f"Folder review {width}")
                page.press("#create", "Enter")
                page.wait_for_selector("#view")
                self.assertIn("3 entries outside selection", page.inner_text("#jobMessage"))
                page.press("#view", "Enter")
                page.locator("#scanNotes p").first.wait_for(state="attached")
                self.navigate(page, "coverage")
                panel = page.locator("#folderScan")
                panel.wait_for()
                self.assertIn("3 unrecognized", panel.inner_text())
                self.assertIn("0 with issues", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    link = panel.get_by_role("link", name="Download folder counts as " + fmt)
                    with page.expect_download() as event:
                        link.press("Enter")
                    payload = event.value.path().read_text()
                    self.assertNotIn("OMIT_", payload)
                    scan = json.loads(payload) if fmt == "JSON" else next(csv.DictReader(payload.splitlines()))
                    self.assertEqual(int(scan["entries"]), 6)
                    self.assertEqual(int(scan["unrecognized"]), 3)
                    rejected = page.evaluate("async u=>(await fetch(u+'?kind=missing')).status",
                                             link.get_attribute("href"))
                    self.assertEqual(rejected, 400)

    def test_ext4_import_and_volume_switch(self):
        from strata import sample_ext4, sample_tasks
        from tests.test_images import mbr, ntfs

        source = self.case_file.parent / "volumes.raw"
        source.write_bytes(mbr(ntfs(), sample_ext4.image()))
        memory = next(sample_tasks.folders(self.case_file.parent))
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 810})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.base)
                page.click("#libNew")
                page.click("#typePath")
                page.fill("#sourcePath", str(source))
                page.click("#inspect")
                choices = page.locator("input[name=volume]")
                choices.first.wait_for()
                self.assertEqual(choices.count(), 2)
                self.assertIn("ext4 volume 2", page.locator("#volumes").inner_text())
                self.assertTrue(page.is_disabled("#create"))
                choices.first.check()
                self.assertTrue(page.is_visible("#commandPanel"))
                choices.last.press("Space")
                self.assertTrue(choices.last.is_checked())
                self.assertTrue(page.is_hidden("#commandPanel"))
                self.assertTrue(page.is_visible("#memoryPanel"))
                self.assertFalse(page.is_checked("#attachMemory"))
                self.assertTrue(page.locator("#volumes").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.press("#attachMemory", "Space")
                page.fill("#memoryPath", str(memory))
                page.press("#memoryInspect", "Enter")
                page.locator("#memoryFiles input").press("Space")
                self.assertTrue(page.locator("#memoryOptions").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#name", f"Linux {width}")
                page.click("#create")
                page.wait_for_selector("#view")
                self.assertIn("14 records", page.locator("#jobMessage").inner_text())
                if width == 320:
                    page.click("#reset")
                    # Let the manager finish dismissing the job before this page closes.
                    page.locator("#job").wait_for(state="hidden")

    def check_native_export(self, button, name, fmt, payload):
        # Exercise the Mac handler contract and compare bytes with the real
        # browser download from the same selection. No native file paths in JS.
        button.page.evaluate("""() => {
            window.webkit={messageHandlers:{saveSelection:{postMessage:async body=>{
              window.sent=body;
              return true;
            }}}};
        }""")
        try:
            button.press("Enter")
            status = button.locator("..").locator("[role=status]")
            status.filter(has_text="Selection saved").wait_for()
            self.assertEqual(button.page.evaluate("window.sent"),
                             dict(name=name, format=fmt, text=payload.decode("utf-8")))
            button.page.evaluate("()=>{window.webkit.messageHandlers.saveSelection.postMessage=async()=>false}")
            button.press("Enter")
            status.filter(has_text="Save cancelled").wait_for()
            button.page.evaluate("()=>{window.webkit.messageHandlers.saveSelection.postMessage=async()=>{throw Error()}}")
            button.press("Enter")
            status.filter(has_text="Could not save").wait_for()
            self.assertTrue(button.page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
        finally:
            button.page.evaluate("delete window.webkit; delete window.sent")

    def test_combined_case_counts(self):
        from strata import sample_unix

        paths = []
        for i, (hour, n) in enumerate((("01", 90), ("02", 3), ("03", 1))):
            root = self.case_file.parent
            dest = root / f"counts{i}.sqlite"
            line = f"2025-01-01T{hour}:00:00.000000001Z lab sshd[11]: Accepted publickey for River from 192.0.2.9 port 2134 ssh2\n"
            sample_unix.put(root/f"logs{i}", "auth.log", line.encode("ascii")*n)
            case.build(root/f"logs{i}", dest, title="OMIT_TITLE")
            paths.append(dest)
        url = self.base+self.app.register(paths[0])
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                for peer in paths[1:]:
                    page.fill("#combinedPath", str(peer))
                    page.press("#combinedAdd", "Enter")
                    page.wait_for_selector("#combinedRun:enabled")
                page.fill("#combinedForm input[name=end]", "2025-01-01T02:00")
                page.press("#combinedRun", "Enter")
                page.locator("#combinedCount:visible").press("Enter")
                cards = page.locator("#countCases article")
                cards.last.wait_for()
                self.assertEqual(cards.count(), 3)
                self.assertIn("93 matches across all pages", page.inner_text("#countStatus"))
                self.assertIn("No matches", cards.last.inner_text())
                self.assertIn("Position 91", cards.nth(1).inner_text())
                self.assertIn(".000000001Z", cards.nth(1).inner_text())
                self.assertTrue(cards.locator("time").evaluate_all(
                    "els=>els.every(e=>e.offsetHeight<=2*parseFloat(getComputedStyle(e).lineHeight)+1)"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.assertTrue(page.locator("#combinedCounts").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("Csv", "Json"):
                    with page.expect_download() as saved:
                        page.press("#count"+fmt, "Enter")
                    raw = saved.value.path().read_bytes()
                    self.assertNotIn(b"OMIT_", raw)
                    self.assertNotIn(b"auth.log", raw)
                    rows = (json.loads(raw)["cases"] if fmt == "Json" else
                            list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))))
                    self.assertEqual([int(row["total"]) for row in rows], [90, 3, 0])
                cards.nth(1).locator('[data-count-point="first"]').press("Enter")
                target = page.locator('#combinedRows [data-result="15"][open]')
                target.locator(".mergeEvidence").wait_for()
                self.assertTrue(target.locator("summary").evaluate("e=>document.activeElement===e"))
                self.assertIn("Open record in case B", target.inner_text())
                self.assertIn("R1", target.locator("summary").inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                target.get_by_role("button", name="Back to counts").press("Enter")
                self.assertTrue(cards.nth(1).locator('[data-count-point="first"]').evaluate(
                    "e=>document.activeElement===e"))
                cards.nth(0).locator('[data-count-point="first"]').press("Enter")
                page.locator('#combinedRows [data-result="0"][open] .mergeEvidence').wait_for()
                page.press("#combinedCount", "Enter")
                self.assertTrue(page.is_hidden("#combinedCounts"))
                page.press("#combinedCount", "Enter")
                self.assertIn("93 matches", page.inner_text("#countStatus"))
                page.press("#combinedControls>summary", "Enter")
                page.fill("#combinedForm input[name=q]", "absent-string")
                self.assertTrue(page.is_hidden("#combinedCounts"))
                self.assertIsNone(page.get_attribute("#countJson", "href"))
                page.press("#combinedRun", "Enter")
                page.press("#combinedCount:visible", "Enter")
                page.locator("#countStatus").filter(has_text="0 matches across all pages").wait_for()
                self.assertEqual(cards.count(), 3)
                self.assertEqual(cards.locator("button").count(), 0)
                page.locator("#combinedCases button[data-remove]").last.press("Enter")
                self.assertIsNone(page.get_attribute("#countCsv", "href"))
                self.assertEqual(cards.count(), 0)

    def test_jump_list_clock_evidence(self):
        from tests.test_link_clocks import NAME, TICKS, automatic

        root = self.case_file.parent
        paths = []
        for i in range(2):
            folder = root / f"links{i}"
            folder.mkdir()
            (folder / NAME).write_bytes(automatic(TICKS+i))
            if not i:
                (folder / "b.automaticDestinations-ms").write_bytes(automatic(0))
            paths.append(root / f"links{i}.sqlite")
            case.build(folder, paths[-1], title=f"List {i+1}")
        url = self.base + self.app.register(paths[0])
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 912})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "timeline")
                buttons = page.locator("#results button.event")
                buttons.filter(has_text="Entry time unavailable").wait_for()
                buttons.filter(has_text="DestList modified").press("Enter")
                dialog = page.locator("#record[open]")
                dialog.wait_for()
                entry = dialog.locator(".recordGroup").filter(has_text="Entry clock")
                target = dialog.locator(".recordGroup").filter(has_text="Target clocks")
                for value in (str(TICKS), "132", "2020-01-01T00:00:00.0000007Z"):
                    self.assertIn(value, entry.inner_text())
                for value in (str(TICKS-1), "Zero · unavailable", str(TICKS+1), "creation +28"):
                    self.assertIn(value, target.inner_text())
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                entry.scroll_into_view_if_needed()
                dialog.get_by_role("searchbox").fill("DestList FILETIME")
                self.assertTrue(target.is_hidden())
                self.assertIn(str(TICKS), entry.inner_text())
                page.keyboard.press("Escape")
                if dialog.is_visible():
                    page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(paths[1]))
                page.press("#combinedAdd", "Enter")
                page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                page.press("#combinedRun:enabled", "Enter")
                page.wait_for_selector("#combinedReview")
                rows = page.locator("#combinedRows details[data-result]")
                self.assertIn("Entry time unavailable", rows.last.locator("summary").first.inner_text())
                for i in range(2):
                    rows.nth(i).locator("summary").first.press("Enter")
                    rows.nth(i).locator("[data-compare-time]").press("Enter")
                panel = page.locator("#combinedTimes")
                self.assertTrue(panel.locator("h2").evaluate("e=>e===document.activeElement"))
                self.assertIn("+0.000000100 s", panel.inner_text())
                panel.locator("summary").first.press("Enter")
                for value in (str(TICKS), "DestList FILETIME offset", "Source SHA-256", "Target access FILETIME"):
                    self.assertIn(value, panel.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("json", "csv"):
                    with page.expect_download() as event:
                        panel.get_by_role("button", name="Export time comparison as "+fmt.upper()).press("Enter")
                    blob = event.value.path().read_bytes()
                    self.check_native_export(panel.locator('[data-format="'+fmt+'"]'), "time-comparison", fmt, blob)
                    self.assertNotIn(b"Schedule.xlsx", blob)
                    if fmt == "json":
                        clocks = [r["clock"] for r in json.loads(blob)["records"]]
                    else:
                        clocks = [json.loads(r["clock"]) for r in csv.DictReader(io.StringIO(blob.decode("utf-8-sig")))]
                    self.assertEqual([c["DestList FILETIME"] for c in clocks], [str(TICKS), str(TICKS+1)])
                    self.assertEqual(clocks[0]["Target creation FILETIME"], str(TICKS-1))

    def test_combined_time_comparison(self):
        from tests.test_transcript_zones import FILENAME, ZONE, transitions

        root = self.case_file.parent
        folder = root / "transcripts"
        folder.mkdir()
        (folder / FILENAME).write_bytes(transitions())
        source = root / "zone.sqlite"
        case.build(folder, source, transcript_zone=ZONE, title="Synthetic <clock>")
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 890})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(6500)
                page.goto(self.base + self.app.register(source))
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.press("#combinedRun:enabled", "Enter")
                page.wait_for_selector("#combinedReview")
                panel = page.locator("#combinedTimes")
                rows = page.locator("#combinedRows details[data-result]")

                def select(row):
                    row.locator("summary").first.press("Enter")
                    row.locator("[data-compare-time]").press("Enter")

                select(rows.first)
                self.assertIn("Select another record", panel.inner_text())
                page.press("#combinedNext", "Enter")
                page.wait_for_selector("#combinedReview")
                self.assertTrue(panel.is_visible())
                select(rows.first)
                self.assertIn("Difference unavailable", panel.inner_text())
                self.assertTrue(panel.locator("h2").evaluate("e=>e===document.activeElement"))
                panel.locator("[data-remove-time]").last.press("Enter")
                page.press("#combinedPrev", "Enter")
                page.wait_for_selector("#combinedReview")
                select(rows.filter(has_text="Ambiguous").first)
                panel.locator("summary").last.press("Enter")
                for value in ("UTC candidate 1", "UTC candidate 2", ZONE, "20251102013000", "Source SHA-256"):
                    self.assertIn(value, panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                panel.locator("[data-remove-time]").last.press("Enter")
                self.assertEqual(rows.first.locator("summary").count(), 1)
                select(rows.nth(1))
                self.assertIn("+1.000000000 s", panel.inner_text())
                panel.locator("[data-swap]").press("Enter")
                self.assertIn("-1.000000000 s", panel.inner_text())
                panel.locator("summary").first.press("Enter")
                self.assertIn("Synthetic <clock>", panel.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("json", "csv"):
                    with page.expect_download() as event:
                        panel.get_by_role("button", name="Export time comparison as "+fmt.upper()).press("Enter")
                    self.assertEqual(event.value.suggested_filename, "STRATA-time-comparison."+fmt)
                    payload = event.value.path().read_bytes()
                    self.check_native_export(panel.locator('[data-format="'+fmt+'"]'), "time-comparison", fmt, payload)
                    for marker in (b"20250309015959", b"20250309030000", b"-1.000000000", ZONE.encode()):
                        self.assertIn(marker, payload)
                    self.assertNotIn(b"DO-NOT-RETAIN", payload)
                    if fmt == "json":
                        output = json.loads(payload)
                        self.assertEqual([r["id"] for r in output["records"]], [3, 1])
                        self.assertTrue(all("note" not in row and "path" not in row for row in output["records"]))
                    else:
                        records = list(csv.DictReader(io.StringIO(payload.decode("utf-8-sig"))))
                        self.assertEqual([r["difference_seconds"] for r in records], ["-1.000000000"] * 2)
                        self.assertEqual([json.loads(r["clock"])["UTC offset"] for r in records], ["-04:00", "-05:00"])
                page.locator("#combinedControls > summary").press("Enter")
                page.fill("#combinedForm input[name=q]", "precision.txt")
                self.assertTrue(panel.is_hidden())
                page.press("#combinedRun:enabled", "Enter")
                page.wait_for_selector("#combinedReview")
                self.assertEqual(rows.count(), 1)
                self.assertTrue(panel.is_hidden())

    def test_combined_compare_findings_with_same_local_id(self):
        notebook.Notebook(self.case_file.parent).save(self.other, self.record, "OMIT second note")
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 890})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(6500)
                page.goto(self.url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.fill("#combinedForm input[name=q]", "precision.txt")
                page.press("#combinedForm [name=scope]+.ftChoice", "Enter")
                page.keyboard.press("s")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#combinedForm [name=scope]"), "findings")
                page.press("#combinedRun:enabled", "Enter")
                page.wait_for_selector("#combinedReview")
                panel = page.locator("#combinedTimes")
                rows = page.locator("#combinedRows details[data-result]")
                self.assertEqual(rows.count(), 2)
                for row in rows.all():
                    row.locator("summary").first.press("Enter")
                    row.locator("[data-compare-time]").press("Enter")
                self.assertEqual(rows.locator('[data-compare-time][aria-pressed="true"]').count(), 2)
                for marker in ("0.000000000 s", "cannot establish event order", "Matching source hashes"):
                    self.assertIn(marker, panel.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                with page.expect_download() as event:
                    panel.locator('[data-format="json"]').press("Enter")
                payload = event.value.path().read_bytes()
                for marker in (b"precision.txt", b"Check the locator", b"OMIT second note"):
                    self.assertNotIn(marker, payload)
                output = json.loads(payload)
                self.assertEqual([(r["case"], r["id"]) for r in output["records"]],
                                 [("A", self.record), ("B", self.record)])
                panel.locator("[data-clear]").press("Enter")
                self.assertTrue(panel.is_hidden())
                self.assertEqual(page.evaluate("document.activeElement.id"), "combinedStatus")
                self.assertEqual(rows.locator('[data-compare-time][aria-pressed="false"]').count(), 2)

    def test_gpt_checks(self):
        self.check_gpt_case(overlap=False)

    def test_gpt_partition_overlap(self):
        self.check_gpt_case(overlap=True)

    def check_gpt_case(self, overlap):
        from strata import sample_ext4, sample_gpt

        src = self.case_file.parent / "disk.raw"
        raw = sample_gpt.disk(sample_ext4.image(), overlap=overlap)
        if not overlap:
            raw[1024+56] ^= 1
        src.write_bytes(raw)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base)
                page.press("#libNew", "Enter")
                page.press("#typePath", "Enter")
                page.fill("#sourcePath", str(src))
                page.press("#inspect", "Enter")
                status = page.locator("#volumes .gptCheck summary")
                status.press("Enter")
                self.assertIn("Review required", status.inner_text())
                issue = "Overlapping ranges" if overlap else "CRC-32 mismatch"
                self.assertIn(issue, page.inner_text("#volumes"))
                rows = page.locator("#volumes .gptRow")
                self.assertEqual(rows.count(), 4)
                inspected = rows.all_inner_texts()
                self.assertIn("Byte 1024", inspected[1])
                self.assertIn("Matched" if overlap else "Mismatch", inspected[1])
                slots = page.locator("#volumes .gptSlots")
                self.assertEqual(slots.count(), 2)
                layout = slots.all_inner_texts()
                if overlap:
                    self.assertIn("2 of 128 slots used", layout[0])
                    self.assertIn("Slot 3 at byte 1280", layout[0])
                    self.assertIn("Shared LBA 289", layout[0])
                    self.assertIn("Slot 3 at byte 148736", layout[1])
                    self.assertIn("Overlapping ranges", layout[1])
                for panel in slots.all():
                    self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                status.press("Space")
                self.assertFalse(rows.first.is_visible())
                page.fill("#name", f"GPT {width}")
                page.press("#create", "Enter")
                page.press("#view:visible", "Enter")
                self.navigate(page, "coverage")
                saved = page.locator("#provenance .gptCheck summary")
                saved.press("Space")
                self.assertIn("Overlapping ranges" if overlap else "Entry arrays differ", page.inner_text("#provenance"))
                self.assertEqual(page.locator("#provenance .gptSlots").all_inner_texts(), layout)
                self.assertEqual(page.locator("#provenance .gptRow").all_inner_texts(), inspected)
                self.assertTrue(page.locator("#provenance").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                saved.press("Enter")
                self.assertFalse(page.locator("#provenance .gptRow").first.is_visible())
        self.assertEqual(src.read_bytes(), raw)

    def test_disk_range_comparison(self):
        from hashlib import sha256
        from strata import sample_ext4
        from tests.test_images import mbr, ntfs

        root = self.case_file.parent
        src, copy, peer = root/"OMIT_disk.dd", root/"OMIT_slice.dd", root/"peer.sqlite"
        raw = bytes(sample_ext4.image())
        src.write_bytes(mbr(ntfs(), raw))
        copy.write_bytes(raw)
        digest = sha256(raw).hexdigest()
        case.build(copy, peer, hash_disk_range=True)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base)
                page.press("#libNew", "Enter")
                page.press("#typePath", "Enter")
                page.fill("#sourcePath", str(src))
                page.press("#inspect", "Enter")
                choices = page.locator("input[name=volume]")
                choices.first.wait_for()
                option = page.get_by_role("checkbox", name="Hash selected disk range")
                self.assertTrue(page.is_hidden("#rangePanel"))
                choices.first.press("Space")
                self.assertFalse(option.is_checked())
                self.assertIn("NTFS", page.inner_text("#rangeHelp"))
                option.press("Space")
                choices.first.press("ArrowDown")
                self.assertFalse(option.is_checked())
                option.press("Space")
                self.assertIn("ext4", page.inner_text("#rangeHelp"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                page.fill("#name", f"Disk range {width}")
                page.press("#create", "Enter")
                page.press("#view:visible", "Enter")
                self.navigate(page, "coverage")
                source = self.open_disk_source(page)
                self.assertIn(digest, source.inner_text())
                self.assertTrue(source.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                button = page.get_by_role("button", name="Verify range copy…")
                button.press("Enter")
                self.assertIn("69632", page.inner_text("#diskLabel"))
                self.assertEqual(page.inner_text("#diskExpected"), digest)
                page.fill("#diskPath", str(copy))
                page.press("#diskRun", "Enter")
                page.wait_for_selector("#diskStatus.matched")
                self.assertTrue(page.locator("#diskCheck").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.assertTrue(button.evaluate("e=>document.activeElement===e"))
                self.navigate(page, "combined")
                if not page.is_visible("#combinedPath"):
                    page.press("#combinedRecent+.ftChoice", "Enter")
                    page.keyboard.press("End")
                    page.keyboard.press("Enter")
                page.fill("#combinedPath", str(peer))
                page.press("#combinedAdd", "Enter")
                page.press("#diskComparison>summary:visible", "Enter")
                page.press("#diskCompare", "Enter")
                panel = page.locator("#diskPairs")
                pair = panel.locator("article")
                pair.wait_for()
                self.assertIn("Disk hash · Different", pair.inner_text())
                self.assertIn("Range hash · Matched", pair.inner_text())
                self.assertIn("different disk offsets", pair.inner_text())
                panel.locator("summary").first.press("Enter")
                panel.locator("details[open]").get_by_text(digest, exact=False).first.wait_for()
                self.assertIn(digest, panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#diskCompare"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    self.assertIn(digest.encode(), data)
                    self.assertNotIn(b"OMIT_", data)

    def test_compare_gpt_warnings(self):
        from strata import sample_ext4, sample_gpt

        paths = []
        for label in ("clean", "overlap", "checksum"):
            source = self.case_file.parent / f"OMIT_{label}.raw"
            data = sample_gpt.disk(sample_ext4.image(), overlap=label == "overlap")
            if label == "checksum":
                data[1024+56] ^= 1
            source.write_bytes(data)
            path = source.with_suffix(".sqlite")
            case.build(source, path, title="OMIT_"+label, hash_disk_range=True)
            source.rename(source.with_suffix(".moved"))
            paths.append(path)
        url = self.base+self.app.register(paths[0])
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 950})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                for peer in paths[1:]:
                    page.fill("#combinedPath", str(peer))
                    page.press("#combinedAdd", "Enter")
                    page.wait_for_selector("#combinedRun:enabled")
                page.press("#diskComparison>summary:visible", "Enter")
                page.press("#diskCompare", "Enter")
                panel = page.locator("#diskPairs")
                rows = panel.locator("article")
                rows.nth(2).wait_for()
                self.assertIn("Review GPT checks in B, C", page.inner_text("#diskCompareStatus"))
                self.assertEqual(rows.filter(has_text="Range hash · Matched").count(), 3)
                self.assertIn("Case A · Checks passed", rows.first.inner_text())
                self.assertEqual(rows.last.locator("button").count(), 2)
                rows.first.get_by_role("button", name="Case B · Review required").press("Enter")
                b = panel.locator("details").nth(1)
                self.assertTrue(b.locator("summary").evaluate("e=>e===document.activeElement"))
                self.assertIn("Overlapping ranges · 2 slots affected", b.inner_text())
                rows.last.get_by_role("button", name="Case C · Review required").press("Enter")
                c = panel.locator("details").last
                self.assertIn("Primary entry array at byte 1024 · CRC-32 mismatch", c.inner_text())
                for el in [panel, b, c, *rows.all()]:
                    self.assertTrue(el.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.assertNotIn("OMIT_", panel.inner_text())
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#diskCompare"+fmt, "Enter")
                    raw = saved.value.path().read_bytes()
                    for token in (b"Overlapping ranges", b"CRC-32 mismatch", b"right_gpt", b"Review required"):
                        self.assertIn(token, raw)
                    self.assertNotIn(b"OMIT_", raw)
                page.locator("#combinedCases button").last.press("Enter")
                self.assertEqual(rows.count(), 0)
                self.assertIsNone(page.get_attribute("#diskCompareCSV", "href"))

    def test_compare_apfs_selections(self):
        from strata import sample_apfs

        src = self.case_file.parent / "OMIT_SOURCE.raw"
        src.write_bytes(sample_apfs.mixed_disk())
        paths = []
        for name, number in zip("abc", (1, 3, 3)):
            path = src.with_name(name+".sqlite")
            case.build(src, path, volume=number, title="Case "+name)
            paths.append(path)
        url = self.base+self.app.register(paths[0])
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 870})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                for peer in paths[1:]:
                    page.fill("#combinedPath", str(peer))
                    page.press("#combinedAdd", "Enter")
                    page.wait_for_selector("#combinedRun:enabled")
                page.press("#diskComparison>summary:visible", "Enter")
                page.press("#diskCompare", "Enter")
                panel = page.locator("#diskPairs")
                rows = panel.locator("article")
                rows.nth(2).wait_for()
                self.assertEqual(rows.filter(has_text="Disk hash · Matched").count(), 3)
                self.assertEqual(rows.filter(has_text="Different APFS volumes").count(), 2)
                self.assertIn("Same selection", rows.last.inner_text())
                self.assertIn("APFS slot and UUID match", rows.last.inner_text())
                panel.locator("summary").last.press("Enter")
                self.assertIn("APFS slot 1", panel.locator("details").last.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#diskCompare"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    for value in ("Same selection", "Different APFS volumes", "apfs_slot"):
                        self.assertIn(value.encode(), data)
                    for value in (sample_apfs.SECOND, sample_apfs.UUID_TEXT, "OMIT_SOURCE"):
                        self.assertNotIn(value.encode(), data)

    def test_compare_disk_inventories(self):
        import zipfile
        from hashlib import sha256
        from tests.test_images import mbr, ntfs

        raw = mbr(ntfs(), ntfs(99))
        root = self.case_file.parent
        src, archive = root/"example.dd", root/"archive.zip"
        src.write_bytes(raw)
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("image.raw", raw)
        first, peer = root/"volume-one.sqlite", root/"volume-two.sqlite"
        case.build(src, first, volume=1, title="First partition")
        case.build(archive, peer, volume=2, title="Second partition")
        url = self.base+self.app.register(first)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(peer))
                page.press("#combinedAdd", "Enter")
                page.locator("#diskComparison>summary:visible").press("Enter")
                page.press("#diskCompare", "Enter")
                panel = page.locator("#diskPairs")
                panel.locator("article").wait_for()
                self.assertIn("No shared inputs", panel.inner_text())
                self.assertIn("Disk hash · Matched", panel.inner_text())
                self.assertIn("Different ranges", panel.inner_text())
                b = panel.locator("details").last
                b.locator("summary").press("Enter")
                self.assertIn("NTFS volume 2", b.inner_text())
                self.assertIn(sha256(raw).hexdigest(), b.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#diskCompare"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    self.assertIn(sha256(raw).hexdigest().encode(), data)
                    self.assertNotIn(b"Second partition", data)
                    self.assertNotIn(b"image.raw", data)
                page.fill("#combinedForm input[name=q]", "no-matching-artifact")
                page.press("#combinedRun:enabled", "Enter")
                page.locator("#combinedStatus").filter(has_text="No records match").wait_for()
                self.assertIn("Disk hash · Matched", panel.inner_text())
                page.locator("#combinedCases button[data-remove]").press("Enter")
                self.assertTrue(page.is_hidden("#diskComparison"))
                self.assertIsNone(page.get_attribute("#diskCompareJSON", "href"))
                self.assertEqual(panel.locator("article").count(), 0)

    def test_narrow_ai_preview(self):
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 840})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.url)
                self.navigate(page, "timeline")
                page.press("#reviewPage:visible", "Enter")
                page.press("#aiCoverage:enabled", "Space")
                page.press("#aiCitations:enabled", "Space")
                page.press("#aiPreview:enabled", "Enter")
                page.wait_for_selector("#aiRaw[open] #aiJSON")
                before = json.loads(page.text_content("#aiJSON"))
                self.assertTrue(before["coverage"])
                page.press("#aiConsent:enabled", "Space")
                page.press("#aiChoose", "Enter")
                self.assertFalse(page.is_checked("#aiConsent"))
                self.assertTrue(page.is_disabled("#aiConsent"))
                self.assertTrue(page.is_disabled("#aiKeep"))
                self.assertTrue(page.is_hidden("#aiRaw"))
                self.assertTrue(page.locator("#aiPickRows input").first.evaluate("e=>e===document.activeElement"))
                page.keyboard.press("Space")
                page.press("#aiCancel", "Enter")
                self.assertEqual(before, json.loads(page.text_content("#aiJSON")))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                page.press("#aiChoose", "Enter")
                page.keyboard.press("Tab")
                page.keyboard.press("Space")
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.press("#aiKeep:enabled", "Enter")
                page.wait_for_selector("#aiRaw[open] #aiJSON")
                kept = json.loads(page.text_content("#aiJSON"))
                self.assertEqual(kept["records"], before["records"][1:2])
                self.assertEqual(kept["coverage"], [])
                self.assertFalse(page.is_checked("#aiCoverage"))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                self.assertTrue(page.is_hidden("#aiChoose"))
                self.assertTrue(page.locator("#aiSummary").evaluate("e=>e===document.activeElement"))
                page.press("#aiConsent:enabled", "Space")
                self.assertTrue(page.is_enabled("#aiSubmit"))
                page.press("#aiPreview", "Enter")
                page.wait_for_selector("#aiChoose:enabled")
                self.assertFalse(page.is_checked("#aiConsent"))
                self.assertEqual(json.loads(page.text_content("#aiJSON"))["records"], before["records"])

                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.fill("#combinedForm input[name=q]", "precision.txt")
                page.press("#combinedRun:enabled", "Enter")
                page.press("#combinedReview:visible", "Enter")
                page.press("#aiChoose:enabled", "Enter")
                page.locator("#aiPickRows input").last.press("Space")
                page.press("#aiKeep:enabled", "Enter")
                page.wait_for_selector("#aiRows .aiCombinedRow:only-child")
                kept = json.loads(page.text_content("#aiJSON"))
                self.assertEqual(kept["combined"]["case_counts"], {"B": 1})
                self.assertNotIn("source_group", kept["records"][0])
                self.assertNotIn("NaN", page.inner_text("#aiSummary"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.press("#aiRows button", "Enter")
                opened = page.locator("#combinedRows details[open]")
                opened.locator("button[data-open]").wait_for()
                self.assertIn("Open record in case B", opened.inner_text())
                self.assertTrue(opened.locator("summary").evaluate("e=>e===document.activeElement"))

    def test_private_link_limits(self):
        from http.client import HTTPConnection
        from urllib.parse import urlsplit

        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.url)
                self.navigate(page, "timeline")
                page.press("#reviewPage:visible", "Enter")
                page.wait_for_selector("#aiConsent:enabled")
                for name, initial, short in (("aiDuration", "900", "60"), ("aiCallLimit", "20", "1")):
                    page.press("#aiConsent:enabled", "Space")
                    self.assertTrue(page.is_enabled("#aiSubmit"))
                    self.assertEqual(page.input_value("#"+name), initial)
                    page.press("#"+name+" + .ftChoice", "Enter")
                    page.keyboard.press("Home")
                    page.keyboard.press("Enter")
                    self.assertEqual(page.input_value("#"+name), short)
                    self.assertFalse(page.is_checked("#aiConsent"))
                    self.assertTrue(page.is_disabled("#aiSubmit"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.press("#aiConsent", "Space")
                page.press("#aiSubmit:enabled", "Enter")
                page.wait_for_selector("#endLink")
                self.assertTrue(page.is_hidden("#aiLimits"))
                self.assertTrue(page.locator("#aiLinkTitle").evaluate("e=>e===document.activeElement"))
                self.assertIn("1 tool request left", page.inner_text("#agentState"))
                self.assertIn("1 tool request left", page.inner_text("#aiRemaining"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                endpoint = urlsplit(page.input_value("#aiURL"))
                self.assertTrue(endpoint.netloc == urlsplit(self.base).netloc and endpoint.path.startswith("/mcp/"))
                payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "strata_summary", "arguments": {}}}
                with closing(HTTPConnection("127.0.0.1", endpoint.port, timeout=5)) as conn:
                    conn.request("POST", endpoint.path, json.dumps(payload), {"Content-Type": "application/json"})
                    self.assertFalse(json.loads(conn.getresponse().read())["result"]["isError"])
                page.evaluate("window.dispatchEvent(new Event('pageshow'))")
                page.wait_for_selector("#endLink", state="hidden")
                self.assertTrue(page.is_hidden("#aiActions"))
                self.assertFalse(page.input_value("#aiURL") or page.input_value("#aiCommand"))
                self.assertIn("private link ended", page.inner_text("#aiSummary"))
                self.assertFalse(page.is_checked("#aiConsent"))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                page.press("#aiPreview", "Enter")
                page.wait_for_selector("#aiChoose:enabled")
                self.assertTrue(page.is_disabled("#aiSubmit"))
                page.press("#aiConsent", "Space")
                page.press("#aiSubmit", "Enter")
                page.wait_for_selector("#endLink")
                page.goto(self.base)
                page.wait_for_selector("#stopAgent")
                self.assertIn("1 tool request left", page.inner_text("#managerLinkStatus"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.press("#stopAgent", "Enter")
                page.wait_for_selector("#managerAgent", state="hidden")

    def test_masked_citation_review(self):
        from hashlib import sha256
        from tests.test_transcript_zones import FILENAME, transitions

        root = self.case_file.parent
        folder = root / "transcripts"
        folder.mkdir()
        raw = transitions()
        (folder / FILENAME).write_bytes(raw)
        first, second = root/"winter.sqlite", root/"summer.sqlite"
        case.build(folder, first, title="First reading", transcript_offset="-05:00")
        case.build(folder, second, title="Second reading", transcript_offset="-04:00")
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 940})) as page:
                blocked = []
                def local(route):
                    if route.request.url.startswith(self.base):
                        return route.continue_()
                    blocked.append(True)
                    route.abort()
                page.route("**/*", local)
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedAdd", "Enter")
                page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                page.press("#combinedRun:enabled", "Enter")
                page.press("#combinedReview:visible", "Enter")
                page.wait_for_selector("#aiChoose:enabled")
                self.assertFalse(page.is_checked("#aiCompareCitations"))
                self.assertTrue(page.is_hidden("#aiRepeated"))
                self.assertNotIn("citation_group", page.text_content("#aiJSON"))
                page.press("#aiConsent:enabled", "Space")
                page.press("#aiCompareCitations", "Space")
                self.assertFalse(page.is_checked("#aiConsent"))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                self.assertEqual(page.text_content("#aiJSON"), "")
                page.press("#aiPreview:enabled", "Enter")
                groups = page.locator("#aiRepeatedGroups article")
                groups.nth(5).wait_for()
                self.assertIn("Check differing times", groups.first.inner_text())
                self.assertIn("2 UTC readings", groups.first.inner_text())
                self.assertEqual(groups.first.locator("code").all_text_contents(),
                                 ["2025-03-09T05:59:59.0000000Z", "2025-03-09T06:59:59.0000000Z"])
                payload = page.text_content("#aiJSON")
                for hidden in (FILENAME, "Avery", "OMIT", "Second reading", sha256(raw).hexdigest(), "Byte offset"):
                    self.assertNotIn(hidden, payload)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.assertTrue(page.locator("#aiRepeatedGroups").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.press("#aiConsent:enabled", "Space")
                select = page.get_by_role("button", name="Select L2", exact=True)
                select.press("Enter")
                checked = page.locator("#aiPickRows input:checked")
                self.assertEqual(checked.count(), 2)
                self.assertTrue(checked.first.evaluate("e=>e===document.activeElement"))
                self.assertFalse(page.is_checked("#aiConsent"))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                page.press("#aiCancel", "Enter")
                self.assertTrue(select.evaluate("e=>e===document.activeElement"))
                self.assertEqual(page.text_content("#aiJSON"), payload)
                select.press("Enter")
                page.press("#aiKeep:enabled", "Enter")
                page.wait_for_selector("#aiRepeatedGroups article:only-child")
                kept = json.loads(page.text_content("#aiJSON"))
                self.assertEqual([r["citation_group"] for r in kept["records"]], ["L1", "L1"])
                self.assertNotIn("L2", json.dumps(kept))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                groups.first.locator("div button").filter(has_text="B ·").press("Enter")
                opened = page.locator("#combinedRows details[open]")
                opened.locator("button[data-open]").wait_for()
                self.assertIn("Second reading", opened.locator("summary").inner_text())
                self.assertTrue(opened.locator("summary").evaluate("e=>e===document.activeElement"))
                page.press("#combinedReview", "Enter")
                page.wait_for_selector("#aiChoose:enabled")
                self.assertFalse(page.is_checked("#aiCompareCitations"))
                self.assertEqual(groups.count(), 0)
                self.assertFalse(blocked)

    def test_combined_mcp_page(self):
        for width in (340, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.fill("#combinedForm input[name=q]", "precision.txt")
                page.press("#combinedRun:enabled", "Enter")
                page.wait_for_selector("#combinedReview")
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.press("#combinedReview", "Enter")
                page.wait_for_selector("#aiRows .aiCombinedRow")
                self.assertTrue(page.is_hidden("#aiProjection"))
                self.assertTrue(page.is_hidden("#aiConfig"))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                raw = page.locator("#aiJSON").text_content()
                self.assertNotIn("precision.txt", raw)
                self.assertNotIn("Second case", raw)
                a, b = json.loads(raw)["records"]
                self.assertEqual((a["case"], b["case"]), ("A", "B"))
                self.assertEqual((a["id"], b["id"]), (self.record, self.record))
                self.assertEqual((a["source_group"], b["source_group"]), ("S1", "S1"))
                page.press("#aiNearby > summary", "Enter")
                page.press("#aiAnchor + .ftChoice", "Enter")
                page.keyboard.press("End")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#aiAnchor"), "1")
                page.fill("#aiRadius", "0")
                page.press("#aiRadius", "Enter")
                hit = page.locator("#aiNearRows button")
                self.assertIn("Case A · R"+str(self.record), hit.inner_text())
                self.assertIn("0.000000000 s", hit.inner_text())
                self.assertIn("S1", hit.inner_text())
                self.assertIn("Case B · R", page.inner_text("#aiNearStatus"))
                self.assertNotIn("precision.txt", page.inner_text("#aiNearby"))
                self.assertFalse(page.is_checked("#aiConsent"))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                self.assertEqual(page.locator("#aiJSON").text_content(), raw)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.press("#aiConsent", "Space")
                self.assertTrue(page.is_enabled("#aiSubmit"))
                page.press("#aiSubmit", "Enter")
                page.wait_for_selector("#endLink")
                self.assertIn("Masked combined page", page.inner_text("#agentState"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                self.assertFalse(page.is_checked("#aiConsent"))
                page.locator("#aiRows button").last.press("Enter")
                opened = page.locator("#combinedRows details[open]")
                opened.locator("button[data-open]").wait_for()
                self.assertIn("Second case", opened.locator("summary").inner_text())
                self.assertIn("Open record in case B", opened.inner_text())
                self.assertTrue(opened.locator("summary").evaluate("e=>e===document.activeElement"))
                page.press("#combinedControls summary", "Enter")
                page.fill("#combinedForm input[name=q]", "other")
                self.assertEqual(page.locator("#aiJSON").text_content(), "")
                self.assertEqual(page.locator("#aiNearRows").text_content(), "")
                self.assertEqual(page.locator("#aiAnchor option").count(), 0)
                self.assertFalse(page.is_checked("#aiConsent"))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                self.assertTrue(page.is_hidden("#combinedReview"))
                self.assertTrue(page.is_visible("#endLink"))
                page.press("#endLink", "Enter")
                page.wait_for_selector("#endLink", state="hidden")
                self.assertEqual(page.input_value("#aiURL"), "")

    def test_preview_clock_coverage(self):
        from tests.test_combined_mcp import DATED, UNDATED

        root = self.case_file.parent
        paths = []
        for name in ("west", "east"):
            folder = root / name
            folder.mkdir()
            (folder / "auth.log").write_bytes(DATED + UNDATED)
            paths.append(root / (name+".sqlite"))
            case.build(folder, paths[-1], title=name)
        url = self.base + self.app.register(paths[0])
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 880})) as page:
                page.set_default_timeout(9000)
                remote, errors, requests = [], [], []

                def offline(route):
                    if route.request.url.startswith(self.base):
                        route.continue_()
                    else:
                        remote.append(route.request.resource_type)
                        route.abort()

                page.route("**/*", offline)
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.goto(url)
                self.navigate(page, "combined")
                page.press("#combinedRecent+.ftChoice", "Enter")
                page.keyboard.press("End")
                page.keyboard.press("Enter")
                page.fill("#combinedPath", str(paths[1]))
                page.press("#combinedAdd", "Enter")
                page.press("#combinedRun:enabled", "Enter")
                page.wait_for_selector("#combinedReview")
                page.press("#combinedReview", "Enter")
                page.wait_for_selector("#aiClocks > summary")
                raw = page.locator("#aiJSON").text_content()
                page.on("request", lambda r: requests.append(r) if r.method == "POST" else None)
                page.press("#aiClocks > summary", "Enter")
                report = page.locator("#aiClockStatus")
                report.filter(has_text="2 dated · 2 unresolved").wait_for()
                self.assertIn("1 distinct UTC time · 1 with ties · 1 across cases", report.inner_text())
                self.assertTrue(report.evaluate("e=>document.activeElement===e"))
                groups = page.locator("#aiClockRows article")
                self.assertEqual(groups.count(), 2)
                self.assertIn("Case B · R1", groups.last.inner_text())
                self.assertIn("18:30:01.123456789Z", groups.first.inner_text())
                self.assertIn("Unresolved example", groups.first.inner_text())
                self.assertNotIn("auth.log", page.inner_text("#aiClocks"))
                self.assertFalse(page.is_checked("#aiConsent"))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.assertTrue(groups.last.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.press("#aiTie", "Enter")
                page.locator("#aiNearStatus").filter(has_text="1–1 of 1").wait_for()
                self.assertIn("Case B · R1", page.inner_text("#aiNearRows"))
                self.assertEqual(page.input_value("#aiRadius"), "0")
                self.assertEqual(page.locator("#aiJSON").text_content(), raw)
                self.assertTrue(page.is_hidden("#endLink"))
                checks = [r for r in requests if r.url.endswith("/assistant/clocks")]
                self.assertEqual(len(checks), 1)
                self.assertEqual(set(checks[0].post_data_json), {"ticket", "offset"})
                groups.last.get_by_role("button", name="Unresolved example", exact=False).press("Enter")
                opened = page.locator("#combinedRows details[open]")
                opened.locator("button[data-open]").wait_for()
                self.assertIn("Open record in case B", opened.inner_text())
                self.assertIn("R2", opened.locator("summary").inner_text())
                page.press("#combinedControls > summary", "Enter")
                page.fill("#combinedForm input[name=q]", "other")
                self.assertEqual(groups.count(), 0)
                self.assertEqual(page.locator("#aiTie").text_content(), "")
                self.assertFalse(remote)
                self.assertFalse(errors)

    def test_local_nearby_preview_and_paging(self):
        root = self.case_file.parent
        collection = root / "nearby"
        collection.mkdir()
        (collection / "$J").write_bytes(b"".join(
            sample.usn("test.txt", i+100, 256, f"08:00:{i:02d}", i+1) for i in range(13)))
        path = root / "nearby.sqlite"
        case.build(collection, path, title="Synthetic timeline")
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 890})) as page:
                page.set_default_timeout(7000)
                requests = []
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.goto(url)
                self.navigate(page, "timeline")
                page.wait_for_selector("#results button.event")
                page.wait_for_selector("#reviewPage")
                page.press("#reviewPage", "Enter")
                # The controls are attached while the local preview is still
                # loading. Only send keys once the reference list is visible.
                page.wait_for_selector("#aiNearby > summary")
                page.press("#aiClocks > summary", "Enter")
                page.locator("#aiClockStatus").filter(has_text="13 distinct UTC times").wait_for()
                self.assertTrue(page.is_hidden("#aiTie"))
                bounds = page.locator("#aiClockRows button")
                self.assertEqual(bounds.count(), 2)
                self.assertIn("08:00:00.", bounds.first.inner_text())
                bounds.last.press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("08:00:12.", page.inner_text("#record"))
                page.keyboard.press("Escape")
                page.press("#aiClocks > summary", "Enter")
                page.press("#aiNearby > summary", "Enter")
                page.wait_for_selector("#aiNearForm button[type=submit]")
                page.on("request", lambda r: requests.append(r) if r.method == "POST" else None)
                page.press("#aiNearForm button[type=submit]", "Enter")
                status = page.locator("#aiNearStatus")
                status.filter(has_text="1–10 of 12").wait_for()
                self.assertTrue(status.evaluate("e=>document.activeElement===e"))
                self.assertEqual(page.locator("#aiNearRows button").count(), 10)
                self.assertIn("+1.000000000 s", page.locator("#aiNearRows button").first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                page.press("#aiNearNext", "Enter")
                status.filter(has_text="11–12 of 12").wait_for()
                self.assertTrue(page.is_disabled("#aiNearNext"))
                self.assertEqual(page.locator("#aiNearRows button").count(), 2)
                page.press("#aiNearPrev", "Enter")
                status.filter(has_text="1–10 of 12").wait_for()
                page.fill("#aiRadius", "0")
                self.assertEqual(page.locator("#aiNearRows button").count(), 0)
                page.press("#aiRadius", "Enter")
                status.filter(has_text="No nearby records").wait_for()
                self.assertTrue(page.is_hidden("#aiNearPager"))
                page.fill("#aiRadius", "2")
                page.press("#aiRadius", "Enter")
                status.filter(has_text="1–2 of 2").wait_for()
                self.assertTrue(page.is_hidden("#endLink"))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                self.assertNotIn("test.txt", page.inner_text("#aiNearby"))
                checks = [req for req in requests if not req.url.endswith("/assistant/status")]
                self.assertEqual(len(checks), 5)
                for req in checks:
                    self.assertTrue(req.url.endswith("/assistant/nearby"))
                    self.assertEqual(set(req.post_data_json), {"ticket", "index", "radius", "offset"})
                page.locator("#aiNearRows button").last.press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("08:00:02.", page.inner_text("#record"))
                page.keyboard.press("Escape")
                page.press("#aiPaths", "Space")
                self.assertTrue(page.is_hidden("#aiNearby"))
                self.assertFalse(page.is_checked("#aiConsent"))

    def test_citations_only_preview(self):
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 840})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.url)
                self.navigate(page, "assistant")
                page.locator("#aiRaw:not([hidden])").wait_for()
                page.locator("label:has(#aiScope) .ftChoice").press("Enter")
                page.get_by_role("option", name="Saved findings · records only", exact=True).click()
                page.locator("#aiCount").filter(has_text="1 of 1 record").wait_for()
                self.assertTrue(page.is_hidden("#aiNearby"))
                page.press("#aiCitations:enabled", "Space")
                page.press("#aiPreview:enabled", "Enter")
                page.wait_for_selector("#aiRaw[open] #aiJSON")
                record, = json.loads(page.locator("#aiJSON").text_content())["records"]
                self.assertIn("locator", record)
                self.assertEqual(len(record["sha256"]), 64)
                self.assertNotIn("details", record)
                self.assertNotIn("source", record)
                self.assertTrue(page.is_visible("#aiCitationRisk"))
                self.assertTrue(page.is_disabled("#aiSubmit"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.press("#aiConsent:enabled", "Space")
                self.assertTrue(page.is_enabled("#aiSubmit"))
                page.press("#aiCitations", "Space")
                self.assertFalse(page.is_checked("#aiConsent"))
                self.assertEqual(page.locator("#aiJSON").text_content(), "")
                self.assertTrue(page.is_disabled("#aiSubmit"))

    def test_mach_file_regions(self):
        from strata import mach_file, sample_tasks

        for width in (320, 1366):
            src = self.case_file.parent / ("synthetic-" + str(width) + ".core")
            src.write_bytes(sample_tasks.mach_commands())
            path = src.with_suffix(".sqlite")
            case.build(src, path, fmt="memory", memory_os="macos", title="Core review")
            src.rename(src.with_suffix(".offline"))
            with closing(manager.readonly(path)) as db:
                expected = {fmt: mach_file.export(db, {"scope": "notes"}, fmt) for fmt in ("csv", "json")}
            url = self.base + self.app.register(path)
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                urls = []
                page.on("request", lambda request: urls.append(request.url))
                page.goto(url)
                self.navigate(page, "coverage")
                panel = page.locator(".memoryMap")
                if not panel.is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                panel.get_by_role("button", name="Review segments").press("Enter")
                field = panel.locator("input[name=byte]")
                field.fill("0xffff80000000003f")
                field.press("Enter")
                output = panel.locator("output")
                output.filter(has_text="Command index 3 at offset 176").wait_for()
                self.assertIn("Unbacked. No file offset", output.inner_text())
                self.assertIn("SG_HIGHVM", output.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                panel.get_by_role("button", name="Review address gaps").press("Enter")
                panel.get_by_role("button", name="Unbacked", exact=True).press("Enter")
                panel.locator('[data-gaps="unbacked"][aria-pressed=true]').wait_for()
                self.assertIn("Command index 0", panel.inner_text())
                self.assertIn("Declared file offset 512", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                panel.get_by_role("button", name="Back to segments").press("Enter")
                panel.get_by_role("button", name="Review Mach-O file coverage").wait_for()
                panel.get_by_role("radio", name="Virtual address").press("ArrowRight")
                start = "400"
                field = panel.locator("input[name=byte]")
                field.fill(start)
                field.press("Enter")
                panel.locator("output").filter(has_text="Note data").wait_for()
                self.assertIn("Command index 1 at offset 104", panel.locator("output").inner_text())
                self.assertIn("No virtual address", panel.locator("output").inner_text())
                panel.get_by_role("button", name="Review Mach-O file coverage").press("Enter")
                table = panel.get_by_role("table", name="Mach-O file regions in file order")
                table.wait_for()
                self.assertIn("Unclassified", table.inner_text())
                for token in ("LC_NOTE", "LC_UNIXTHREAD", "SG_HIGHVM", "0xffff800000000040"):
                    self.assertIn(token, table.inner_text())
                self.assertNotIn("OMIT_", table.inner_text())
                status = panel.locator('.coreFile [role=status]')
                self.assertTrue(status.evaluate("e=>e===document.activeElement"))
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                controls = panel.get_by_role("group", name="File region filter")
                controls.get_by_role("button", name="Commands").press("Enter")
                status.filter(has_text="7 regions").wait_for()
                self.assertEqual(table.locator("tbody tr").count(), 7)
                self.assertIn("No stored bytes", table.inner_text())
                controls.get_by_role("button", name="Note data").press("Enter")
                controls.locator('[data-file-scope="notes"][aria-pressed=true]').wait_for()
                self.assertEqual(table.locator("tbody tr").count(), 1)
                self.assertIn("1 · 104", table.inner_text())
                self.assertIn(start, table.inner_text())
                self.assertNotIn("LC_THREAD", table.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as download:
                        panel.get_by_role("link", name="Export matching file regions as "+fmt.upper()).press("Enter")
                    self.assertEqual(download.value.path().read_bytes(), expected[fmt])
                self.assertFalse(any(start in url.split("?", 1)[-1] for url in urls if "memory-map?" in url))
                panel.get_by_role("button", name="Back to segments").press("Enter")
                panel.get_by_role("button", name="Review Mach-O file coverage").wait_for()

    def test_windows_dump_file_coverage(self):
        from strata import dump_file, memory_layout, sample_tasks

        for bitmap in (False, True):
            src = self.case_file.parent / ("summary.dmp" if bitmap else "runs.dmp")
            src.write_bytes(sample_tasks.bitmap_dump(kind=6) if bitmap else sample_tasks.complete_dump())
            path = src.with_suffix(".sqlite")
            case.build(src, path, fmt="memory", title="Physical memory")
            src.rename(src.with_suffix(".offline"))
            pos = "8248" if bitmap else "152"
            first, length = ("8247", "4043") if bitmap else ("151", "8043")
            with closing(manager.readonly(path)) as db:
                index = {fmt: dump_file.export(db, {"scope": "index"}, fmt) for fmt in ("csv", "json")}
                span = memory_layout.lookup(db, file_offset=first, length=length)
            url = self.base + self.app.register(path)
            for width in (320, 1366):
                with self.subTest(width=width, bitmap=bitmap), closing(self.browser.new_page(
                        viewport={"width": width, "height": 950})) as page:
                    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                    page.set_default_timeout(8000)
                    page.goto(url)
                    self.navigate(page, "coverage")
                    panel = page.locator(".memoryMap")
                    if not panel.is_visible():
                        page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                    panel.get_by_role("button", name="Review segments").press("Enter")
                    panel.get_by_role("radio", name="Physical address").press("ArrowRight")
                    start = panel.locator("input[name=byte]")
                    start.fill(pos)
                    start.press("Enter")
                    output = panel.locator("output").filter(has_text="No physical address")
                    output.wait_for()
                    if bitmap:
                        pages = output.locator(".bitmapPage")
                        self.assertEqual(pages.count(), 8)
                        self.assertEqual(pages.first.locator("span").all_text_contents(), ["Bit 0 · Page 0\n0x0", "Omitted"])
                        self.assertEqual(pages.last.locator("span").all_text_contents(),
                                         ["Bit 7 · Page 7\n0x7000", "File offset\n20480"])
                    else:
                        self.assertIn("Run descriptor · File offsets 152–167", output.inner_text())
                        self.assertIn("For segment 1", output.inner_text())
                    panel.get_by_role("button", name="Review dump file coverage").press("Enter")
                    table = panel.get_by_role("table", name="Windows dump file regions in file order")
                    table.wait_for()
                    self.assertIn("Bitmap byte 8248 · Bit 1" if bitmap else "Descriptor at 152", table.inner_text())
                    status = panel.locator(".coreFile [role=status]")
                    self.assertTrue(status.evaluate("e=>e===document.activeElement"))
                    self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                    controls = panel.get_by_role("group", name="File region filter")
                    controls.get_by_role("button", name="Page bitmap" if bitmap else "Run descriptors").press("Enter")
                    controls.locator('[data-file-scope="index"][aria-pressed=true]').wait_for()
                    self.assertEqual(table.locator("tbody tr").count(), 1 if bitmap else 2)
                    self.assertNotIn("Page data", table.inner_text())
                    for fmt in index:
                        with page.expect_download() as download:
                            panel.get_by_role("link", name="Export matching file regions as "+fmt.upper()).press("Enter")
                        self.assertEqual(download.value.path().read_bytes(), index[fmt])
                    start.fill(first)
                    count = panel.locator("input[name=count]")
                    count.fill(length)
                    count.press("Enter")
                    result = panel.locator(".mapSelection")
                    result.wait_for()
                    self.assertIn("Physical address 0x1000", result.inner_text())
                    self.assertNotIn("irtual address", result.inner_text())
                    self.assertIn("Bitmap byte offset 8248" if bitmap else "Descriptor offset 152", result.inner_text())
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                    for fmt in index:
                        with page.expect_download() as download:
                            result.get_by_role("button", name="Export selected range as "+fmt.upper()).press("Enter")
                        raw = download.value.path().read_bytes()
                        if fmt == "json":
                            self.assertEqual(json.loads(raw), span)
                        else:
                            self.assertEqual(raw, memory_layout.export_range(span, fmt))

    def test_lime_file_coverage(self):
        from strata import lime_file, memory_layout, sample_tasks

        src = self.case_file.parent / "ranges.mem"
        src.write_bytes(sample_tasks.lime([(0, b"x"), (2**64-2, b"yz")]))
        path = src.with_suffix(".sqlite")
        case.build(src, path, fmt="memory", memory_os="linux", title="Physical ranges")
        src.rename(src.with_suffix(".offline"))
        with closing(manager.readonly(path)) as db:
            headers = {fmt: lime_file.export(db, {"scope": "headers"}, fmt) for fmt in ("csv", "json")}
            expected = memory_layout.lookup(db, file_offset="31", length="37")
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 950})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                requests = []
                page.on("request", lambda r: requests.append(r.url))
                page.goto(url)
                self.navigate(page, "coverage")
                panel = page.locator(".memoryMap")
                if not panel.is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                panel.get_by_role("button", name="Review segments").press("Enter")
                panel.get_by_role("radio", name="Physical address").press("ArrowRight")
                start = panel.locator("input[name=byte]")
                start.fill("41")
                start.press("Enter")
                output = panel.locator("output").filter(has_text="LiME header for segment 2")
                output.wait_for()
                self.assertIn("First physical address field · File offsets 41–48", output.inner_text())
                self.assertIn("No physical address", output.inner_text())
                panel.get_by_role("button", name="Review LiME file coverage").press("Enter")
                table = panel.get_by_role("table", name="LiME file regions in file order")
                table.wait_for()
                self.assertIn("0xffffffffffffffff", table.inner_text())
                self.assertTrue(panel.locator(".coreFile [role=status]").evaluate("e=>e===document.activeElement"))
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                controls = panel.get_by_role("group", name="File region filter")
                controls.get_by_role("button", name="Headers").press("Enter")
                controls.locator('[data-file-scope="headers"][aria-pressed=true]').wait_for()
                self.assertEqual(table.locator("tbody tr").count(), 2)
                self.assertNotIn("Range data", table.inner_text())
                for fmt in headers:
                    with page.expect_download() as download:
                        panel.get_by_role("link", name="Export matching file regions as "+fmt.upper()).press("Enter")
                    self.assertEqual(download.value.path().read_bytes(), headers[fmt])
                start.fill("31")
                length = panel.locator("input[name=count]")
                length.fill("37")
                length.press("Enter")
                result = panel.locator(".mapSelection")
                result.wait_for()
                self.assertIn("Physical address 0xfffffffffffffffe", result.inner_text())
                self.assertNotIn("irtual address", result.inner_text())
                self.assertIn("For segment 2", result.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in headers:
                    with page.expect_download() as download:
                        result.get_by_role("button", name="Export selected range as "+fmt.upper()).press("Enter")
                    raw = download.value.path().read_bytes()
                    if fmt == "json":
                        self.assertEqual(json.loads(raw), expected)
                    else:
                        self.assertEqual(raw, memory_layout.export_range(expected, fmt))
                self.assertEqual([url.split("?")[-1] for url in requests if "memory-map?" in url],
                                 ["offset=0", "all=1"])

    def test_elf_file_regions(self):
        from strata import elf_file, sample_tasks
        from tests.test_elf_file import scattered

        for width, raw in ((320, scattered()), (1366, sample_tasks.elf())):
            src = self.case_file.parent / ("synthetic-" + str(width) + ".core")
            src.write_bytes(raw)
            path = src.with_suffix(".sqlite")
            case.build(src, path, fmt="memory", memory_os="linux", title="Core review")
            src.rename(src.with_suffix(".offline"))
            with closing(manager.readonly(path)) as db:
                expected = {fmt: elf_file.export(db, {"scope": "notes"}, fmt) for fmt in ("csv", "json")}
            url = self.base + self.app.register(path)
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                urls = []
                page.on("request", lambda request: urls.append(request.url))
                page.goto(url)
                self.navigate(page, "coverage")
                panel = page.locator(".memoryMap")
                if not panel.is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                panel.get_by_role("button", name="Review segments").press("Enter")
                panel.get_by_role("radio", name="Virtual address").press("ArrowRight")
                start = "3072" if width == 320 else "256"
                field = panel.locator("input[name=byte]")
                field.fill(start)
                field.press("Enter")
                panel.locator("output").filter(has_text="PT_NOTE").wait_for()
                self.assertIn("No virtual address", panel.locator("output").inner_text())
                panel.get_by_role("button", name="Review ELF file coverage").press("Enter")
                table = panel.get_by_role("table", name="ELF file regions in file order")
                table.wait_for()
                self.assertIn("Unclassified", table.inner_text())
                self.assertIn("Program table", table.inner_text())
                status = panel.locator('.coreFile [role=status]')
                self.assertTrue(status.evaluate("e=>e===document.activeElement"))
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                controls = panel.get_by_role("group", name="File region filter")
                controls.get_by_role("button", name="Notes").press("Enter")
                controls.locator('[data-file-scope="notes"][aria-pressed=true]').wait_for()
                if width == 320:
                    self.assertEqual(table.locator("tbody tr").count(), 25)
                    panel.get_by_role("button", name="Next regions").press("Enter")
                    status.filter(has_text="Region 26 of 26").wait_for()
                    self.assertIn("1 · 120", table.inner_text())
                else:
                    self.assertIn("0 · 64", table.inner_text())
                self.assertIn(start, table.inner_text())
                self.assertNotIn("PT_LOAD", table.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as download:
                        panel.get_by_role("link", name="Export matching file regions as "+fmt.upper()).press("Enter")
                    self.assertEqual(download.value.path().read_bytes(), expected[fmt])
                self.assertFalse(any(start in url.split("?", 1)[-1] for url in urls if "memory-map?" in url))
                panel.get_by_role("button", name="Back to segments").press("Enter")
                panel.get_by_role("button", name="Review ELF file coverage").wait_for()

    def test_elf_byte_lookup(self):
        from strata import sample_tasks

        source = self.case_file.parent / "synthetic.core"
        for width, bits, base in ((340, 64, 0xffff800000001000), (1366, 64, 0xffff800000001000),
                                  (320, 32, 0xfffff000), (1366, 32, 0xfffff000)):
            source.write_bytes(sample_tasks.elf32() if bits == 32 else sample_tasks.elf())
            title = f"ELF{bits} {width}"
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                urls = []
                page.on("request", lambda request: urls.append(request.url))
                page.goto(self.base)
                self.enter_memory_path(page, source)
                page.press("#inspect", "Enter")
                page.wait_for_selector("#capturePanel")
                page.press('input[name="memoryOS"][value="windows"]', "ArrowRight")
                self.assertIn(f"ELF{bits} core", page.inner_text("#captureHelp"))
                self.assertTrue(page.is_disabled("#runVol"))
                page.fill("#name", title)
                page.press("#create", "Enter")
                page.wait_for_selector("#view")
                page.press("#view", "Enter")
                page.locator("#caseTitle").filter(has_text=title).wait_for()
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                panel = page.locator(".memoryMap")
                toggle = panel.get_by_role("button", name="Review segments")
                toggle.press("Enter")
                field = panel.locator("input[name=byte]")
                field.wait_for()
                self.assertTrue(field.evaluate("e=>e===document.activeElement"))
                omitted = 0x8000 if bits == 32 else 0x400000
                if bits == 32:
                    field.fill("0x100000000")
                    field.press("Enter")
                    panel.locator("output").filter(has_text="ELF32 virtual addresses").wait_for()
                for value, expected in ((hex(omitted), "Unbacked"), (hex(omitted + 4096), "Outside declared ranges"),
                                        (hex(base + 3), "File offset 4099")):
                    field.fill(value)
                    field.press("Enter")
                    panel.locator("output").filter(has_text=expected).wait_for()
                self.assertIn("ELF flags r-x", panel.inner_text())
                self.assertIn("Header index 2", panel.locator("output").inner_text())
                self.assertIn("ELF header indices start at 0", panel.inner_text())
                first = panel.locator("article").first.inner_text()
                for label in ("Segment 1", "PT_LOAD · Header index 1", "Recorded p_offset 4096", "p_align 4096",
                              "No bytes in file"):
                    self.assertIn(label, first)
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                panel.get_by_role("radio", name="Virtual address").press("ArrowRight")
                self.assertEqual(panel.locator("output").text_content(), "")
                field.fill("4105")
                field.press("Enter")
                panel.locator("output").filter(has_text=hex(base + 9)).wait_for()
                queries = [url.split("?", 1)[-1] for url in urls if "memory-map?" in url]
                self.assertIn("all=1", queries)
                self.assertFalse(any(hex(base + 3) in query or "4105" in query or "0x100000000" in query for query in queries))
                toggle.press("Enter")
                self.assertTrue(field.is_hidden())
                self.assertEqual(field.input_value(), "")

    def test_memory_gap_review(self):
        from strata import memory_layout, sample_tasks

        fixtures = [("linux", sample_tasks.lime([(4*i, b"x") for i in range(23)]), 320, "between"),
                    ("macos", sample_tasks.core(), 1366, "unbacked")]
        for system, raw, width, scope in fixtures:
            src = self.case_file.parent / f"gaps-{system}.mem"
            dest = src.with_suffix(".sqlite")
            src.write_bytes(raw)
            case.build(src, dest, fmt="memory", memory_os=system)
            src.rename(src.with_suffix(".offline"))
            with closing(manager.readonly(dest)) as db:
                expected = {fmt: memory_layout.export_gaps(db, {"scope": scope}, fmt) for fmt in ("csv", "json")}
            with closing(self.browser.new_page(viewport={"width": width, "height": 840})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(self.base + self.app.register(dest))
                self.navigate(page, "coverage")
                panel = page.locator(".memoryMap")
                if not panel.is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                panel.get_by_role("button", name="Review segments").press("Enter")
                panel.get_by_role("button", name="Review address gaps").press("Enter")
                controls = panel.get_by_role("group", name="Gap type")
                controls.locator(f'[data-gaps="{scope}"]').press("Enter")
                controls.locator(f'[data-gaps="{scope}"][aria-pressed=true]').wait_for()
                status = panel.locator('[tabindex="-1"][role=status]')
                if width == 320:
                    panel.get_by_role("button", name="Next gaps").press("Enter")
                    status.filter(has_text="11–20 of 22").wait_for()
                    self.assertIn("After Segment 11", panel.inner_text())
                else:
                    self.assertIn("4160 bytes", status.inner_text())
                    self.assertIn("0xffff80000000003f", panel.inner_text())
                self.assertTrue(status.evaluate("e=>e===document.activeElement"))
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as download:
                        panel.get_by_role("link", name="Export matching gaps as "+fmt.upper()).press("Enter")
                    self.assertEqual(download.value.suggested_filename, "STRATA-memory-gaps."+fmt)
                    self.assertEqual(download.value.path().read_bytes(), expected[fmt])
                if width == 320:
                    controls.get_by_role("button", name="Unbacked").press("Enter")
                    status.filter(has_text="No matching intervals").wait_for()
                panel.get_by_role("button", name="Back to segments").press("Enter")
                panel.get_by_role("button", name="Review address gaps").wait_for()

    def test_core_range_boundaries(self):
        from strata import memory_layout, sample_tasks

        for width, system, raw, start, count in (
                (1366, "macos", sample_tasks.mach_commands(), "103", "412"),
                (320, "linux", sample_tasks.elf32(), "257", "3842"),
                (1366, "linux", sample_tasks.elf(), "55", "4050"),
                (320, "macos", sample_tasks.mach_commands(), "413", "208")):
            src = self.case_file.parent / f"{system}-{width}.core"
            dest = src.with_suffix(".sqlite")
            src.write_bytes(raw)
            case.build(src, dest, fmt="memory", memory_os=system, title="Core review")
            src.rename(src.with_suffix(".offline"))
            with closing(manager.readonly(dest)) as db:
                expected = memory_layout.lookup(db, file_offset=start, length=count)
            with self.subTest(width=width, system=system), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                requests = []
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.on("request", lambda r: requests.append((r.method, r.url)))
                page.set_default_timeout(9000)
                page.goto(self.base + self.app.register(dest))
                self.navigate(page, "coverage")
                panel = page.locator(".memoryMap")
                if not panel.is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                panel.get_by_role("button", name="Review segments").press("Enter")
                panel.get_by_role("radio", name="Virtual address").press("ArrowRight")
                panel.get_by_role("textbox", name="Start").fill(start)
                length = panel.get_by_role("textbox", name="Byte count")
                length.fill(count)
                length.press("Enter")
                result = panel.locator(".mapSelection")
                result.wait_for()
                note = result.locator("article").filter(has_text="PT_NOTE" if system == "linux" else "Note data")
                self.assertIn("Program header 0" if system == "linux" else "Command 1 at offset 104", note.inner_text())
                self.assertIn("No virtual address", note.inner_text())
                self.assertIn("Full region", result.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                part = expected["continuity"]["longest_start_part"]
                result.get_by_role("button", name=f"Longest run · Part {part}").press("Enter")
                focused = result.locator("article:focus")
                self.assertIn(expected["parts"][part-1]["address_start"], focused.inner_text())
                self.assertIn("SG_HIGHVM" if system == "macos" else "PT_LOAD", focused.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as event:
                        result.get_by_role("button", name="Export selected range as "+fmt.upper()).press("Enter")
                    payload = event.value.path().read_bytes()
                    self.assertNotIn(b"OMIT_", payload)
                    if fmt == "json":
                        self.assertEqual(json.loads(payload), expected)
                    else:
                        self.assertEqual(payload, memory_layout.export_range(expected, fmt))
                self.assertEqual([(m, u.split("?")[-1]) for m, u in requests if "memory-map?" in u],
                                 [("GET", "offset=0"), ("GET", "all=1")])
                length.fill("1")
                self.assertTrue(result.is_hidden())
                if width == 320 and system == "macos":
                    page.get_by_role("button", name="Verify capture…").press("Enter")
                    form = page.locator("#captureForm")
                    form.get_by_label("Local capture path").fill(str(src.with_suffix(".offline")))
                    form.get_by_label("Hash a memory range").press("Space")
                    form.get_by_role("radio", name="Virtual address").press("ArrowRight")
                    form.get_by_label("Range start").fill(start)
                    form.get_by_label("Byte count").fill(count)
                    form.get_by_label("Also hash the whole range").press("Space")
                    form.get_by_role("button", name="Start verification").press("Enter")
                    form.get_by_role("status").filter(has_text="Range coverage · Partial").wait_for()
                    self.assertIn("Whole range SHA-256 withheld", form.inner_text())
                    checked = form.locator(".rangeHashes article")
                    self.assertEqual(checked.count(), len(expected["parts"]))
                    self.assertIn("Command 1 at offset 104", checked.first.inner_text())
                    self.assertIn("No hash", checked.first.inner_text())
                    self.assertIn("Part SHA-256", checked.nth(part-1).inner_text())
                    self.assertTrue(form.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_memory_range_coverage(self):
        from strata import memory_layout, sample_tasks

        linux = sample_tasks.lime([(i, b"x") for i in range(26)])
        late_gap = sample_tasks.lime([(i, b"x") for i in range(12)] + [(14, b"abcde")])
        fixtures = [("linux", linux, "0", "26", 320),
                    ("macos", sample_tasks.core(), "0xffff80000000003e", "0x5", 1366),
                    ("macos", sample_tasks.core(0x01000007), "0x1fff", "0x3", 320),
                    ("linux", sample_tasks.elf(), "0xffff800000000ffe", "0x1100", 320),
                    ("linux", sample_tasks.elf32(40), "0xffffeffe", "0x1002", 320),
                    ("windows", sample_tasks.minidump(), "255", "0x15", 1366),
                    ("linux", late_gap, "0", "19", 320),
                    ("linux", sample_tasks.lime(), "1", "123", 1366)]
        for i, (system, raw, start, count, width) in enumerate(fixtures):
            src = self.case_file.parent / f"range{i}.mem"
            dest = src.with_suffix(".sqlite")
            src.write_bytes(raw)
            case.build(src, dest, fmt="memory", memory_os=system)
            src.rename(src.with_suffix(".offline"))
            with closing(manager.readonly(dest)) as db:
                axis = "file_offset" if system == "windows" else "address"
                expected = memory_layout.lookup(db, **{axis: start}, length=count)
            with closing(self.browser.new_page(viewport={"width": width, "height": 880})) as page:
                requests = []
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.on("request", lambda r: requests.append((r.method, r.url)))
                page.set_default_timeout(8500)
                page.goto(self.base + self.app.register(dest))
                self.navigate(page, "coverage")
                panel = page.locator(".memoryMap")
                if not panel.is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                toggle = panel.get_by_role("button", name="Review segments")
                toggle.press("Enter")
                field = panel.get_by_role("textbox", name="Start")
                field.wait_for()
                if axis == "file_offset":
                    panel.get_by_role("radio", name="Virtual address").press("ArrowRight")
                field.fill(start)
                if system == "macos":
                    self.assertIn("Initial · rw- · 0x00000003", panel.inner_text())
                    self.assertIn("Maximum · rwx · 0x00000007", panel.inner_text())
                    field.press("Enter")
                    panel.locator("output").filter(has_text="Unbacked").wait_for()
                    self.assertIn("Initial · ", panel.locator("output").inner_text())
                length = panel.get_by_role("textbox", name="Byte count")
                length.fill(count)
                length.press("Enter")
                result = panel.locator(".mapSelection")
                result.wait_for()
                self.assertIn(expected["selection"]["file_backed_bytes"]+" of "+str(int(count, 0)),
                              panel.locator("output").inner_text())
                if system == "macos":
                    self.assertIn("initprot and maxprot", result.inner_text())
                    self.assertEqual(result.inner_text().count("Initial · "), 2)
                    if width == 320:
                        self.assertIn("Maximum · r-x · 0x00000005", result.inner_text())
                        self.assertNotIn("Initial · ", result.locator("article").last.inner_text())
                    for fmt in ("csv", "json"):
                        with page.expect_download() as event:
                            panel.get_by_role("link", name="Export all segments as "+fmt.upper()).press("Enter")
                        with closing(manager.readonly(dest)) as db:
                            self.assertEqual(event.value.path().read_bytes(), memory_layout.export(db, fmt))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                if raw.startswith(b"\x7fELF"):
                    self.assertIn("PT_LOAD · Header index 2", result.inner_text())
                    self.assertIn("Recorded p_offset 4096", result.inner_text())
                    self.assertIn("p_align 4096", result.inner_text())
                continuity = expected["continuity"]
                self.assertIn(continuity["mapping"]+" mapping", result.inner_text())
                if len(expected["parts"]) > 10:
                    result.get_by_role("button", name="Next parts").press("Enter")
                    total = len(expected["parts"])
                    self.assertIn(f"Parts 11–{min(20, total)} of {total}", result.inner_text())
                    self.assertTrue(result.locator("[tabindex]").evaluate("e=>e===document.activeElement"))
                for key, label in (("first_unmapped_part", "First unmapped"),
                                   ("first_jump_part", "First file offset jump" if axis == "address" else "First address jump"),
                                   ("longest_start_part", "Longest run")):
                    part = continuity[key]
                    if not part or (label == "Longest run" and part == 1):
                        continue
                    result.get_by_role("button", name=f"{label} · Part {part}", exact=True).press("Enter")
                    focused = result.locator("article:focus")
                    target = expected["parts"][part-1]
                    self.assertIn(f"Part {part} · " + (target.get("region_kind") or target["status"]), focused.inner_text())
                    self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as event:
                        result.get_by_role("button", name="Export selected range as "+fmt.upper()).press("Enter")
                    self.assertEqual(event.value.suggested_filename, "STRATA-memory-range."+fmt)
                    payload = event.value.path().read_bytes()
                    self.check_native_export(result.locator('[data-format="'+fmt+'"]'), "memory-range", fmt, payload)
                    self.assertNotIn(b"OMIT_", payload)
                    if fmt == "json":
                        self.assertEqual(json.loads(payload), expected)
                    else:
                        self.assertEqual(payload, memory_layout.export_range(expected, fmt))
                self.assertEqual([(m, u.split("?")[-1]) for m, u in requests if "memory-map?" in u],
                                 [("GET", "offset=0"), ("GET", "all=1")])
                length.fill("0")
                self.assertTrue(result.is_hidden())
                length.press("Enter")
                panel.locator("output").filter(has_text="positive byte count").wait_for()
                toggle.press("Enter")
                self.assertEqual(panel.locator("input[name=count]").input_value(), "")

    def test_worker_refusal_and_keyboard_retry(self):
        from strata import jobs, sample_tasks

        source = self.case_file.parent / "synthetic.dmp"
        source.write_bytes(sample_tasks.minidump())
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base)
                self.enter_memory_path(page, source)
                page.press("#inspect", "Enter")
                page.wait_for_selector("#capturePanel")
                title = f"Retry {width}"
                page.fill("#name", title)
                create = page.locator("#create")
                with patch.object(jobs, "threading") as threads:
                    threads.Thread.return_value.start.side_effect = RuntimeError("OMIT_DETAIL")
                    create.press("Enter")
                    warning = page.locator("#createError[role=alert]")
                    warning.filter(has_text="try again").wait_for()
                self.assertNotIn("OMIT_", warning.inner_text())
                self.assertEqual(page.input_value("#name"), title)
                self.assertTrue(create.is_enabled())
                self.assertTrue(create.evaluate("e=>e===document.activeElement"))
                self.assertTrue(page.is_hidden("#job"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.keyboard.press("Enter")
                page.press("#view:visible", "Enter")
                page.get_by_role("button", name="Verify capture…").press("Enter")
                form = page.locator("#captureForm")
                field = form.get_by_label("Local capture path")
                field.fill(str(source))
                status = form.get_by_role("status")
                with patch.object(jobs, "threading") as threads:
                    threads.Thread.return_value.start.side_effect = OSError("OMIT_DETAIL")
                    field.press("Enter")
                    status.filter(has_text="could not start").wait_for()
                self.assertNotIn("OMIT_", status.inner_text())
                self.assertEqual(field.input_value(), str(source))
                self.assertTrue(form.locator(".captureResult").is_hidden())
                self.assertTrue(form.locator("[name=run]").evaluate("e=>e===document.activeElement && !e.disabled"))
                self.assertTrue(form.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Enter")
                status.filter(has_text="Capture and map matched").wait_for()
                self.assertTrue(form.locator(".captureResult").is_visible())
                self.assertEqual(source.read_bytes(), sample_tasks.minidump())

    def test_unsupported_memory_input_and_recovery(self):
        from tests.test_firewall import TCP

        folder = self.case_file.parent
        invalid, valid = folder / "unsupported.raw", folder / "firewall.log"
        invalid.write_bytes(b"PAGEDU64\0" + TCP)
        valid.write_bytes(TCP)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 830})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.base)
                self.enter_memory_path(page, invalid)
                page.press("#inspect", "Enter")
                alert = page.locator("#sourceError[role=alert]")
                alert.wait_for()
                self.assertIn("Windows crash dump", alert.inner_text())
                self.assertTrue(alert.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.is_hidden("#capturePanel"))
                self.assertTrue(page.is_disabled("#create"))
                page.fill("#sourcePath", str(valid))
                page.press("#sourcePath", "Enter")
                page.wait_for_selector("#capturePanel")
                self.assertTrue(alert.is_hidden())
                page.fill("#name", "Valid log")
                self.assertTrue(page.is_enabled("#create"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_bitmap_dump_omissions_and_citations(self):
        from hashlib import sha256
        from strata import sample_tasks

        source = self.case_file.parent / "bitmap.dmp"
        for width, kind in ((320, 6), (1366, 5)):
            raw = sample_tasks.bitmap_dump(kind=kind)
            source.write_bytes(raw)
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base)
                self.enter_memory_path(page, source)
                page.press("#inspect", "Enter")
                page.wait_for_selector("#capturePanel")
                self.assertIn(f"Type {kind} · 5 pages stored · 11 omitted", page.inner_text("#captureHelp"))
                self.assertTrue(page.is_disabled("#firewallOffset"))
                self.assertTrue(page.is_disabled("#runVol"))
                page.fill("#name", "Bitmap dump " + str(width))
                page.press("#create", "Enter")
                page.wait_for_selector("#view")
                self.assertIn("5 pages stored · 11 omitted", page.inner_text("#jobMessage"))
                page.press("#view", "Enter")
                panel = page.locator(".memoryMap")
                panel.wait_for()
                panel.get_by_role("button", name="Review segments").press("Enter")
                panel.get_by_text("Start bit 0", exact=False).wait_for()
                self.assertIn("Bitmap byte offset 8248", panel.inner_text())
                self.assertIn("No bytes in file", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                panel.get_by_role("button", name="Review address gaps").press("Enter")
                panel.get_by_role("button", name="Unbacked", exact=True).press("Enter")
                panel.locator('[aria-pressed=true]').filter(has_text="Unbacked").wait_for()
                self.assertIn("bitmap byte offset 8249", panel.inner_text())
                self.assertIn("Start bit 2", panel.inner_text())
                self.assertIn("45056 bytes", panel.inner_text())
                # Both views contain Start bit 0. Hold the return to segments
                # until keyboard focus has moved to the persistent lookup form.
                from threading import Event
                resume = Event()
                query = web.query

                def delayed(db, route, args):
                    if route == "memory-map" and args.get("offset") == "0":
                        resume.wait(10)
                    return query(db, route, args)

                with patch.object(web, "query", delayed):
                    try:
                        panel.get_by_role("button", name="Back to segments").press("Enter")
                        panel.locator("input[name=byte]").fill("0x2fff")
                        length = panel.get_by_role("textbox", name="Byte count")
                        length.fill("16386")
                        self.assertEqual(panel.get_attribute("aria-busy"), "true")
                    finally:
                        resume.set()
                    panel.get_by_role("button", name="Review address gaps").wait_for()
                panel.get_by_text("Start bit 0", exact=False).wait_for()
                self.assertTrue(length.evaluate("e=>e===document.activeElement"))
                page.keyboard.press("Enter")
                result = panel.locator(".mapSelection")
                result.filter(has_text="Start bit 7").wait_for()
                self.assertIn("Part 2 · Unbacked", result.inner_text())
                self.assertIn("Start bit 3", result.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as event:
                        panel.get_by_role("button", name="Export selected range as "+fmt).press("Enter")
                    payload = event.value.path().read_text(encoding="utf-8-sig")
                    parts = list(csv.DictReader(payload.splitlines())) if fmt == "CSV" else json.loads(payload)["parts"]
                    self.assertEqual([row["bitmap_bit"] for row in parts], ["1", "3", "7"])
                    self.assertFalse(parts[1]["file_offset"])
                    self.assertIn(sha256(raw).hexdigest(), payload)

    def test_complete_dump_review_and_export(self):
        from strata import sample_tasks
        from hashlib import sha256

        source = self.case_file.parent / "complete.dmp"
        raw = sample_tasks.complete_dump()
        source.write_bytes(raw)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base)
                self.enter_memory_path(page, source)
                page.press("#inspect", "Enter")
                page.wait_for_selector("#capturePanel")
                self.assertIn("3 physical pages", page.inner_text("#captureHelp"))
                self.assertIn("Header stop code 0x00000000 (Zero)", page.inner_text("#captureHelp"))
                self.assertTrue(page.is_disabled("#runVol"))
                self.assertTrue(page.is_disabled("#firewallOffset"))
                page.fill("#name", "Complete dump " + str(width))
                page.press("#create", "Enter")
                page.wait_for_selector("#view")
                self.assertIn("2 memory segments mapped", page.inner_text("#jobMessage"))
                page.press("#view", "Enter")
                panel = page.locator(".memoryMap")
                panel.wait_for()
                self.assertIn(sha256(raw).hexdigest(), page.inner_text("#families"))
                panel.get_by_role("button", name="Review segments").press("Enter")
                panel.get_by_text("Run base page 4", exact=False).wait_for()
                self.assertIn("Descriptor offset 168", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                panel.get_by_role("button", name="Review address gaps").press("Enter")
                panel.get_by_text("Physical address 0x2000", exact=False).wait_for()
                self.assertIn("descriptor offset 152", panel.inner_text())
                panel.get_by_role("button", name="Back to segments").press("Enter")
                panel.get_by_text("Run base page 4", exact=False).wait_for()
                panel.locator("input[name=byte]").fill("0x1fff")
                length = panel.get_by_role("textbox", name="Byte count")
                length.fill("8194")
                length.press("Enter")
                result = panel.locator(".mapSelection")
                result.filter(has_text="Outside declared ranges").wait_for()
                self.assertIn("Run base page 4", result.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as event:
                        panel.get_by_role("button", name="Export selected range as "+fmt).press("Enter")
                    payload = event.value.path().read_text(encoding="utf-8-sig")
                    if fmt == "CSV":
                        parts = list(csv.DictReader(payload.splitlines()))
                        self.assertFalse(parts[1]["file_offset"])
                    else:
                        parts = json.loads(payload)["parts"]
                        self.assertIsNone(parts[1]["file_offset"])
                    self.assertEqual((parts[0]["header_offset"], parts[2]["page_count"]), ("152", "2"))
                    self.assertIn(sha256(raw).hexdigest(), payload)

    def test_minidump_process_starts(self):
        from hashlib import sha256
        from strata import memory, sample_tasks

        root = self.case_file.parent
        folder = root / "process-exports"
        folder.mkdir()
        (folder / "pslist.csv").write_bytes(memory.sample())
        (folder / "psscan.csv").write_bytes(memory.sample().replace(b"09:10:00", b"10:10:00"))
        peer = root / "process.sqlite"
        case.build(folder, peer)
        for width in (320, 1366):
            raw = sample_tasks.process_dump(wide=width == 1366)
            source = root / f"process{width}.dmp"
            source.write_bytes(raw)
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base)
                self.enter_memory_path(page, source)
                page.press("#inspect", "Enter")
                page.wait_for_selector("#capturePanel")
                self.assertIn("PID 1044", page.inner_text("#captureHelp"))
                self.assertIn("2026-03-12T09:10:00Z", page.inner_text("#captureHelp"))
                page.fill("#name", f"Starts {width}")
                page.press("#create", "Enter")
                page.wait_for_selector("#view")
                page.press("#view", "Enter")
                self.navigate(page, "coverage")
                panel = page.get_by_role("region", name="Minidump process")
                if not panel.is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                panel.locator("summary").press("Enter")
                for text in ("1044", "Creation offset 396", "Unix seconds 1773306600", "User CPU 24 s"):
                    self.assertIn(text, panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                panel.locator("button").press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "windows-dump-process")
                self.assertEqual(page.input_value("#traceValue"), "1044")
                self.assertEqual(page.evaluate("document.activeElement.id"), "traceValue")
                page.fill("#combinedPath", str(peer))
                page.press("#combinedAdd", "Enter")
                page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                for term in ("Mixed readings", "Same second", "Different second", "example.exe"):
                    self.assertIn(term, page.inner_text("#traceRows"))
                rows.first.locator("summary").press("Enter")
                for term in ("PID byte 392", "Map SHA-256", "B R1", "B R2", sha256(raw).hexdigest()):
                    self.assertIn(term, rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for term in ("Mixed readings", "Different second", "1773306600", sha256(raw).hexdigest()):
                        self.assertIn(term.encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                rows.nth(1).locator("summary").press("Enter")
                rows.nth(1).get_by_role("button", name="Open record in case B").press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("example.exe", page.inner_text("#record"))

    def test_minidump_exception_location(self):
        from hashlib import sha256
        from strata import sample_tasks

        for width in (320, 1366):
            mapped = width == 320
            address = "0xffff80000000200c" if mapped else "0x4006"
            source = self.case_file.parent / f"exception{width}.dmp"
            raw = sample_tasks.minidump(wide=not mapped, system_info=True, exception_address=int(address, 16))
            source.write_bytes(raw)
            path = source.with_suffix(".sqlite")
            case.build(source, path, fmt="memory")
            source.rename(source.with_suffix(".offline"))
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base + self.app.register(path))
                self.navigate(page, "coverage")
                panel = page.locator(".memoryMap")
                if not panel.is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                info = page.get_by_role("region", name="Recorded exception")
                info.locator("summary").press("Enter")
                for text in ("0xc0000005", "STATUS_ACCESS_VIOLATION", address, "1044", "Entry 3 at offset 68",
                             "Address offset 408", "Descriptor offset 100" if mapped else "Outside declared ranges"):
                    self.assertIn(text, info.inner_text())
                self.assertTrue(info.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertNotIn("[object Object]", page.inner_text("#families"))
                panel.get_by_role("button", name="Locate exception byte").press("Enter")
                selection = panel.locator(".mapSelection")
                selection.wait_for()
                field = panel.get_by_role("textbox", name="Start")
                self.assertEqual(field.input_value(), address)
                self.assertTrue(field.evaluate("e=>e===document.activeElement"))
                self.assertEqual(panel.get_by_role("textbox", name="Byte count").input_value(), "1")
                self.assertIn("File offset 268" if mapped else "Outside declared ranges", selection.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as event:
                        selection.get_by_role("button", name="Export selected range as "+fmt).press("Enter")
                    data = event.value.path().read_bytes()
                    self.assertIn(sha256(raw).hexdigest().encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                    if fmt == "CSV":
                        row, = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
                        details = json.loads(row["exception_json"])
                    else:
                        details = json.loads(data)["coverage"]["ExceptionStream"]
                    self.assertEqual(details["address"], address)
                    self.assertEqual(details.get("file_offset"), "268" if mapped else None)
                field.fill("0x4001")
                self.assertTrue(selection.is_hidden())
                field.press("Enter")
                selection.wait_for()
                self.assertIn("File offset "+("209" if mapped else "270"), selection.inner_text())

    def test_minidump_stream_directory(self):
        from strata import minidump_file, sample_tasks

        for width in (320, 1366):
            source = self.case_file.parent / f"directory{width}.dmp"
            source.write_bytes(sample_tasks.minidump(wide=width == 1366, system_info=True))
            path = source.with_suffix(".sqlite")
            case.build(source, path, fmt="memory", memory_os="windows")
            source.rename(source.with_suffix(".offline"))
            with closing(manager.readonly(path)) as db:
                expected = {fmt: minidump_file.export(db, {"scope": "streams"}, fmt) for fmt in ("csv", "json")}
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base + self.app.register(path))
                self.navigate(page, "coverage")
                panel = page.locator(".memoryMap")
                if not panel.is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                panel.get_by_role("button", name="Review segments").press("Enter")
                panel.get_by_role("radio", name="Virtual address").press("ArrowRight")
                field = panel.get_by_role("textbox", name="Start")
                field.fill("161")
                field.press("Enter")
                panel.locator("output").filter(has_text="Other stream").wait_for()
                self.assertIn("Entry index 0 at offset 32 · Type 10", panel.locator("output").inner_text())
                panel.get_by_role("button", name="Review minidump file coverage").press("Enter")
                table = panel.get_by_role("table", name="Minidump file regions in file order")
                table.wait_for()
                for text in ("0 · 32", "Directory entry", "Unclassified", "0xffff80000000200c", "Descriptor"):
                    self.assertIn(text, table.inner_text())
                self.assertNotIn("OMIT_", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                filters = panel.get_by_role("group", name="File region filter")
                filters.get_by_role("button", name="Stream spans").press("Enter")
                filters.locator('[data-file-scope="streams"][aria-pressed=true]').wait_for()
                self.assertTrue(panel.locator(".coreFile [role=status]").evaluate("e=>e===document.activeElement"))
                self.assertEqual(table.locator("tbody tr").count(), 3)
                self.assertIn("System info", table.inner_text())
                self.assertIn("CommentStreamA", table.inner_text())
                self.assertNotIn("Memory data", table.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as download:
                        panel.get_by_role("link", name="Export matching file regions as "+fmt.upper()).press("Enter")
                    self.assertEqual(download.value.path().read_bytes(), expected[fmt])
                panel.get_by_role("button", name="Back to segments").press("Enter")
                panel.get_by_role("button", name="Review minidump file coverage").wait_for()

    def test_minidump_map_only(self):
        from strata import sample_tasks

        for wide, width in ((False, 320), (True, 1366)):
            source = self.case_file.parent / "synthetic.dmp"
            source.write_bytes(sample_tasks.minidump(wide=wide, system_info=True))
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(self.base)
                self.enter_memory_path(page, source)
                page.press("#inspect", "Enter")
                page.wait_for_selector("#capturePanel")
                self.assertIn("No payload scan", page.inner_text("#captureHelp"))
                arch = "x64" if wide else "ARM64"
                self.assertIn("Reported "+arch+" · OS 10.0 build 22631", page.inner_text("#captureHelp"))
                self.assertTrue(page.is_disabled("#firewallOffset"))
                self.assertTrue(page.is_disabled("#runVol"))
                page.fill("#name", "Minidump "+str(width))
                page.press('input[name="memoryOS"][value="windows"]', "ArrowRight")
                self.assertIn("Select Windows", page.inner_text("#captureHelp"))
                self.assertTrue(page.is_disabled("#create"))
                page.keyboard.press("ArrowLeft")
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.press("#create", "Enter")
                page.wait_for_selector("#view")
                self.assertIn("2 memory segments mapped", page.inner_text("#jobMessage"))
                page.press("#view", "Enter")
                panel = page.locator(".memoryMap")
                panel.wait_for()
                summary = page.locator("#families details[open] summary")
                self.assertIn("Mapped", summary.inner_text())
                self.assertGreaterEqual(summary.bounding_box()["y"], 47)
                info = page.locator(".dumpSystem")
                self.assertIn("Reported system · "+arch+" · OS 10.0 build 22631", info.inner_text())
                for label in ("Directory entry offset 44", "Stream offset 288", "56 bytes"):
                    self.assertIn(label, info.inner_text())
                self.assertTrue(info.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertNotIn("[object Object]", page.inner_text("#families"))
                self.assertLess(panel.bounding_box()["y"], 800)
                panel.get_by_role("button", name="Review segments").press("Enter")
                field = panel.locator("input[name=byte]")
                field.fill("0x4001")
                field.press("Enter")
                panel.locator("output").filter(has_text="File offset "+("270" if wide else "209")).wait_for()
                self.assertIn("Descriptor offset "+("112" if wide else "100"), panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as event:
                        panel.get_by_role("link", name="Export all segments as "+fmt.upper()).press("Enter")
                    download = event.value
                    self.assertEqual(download.suggested_filename, "STRATA-memory-map."+fmt)
                    data = download.path().read_bytes()
                    self.assertIn(arch.encode(), data)
                    self.assertIn(b"SystemInfoStream", data)
                    self.assertIn(b"0xffff800000002000", data)
                    self.assertIn(b"0x4000", data)
                    self.assertNotIn(b"OMIT_", data)
                length = panel.get_by_role("textbox", name="Byte count")
                length.fill("6")
                length.press("Enter")
                with page.expect_download() as event:
                    panel.get_by_role("button", name="Export selected range as CSV").press("Enter")
                with event.value.path().open(encoding="utf-8-sig", newline="") as stream:
                    mapped, outside = csv.DictReader(stream)
                self.assertEqual(mapped["status"], "File-backed")
                self.assertEqual(outside["status"], "Outside declared ranges")
                self.assertEqual(mapped["system_info_json"], outside["system_info_json"])
                self.assertEqual(json.loads(mapped["system_info_json"])["architecture"], arch)

    def test_verify_flat_input(self):
        from hashlib import sha256
        from strata import sample_tasks
        from tests.test_flat_verification import WINDOWS

        for width, system in ((320, "windows"), (1366, "linux"), (350, "macos")):
            raw = WINDOWS if system == "windows" else sample_tasks.flat(system)
            source = self.case_file.parent / (system + ".raw")
            source.write_bytes(raw)
            dest = source.with_suffix(".sqlite")
            case.build(source, dest, fmt="memory", memory_os=system)
            original = dest.read_bytes()
            copy = source.rename(source.with_suffix(".OMIT_PATH"))
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(self.base + self.app.register(dest))
                self.navigate(page, "coverage")
                family = "Firewall records" if system == "windows" else "Memory observations"
                page.locator("#families summary").filter(has_text=family).press("Enter")
                page.get_by_role("button", name="Verify capture…").press("Enter")
                form = page.locator("#captureForm")
                field = form.get_by_label("Local capture path")
                self.assertTrue(field.evaluate("e=>e===document.activeElement"))
                self.assertEqual(form.get_by_role("checkbox").count(), 0)
                self.assertEqual(field.input_value(), "")
                field.fill(str(copy))
                field.press("Enter")
                status = form.get_by_role("status")
                status.filter(has_text="File size and SHA-256 matched").wait_for()
                result = form.locator(".captureResult")
                self.assertIn("No indexed map", result.inner_text())
                self.assertTrue(form.evaluate("e=>{const s=e.closest('.sources');return s.scrollHeight<=s.clientHeight+1}"))
                self.assertNotIn("OMIT_", result.inner_text())
                self.assertTrue(form.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt.upper()).press("Enter")
                    data = download.value.path().read_bytes()
                    self.assertIn(sha256(raw).hexdigest().encode(), data)
                    self.assertIn(b"Not applicable", data)
                    self.assertNotIn(b"OMIT_", data)
                form.get_by_role("button", name="Clear").press("Enter")
                self.assertEqual(field.input_value(), "")
                self.assertTrue(result.is_hidden())
                copy.write_bytes(b"!" + raw[1:])
                field.fill(str(copy))
                field.press("Enter")
                status.filter(has_text="SHA-256 differs").wait_for()
                self.assertNotIn(sha256(copy.read_bytes()).hexdigest(), result.inner_text())
                self.assertEqual(dest.read_bytes(), original)

    def test_verify_elf_signal(self):
        from hashlib import sha256
        from strata import sample_tasks

        for width in (320, 1366):
            source = self.case_file.parent / f"OMIT_signal{width}.core"
            raw = (sample_tasks.elf32(40, notes=sample_tasks.signal_note(32, address=0xffffffff))
                   if width == 320 else sample_tasks.elf(notes=sample_tasks.signal_note()))
            source.write_bytes(raw)
            path = source.with_suffix(".sqlite")
            case.build(source, path, fmt="memory", memory_os="linux", title="Signal review")
            before = path.read_bytes()
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base + self.app.register(path))
                self.navigate(page, "coverage")
                if not page.locator(".memoryMap").is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                page.get_by_role("button", name="Verify capture…").press("Enter")
                form = page.locator("#captureForm")
                field = form.get_by_label("Local capture path")
                option = form.get_by_role("checkbox", name="Review Linux signal note")
                self.assertFalse(option.is_checked())
                field.fill(str(source))
                field.press("Enter")
                result = form.locator(".captureResult")
                result.wait_for()
                self.assertNotIn("SIGSEGV", result.inner_text())
                option.press("Space")
                self.assertTrue(result.is_hidden())
                form.get_by_role("button", name="Start verification").press("Enter")
                report = form.get_by_role("region", name="Linux signal review")
                report.locator("summary").press("Enter")
                address = "0xffffffff" if width == 320 else "0xffff800000001003"
                for label in ("SIGSEGV (11)", "SEGV_ACCERR (2)", "PT_NOTE index 0", "Descriptor offset 276",
                              "PT_LOAD index 2", address, "Unbacked" if width == 320 else "File-backed"):
                    self.assertIn(label, report.inner_text())
                self.assertEqual("File offset" in report.inner_text(), width == 1366)
                self.assertTrue(report.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(form.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt).press("Enter")
                    data = download.value.path().read_bytes()
                    for item in ("SEGV_ACCERR", address, sha256(raw).hexdigest(), "note_index_sha256"):
                        self.assertIn(item.encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                form.get_by_role("button", name="Clear").press("Enter")
                self.assertTrue(result.is_hidden())
                self.assertFalse(option.is_checked())
                self.assertEqual(field.input_value(), "")
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(source.read_bytes(), raw)

    def test_verify_elf_mapping(self):
        from hashlib import sha256
        from strata import sample_tasks

        source = self.case_file.parent / "OMIT_mapping.core"
        raw = sample_tasks.elf(notes=sample_tasks.entry_note() + sample_tasks.signal_note() + sample_tasks.mapping_note())
        source.write_bytes(raw)
        path = source.with_suffix(".sqlite")
        case.build(source, path, fmt="memory", memory_os="linux", title="File mapping")
        before = path.read_bytes()
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                if not page.locator(".memoryMap").is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                page.get_by_role("button", name="Verify capture…").press("Enter")
                form = page.locator("#captureForm")
                form.get_by_label("Local capture path").fill(str(source))
                lookup = form.get_by_role("checkbox", name="Look up a Linux file mapping")
                address = form.get_by_label("Virtual address to look up")
                self.assertFalse(lookup.is_checked())
                self.assertTrue(address.is_hidden())
                lookup.press("Space")
                manual = form.get_by_role("radio", name="Enter address")
                entry = form.get_by_role("radio", name="Program entry")
                self.assertTrue(manual.evaluate("e=>document.activeElement===e"))
                manual.press("Tab")
                self.assertTrue(address.evaluate("e=>document.activeElement===e"))
                address.fill("0xffff800000001003")
                address.press("Enter")
                report = form.get_by_role("region", name="Linux file mapping")
                report.locator("summary").press("Enter")
                for label in ("Virtual address", "Mapped file offset", "8195", "Capture offset", "4099",
                              "PT_LOAD index 2", "Mapping index 0", sha256(b"OMIT_MAPPED_NAME").hexdigest()):
                    self.assertIn(label, report.inner_text())
                self.assertNotIn("OMIT_", report.inner_text())
                extent = report.locator(".mappingExtent")
                self.assertIn("Full mapping · 4096 bytes", extent.inner_text())
                stored = len(raw) - 4096
                self.assertEqual(extent.locator("dd").all_text_contents(), [str(stored), str(4096 - stored), "0"])
                self.assertTrue(extent.locator("dl>div").evaluate_all("""rows=>rows.every(row=>{
                    const label=row.querySelector('dt').getBoundingClientRect();
                    const value=row.querySelector('dd').getBoundingClientRect();
                    return label.width>0 && value.width>0 && row.scrollWidth<=row.clientWidth+1 &&
                        (label.bottom<=value.top+1 || label.right<=value.left+1);
                })"""))
                self.assertTrue(report.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(form.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                manual.press("ArrowRight")
                self.assertTrue(entry.is_checked())
                self.assertTrue(address.is_hidden())
                self.assertTrue(report.is_hidden())
                form.get_by_role("button", name="Start verification").press("Enter")
                report.get_by_text("Program entry source").press("Enter")
                for label in ("Program entry", "0xffff800000001007", "8199", "4103", "CORE / NT_AUXV",
                              "Pair index 1", "AT_ENTRY offset 292", "Address offset 300", "AT_NULL offset 324"):
                    self.assertIn(label, report.inner_text())
                self.assertNotIn("OMIT_", report.inner_text())
                for node in (form, report, *report.locator("dl>div").all()):
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt).press("Enter")
                    data = download.value.path().read_bytes()
                    for field in (b"NT_AUXV", b"address_offset", b"8199", b"4103"):
                        self.assertIn(field, data)
                    self.assertNotIn(b"OMIT_", data)
                signal = form.get_by_role("checkbox", name="Review Linux signal note")
                signal.press("Space")
                self.assertTrue(report.is_hidden())
                self.assertTrue(entry.is_checked())
                entry.press("ArrowRight")
                self.assertTrue(form.get_by_role("radio", name="Fault address from signal note").is_checked())
                self.assertTrue(address.is_hidden())
                form.get_by_role("button", name="Start verification").press("Enter")
                report.wait_for()
                self.assertIn("Fault address", report.inner_text())
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt).press("Enter")
                    data = download.value.path().read_bytes()
                    self.assertIn(b"mapped_file_offset", data)
                    self.assertIn(b"8195", data)
                    self.assertNotIn(b"NT_AUXV", data)
                    self.assertNotIn(b"OMIT_", data)
                signal.press("Space")
                self.assertTrue(report.is_hidden())
                self.assertTrue(manual.is_checked())
                self.assertEqual(address.input_value(), "0xffff800000001003")
                form.get_by_role("button", name="Clear").press("Enter")
                self.assertTrue(report.is_hidden())
                self.assertFalse(lookup.is_checked())
                self.assertTrue(address.is_hidden())
                self.assertEqual(address.input_value(), "")
        self.assertEqual((source.read_bytes(), path.read_bytes()), (raw, before))

    def test_verify_elf_process_and_prepare_journal_search(self):
        from hashlib import sha256
        from strata import sample_tasks
        from tests.test_core_report import fixtures, NATIVE

        root = self.case_file.parent
        journal, _ = fixtures(root / "journal")
        raw = sample_tasks.elf(notes=sample_tasks.process_note(pid=7351, uid=4000000123, gid=0) +
                               sample_tasks.thread_note(tid=7351) + sample_tasks.thread_note(tid=10087))
        source, path = root / "OMIT_PROCESS.core", root / "process.sqlite"
        source.write_bytes(raw)
        case.build(source, path, fmt="memory", memory_os="linux", title="Process review")
        before = path.read_bytes()
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 940})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                if not page.locator(".memoryMap").is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                page.get_by_role("button", name="Verify capture…").press("Enter")
                form = page.locator("#captureForm")
                option = form.get_by_role("checkbox", name="Review Linux process note")
                self.assertFalse(option.is_checked())
                form.get_by_label("Local capture path").fill(str(source))
                option.press("Space")
                form.get_by_role("checkbox", name="Review Linux thread notes").press("Space")
                form.get_by_role("button", name="Start verification").press("Enter")
                panel = form.get_by_role("region", name="Linux process review")
                panel.wait_for()
                self.assertIn("1 of 2 usable IDs", panel.inner_text())
                panel.locator("summary").press("Enter")
                for text in ("7351", "4000000123", "pr_pid 300", "Descriptor offset 276",
                             "CORE / NT_PRPSINFO", "Notes checked 3", "Namespace"):
                    self.assertIn(text, panel.inner_text())
                self.assertNotIn("OMIT_", panel.inner_text())
                for element in (form, panel):
                    self.assertTrue(element.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt).press("Enter")
                    blob = download.value.path().read_bytes()
                    self.assertIn(sha256(raw).hexdigest().encode(), blob)
                    self.assertNotIn(b"OMIT_", blob)
                    if fmt == "CSV":
                        records = list(csv.DictReader(io.StringIO(blob.decode("utf-8-sig"))))
                        self.assertEqual([r["elf_process_pr_pid"] for r in records], ["7351", "7351"])
                    else:
                        self.assertEqual(json.loads(blob)["elf_process"]["pr_pid_offset"], "300")
                panel.get_by_role("button", name="Prepare journal search").press("Enter")
                page.wait_for_selector("#traceValue:focus")
                self.assertEqual(page.input_value("#traceMode"), "linux-coredumps")
                self.assertEqual(page.input_value("#traceValue"), "PID 7351")
                self.assertIn("namespace", page.inner_text("#traceSpacing"))
                self.assertTrue(page.is_hidden("#traceReport"))
                page.fill("#combinedPath", str(journal))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#traceRun:enabled", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                self.assertIn("Editor Worker", rows.first.inner_text())
                self.assertIn("Viewer", rows.last.inner_text())
                rows.first.locator("summary").press("Enter")
                self.assertIn(sha256(NATIVE).hexdigest(), rows.first.inner_text())
                self.assertNotIn("OMIT_", rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(source.read_bytes(), raw)

    def test_verify_elf_threads(self):
        from hashlib import sha256
        from strata import sample_tasks

        notes = b"".join(sample_tasks.thread_note(3, tid=400+i) for i in range(11))
        raw = sample_tasks.elf32(notes=notes + sample_tasks.thread_note(3, tid=400, cursig=6))
        for width in (320, 1366):
            source = self.case_file.parent / f"OMIT_threads{width}.core"
            source.write_bytes(raw)
            path = source.with_suffix(".sqlite")
            case.build(source, path, fmt="memory", memory_os="linux", title="Thread review")
            before = path.read_bytes()
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base + self.app.register(path))
                self.navigate(page, "coverage")
                if not page.locator(".memoryMap").is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                page.get_by_role("button", name="Verify capture…").press("Enter")
                form = page.locator("#captureForm")
                option = form.get_by_role("checkbox", name="Review Linux thread notes")
                self.assertFalse(option.is_checked())
                form.get_by_label("Local capture path").fill(str(source))
                option.press("Space")
                form.get_by_role("button", name="Start verification").press("Enter")
                panel = form.get_by_role("region", name="Linux thread review")
                panel.wait_for()
                rows = panel.locator(".threadList summary")
                self.assertEqual(rows.count(), 10)
                panel.get_by_role("button", name="Next").press("Enter")
                self.assertEqual(rows.count(), 2)
                self.assertIn("Signal fields disagree", rows.last.inner_text())
                panel.get_by_role("button", name="Previous").press("Enter")
                tid = panel.get_by_label("Exact TID")
                tid.fill("40")
                tid.press("Enter")
                self.assertIn("No matching notes", panel.inner_text())
                tid.fill("400")
                self.assertEqual(rows.count(), 2)
                tid.press("Tab")
                flags = panel.get_by_label("Flagged only")
                self.assertTrue(flags.evaluate("e=>e===document.activeElement"))
                flags.press("Space")
                tid.fill("")
                self.assertEqual(rows.count(), 2)
                rows.first.press("Enter")
                panel.get_by_text("Thread note coverage", exact=True).press("Enter")
                for item in ("pr_pid 300", "Descriptor offset 276", "Repeated TID", "Notes checked 12"):
                    self.assertIn(item, panel.inner_text())
                for element in (panel, form, rows.first):
                    self.assertTrue(element.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt).press("Enter")
                    data = download.value.path().read_bytes()
                    if fmt == "CSV":
                        records = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
                        self.assertEqual(records[10]["thread_tid"], "410")
                    else:
                        records = json.loads(data)["elf_threads"]["records"]
                        self.assertEqual(records[10]["tid"], 410)
                    self.assertEqual(len(records), 12)
                    for item in ("Repeated TID", "note_index_sha256", sha256(raw).hexdigest()):
                        self.assertIn(item.encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                form.get_by_role("button", name="Clear").press("Enter")
                self.assertTrue(panel.is_hidden())
                self.assertFalse(option.is_checked())
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(source.read_bytes(), raw)

    def test_minidump_region_declaration_and_stored_bytes(self):
        from strata import sample_tasks

        source = self.case_file.parent / "OMIT_region.dmp"
        raw = sample_tasks.module_dump((0x4000, 8192), regions=[(0x4000, 4096, 0x1000, 0x20000)],
                                       exception_address=0x4001)
        source.write_bytes(raw)
        path = source.with_suffix(".sqlite")
        case.build(source, path, fmt="memory", memory_os="windows", title="Region review")
        url = self.base + self.app.register(path)
        before = path.read_bytes()
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                if not page.locator(".memoryMap").is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                page.get_by_role("button", name="Verify capture…").press("Enter")
                form = page.locator("#captureForm")
                form.get_by_label("Local capture path").fill(str(source))
                option = form.get_by_role("checkbox", name="Look up a minidump region")
                address = form.get_by_label("Virtual address to look up")
                self.assertFalse(option.is_checked())
                self.assertTrue(address.is_hidden())
                option.press("Space")
                self.assertTrue(address.evaluate("e=>e===document.activeElement"))
                address.fill("0x4006")
                address.press("Enter")
                report = form.get_by_role("region", name="Minidump region review")
                report.wait_for()
                self.assertIn("MEM_COMMIT", report.inner_text())
                self.assertIn("Not stored", report.locator("dl").first.inner_text())
                self.assertEqual(report.locator(".mappingExtent dd").all_text_contents(), ["6", "4090"])
                module = form.get_by_role("region", name="Minidump module review")
                self.assertIn("0x6", module.inner_text())
                self.assertEqual(module.locator(".mappingExtent dd").all_text_contents(), ["6", "8186"])
                form.get_by_role("checkbox", name="Use recorded exception location").press("Space")
                self.assertTrue(address.is_hidden())
                self.assertTrue(report.is_hidden())
                form.get_by_role("button", name="Start verification").press("Enter")
                report.locator("summary").press("Enter")
                for label in ("Exception location", "0x4001", "270", "MEM_PRIVATE", "MemoryInfoListStream",
                              "Address field offset 408", "Record offset 1040", "State field offset 1072"):
                    self.assertIn(label, report.inner_text())
                module.locator("summary").press("Enter")
                for term in ("0x1", "ModuleListStream", "Record offset 1092", "4294967295", "0xabcd0123",
                             "does not report MEM_IMAGE", "cannot prove module identity", "Directory SHA-256"):
                    self.assertIn(term, module.inner_text())
                self.assertNotIn("OMIT_", report.inner_text()+module.inner_text())
                for node in [form, module, report, *report.locator("dl>div").all(), *module.locator("dl>div").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt).press("Enter")
                    data = download.value.path().read_bytes()
                    for field in (b"MEM_COMMIT", b"omitted_bytes", b"4090", b"8186", b"timestamp_raw"):
                        self.assertIn(field, data)
                    self.assertNotIn(b"OMIT_", data)
                form.get_by_role("button", name="Clear").press("Enter")
                self.assertTrue(report.is_hidden())
                self.assertFalse(option.is_checked())
                self.assertEqual(address.input_value(), "")
        self.assertEqual((source.read_bytes(), path.read_bytes()), (raw, before))

    def test_verify_minidump_threads(self):
        from strata import sample_tasks

        for width in (320, 1366):
            source = self.case_file.parent / f"OMIT_dump{width}.dmp"
            extended = width == 320
            threads = sample_tasks.dump_thread_list((1044, 0x4001, 5, 270), (4294967295, 0xffff800000002000, 5, 269),
                                                    (1044, 0x4000, 6, 269), (214, 0x4000, 6, 269), extended=extended)
            raw = sample_tasks.minidump(exception_address=0x4000, threads=threads, extended=extended)
            source.write_bytes(raw)
            path = source.with_suffix(".sqlite")
            case.build(source, path, fmt="memory", memory_os="windows", title="Thread list")
            before = path.read_bytes()
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base + self.app.register(path))
                self.navigate(page, "coverage")
                if not page.locator(".memoryMap").is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                page.get_by_role("button", name="Verify capture…").press("Enter")
                form = page.locator("#captureForm")
                option = form.get_by_role("checkbox", name="Review minidump threads")
                self.assertFalse(option.is_checked())
                self.assertEqual(form.locator("[name=elfThreads]").count(), 0)
                form.get_by_label("Local capture path").fill(str(source))
                option.press("Space")
                form.get_by_role("button", name="Start verification").press("Enter")
                panel = form.get_by_role("region", name="Minidump thread review")
                panel.wait_for()
                rows = panel.locator(".threadList summary")
                self.assertEqual(rows.count(), 4)
                self.assertIn("Exception TID 1044 · 2 matching records", panel.inner_text())
                tid = panel.get_by_label("Exact TID")
                tid.fill("1044")
                tid.press("Enter")
                self.assertEqual(rows.count(), 2)
                tid.fill("")
                tid.press("Tab")
                panel.get_by_label("Flagged only").press("Space")
                self.assertEqual(rows.count(), 3)
                tid.fill("4294967295")
                self.assertEqual(rows.count(), 1)
                rows.first.press("Enter")
                panel.get_by_text("Thread list coverage", exact=True).press("Enter")
                for item in ("0xffff800000002000", "Stack RVA 269", "Mapped file offset 256", "Entry offset 80",
                             "TID field offset 384", "ThreadExListStream" if extended else "ThreadListStream"):
                    self.assertIn(item, panel.inner_text())
                for element in (panel, form, rows.first):
                    self.assertTrue(element.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt).press("Enter")
                    data = download.value.path().read_bytes()
                    self.assertNotIn(b"OMIT_", data)
                    if fmt == "CSV":
                        records = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
                        self.assertEqual(records[3]["thread_tid"], "214")
                    else:
                        records = json.loads(data)["minidump_threads"]["records"]
                        self.assertEqual(records[3]["tid"], 214)
                    self.assertEqual(len(records), 4)
                option.press("Space")
                self.assertTrue(panel.is_hidden())
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(source.read_bytes(), raw)

    def test_verify_mach_threads(self):
        import struct
        from strata import sample_tasks

        for width in (320, 1366):
            cpu = 0x0100000C if width == 320 else 0x01000007
            packed = width == 1366
            size = 764 if packed else 312
            good = sample_tasks.mach_states(cpu)[104:104+size]
            bad = struct.pack("<IIII16s", 5, 32, 4 if packed else 6, 4, b"OMIT_PRIVATE")
            raw = sample_tasks.mach_states(cpu, commands=[good, bad, good])
            source = self.case_file.parent / f"OMIT_mach{width}.core"
            source.write_bytes(raw)
            path = source.with_suffix(".sqlite")
            case.build(source, path, fmt="memory", memory_os="macos", title="Command review")
            before = path.read_bytes()
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base + self.app.register(path))
                self.navigate(page, "coverage")
                if not page.locator(".memoryMap").is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                page.get_by_role("button", name="Verify capture…").press("Enter")
                form = page.locator("#captureForm")
                option = form.get_by_role("checkbox", name="Review Mach-O thread commands")
                self.assertFalse(option.is_checked())
                self.assertEqual(form.locator("[name=elfThreads],[name=dumpThreads]").count(), 0)
                form.get_by_label("Local capture path").fill(str(source))
                option.press("Space")
                form.get_by_role("button", name="Start verification").press("Enter")
                panel = form.get_by_role("region", name="Mach-O thread review")
                panel.wait_for()
                rows = panel.locator(".threadList summary")
                self.assertEqual(rows.count(), 7 if packed else 5)
                self.assertIn("2 of 3 commands fully checked", panel.inner_text())
                index = panel.get_by_label("Command index")
                index.fill("3")
                index.press("Enter")
                self.assertEqual(rows.count(), 3 if packed else 2)
                rows.first.press("Enter")
                self.assertIn("State offset "+str(152+size), panel.inner_text())
                index.press("Tab")
                flags = panel.get_by_label("Flagged only")
                self.assertTrue(flags.evaluate("e=>e===document.activeElement"))
                flags.press("Space")
                self.assertIn("No matching blocks", panel.inner_text())
                index.fill("")
                self.assertEqual(rows.count(), 1)
                rows.first.press("Enter")
                panel.get_by_text("Thread command coverage", exact=True).press("Enter")
                for item in ("Count differs", "LC_UNIXTHREAD", "Stopped at offset "+str(112+size),
                             "x86_THREAD_STATE64" if packed else "ARM_THREAD_STATE64", "Command index SHA-256"):
                    self.assertIn(item, panel.inner_text())
                for element in (panel, form, rows.first):
                    self.assertTrue(element.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt).press("Enter")
                    data = download.value.path().read_bytes()
                    self.assertNotIn(b"OMIT_", data)
                    if fmt == "CSV":
                        records = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
                        self.assertEqual(records[-1]["thread_command_index"], "3")
                    else:
                        records = json.loads(data)["mach_threads"]["records"]
                        self.assertEqual(records[-1]["command_index"], 3)
                    self.assertEqual(len(records), 7 if packed else 5)
                form.get_by_role("button", name="Clear").press("Enter")
                self.assertTrue(panel.is_hidden())
                self.assertFalse(option.is_checked())
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(source.read_bytes(), raw)

    def test_verify_memory_capture(self):
        from hashlib import sha256
        from threading import Event
        from strata import jobs, sample_tasks

        def slow_check(*args, progress, stopped, **options):
            self.assertFalse(options["review_process"])
            progress(1, "Hashing capture", 25)
            timer = Event()
            for _ in range(200):
                if stopped():
                    raise jobs.Cancelled
                timer.wait(0.05)
            raise ValueError("Expected a cancellation.")

        root = self.case_file.parent
        source = root / "selected.OMIT_PATH"
        raw = sample_tasks.minidump()
        source.write_bytes(raw)
        dest = root / "capture.sqlite"
        case.build(source, dest, fmt="memory", memory_os="windows")
        original = dest.read_bytes()
        copy = source.rename(root / "relocated.OMIT_PATH")
        different = root / "different.OMIT_PATH"
        different.write_bytes(raw[:-1]+b"!")
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                errors, requests = [], []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("request", lambda request: requests.append(request.url))
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                toggle = page.get_by_role("button", name="Verify capture…")
                toggle.press("Enter")
                form = page.locator("#captureForm")
                field = form.get_by_label("Local capture path")
                status = form.get_by_role("status")
                self.assertTrue(field.evaluate("e=>e===document.activeElement"))
                self.assertEqual(field.input_value(), "")
                self.assertFalse(any("capture-check?" in req or req.endswith("/capture-check") for req in requests))
                with patch("strata.manager.picker", return_value=str(copy)) as pick:
                    form.get_by_role("button", name="Browse…").press("Enter")
                    form.locator("input[name=capture]:enabled:not(:placeholder-shown)").wait_for()
                    pick.assert_called_once_with("memory")
                self.assertEqual(field.input_value(), str(copy))
                field.press("Enter")
                status.filter(has_text="Capture and map matched").wait_for()
                result = form.locator(".captureResult")
                self.assertIn("Segment headers · Matched", result.inner_text())
                self.assertNotIn("OMIT_", result.inner_text())
                self.assertTrue(form.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("csv", "json"):
                    link = form.get_by_role("link", name="Export capture check as "+fmt.upper())
                    with page.expect_download() as download:
                        link.press("Enter")
                    data = download.value.path().read_bytes()
                    self.assertNotIn(b"OMIT_", data)
                    self.assertIn(b"Matched", data)
                    self.assertIn(b"map_sha256", data)
                    self.assertEqual(download.value.suggested_filename, "STRATA-capture-check."+fmt)
                opt = form.get_by_role("checkbox", name="Hash a memory range")
                opt.press("Space")
                self.assertTrue(result.is_hidden())
                start = form.get_by_label("Range start")
                self.assertTrue(start.evaluate("e=>e===document.activeElement"))
                start.fill("0x3fff")
                count = form.get_by_label("Byte count")
                count.fill("0")
                count.press("Enter")
                status.filter(has_text="67,108,864").wait_for()
                count.fill("8")
                whole = form.get_by_role("checkbox", name="Also hash the whole range")
                self.assertFalse(whole.is_checked())
                whole.press("Space")
                count.press("Enter")
                status.filter(has_text="Range coverage · Partial").wait_for()
                self.assertIn("Whole range SHA-256 withheld", result.inner_text())
                self.assertEqual(result.locator(".wholeHash").count(), 0)
                parts = result.locator(".rangeHashes article")
                self.assertEqual(parts.count(), 3)
                self.assertIn("6 of 8 bytes hashed", result.inner_text())
                self.assertIn("No hash", parts.first.inner_text())
                self.assertIn("0x4000 – 0x4005", parts.nth(1).inner_text())
                self.assertIn("Part SHA-256", parts.nth(1).inner_text())
                self.assertIn("Descriptor offset 128", parts.nth(1).inner_text())
                self.assertTrue(form.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt.upper()).press("Enter")
                    data = download.value.path().read_bytes()
                    self.assertIn(b"part_sha256", data)
                    self.assertIn(b"Partial", data)
                    self.assertNotIn(b"OMIT_", data)
                form.get_by_label("File offset").press("Space")
                self.assertTrue(result.is_hidden())
                start.fill("267")
                count.fill("8")
                count.press("Enter")
                status.filter(has_text="Range coverage · Complete").wait_for()
                self.assertIn("0x4000 – 0x4005", result.inner_text())
                self.assertEqual(parts.count(), 2)
                expected = sha256(raw[267:275]).hexdigest()
                summary = result.locator(".wholeHash")
                self.assertIn("Increasing file offset", summary.inner_text())
                self.assertEqual(summary.locator("code").text_content(), expected)
                self.assertTrue(summary.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(form.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as download:
                        form.get_by_role("link", name="Export capture check as "+fmt.upper()).press("Enter")
                    data = download.value.path().read_bytes()
                    self.assertIn(expected.encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                whole.press("Space")
                self.assertTrue(result.is_hidden())
                self.assertEqual(summary.count(), 0)
                whole.press("Space")
                field.fill(str(different))
                self.assertTrue(result.is_hidden())
                form.get_by_role("button", name="Start verification").press("Enter")
                status.filter(has_text="SHA-256 differs").wait_for()
                self.assertIn("Segment headers · Not checked", result.inner_text())
                self.assertIn("Range hashes withheld", result.inner_text())
                self.assertNotIn("Part SHA-256", result.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                with patch("strata.capture_check.verify", slow_check):
                    field.fill(str(copy))
                    field.press("Enter")
                    status.filter(has_text="Hashing capture · 25%").wait_for()
                    form.get_by_role("button", name="Cancel").press("Enter")
                    status.filter(has_text="Verification cancelled").wait_for()
                    self.assertTrue(result.is_hidden())
                    self.assertEqual(form.get_by_role("link").count(), 0)
                self.assertFalse(any("OMIT_" in req for req in requests))
                form.get_by_role("button", name="Clear").press("Enter")
                self.assertEqual(field.input_value(), "")
                self.assertFalse(opt.is_checked())
                self.assertFalse(form.locator("input[name=wholeRange]").is_checked())
                self.assertEqual(start.input_value(), "")
                self.assertTrue(result.is_hidden())
                toggle.press("Enter")
                self.assertTrue(form.is_hidden())
                self.assertFalse(errors)
        self.assertEqual(dest.read_bytes(), original)
        self.assertEqual(copy.read_bytes(), raw)

    def test_map_check_and_failure(self):
        import sqlite3
        from strata import sample_tasks
        from tests.test_map_validation import change, legacy

        root = self.case_file.parent
        for state in ("checked", "legacy", "damaged"):
            source = root / (state + ".dmp")
            source.write_bytes(sample_tasks.minidump())
            dest = source.with_suffix(".sqlite")
            case.build(source, dest, fmt="memory", memory_os="windows")
            source.rename(source.with_suffix(".offline"))
            with closing(sqlite3.connect(dest)) as db, db:
                if state == "legacy":
                    legacy(db)
                if state == "damaged":
                    change(db, 2, file_offset="220")
            before = dest.read_bytes()
            url = self.base + self.app.register(dest)
            for width in (320, 1366):
                with closing(self.browser.new_page(viewport={"width": width, "height": 820})) as page:
                    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                    page.set_default_timeout(8000)
                    page.goto(url)
                    family = page.locator("details.mappedFamily[open]")
                    family.wait_for()
                    capture_hash = family.locator(".coverageHash").first.text_content()
                    self.assertRegex(capture_hash, "^[0-9a-f]{64}$")
                    if state == "damaged":
                        warning = family.get_by_role("alert")
                        self.assertIn("Memory map unavailable", warning.inner_text())
                        self.assertIn("Check map", family.locator("summary").first.inner_text())
                        self.assertEqual(family.locator(".memoryMap").count(), 0)
                        self.assertNotIn("Checksum matched", family.inner_text())
                        self.assertNotIn("Map only", family.inner_text())
                        self.assertIn("SHA-256", family.inner_text())
                        for route in ("memory-map?all=1", "memory-map.csv", "memory-map.json"):
                            response = page.request.get(url+route)
                            self.assertEqual(response.status, 400)
                            self.assertNotIn(b"file_offset", response.body())
                    else:
                        review = family.get_by_role("button", name="Review segments")
                        review.press("Enter")
                        field = family.get_by_role("textbox", name="Start")
                        field.wait_for()
                        self.assertTrue(field.evaluate("e=>e===document.activeElement"))
                        label = "Map checksum matched" if state == "checked" else "Structure only"
                        self.assertIn(label, family.locator(".memoryMap").inner_text())
                        self.assertEqual("Map SHA-256" in family.inner_text(), state == "checked")
                        field.fill("0x4001")
                        field.press("Enter")
                        family.locator("output").filter(has_text="File offset 270").wait_for()
                        review.press("Enter")
                        self.assertTrue(field.is_hidden())
                    self.assertTrue(family.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
            self.assertEqual(dest.read_bytes(), before)

    def test_segmented_capture_coverage(self):
        from strata import sample_tasks

        for system, width in (("linux", 340), ("macos", 1366)):
            source = self.case_file.parent / (system + "-segments.raw")
            source.write_bytes(sample_tasks.lime([(i, b"x") for i in range(26)]) if system == "linux"
                               else sample_tasks.core())
            with closing(self.browser.new_page(viewport={"width": width, "height": 840})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(self.base)
                self.enter_memory_path(page, source)
                page.press("#inspect", "Enter")
                page.wait_for_selector("#capturePanel")
                self.assertIn("file-backed bytes", page.inner_text("#captureHelp"))
                self.assertTrue(page.is_disabled("#create"))
                page.press('input[name="memoryOS"][value="windows"]', "ArrowRight")
                if system == "macos":
                    page.keyboard.press("ArrowRight")
                self.assertTrue(page.is_disabled("#runVol"))
                self.assertTrue(page.is_disabled("#firewallOffset"))
                page.fill("#name", "Segments "+system)
                page.press("#create", "Enter")
                page.wait_for_selector("#view")
                page.press("#view", "Enter")
                page.locator("#caseTitle").filter(has_text="Segments "+system).wait_for()
                self.navigate(page, "coverage")
                panel = page.locator(".memoryMap")
                if not panel.is_visible():
                    page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                panel.get_by_role("button", name="Review segments").press("Enter")
                panel.locator("article").first.wait_for()
                if system == "linux":
                    panel.get_by_role("button", name="Next").press("Enter")
                    panel.get_by_text("Segment 26", exact=True).wait_for()
                    self.assertIn("File offset 857", panel.inner_text())
                    panel.get_by_role("button", name="Previous").press("Enter")
                    panel.get_by_text("Segment 1", exact=True).wait_for()
                else:
                    self.assertIn("0xffff800000000040", panel.inner_text())
                    self.assertIn("No bytes in file", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_flat_capture_platform_and_review(self):
        from strata import sample_tasks

        for system, width in (("linux", 340), ("macos", 1366)):
            source = self.case_file.parent / (system + ".raw")
            source.write_bytes(sample_tasks.flat(system))
            with closing(self.browser.new_page(viewport={"width": width, "height": 840})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.base)
                self.enter_memory_path(page, source)
                page.press("#inspect", "Enter")
                page.fill("#firewallOffset", "+05:45")
                page.press("#runVol", "Space")
                page.press('input[name="memoryOS"][value="windows"]', "ArrowRight")
                if system == "macos":
                    page.keyboard.press("ArrowRight")
                self.assertEqual(page.locator('input[name="memoryOS"]:checked').input_value(), system)
                self.assertFalse(page.is_checked("#runVol"))
                self.assertTrue(page.is_disabled("#firewallOffset"))
                self.assertTrue(page.is_enabled("#attachMemory"))
                self.assertIn("undated", page.inner_text("#captureHelp"))
                self.assertTrue(page.locator("#capturePanel").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#name", "RAM "+system)
                page.press("#create", "Enter")
                page.wait_for_selector("#view")
                page.press("#view", "Enter")
                page.locator("#caseTitle").filter(has_text="RAM "+system).wait_for()
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                source_card = page.locator(".clockSource").filter(has_text="Platform selected")
                self.assertIn("1 undated", source_card.inner_text())
                self.assertTrue(source_card.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.get_by_role("option", name="Memory · kernel banners", exact=True).click()
                page.press("#traceRun", "Enter")
                page.locator("#traceRows summary").first.press("Enter")
                panel = page.locator("#traceRows")
                self.assertIn("File offset 4093", panel.inner_text())
                self.assertIn("Banner SHA-256", panel.inner_text())
                self.assertNotIn("OMIT_", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_dns_answer_review(self):
        from tests.test_dns_answers import sample
        from tests.test_socket_packets import build

        path = build(self.case_file.parent, "dns", **{"responses.pcap": sample()})
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 950})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Packet capture").press("Enter")
                card = page.locator(".clockSource").filter(has_text="responses.pcap")
                self.assertIn("DNS responses · 5", card.inner_text())
                self.assertIn("Limited 1", card.inner_text())
                self.assertIn("incomplete owner", card.inner_text())
                self.assertTrue(card.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.navigate(page, "timeline")
                rows = page.locator("#results button.event")
                rows.nth(4).wait_for()
                self.assertIn("Limited", rows.first.inner_text())
                self.assertIn("No answers", rows.nth(2).inner_text())
                self.assertIn("Truncated response", rows.nth(3).inner_text())
                self.assertIn("DNS error 3", rows.last.inner_text())
                rows.first.press("Enter")
                record = page.locator("#record[open]")
                self.assertIn("TTL (raw) 300", record.inner_text())
                self.assertIn("offset 33 from DNS ID", record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "network")
                page.fill("#traceValue", "192.0.2.3")
                page.press("#traceRun", "Enter")
                item = page.locator("#traceRows article")
                item.first.wait_for()
                self.assertEqual(item.count(), 1)
                self.assertIn("incomplete owner", item.inner_text())
                self.assertIn("1 of 2 answers inspected", item.inner_text())
                item.locator("summary").press("Enter")
                for token in ("TTL (raw) 300", "offset 33 from DNS ID", "Packet offset 24", "Packet SHA-256"):
                    self.assertIn(token, item.inner_text())
                self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for token in (b"incomplete owner", b"DNS address records", b"Packet offset 24"):
                        self.assertIn(token, data)

    def test_packet_clock_coverage(self):
        folder = self.case_file.parent / "packets"
        folder.mkdir()
        (folder / "sample.pcapng").write_bytes(sample.capture())
        dest = folder.with_suffix(".sqlite")
        source, = case.build(folder, dest)["sources"]
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Packet capture").press("Enter")
                card = page.locator(".clockSource").filter(has_text=source["sha256"])
                self.assertIn("3 dated · 1 undated", card.inner_text())
                self.assertTrue(card.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.navigate(page, "timeline")
                rows = page.locator("#results button.event")
                rows.nth(3).wait_for()
                self.assertIn("No timestamp in simple packet block", rows.last.inner_text())
                self.assertIn("Nanosecond clock", rows.first.inner_text())
                self.assertTrue(rows.last.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.nth(1).press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for text in ("1700000002000000101", "if_tsresol 0x09", "if_tsoffset", "Packet offset 152",
                             source["sha256"]):
                    self.assertIn(text, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                page.press("#eventFilters summary", "Enter")
                page.press("#filters [name=time_scope]+.ftChoice", "Enter")
                page.keyboard.press("u")
                page.keyboard.press("Enter")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="time_scope=undated"]')
                self.assertEqual(rows.count(), 1)
                self.assertIn("pcapng simple", rows.first.inner_text())
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("n")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "network")
                page.press("#traceRun", "Enter")
                panel = page.locator("#traceRows")
                panel.locator("article").nth(3).wait_for()
                self.assertIn("No timestamp in simple packet block", panel.inner_text())
                page.press("#traceFlows summary", "Enter")
                page.keyboard.press("Tab")
                self.assertTrue(page.locator("#traceFlows [role=region]").evaluate("e=>e===document.activeElement"))
                page.keyboard.press("End")
                page.wait_for_function("""() => {
                    const region = document.querySelector('#traceFlows [role=region]');
                    return region.scrollTop + region.clientHeight >= region.scrollHeight - 1;
                }""")
                flows = page.locator("#traceFlows")
                self.assertIn("Undated · isolated packet", flows.inner_text())
                self.assertIn("2023-11-14T22:13:20.000000101Z", flows.text_content())
                self.assertTrue(flows.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#combinedMore summary", "Enter")
                page.fill("#combinedForm [name=ip]", "192.0.2.1")
                page.press("#combinedRun:enabled", "Enter")
                merged = page.locator("#combinedRows details").filter(has_text="Packet capture")
                merged.nth(3).wait_for()
                self.assertIn("pcapng simple", merged.last.inner_text())
                merged.last.locator("summary").first.press("Enter")
                merged.last.locator(".mergeEvidence").wait_for()
                self.assertIn("Packet offset 232", merged.last.inner_text())
                self.assertNotIn("OMIT_SYNTHETIC_BODY", page.locator("body").inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_memory_csv_boundaries(self):
        from strata import sample_tasks

        folder = self.case_file.parent / "csv-coverage"
        folder.mkdir()
        raw = sample_tasks.large_csv()
        (folder / "first-pslist.csv").write_bytes(raw)
        (folder / "other-pslist.csv").write_bytes(b"PID,PPID,ImageFileName\r\n43,1,other.exe\r\n")
        (folder / "broken-pslist.csv").write_bytes(b'PID,PPID,ImageFileName\r\n44,1,"OMIT_UNCLOSED\r\n')
        path = folder.with_suffix(".sqlite")
        sources = {s["path"]: s for s in case.build(folder, path)["sources"]}
        source = sources["first-pslist.csv"]
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Memory observations").press("Enter")
                cards = page.locator(".clockSource")
                card = cards.filter(has_text=source["sha256"])
                for text in ("Reached end of CSV", "Oversized 1", "through line 6", "1 dated · 1 undated"):
                    self.assertIn(text, card.inner_text())
                failed = cards.filter(has_text="broken-pslist.csv")
                self.assertIn("stopped at line 2", failed.inner_text())
                self.assertEqual(failed.locator("button[data-memory-source]").count(), 0)
                self.assertTrue(card.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertIn("1 indexed row has unresolved clocks", card.inner_text())
                review = card.locator("button[data-unresolved]")
                review.focus()
                self.assertTrue(review.evaluate("e=>e.matches(':focus') && e.getBoundingClientRect().width<=e.parentNode.clientWidth"))
                review.press("Enter")
                page.wait_for_selector('#json[href*="memory_source="][href*="memory_clock=unresolved"]')
                rows = page.locator("#results button.event")
                self.assertEqual(rows.count(), 1)
                self.assertIn("Creation · Invalid clock", rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                page.locator('#selectedFilters [data-remove-filter="memory_clock"]').press("Enter")
                page.wait_for_selector('#json[href*="memory_source="]:not([href*="memory_clock="])')
                page.wait_for_selector('#json[href*="memory_source="]')
                self.assertIn("first-pslist.csv", page.inner_text("#sourceScope"))
                rows = page.locator("#results button.event")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                self.assertIn("after.exe", rows.last.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.last.press("Enter")
                record = page.locator("#record[open]")
                for text in ("CSV row 7", "CSV location", "CSV row bytes", str(raw.index(b"43,1,after")),
                             "2025-02-30T04:05:06Z", "Invalid clock", source["sha256"]):
                    self.assertIn(text, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                page.press("#eventFilters summary", "Enter")
                page.fill("#filters [name=pid]", "43")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="memory_source="][href*="pid=43"]')
                self.assertEqual(rows.count(), 1)
                page.press("#removeLogScope", "Enter")
                page.wait_for_selector('#json[href*="pid=43"]:not([href*="memory_source="])')
                self.assertEqual(rows.count(), 2)
                self.assertNotIn("OMIT_", page.locator("body").inner_text())

                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#combinedMore summary", "Enter")
                page.press("#combinedForm [name=memory_clock] + .ftChoice", "Enter")
                page.keyboard.press("End")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#combinedForm [name=memory_clock]"), "unresolved")
                page.press("#combinedRun:enabled", "Enter")
                merged = page.locator("#combinedRows details")
                merged.first.wait_for()
                self.assertEqual(merged.count(), 1)
                self.assertIn("Creation · Invalid clock", merged.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def choose_mac_activity(self, page, value):
        # Exercise typeahead and arrow navigation without fixing the macOS option order.
        select = page.locator("#filters [name=activity]")
        target = select.locator(f'option[value="{value}"]').text_content()
        trigger = page.locator("#filters [name=activity]+.ftChoice")
        trigger.press("Enter")
        page.keyboard.type("macos")
        for _ in range(select.locator("option").count()):
            active = page.locator("#"+trigger.get_attribute("aria-activedescendant"))
            self.assertTrue(active.text_content().startswith("macOS "))
            if active.text_content() == target:
                break
            page.keyboard.press("ArrowDown")
        page.keyboard.press("Enter")
        self.assertEqual(select.input_value(), value)

    def choose_trace_mode(self, page, mode):
        # Exercise the keyboard path without assuming a fixed menu order.
        modes = page.locator("#traceMode option").evaluate_all("opts=>opts.map(o=>o.value)")
        page.locator("#investigation .ftChoice").first.press("Enter")
        page.keyboard.press("End")
        for _ in range(modes[::-1].index(mode)):
            page.keyboard.press("ArrowUp")
        page.keyboard.press("Enter")
        self.assertEqual(page.input_value("#traceMode"), mode)

    def test_find_investigation_review(self):
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 800})) as page:
                page.set_default_timeout(9000)
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.goto(self.url)
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                page.fill("#traceValue", "precision.txt")
                page.press("#traceRun", "Enter")
                page.wait_for_selector("#traceReport")
                requests = []
                page.on("request", lambda r: requests.append(r.method) if "investigation" in r.url else None)
                picker.press("Enter")
                menu = page.locator("#ftChoiceList")
                menu.get_by_role("group", name="Disk metadata").wait_for()
                self.assertEqual(picker.get_attribute("aria-expanded"), "true")
                picker.fill("<unmatched>")
                self.assertEqual(menu.inner_text(), "No matching reviews")
                picker.press("Enter")
                self.assertTrue(menu.is_visible())
                picker.fill("memory")
                self.assertEqual(menu.get_by_role("group").count(), 3)
                mac = menu.get_by_role("group", name="macOS", exact=True)
                self.assertTrue(mac.get_by_role("option", name="macOS · process starts").is_visible())
                files = menu.get_by_role("group", name="Files and accounts", exact=True)
                self.assertTrue(files.get_by_role("option", name="Unix UID · accounts, logins and memory").is_visible())
                memory = menu.get_by_role("group", name="Memory", exact=True)
                self.assertTrue(memory.get_by_role("option", name="Linux · lsof and ext4").is_visible())
                picker.press("ArrowDown")
                picker.press("Escape")
                self.assertEqual(picker.input_value(), "File history · name")
                self.assertEqual(page.input_value("#traceValue"), "precision.txt")
                picker.click()
                picker.fill("apfs")
                picker.press("Tab")
                self.assertTrue(page.locator("#traceValue").evaluate("e=>e===document.activeElement"))
                self.assertTrue(page.is_visible("#traceReport"))
                self.assertEqual(page.input_value("#traceMode"), "filename")
                self.assertEqual(requests, [])
                picker.press("Enter")
                page.keyboard.type("gid apfs")
                self.assertEqual(menu.get_by_role("option").count(), 2)
                for element in [menu, *menu.get_by_role("option").all(), picker]:
                    self.assertTrue(element.evaluate("""e=>{
                        const r=e.getBoundingClientRect();
                        return r.left>=0 && r.right<=innerWidth+1 && e.scrollWidth<=e.clientWidth+1;
                    }"""))
                picker.press("ArrowDown")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "apfs-owner")
                self.assertIn("UID 501", page.inner_text("#traceLabel"))
                self.assertTrue(page.is_hidden("#traceReport"))
                self.assertEqual(page.input_value("#traceValue"), "")
                picker.click()
                picker.fill("minidump")
                menu.get_by_role("option", name="Memory · capture comparison").click()
                self.assertEqual(page.input_value("#traceMode"), "memory-captures")
                self.assertTrue(page.is_hidden("#traceStart"))
                self.assertEqual(page.inner_text("#traceLabel"), "Full capture SHA-256 (optional)")

    def test_memory_range_citations(self):
        from strata import sample_tasks

        paths = []
        for label, system, data in (("Core", "macos", sample_tasks.core()),
                                    ("ELF", "linux", sample_tasks.elf()),
                                    ("Bitmap", "windows", sample_tasks.bitmap_dump())):
            source = self.case_file.parent / f"OMIT_{label}.raw"
            source.write_bytes(data)
            path = source.with_suffix(".sqlite")
            case.build(source, path, fmt="memory", memory_os=system, title=label)
            source.rename(source.with_suffix(".moved"))
            paths.append(path)
        url = self.base + self.app.register(paths[0])
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 950})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(url)
                self.navigate(page, "combined")
                for index, path in enumerate(paths[1:], 1):
                    page.fill("#combinedPath", str(path))
                    page.press("#combinedPath", "Enter")
                    page.locator("#combinedCases [role=listitem]").nth(index).wait_for()
                    page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "memory-ranges")
                page.fill("#traceValue", "0x1000")
                page.fill("#traceBytes", "0x400000")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                mac, elf, bitmap = rows.all()
                for row in (mac, elf):
                    row.locator("summary").press("Enter")
                self.assertIn("Command index 0", mac.inner_text())
                self.assertIn("Mach-O command index SHA-256", mac.inner_text())
                self.assertIn("Declared file offset 0", mac.inner_text())
                self.assertIn("Initial · ---", mac.inner_text())
                self.assertIn("Header index 1", elf.inner_text())
                self.assertIn("Recorded p_offset 4096", elf.inner_text())
                self.assertIn("No file offset", elf.inner_text())
                self.assertIn("ELF table offset", elf.inner_text())
                self.assertNotIn("OMIT_", page.inner_text("#traceReport"))
                for node in [mac, elf, *rows.locator(".rangeCitation").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    raw = download.value.path().read_bytes()
                    for key in (b"program_header_index", b"command_index_sha256", b"declared_file_offset"):
                        self.assertIn(key, raw)
                    self.assertNotIn(b"OMIT_", raw)
                page.press('#rangeAxis [value="virtual"]', "ArrowRight")
                self.assertTrue(page.is_hidden("#traceReport"))
                page.fill("#traceValue", "0xfff")
                page.fill("#traceBytes", "2")
                page.press("#traceRun", "Enter")
                bitmap.locator("summary").press("Enter")
                self.assertIn("Bitmap byte 8248", bitmap.inner_text())
                first, second = bitmap.locator(".addressParts li").all()
                self.assertIn("Start bit 0", first.inner_text())
                self.assertIn("No file offset", first.inner_text())
                self.assertIn("Run base page 1", second.inner_text())
                self.assertIn("Start bit 1", second.inner_text())
                self.assertTrue(bitmap.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_memory_coverage_spans(self):
        from strata import sample_tasks

        paths = []
        for title, runs in (("Alpha", [(1, b"xy"), (3, b"xy")] + [(i, b"x") for i in range(9, 26, 2)]),
                            ("Beta", [(1, b"abcde")]), ("Gamma", [(1, b"abcdef")])):
            source = self.case_file.parent / f"OMIT_{title}.raw"
            source.write_bytes(sample_tasks.lime(runs))
            path = source.with_suffix(".sqlite")
            case.build(source, path, fmt="memory", memory_os="linux", title=title)
            source.rename(source.with_suffix(".moved"))
            paths.append(path)
        url = self.base + self.app.register(paths[0])
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 950})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                for index, path in enumerate(paths[1:], 1):
                    page.fill("#combinedPath", str(path))
                    page.press("#combinedPath", "Enter")
                    page.locator("#combinedCases [role=listitem]").nth(index).wait_for()
                    page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "memory-ranges")
                page.press('#rangeAxis [value="virtual"]', "ArrowRight")
                page.fill("#traceValue", "0")
                page.fill("#traceBytes", "27")
                page.press("#traceRun", "Enter")
                box = page.locator(".spanReview")
                box.locator("summary").press("Enter")
                spans = box.locator("li")
                self.assertEqual(spans.count(), 8)
                self.assertIn("A · intervals 2–3", spans.nth(1).inner_text())
                self.assertIn("Several maps", spans.nth(2).inner_text())
                self.assertIn("No map", spans.first.inner_text())
                self.assertTrue(box.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                select = box.get_by_role("combobox", name="File-backed in")
                for key in ("Enter", "ArrowDown", "Enter"):
                    select.press(key)
                self.assertEqual(spans.count(), 1)
                self.assertIn("0x1 – 0x4", spans.first.inner_text())
                with page.expect_download() as download:
                    box.locator("a").press("Enter")
                data = download.value.path().read_bytes()
                self.assertNotIn(b"OMIT_", data)
                entries = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
                self.assertEqual(len(entries), 23)
                self.assertEqual(entries[1]["A_last_part"], "3")
                self.assertEqual(entries[-1]["backed_case_indexes"], "[]")
                for key in ("Enter", "ArrowDown", "Enter"):
                    select.press(key)
                self.assertEqual(spans.first.locator("button").count(), 2)
                for key in ("Enter", "ArrowDown", "Enter"):
                    select.press(key)
                box.get_by_role("button", name="Next").press("Enter")
                self.assertIn("9–10 of 10", box.inner_text())
                self.assertTrue(box.get_by_role("button", name="Previous").evaluate("e=>e===document.activeElement"))
                spans.last.locator("button").press("Enter")
                self.assertIn("0x19", page.locator(".addressParts li:focus").inner_text())
                self.assertIn("17–22 of 22", page.locator(".addressParts").first.inner_text())
                page.fill("#traceBytes", "1")
                self.assertEqual(box.count(), 0)

    def test_memory_range_comparison(self):
        from strata import sample_tasks

        paths = []
        for label, system, data in (
                ("Intake", "windows", sample_tasks.minidump()),
                ("Peer", "windows", sample_tasks.minidump(wide=False)),
                ("Physical", "linux", sample_tasks.lime([(0x4000+2*i, b"x") for i in range(10)]))):
            source = self.case_file.parent / f"OMIT_{label}.raw"
            source.write_bytes(data)
            path = source.with_suffix(".sqlite")
            case.build(source, path, fmt="memory", memory_os=system, title=label)
            source.rename(source.with_suffix(".moved"))
            paths.append(path)
        url = self.base + self.app.register(paths[0])
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                for index, path in enumerate(paths[1:], 1):
                    page.fill("#combinedPath", str(path))
                    page.press("#combinedPath", "Enter")
                    page.locator("#combinedCases [role=listitem]").nth(index).wait_for()
                    page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "memory-ranges")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.fill("#traceValue", "0x3fff")
                page.press("#traceValue", "Tab")
                self.assertEqual(page.evaluate("document.activeElement.id"), "traceBytes")
                page.fill("#traceBytes", "8")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                self.assertIn("6 bytes backed in every included map", page.inner_text("#traceCoverage"))
                self.assertIn("Address role differs", rows.last.inner_text())
                self.assertEqual(page.locator(".addressStrip").count(), 2)
                for summary in rows.locator("summary").all():
                    self.assertTrue(summary.evaluate("e=>e.scrollHeight<=e.clientHeight+1"))
                rows.first.locator("summary").press("Enter")
                for marker in ("0x4000", "0x4005", "File 269", "Header byte 128", "Map SHA-256",
                               "Minidump directory SHA-256", "Memory list offset", "Outside declared ranges"):
                    self.assertIn(marker, rows.first.inner_text())
                self.assertNotIn("OMIT_", page.inner_text("#traceReport"))
                for el in [rows.first, *rows.locator("summary").all(), page.locator("#investigation form")]:
                    self.assertTrue(el.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    self.assertNotIn(b"OMIT_", data)
                    if fmt == "CSV":
                        entries = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
                        self.assertEqual((len(entries), entries[1]["file_offset"]), (7, "269"))
                    else:
                        report = json.loads(data)
                        self.assertEqual(report["common_bytes"], "6")
                        self.assertEqual(report["records"][1]["parts"][1]["file_offset"], "208")
                page.press('#rangeAxis [value="virtual"]', "ArrowRight")
                self.assertTrue(page.is_hidden("#traceReport"))
                self.assertIsNone(page.get_attribute("#traceCSV", "href"))
                page.fill("#traceBytes", "21")
                page.press("#traceBytes", "Enter")
                rows.last.wait_for()
                rows.last.locator("summary").press("Enter")
                parts = rows.last.locator(".addressParts")
                self.assertEqual(parts.locator("li").count(), 8)
                parts.get_by_role("button", name="Next").press("Enter")
                self.assertIn("9–16 of 21", parts.inner_text())
                parts.get_by_role("button", name="Next").press("Enter")
                self.assertIn("17–21 of 21", parts.inner_text())
                self.assertTrue(parts.get_by_role("button", name="Previous").evaluate("e=>e===document.activeElement"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                self.choose_trace_mode(page, "memory-captures")
                self.assertTrue(page.is_hidden("#traceBytes"))
                self.assertTrue(page.is_hidden("#rangeAxis"))

    def test_windows_stop_codes(self):
        from hashlib import sha256
        from strata import sample_evtx, sample_tasks
        from struct import pack_into

        root = self.case_file.parent
        dump, log = root / "dump.dmp", root / "logs" / "System.evtx"
        stamp = "2026-03-12T10:59:57.7654321Z"
        raw = bytearray(sample_tasks.complete_dump())
        pack_into("<I", raw, 56, 159)
        pack_into("<Q", raw, 4008, sample_evtx._ticks(stamp))
        dump.write_bytes(raw)
        log.parent.mkdir()
        log.write_bytes(sample_evtx.generate([
            (87, 41, [("BugcheckCode", "00159")], "2026-03-12T11:04:00.1000001Z"),
            (88, 41, [("BugcheckCode", "0")], "2026-03-13T11:04:00.1000001Z")],
            provider="Microsoft-Windows-Kernel-Power", channel="System"))
        one, two = root/"dump.sqlite", root/"logs.sqlite"
        case.build(dump, one, fmt="memory")
        case.build(log.parent, two)
        url = self.base + self.app.register(one)
        dump.rename(dump.with_suffix(".moved"))
        log.rename(log.with_suffix(".moved"))
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                header = page.locator(".dumpSystem")
                header.wait_for()
                self.assertIn(stamp, header.inner_text())
                self.assertIn("byte 4008", header.inner_text())
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(two))
                page.press("#combinedPath", "Enter")
                page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "windows-stop-codes")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                self.assertIn("Zero", rows.first.inner_text())
                self.assertIn("Event 41 · B", rows.nth(1).inner_text())
                self.assertIn("Dump · A", rows.last.inner_text())
                self.assertIn("00159", rows.last.inner_text())
                rows.nth(1).locator("summary").press("Enter")
                self.assertIn(sha256(raw).hexdigest(), rows.nth(1).inner_text())
                for elem in rows.all():
                    self.assertTrue(elem.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.nth(1).locator(".uuidCompare").press("Enter")
                page.wait_for_selector("#inventoryTitle:has-text('2 records')")
                self.assertEqual(page.input_value("#traceValue"), "0x0000009F")
                self.assertEqual(rows.count(), 2)
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for token in (b"00159", b"0x0000009F", stamp.encode(), b"EVTX record 87", sha256(raw).hexdigest().encode()):
                        self.assertIn(token, data)
                    self.assertNotIn(b"EVTX record 88", data)
                rows.last.locator("summary").press("Enter")
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.last.locator(".openStopEvent").press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                self.assertIn("EVTX record 87", record.inner_text())

    def test_native_capture_comparison_without_events(self):
        from hashlib import sha256
        from strata import sample_tasks

        raw = sample_tasks.minidump()
        paths = []
        for name in ("Intake", "Analysis", "Other"):
            source = self.case_file.parent / f"OMIT_{name}.raw"
            source.write_bytes(sample_tasks.minidump(wide=False) if name == "Other" else raw)
            db = source.with_suffix(".sqlite")
            case.build(source, db, fmt="memory", memory_os="windows", title=name)
            source.rename(source.with_suffix(".moved"))
            paths.append(db)
        digest = sha256(raw).hexdigest()
        url = self.base + self.app.register(paths[0])
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                for index, path in enumerate(paths[1:], 1):
                    page.fill("#combinedPath", str(path))
                    page.press("#combinedPath", "Enter")
                    page.locator("#combinedCases [role=listitem]").nth(index).wait_for()
                    page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "memory-captures")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                self.assertIn("3 captures · 2 shared", page.inner_text("#inventoryTitle"))
                self.assertIn("No match", rows.last.inner_text())
                rows.first.locator("summary").press("Enter")
                for match in ("Source ID", digest, "Same range coordinates", "Map SHA-256", "Checksum matched"):
                    self.assertIn(match, rows.first.inner_text())
                self.assertNotIn("OMIT_", page.inner_text("#traceReport"))
                for elem in [rows.first, *rows.locator("summary").all(), page.locator("#investigation form")]:
                    self.assertTrue(elem.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(rows.first.locator(".captureHash").first.evaluate("e=>e.clientWidth>140"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                shared = page.locator("#investigation").get_by_role("checkbox", name="Shared only", exact=True)
                shared.press("Space")
                self.assertTrue(page.is_hidden("#traceReport"))
                self.assertTrue(page.is_disabled("#traceValue"))
                page.press("#traceRun", "Enter")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    self.assertIn(digest.encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                    if fmt == "CSV":
                        records = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
                        self.assertEqual(json.loads(records[0]["peer_indexes"]), [1])
                    else:
                        records = json.loads(data)["records"]
                        self.assertEqual(records[1]["same_map_indexes"], [0])
                    self.assertEqual(len(records), 2)
                shared.press("Space")
                page.fill("#traceValue", sha256(sample_tasks.minidump(wide=False)).hexdigest().upper())
                page.press("#traceValue", "Enter")
                rows.first.wait_for()
                self.assertEqual(rows.count(), 1)
                self.assertIn("Other", rows.first.inner_text())
                self.choose_trace_mode(page, "memory-process")
                self.assertTrue(page.is_hidden("#captureShared"))
                self.assertTrue(page.is_enabled("#traceValue"))

    def test_windows_handle_names(self):
        from tests.test_handle_names import NAME, build

        path = build(self.case_file.parent)
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "memory-file")
                exact = page.get_by_role("checkbox", name="Exact name only")
                self.assertFalse(exact.is_checked())
                page.fill("#traceValue", "73")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows article")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                self.assertEqual(rows.first.locator(".traceTarget").text_content(), NAME)
                self.assertEqual(rows.nth(1).locator(".traceTarget").text_content(), NAME+" ")
                self.assertIn("1 trailing space", rows.nth(1).inner_text())
                rows.nth(1).get_by_role("button", name="Find this name").press("Enter")
                page.locator("#traceStatus").filter(has_text="1 observation").wait_for()
                self.assertEqual(page.input_value("#traceValue"), NAME+" ")
                self.assertEqual(page.inner_text("#traceSpacing"), "1 trailing space")
                self.assertTrue(exact.is_checked())
                rows.first.locator("summary").press("Enter")
                for label in ("CSV row 3", "0xffff800000000002", "CSV byte offset", "0x44", "SHA-256"):
                    self.assertIn(label, rows.first.inner_text())
                self.assertTrue(rows.first.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    self.assertIn(b"1 trailing space", data)
                    self.assertNotIn(b"CSV row 2", data)
                page.fill("#traceValue", "73")
                page.press("#traceRun", "Enter")
                rows.first.filter(has_text="Handle 0x48").wait_for()
                self.assertIn("PID 0", rows.first.inner_text())
                rows.first.get_by_role("button", name="Review this PID").press("Enter")
                rows.first.get_by_role("button", name="Find this name").wait_for()
                self.assertFalse(exact.is_checked())
                self.assertEqual(page.input_value("#traceValue"), "0")
                exact.press("Space")
                self.assertTrue(page.is_hidden("#traceReport"))
                self.assertTrue(page.locator("#traceValue").evaluate("e=>e.required"))
                self.choose_trace_mode(page, "memory")
                self.assertTrue(exact.is_hidden())
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#combinedMore summary", "Enter")
                page.fill("#combinedForm [name=pid]", "73")
                page.press("#combinedRun:enabled", "Enter")
                merged = page.locator("#combinedRows details").filter(has_text="1 trailing space")
                merged.locator("summary").first.press("Enter")
                merged.locator(".mergeEvidence").wait_for()
                self.assertIn("CSV row 3", merged.inner_text())
                self.assertIn("File handle 0x44", merged.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.navigate(page, "timeline")
                entry = page.locator("#results button.event").filter(has_text="1 trailing space")
                entry.press("Enter")
                dialog = page.locator("#record[open]")
                for label in ("Windows File handle", "Literal CSV Name field", "1 trailing space", "CSV row 3"):
                    self.assertIn(label, dialog.inner_text())
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")

    def test_memory_descriptor_reviewer(self):
        from strata import sample_tasks

        folder = self.case_file.parent / "descriptors"
        folder.mkdir()
        for name, data in sample_tasks.DESCRIPTORS.items():
            (folder / name).write_bytes(data)
        path = folder.with_suffix(".sqlite")
        sources = case.build(folder, path)["sources"]
        digest = next(s["sha256"] for s in sources if "linux.lsof" in s["path"])
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(url)
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "memory-file")
                page.fill("#traceValue", "73")
                page.press("#traceRun", "Enter")
                panel = page.locator("#traceRows")
                rows = panel.locator("article")
                rows.nth(3).wait_for()
                self.assertEqual(rows.count(), 4)
                self.assertNotIn("ExampleKey", panel.inner_text())
                self.assertIn(r"\Device\Example\Report", panel.inner_text())
                self.assertIn("/Volumes/Example/Report", panel.inner_text())
                entry = rows.filter(has_text="Team, Report")
                self.assertIn("FD 0", entry.inner_text())
                entry.locator("summary").press("Enter")
                for text in ("Open time unknown", digest, "CSV row 2", "18446744073709551615",
                             "2025-04-01T19:17:03.123456789Z", "Zone unspecified"):
                    self.assertIn(text, entry.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#traceValue", "socket:[713]")
                page.press("#traceRun", "Enter")
                rows.first.wait_for()
                self.assertEqual(rows.count(), 1)
                self.assertIn("FD 5", rows.first.inner_text())
                self.navigate(page, "timeline")
                page.fill("#match", "Team, Report")
                page.press("#filters [type=submit]", "Enter")
                page.locator("#results button.event").filter(has_text="Team, Report").press("Enter")
                dialog = page.locator("#record[open]")
                self.assertIn("Descriptor snapshot", dialog.inner_text())
                self.assertIn("Inode times", dialog.inner_text())
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")

    def test_sysmon_packet_review(self):
        from tests.test_sysmon_packets import LOGGED, STAMP, log, pair

        logs, packets = pair(self.case_file.parent, events=log((STAMP, None)))
        url = self.base + self.app.register(packets)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 950})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(logs))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "network")
                page.fill("#traceValue", "192.0.2.2")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows article")
                event = rows.nth(6)
                rows.nth(7).wait_for()
                self.assertEqual(rows.count(), 8)
                self.assertIn("1 row without a comparable clock", page.inner_text("#traceCoverage"))
                for label in (LOGGED, "UtcTime", "-0.000000001", "+0.000000001", "Equal", "2 rows"):
                    self.assertIn(label, event.inner_text())
                self.assertIn("1 unresolved", rows.first.inner_text())
                self.assertIn("Missing Sysmon UtcTime", rows.last.inner_text())
                self.assertNotIn("delta (s)", rows.last.inner_text())
                self.assertNotIn("OMIT_", page.inner_text("#traceRows"))
                for node in [*rows.all(), *event.locator("button").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                button = event.get_by_role("button", name="Open packet A · R3")
                button.press("Enter")
                dialog = page.locator("#record[open]")
                self.assertIn("Packet offset", dialog.inner_text())
                self.assertIn("1700000000000000100", dialog.inner_text())
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")
                self.assertTrue(button.evaluate("e=>document.activeElement===e"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for token in (b"EVTX record 17", b"Packet SHA-256", STAMP.encode(), b"+0.000000001", b"Clock unresolved"):
                        self.assertIn(token, data)
                    self.assertNotIn(b"OMIT_", data)
                rows.first.get_by_role("button", name="Open Sysmon B").press("Enter")
                self.assertIn("EVTX record 17", dialog.inner_text())
                self.assertIn(STAMP, dialog.inner_text())

    def test_packet_namespace_review(self):
        from tests.test_socket_packets import namespace_cases

        sockets, packets = namespace_cases(self.case_file.parent)
        url = self.base + self.app.register(sockets)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 960})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(packets))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "network")
                page.fill("#traceValue", "2001:db8::1")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows article")
                rows.nth(2).wait_for()
                self.assertEqual(rows.count(), 3)
                self.assertIn("2 rows with competing NetNS values", page.inner_text("#traceCoverage"))
                packet = rows.first
                for text in ("Different NetNS values", "4026531993", "4026531994", "2 values in one export"):
                    self.assertIn(text, packet.inner_text())
                self.assertIn("Other NetNS 4026531994", rows.nth(1).inner_text())
                for node in [*rows.all(), *rows.locator(".endpointReview button").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for item, number in ((packet, 1), (packet, 2), (rows.nth(1), 2)):
                    button = item.get_by_role("button", name=f"Open socket A · R{number}")
                    button.press("Enter")
                    dialog = page.locator("#record[open]")
                    self.assertIn(f"CSV row {number+1}", dialog.inner_text())
                    self.assertIn(str(4026531992+number), dialog.inner_text())
                    self.assertIn("Undated", dialog.inner_text())
                    page.keyboard.press("Escape")
                    dialog.wait_for(state="hidden")
                    self.assertTrue(button.evaluate("e=>document.activeElement===e"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for token in (b"Different NetNS values", b"CSV byte offset", b"Packet SHA-256", b"4026531994"):
                        self.assertIn(token, data)
                    self.assertNotIn(b"OMIT_", data)

    def test_socket_packet_review(self):
        from tests.test_socket_packets import pair

        sockets, packets = pair(self.case_file.parent)
        url = self.base + self.app.register(packets)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 960})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(sockets))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "network")
                page.fill("#traceValue", "192.0.2.2")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows article")
                rows.nth(2).wait_for()
                self.assertEqual(rows.count(), 3)
                self.assertIn("2 rows with matching endpoints", page.inner_text("#traceCoverage"))
                self.assertIn("192.0.2.1:1234", rows.first.inner_text())
                self.assertIn("Local matches source", rows.first.inner_text())
                self.assertIn("Local matches destination", rows.nth(1).inner_text())
                self.assertIn("2 packets · 1 flow", rows.last.inner_text())
                self.assertIn("Undated", rows.last.inner_text())
                for node in [*rows.all(), *rows.locator(".endpointReview button").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for label, token in (("Open record A · R1", "Packet offset 24"),
                                     ("Open packet A · R2", "Packet offset 101")):
                    button = rows.get_by_role("button", name=label)
                    button.press("Enter")
                    dialog = page.locator("#record[open]")
                    self.assertIn(token, dialog.inner_text())
                    page.keyboard.press("Escape")
                    dialog.wait_for(state="hidden")
                    self.assertTrue(button.evaluate("e=>document.activeElement===e"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for token in (b"Endpoint match", b"Packet SHA-256", b"CSV byte offset", b"Local matches packet source"):
                        self.assertIn(token, data)
                    self.assertNotIn(b"OMIT_", data)
                rows.first.get_by_role("button", name="Open socket B").press("Enter")
                self.assertIn("CSV row 2", dialog.inner_text())
                self.assertIn("Undated", dialog.inner_text())

    def test_memory_socket_reviewer(self):
        from strata import sample_tasks

        for width, (name, data) in zip((340, 1366), sample_tasks.SOCKETS.items()):
            folder = self.case_file.parent / name.split(".")[0]
            folder.mkdir()
            (folder/name).write_bytes(data)
            path = folder.with_suffix(".sqlite")
            case.build(folder, path)
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(self.base+self.app.register(path))
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("n")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "network")
                page.fill("#traceValue", "2001:db8::2" if width == 340 else "192.0.2.45")
                page.press("#traceRun", "Enter")
                panel = page.locator("#traceRows")
                panel.locator("article").first.wait_for()
                self.assertIn("Direction unrecorded", panel.inner_text())
                self.assertIn("NetNS 4026531993" if width == 340 else "Example Worker", panel.inner_text())
                panel.locator("summary").first.press("Enter")
                self.assertIn("CSV row 2", panel.inner_text())
                self.assertNotIn("OMIT_", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_memory_task_reviewer(self):
        from strata import sample_tasks

        for folder, width, expected in zip(sample_tasks.folders(self.case_file.parent), (355, 1366),
                                            ("TID 81", "Zone unspecified")):
            path = folder.with_suffix(".sqlite")
            case.build(folder, path)
            with closing(self.browser.new_page(viewport={"width": width, "height": 820})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.base+self.app.register(path))
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.get_by_role("option", name="Memory · processes", exact=True).click()
                page.fill("#traceValue", "73")
                page.press("#traceRun", "Enter")
                page.locator("#traceRows summary").first.press("Enter")
                panel = page.locator("#traceRows")
                self.assertIn(expected, panel.inner_text())
                self.assertNotIn("OMIT_", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_kernel_and_precise_clock_review(self):
        from strata import sample_tasks
        from tests.test_precise_timeline import LINE, TIMES

        folder = self.case_file.parent / "observations"
        folder.mkdir()
        (folder / "linux.lsmod.csv").write_bytes(sample_tasks.MODULES["linux.lsmod.Lsmod.csv"])
        (folder / "auth.log").write_bytes((TIMES[-1]+LINE).encode("ascii"))
        dest = folder.with_suffix(".sqlite")
        case.build(folder, dest)
        url = self.base + self.app.register(dest)
        for width in (355, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 820})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "history")
                page.fill("#search", "Taylor")
                clock = page.locator("#detail .event time").first
                self.assertEqual(clock.text_content(), TIMES[-1][11:-1])
                self.assertTrue(clock.evaluate("e=>e.querySelector('small').getBoundingClientRect().right"
                                               "<=e.getBoundingClientRect().right+1"))
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "memory-kernel")
                page.fill("#traceValue", "example_lkm")
                page.press("#traceRun", "Enter")
                page.locator("#traceRows summary").first.press("Enter")
                panel = page.locator("#traceRows")
                self.assertIn("Code size", panel.inner_text())
                self.assertIn("CSV row 2", panel.inner_text())
                self.assertNotIn("OMIT_", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_inode_history_preserves_grouping(self):
        from strata import sample_apfs, sample_ext4

        for reader, path, label in ((sample_apfs, "/LaunchAgents/review.plist", "APFS inode 17"),
                                    (sample_ext4, "/linked.log", "ext4 inode 11")):
            image = self.case_file.parent / (reader.__name__ + ".raw")
            image.write_bytes(reader.image())
            dest = image.with_suffix(".sqlite")
            case.build(image, dest)
            with closing(self.browser.new_page(viewport={"width": 355, "height": 810})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.base+self.app.register(dest))
                self.navigate(page, "history")
                page.fill("#search", path)
                notice = page.locator("#detail .notice").filter(has_text=label)
                notice.wait_for()
                self.assertIn("Hard links", notice.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))

    def test_apfs_missing_inode_review(self):
        from strata import sample_apfs

        image = self.case_file.parent / "missing.raw"
        image.write_bytes(sample_apfs.image(target=2**64-1, added=1720000000123456789, other_link=0))
        dest = image.with_suffix(".sqlite")
        case.build(image, dest)
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "timeline")
                rows = page.locator("#results button.event").filter(has_text="Inode unavailable")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                self.assertIn("Zero directory clock", rows.last.inner_text())
                self.assertIn("Parent inode 16", rows.first.inner_text())
                rows.first.press("Enter")
                record = page.locator("#record[open]")
                for term in ("Referenced file ID", str(2**64-1), "Inode unavailable", "date_added +8",
                             "2024-07-03T09:46:40.123456789Z", "could not resolve the file ID"):
                    self.assertIn(term, record.inner_text())
                self.assertNotIn("Owner UID", record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#combinedMore > summary", "Enter")
                page.fill("#combinedForm input[name=detail]", "Inode unavailable")
                page.press("#combinedRun:enabled", "Enter")
                results = page.locator("#combinedRows details")
                results.nth(1).wait_for()
                self.assertEqual(results.count(), 2)
                self.assertIn("Inode unavailable", results.first.locator("summary").inner_text())
                results.last.locator("summary").press("Enter")
                self.assertIn(str(2**64-1), results.last.locator(".mergeEvidence").inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_logon_guid_review(self):
        from tests.test_logon_guids import GUID, RAW, pair

        client, logs = pair(self.case_file.parent)
        url = self.base + self.app.register(client)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(logs))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("kerberos 4648")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "logon-guids")
                self.assertFalse(page.locator("#traceValue").evaluate("e=>e.required"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(4).wait_for()
                self.assertEqual(rows.count(), 5)
                self.assertIn("2 with missing or zero GUID", page.inner_text("#traceCoverage"))
                self.assertIn("1 unusable metadata row", page.inner_text("#traceCoverage"))
                self.assertIn("4648 · Attempt", rows.first.inner_text())
                self.assertIn("Nonzero status", rows.nth(1).inner_text())
                self.assertIn("Undated", rows.last.inner_text())
                self.assertIn("4 rows · 2 computer labels", rows.first.inner_text())
                rows.first.locator("summary").press("Enter")
                for label in (RAW, "TargetLogonGuid", "EVTX record 501", "Security.evtx", "SHA-256"):
                    self.assertIn(label, rows.first.inner_text())
                for node in [rows.first, *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.locator(".uuidCompare").press("Enter")
                page.wait_for_selector("#inventoryTitle", state="visible")
                page.locator("#inventoryTitle").filter(has_text="4 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), GUID)
                self.assertEqual(rows.count(), 4)
                self.assertEqual(rows.locator(".uuidCompare").count(), 0)
                rows.nth(1).locator("summary").press("Enter")
                self.assertIn("0x12", rows.nth(1).inner_text())
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in (RAW, "Nonzero status", "TargetLogonGuid", "EVTX record 601", "Finer than 100 ns"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(b"OMIT_", data)

    def test_windows_handle_reparse_citations(self):
        from tests.test_handle_links import pair, CHILD, DIGEST

        disk, capture = pair(self.case_file.parent)
        url = self.base + self.app.register(disk)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 930})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(capture))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("handles ntfs")
                picker.press("Enter")
                page.fill("#traceValue", "73")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(3).wait_for()
                self.assertEqual(rows.count(), 4)
                self.assertIn("Directory prefix only", rows.first.inner_text())
                self.assertIn("Mount point / junction", rows.first.inner_text())
                self.assertIn("1 exact reparse name", rows.nth(1).inner_text())
                self.assertIn("Symbolic link", rows.nth(2).inner_text())
                self.assertIn("No exact MFT candidate", rows.last.inner_text())
                self.assertIn("1 reparse prefix", rows.last.inner_text())
                self.assertEqual(page.locator("#traceRows").get_by_text("Displayed", exact=False).count(), 0)
                for node in rows.locator("summary").all():
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                coverage = page.locator("#traceCoverage")
                coverage.locator(".inventoryScope > summary").press("Enter")
                self.assertIn("1 by directory prefix", coverage.inner_text())
                self.assertNotIn("by file reference", coverage.inner_text())
                coverage.locator(".inventoryScope > summary").press("Enter")
                dialog = page.locator("#record[open]")
                for index, title, text in ((1, "Open name A", "Symbolic link"), (3, "Open prefix A", "Mount point / junction")):
                    row = rows.nth(index)
                    row.locator("summary").press("Enter")
                    button = row.get_by_role("button", name=title)
                    self.assertTrue(row.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                    button.press("Enter")
                    dialog.wait_for()
                    self.assertIn(text, dialog.inner_text())
                    self.assertIn(DIGEST, dialog.inner_text())
                    self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                    page.keyboard.press("Escape")
                    dialog.wait_for(state="hidden")
                    self.assertTrue(button.evaluate("e=>document.activeElement===e"))
                rows.last.locator(".inodeCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="2 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), CHILD)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#trace"+fmt, "Enter")
                    raw = saved.value.path().read_bytes()
                    for term in ("Directory prefix only", "Reparse prefix example", "CSV byte offset", DIGEST):
                        self.assertIn(term.encode(), raw)
                    for term in ("OMIT_CMD", "Displayed", "Archive"):
                        self.assertNotIn(term.encode(), raw)
                rows.last.locator("summary").press("Enter")
                rows.last.get_by_role("button", name="Open record in case B").press("Enter")
                dialog.wait_for()
                self.assertIn("reader.exe", dialog.inner_text())
                self.assertIn("CSV byte offset", dialog.inner_text())

    def test_windows_handle_mft(self):
        import csv
        import io
        import json
        from tests.test_windows_handles import NAME, pair

        disk, capture = pair(self.case_file.parent)
        url = self.base + self.app.register(disk)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(capture))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("handles ntfs")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "windows-handles")
                self.assertTrue(page.is_hidden("#traceStart"))
                self.assertTrue(page.locator("#traceValue").evaluate("e=>e.required"))
                page.fill("#traceValue", "73")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(3).wait_for()
                self.assertEqual(rows.count(), 4)
                self.assertIn("1 handle outside path comparison", page.inner_text("#traceCoverage"))
                self.assertIn("Path only", rows.first.inner_text())
                self.assertIn("ntfs:7:3", rows.nth(1).inner_text())
                self.assertIn("No MFT candidate", rows.nth(2).inner_text())
                self.assertIn("trailing space", rows.nth(2).inner_text())
                self.assertIn("Outside path comparison", rows.last.inner_text())
                self.assertEqual(rows.last.locator(".inodeCompare").count(), 0)
                rows.nth(1).locator("summary").press("Enter")
                for label in ("FILE 7 · offset 7168", "MFT source SHA-256", "$SI CreationTime", "Parent reference"):
                    self.assertIn(label, rows.nth(1).inner_text())
                for node in [rows.nth(1), *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.nth(1).locator(".inodeCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="3 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), NAME)
                self.assertIn("Different prefixes", rows.last.inner_text())
                self.assertIn("PID 0", rows.nth(1).inner_text())
                rows.nth(1).locator("summary").press("Enter")
                for label in ("Undated", "CSV row 6", "CSV byte offset", "windows.handles.csv", "Prefix removed"):
                    self.assertIn(label, rows.nth(1).inner_text())
                self.assertTrue(rows.nth(1).evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.nth(1).locator(".inodeCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="2 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), "0")
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    exported = (json.loads(data)["records"] if fmt == "JSON" else
                                list(csv.DictReader(io.StringIO(data.decode("utf-8-sig")))))
                    self.assertEqual([r["locator"] for r in exported], ["CSV row 6", "FILE 7 · offset 7168"])
                    self.assertEqual(exported[1]["historical_path"], NAME)
                    for text in ("Path only", "ntfs:7:3", "CSV byte offset"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(b"OMIT_CMD", data)

    def test_mac_descriptor_links(self):
        from tests.test_mac_descriptor_links import CHILD, build

        disk, capture = build(self.case_file.parent)
        url = self.base + self.app.register(disk)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 930})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(capture))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("lsof apfs")
                picker.press("Enter")
                page.fill("#traceValue", "73")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                self.assertEqual(rows.count(), 3)
                self.assertIn("1 exact symlink name", rows.first.inner_text())
                self.assertIn("1 path below", rows.nth(1).inner_text())
                self.assertIn("1 symlink prefix", rows.last.inner_text())
                rows.first.locator("summary").press("Enter")
                exact = rows.first.get_by_role("button", name="Open link name A")
                exact.press("Enter")
                dialog = page.locator("#record[open]")
                self.assertIn("date_added +8", dialog.inner_text())
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")
                self.assertTrue(exact.evaluate("e=>document.activeElement===e"))
                rows.last.locator("summary").press("Enter")
                rows.last.locator(".inodeCompare").press("Enter")
                page.locator("#traceRows summary").filter(has_text="Symlink prefix only").wait_for()
                self.assertEqual(page.input_value("#traceValue"), CHILD)
                self.assertIn("0 + 1 prefix", page.inner_text("#traceCoverage"))
                self.assertIn("No exact APFS entry", rows.last.inner_text())
                rows.last.locator("summary").press("Enter")
                rows.last.get_by_role("button", name="Open link prefix A").press("Enter")
                self.assertIn("date_added +8", dialog.inner_text())
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")
                rows.first.locator("summary").press("Enter")
                self.assertIn("APFS inode mode only", rows.first.inner_text())
                if width == 320:
                    for row in rows.all():
                        cell = row.locator("summary > span:nth-child(4)")
                        self.assertGreater(cell.bounding_box()["width"], 220)
                for node in [rows.first, rows.last, *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for token in (b"Symlink prefix only", b"date_added +8", b"CSV byte offset", CHILD.encode()):
                        self.assertIn(token, data)
                    self.assertNotIn(b"OMIT_TARGET", data)
                rows.first.get_by_role("button", name="Open descriptor B").press("Enter")
                self.assertIn("CSV row 2", dialog.inner_text())
                self.assertIn("Undated", dialog.inner_text())

    def test_mac_descriptor_review(self):
        from tests.test_mac_descriptors import NAME, pair, sample_apfs

        disk, capture = pair(self.case_file.parent)
        url = self.base + self.app.register(disk)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(capture))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("lsof apfs")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "macos-descriptors")
                self.assertTrue(page.is_hidden("#traceStart"))
                self.assertTrue(page.locator("#traceValue").evaluate("e=>e.required"))
                page.fill("#traceValue", "73")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(4).wait_for()
                self.assertEqual(rows.count(), 5)
                self.assertIn("1 descriptor label outside path comparison", page.inner_text("#traceCoverage"))
                self.assertIn("No APFS entry", rows.first.inner_text())
                self.assertIn("2 labels for this PID and FD", rows.nth(1).inner_text())
                self.assertIn("Path only", rows.nth(2).inner_text())
                self.assertIn("Leading or trailing space", rows.nth(3).inner_text())
                self.assertIn("Label outside comparison", rows.last.inner_text())
                self.assertEqual(rows.last.locator(".inodeCompare").count(), 0)
                rows.nth(2).locator("summary").press("Enter")
                for label in ("date_added +8", sample_apfs.UUID_TEXT, "1720000000000000000", "SHA-256"):
                    self.assertIn(label, rows.nth(2).inner_text())
                for node in [rows.nth(2), *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.nth(2).locator(".inodeCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="3 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), NAME)
                self.assertIn("PID 0", rows.nth(1).inner_text())
                rows.nth(1).locator("summary").press("Enter")
                for label in ("Undated", "CSV row 5", "CSV byte offset", "mac.lsof.Lsof.csv"):
                    self.assertIn(label, rows.nth(1).inner_text())
                rows.nth(1).locator(".inodeCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="2 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), "0")
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in (NAME, "Path only", "CSV row 5", "date_added +8", "CSV byte offset"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(b"OMIT_TOKEN", data)

    def test_mac_node_review(self):
        from tests.test_mac_nodes import pair, DIRECTORY, sample_apfs

        disk, logs = pair(self.case_file.parent)
        url = self.base + self.app.register(disk)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(logs))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("fsevents apfs")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "macos-nodes")
                self.assertTrue(page.is_hidden("#traceStart"))
                self.assertTrue(page.locator("#traceValue").evaluate("e=>e.required"))
                page.fill("#traceValue", "16")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(4).wait_for()
                self.assertEqual(rows.count(), 5)
                self.assertIn("Mixed results", rows.first.inner_text())
                self.assertIn("ID and path agree", rows.nth(1).inner_text())
                self.assertIn("Path differs", rows.nth(2).inner_text())
                self.assertIn("1 type conflict", rows.nth(2).inner_text())
                self.assertIn("Volume unverified", rows.last.inner_text())
                rows.nth(1).locator("summary").press("Enter")
                for label in ("Undated", "Log inode", "Decoded SHA-256", "Page 1 · byte offset 12",
                              "Original gzip file", "Log directory locator", "Container SHA-256",
                              "Node ID", "FSEvent ID", sample_apfs.UUID_TEXT):
                    self.assertIn(label, rows.nth(1).inner_text())
                rows.nth(1).locator(".inodeCompare").press("Enter")
                rows.nth(6).wait_for()
                self.assertEqual(page.input_value("#traceValue"), DIRECTORY)
                self.assertIn("ID differs", rows.nth(2).inner_text())
                self.assertIn("No usable node", rows.nth(3).inner_text())
                self.assertEqual(rows.nth(3).locator(".inodeCompare").count(), 0)
                rows.first.locator("summary").press("Enter")
                for label in ("date_added +8", "1720000000000000000", "APFS container partition"):
                    self.assertIn(label, rows.first.inner_text())
                for node in [rows.first, *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.locator(".inodeCompare").press("Enter")
                rows.nth(2).locator("summary").filter(has_text="Path differs").wait_for()
                self.assertEqual(page.input_value("#traceValue"), "16")
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in ("Earlier", "Path differs", "Log inode", "Volume unverified", "0xffffffff"):
                        self.assertIn(text.encode(), data)

    def test_linux_modification_comparison(self):
        from tests.test_inode_modifications import descriptor, LATER, OFFSET, SHORT, DIFFERENCE, pair

        disk, memory = pair(self.case_file.parent, descriptor(LATER)+descriptor(OFFSET)+descriptor(SHORT))
        url = self.base + self.app.register(disk)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 940})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(memory))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("lsof ext4")
                picker.press("Enter")
                page.fill("#traceValue", "/auth.log")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(3).wait_for()
                self.assertEqual(rows.count(), 4)
                for i, label in enumerate(("Mixed readings", "Different UTC", "Same UTC", "Shared digits")):
                    head = rows.nth(i).locator("summary")
                    self.assertIn(label, head.inner_text())
                    self.assertIn("Size agrees", head.inner_text())
                    self.assertTrue(head.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertIn("09:46:42.123456701", rows.nth(1).inner_text())
                rows.nth(1).locator("summary").press("Enter")
                self.assertIn(DIFFERENCE, rows.nth(1).inner_text())
                self.assertIn("0.000000001", rows.nth(1).inner_text())
                peer = rows.nth(1).get_by_role("button", name="Open A · R5 — Different UTC")
                peer.press("Enter")
                dialog = page.locator("#record[open]")
                self.assertIn("2024-07-03T09:46:42.123456700Z", dialog.inner_text())
                page.keyboard.press("Escape")
                dialog.wait_for(state="hidden")
                self.assertTrue(peer.evaluate("e=>document.activeElement===e"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#trace"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    for token in (LATER, OFFSET, b"0.000000001", b"Different UTC example", b"CSV byte offset", b"Extra word"):
                        self.assertIn(token, data)
                rows.first.locator("summary").press("Enter")
                self.assertEqual(rows.first.locator(".peerSource").count(), 3)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.get_by_role("button", name="Open B · R1 — Different UTC").press("Enter")
                dialog.wait_for()
                self.assertIn(LATER.decode(), dialog.inner_text())
                self.assertIn("Undated", dialog.inner_text())

    def test_linux_inode_review(self):
        from tests.test_linux_inodes import pair, HEADER, FIRST, sample

        disk, memory = pair(self.case_file.parent)
        url = self.base + self.app.register(disk)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(memory))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("lsof ext4")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "linux-inodes")
                self.assertTrue(page.is_hidden("#traceStart"))
                self.assertTrue(page.locator("#traceValue").evaluate("e=>e.required"))
                page.fill("#traceValue", "/auth.log")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                self.assertEqual(rows.count(), 3)
                self.assertIn("Mixed results", rows.first.inner_text())
                self.assertIn("Device 8:1", rows.nth(1).inner_text())
                self.assertIn("Size agrees", rows.nth(1).inner_text())
                self.assertIn("Unresolved", rows.nth(1).inner_text())
                self.assertIn("Zone unspecified", rows.nth(1).inner_text())
                self.assertIn("Device 8:2", rows.last.inner_text())
                self.assertIn("Inode differs", rows.last.inner_text())
                rows.nth(1).locator("summary").press("Enter")
                for label in ("CSV row 2", "CSV byte offset", str(len(HEADER)), str(len(FIRST)),
                              "2025-04-01T19:17:03.123456789Z", "Zone unspecified", "Undated"):
                    self.assertIn(label, rows.nth(1).inner_text())
                rows.nth(1).locator(".inodeCompare").press("Enter")
                rows.nth(1).locator("summary").filter(has_text="/linked.log").wait_for()
                self.assertEqual(page.input_value("#traceValue"), "11")
                self.assertEqual(rows.count(), 3)
                self.assertIn("Path differs", rows.nth(1).inner_text())
                rows.first.locator("summary").press("Enter")
                for label in (sample.UUID_TEXT, "Inode 11 · volume byte 18944", "2024-07-03T09:46:42.123456700Z"):
                    self.assertIn(label, rows.first.inner_text())
                for node in [rows.first, *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in ("/linked.log", "Path differs", "CSV row 2", sample.UUID_TEXT, "8:1"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(b"socket:[11]", data)
                rows.first.locator(".inodeCompare").press("Enter")
                page.locator("#traceRows").get_by_text("Device 8:2", exact=True).wait_for()
                self.assertEqual(page.input_value("#traceValue"), "/auth.log")

    def test_download_hash_review(self):
        from tests.test_download_review import pair, HASH, PAYLOAD

        disk, browser = pair(self.case_file.parent)
        url = self.base + self.app.register(browser)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(disk))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("chromium ntfs")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "download-hashes")
                page.locator("#traceStart").locator("xpath=ancestor::details[1]/summary").press("Enter")
                self.assertIn("Matching NTFS snapshots stay undated", page.inner_text("#traceRangeHint"))
                page.fill("#traceStart", "2022-06-18T04:26")
                start = page.locator("#traceStart").bounding_box()
                end = page.locator(".traceBounds label").last.bounding_box()
                if width == 320:
                    self.assertGreaterEqual(end["y"] - start["y"] - start["height"], 10)
                else:
                    self.assertGreaterEqual(end["x"] - start["x"] - start["width"], 10)
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(3).wait_for()
                self.assertIn("No indexed match", rows.nth(2).inner_text())
                self.assertIn("NTFS snapshot", rows.last.inner_text())
                self.assertIn("Received size differs", rows.nth(1).inner_text())
                self.assertIn("Below total · 106", rows.nth(1).inner_text())
                rows.nth(1).locator("summary").press("Enter")
                for label in ("Interrupted", "Main database SHA-256", HASH, "downloads.id=2", "NTFS stream bytes"):
                    self.assertIn(label, rows.nth(1).inner_text())
                rows.nth(1).locator(".hashCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="Download hashes · 3 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), HASH)
                self.assertEqual(rows.count(), 3)
                self.assertEqual(rows.locator(".hashCompare").count(), 0)
                rows.last.locator("summary").press("Enter")
                for label in ("MFT source SHA-256", "FILE 7 · offset 7168", "ntfs:7:1", str(len(PAYLOAD)), "Undated"):
                    self.assertIn(label, rows.last.inner_text())
                for node in [rows.last, *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in (HASH, "Received size differs", "File SHA-256", "ntfs:7:1", "Interrupted"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(b"OMIT_SECRET", data)

    def test_apfs_where_froms_review(self):
        from hashlib import sha256
        from tests.test_where_froms import EVENT, URLS, fixtures

        first, second = fixtures(self.case_file.parent)
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 930})) as page:
                blocked = []
                def local(route):
                    if route.request.url.startswith(self.base):
                        return route.continue_()
                    blocked.append(True)
                    route.abort()
                page.route("**/*", local)
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")

                def select(form):
                    page.press(form+" [name=activity]+.ftChoice", "Enter")
                    page.keyboard.type("apfs")
                    page.keyboard.press("ArrowDown")
                    page.keyboard.press("ArrowDown")
                    page.keyboard.press("Enter")
                    self.assertEqual(page.input_value(form+" [name=activity]"), "apfs-wherefroms")

                select("#filters")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=apfs-wherefroms"]')
                button = page.locator("#results button.event")
                self.assertIn("Files.Example", button.inner_text())
                self.assertIn("2001:db8::5", button.inner_text())
                button.press("Enter")
                dialog = page.locator("#record[open]")
                for term in ("WhereFroms · recorded order", "Array marker offset", "Undated", "Item 2 host",
                             "Files.Example", "Quarantine locator", sha256(URLS).hexdigest()):
                    self.assertIn(term, dialog.inner_text())
                self.assertNotIn("OMIT_", dialog.inner_text())
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                dialog.locator(".recordGroup").filter(has_text="WhereFroms · recorded order").scroll_into_view_if_needed()
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedAdd", "Enter")
                page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                select("#combinedForm")
                page.press("#combinedRun:enabled", "Enter")
                page.wait_for_selector("#combinedReview")
                rows = page.locator("#combinedRows details[data-result]")
                self.assertEqual(rows.count(), 1)
                self.assertIn("Files.Example", rows.locator("summary").inner_text())
                if not page.locator("#combinedControls").evaluate("e=>e.open"):
                    page.press("#combinedControls > summary", "Enter")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "macos-quarantine")
                page.press("#traceRun", "Enter")
                matches = page.locator("#traceRows .interfaceRow")
                matches.nth(3).wait_for()
                item = matches.filter(has_text="WhereFroms")
                item.locator("summary").press("Enter")
                item.locator(".uuidCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="Quarantine UUIDs · 3 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), EVENT)
                self.assertIn("Launch Services", matches.first.inner_text())
                self.assertIn("Undated", item.inner_text())
                self.assertIn("From quarantine R", item.inner_text())
                item.locator("summary").press("Enter")
                for term in ("Related quarantine UUID", "Item 1 marker offset", "Quarantine attribute SHA-256"):
                    self.assertIn(term, item.inner_text())
                self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for term in (EVENT, "Related quarantine UUID", "Files.Example", sha256(URLS).hexdigest()):
                        self.assertIn(term.encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                item.get_by_role("button", name="Open record in case A").press("Enter")
                dialog.wait_for()
                for term in ("kMDItemWhereFroms", "Quarantine locator", sha256(URLS).hexdigest()):
                    self.assertIn(term, dialog.inner_text())
                self.assertFalse(blocked)

    def test_apfs_quarantine_uuid_review(self):
        from tests.test_quarantine_attr import EVENT, pair

        first, second = pair(self.case_file.parent)
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 900})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")

                def select(form):
                    page.press(form+" [name=activity]+.ftChoice", "Enter")
                    page.keyboard.type("apfs")
                    page.keyboard.press("ArrowDown")
                    page.keyboard.press("Enter")
                    self.assertEqual(page.input_value(form+" [name=activity]"), "apfs-quarantine")

                select("#filters")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=apfs-quarantine"]')
                row = page.locator("#results button.event")
                self.assertIn("Flags 0083", row.inner_text())
                row.press("Enter")
                dialog = page.locator("#record[open]")
                for term in (EVENT, "Quarantine metadata", "Embedded attribute", "Attribute SHA-256",
                             "66851e00", "Clock byte offset", "a lead only"):
                    self.assertIn(term, dialog.inner_text())
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedAdd", "Enter")
                select("#combinedForm")
                page.press("#combinedRun:enabled", "Enter")
                matches = page.locator("#combinedRows details")
                matches.first.wait_for()
                self.assertEqual(matches.count(), 1)
                self.assertIn(EVENT, matches.first.inner_text())
                if not page.locator("#combinedControls").evaluate("e=>e.open"):
                    page.press("#combinedControls > summary", "Enter")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "macos-quarantine")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                record = rows.filter(has_text="APFS attribute")
                record.locator("summary").press("Enter")
                self.assertIn("container byte", record.inner_text())
                record.locator(".uuidCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="Quarantine UUIDs · 2 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), EVENT)
                self.assertEqual(rows.count(), 2)
                self.assertIn("Launch Services", rows.first.inner_text())
                record.locator("summary").press("Enter")
                for node in [record, *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in (EVENT, EVENT.lower(), "66851e00", "Attribute SHA-256", "Quarantine rowid"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(b"OMIT_", data)

    def test_apfs_directory_review(self):
        from strata import sample_apfs

        image = self.case_file.parent / "directory.raw"
        raw = 1720000000123456789
        image.write_bytes(sample_apfs.image(added=raw, other_link=0))
        dest = image.with_suffix(".sqlite")
        case.build(image, dest)
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "timeline")

                def select_entries(form):
                    page.press(form+" [name=activity]+.ftChoice", "Enter")
                    page.keyboard.type("apfs")
                    page.keyboard.press("Enter")
                    self.assertEqual(page.input_value(form+" [name=activity]"), "apfs-entry")

                select_entries("#filters")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=apfs-entry"]')
                rows = page.locator("#results button.event")
                self.assertEqual(rows.count(), 3)
                self.assertEqual(rows.filter(has_text="Zero directory clock").count(), 1)
                self.assertEqual(rows.filter(has_text="Parent inode 2").count(), 2)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.filter(has_text="Parent inode 16").first.press("Enter")
                dialog = page.locator("#record[open]")
                dialog.wait_for()
                for term in ("Directory entry clock", "Directory record", "date_added +8", str(raw),
                             "2024-07-03T09:46:40.123456789Z", "Clock byte offset", "cannot prove file creation"):
                    self.assertIn(term, dialog.inner_text())
                clock = dialog.locator(".recordGroup").filter(has_text="Directory entry clock")
                self.assertEqual(clock.locator("dd:has(wbr)").first.text_content(), "2024-07-03T09:46:40.123456789Z")
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                select_entries("#combinedForm")
                page.press("#combinedRun:enabled", "Enter")
                matches = page.locator("#combinedRows details")
                matches.first.wait_for()
                self.assertEqual(matches.count(), 3)
                unresolved = matches.filter(has_text="Zero directory clock")
                unresolved.locator("summary").press("Enter")
                evidence = unresolved.locator(".mergeEvidence")
                evidence.wait_for()
                self.assertIn("Parent inode", evidence.inner_text())
                self.assertIn("date_added +8", evidence.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                with page.expect_download() as download:
                    page.press("#combinedJson", "Enter")
                result = json.loads(download.value.path().read_bytes())
                self.assertEqual(len(result["records"]), 3)
                self.assertEqual(result["filters"]["activity"], "apfs-entry")
                self.assertIsNone(result["records"][-1]["time"])

    def test_mixed_apfs_partition_selection(self):
        from strata import sample_apfs

        source = self.case_file.parent / "mixed.raw"
        source.write_bytes(sample_apfs.mixed_disk())
        dest = source.with_suffix(".sqlite")
        case.build(source, dest, volume=3)
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 870})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.base)
                page.press("#libNew:visible", "Enter")
                page.press("#typePath:visible", "Enter")
                page.fill("#sourcePath", str(source))
                page.press("#inspect", "Enter")
                choices = page.locator("input[name=volume]")
                choices.first.wait_for()
                self.assertEqual(choices.evaluate_all("nodes=>nodes.map(e=>e.value)"), ["1", "3"])
                choices.first.press("Space")
                choices.first.press("ArrowDown")
                self.assertTrue(choices.last.is_checked())
                panel = page.locator("#volumes")
                for term in ("MBR partition 2 omitted", "102,400 bytes", "APFS volume 3", sample_apfs.SECOND):
                    self.assertIn(term, panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.goto(url)
                self.navigate(page, "coverage")
                info = self.open_disk_source(page)
                for term in ("MBR partition 2 omitted", "APFS volume 3", "MBR 1 · APFS slot 1", sample_apfs.SECOND):
                    self.assertIn(term, info.inner_text())
                self.assertTrue(info.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(info.locator(".sources").evaluate("e=>e.scrollHeight<=e.clientHeight+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_apfs_sibling_selection(self):
        from strata import sample_apfs

        source = self.case_file.parent / "siblings.raw"
        source.write_bytes(sample_apfs.image(second=True))
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 810})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.base)
                page.click("#libNew")
                page.click("#typePath")
                page.fill("#sourcePath", str(source))
                page.press("#inspect", "Enter")
                choices = page.locator("input[name=volume]")
                choices.first.wait_for()
                self.assertEqual(choices.count(), 2)
                panel = page.locator("#volumes")
                self.assertIn(sample_apfs.SECOND, panel.inner_text())
                choices.first.press("Space")
                choices.first.press("ArrowDown")
                self.assertTrue(choices.last.is_checked())
                self.assertTrue(page.is_hidden("#commandPanel"))
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#name", f"APFS {width}")
                page.press("#create", "Enter")
                page.wait_for_selector("#view")
                self.assertIn("4 records", page.locator("#jobMessage").inner_text())
                if width == 320:
                    page.click("#reset")
                    # Let the manager finish dismissing the job before this page closes.
                    page.locator("#job").wait_for(state="hidden")

    def test_windows_configured_name_replay(self):
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.url)
                self.navigate(page, "hosts")
                page.press("#hostConfigured", "Enter")
                row = page.locator(".hostSetting")
                row.wait_for()
                self.assertEqual(row.count(), 1)
                row.locator("summary").press("Enter")
                for marker in ("DEMO", "ControlSet001", "Key last write FILETIME", "Replayed",
                               "Main hive SHA-256", "Recovered hive SHA-256", "SYSTEM.LOG1", "Log SHA-256"):
                    self.assertIn(marker, row.inner_text())
                self.assertTrue(row.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                row.locator("button").press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(page.is_hidden("#programPivot"))
                for marker in ("DEMO", "Registry reconstruction", "Main hive SHA-256", "Undated snapshot"):
                    self.assertIn(marker, page.inner_text("#record"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("c")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "hostnames")
                page.fill("#traceValue", "DEMO")
                page.press("#traceRun", "Enter")
                hit = page.locator("#traceRows article")
                hit.locator("summary").press("Enter")
                for field in ("ControlSet001", "Replayed", "Main hive SHA-256", "SYSTEM.LOG1", "Log SHA-256"):
                    self.assertIn(field, hit.inner_text())
                self.assertTrue(hit.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_linux_task_ids(self):
        from tests.test_linux_task_ids import pair

        first, second = pair(self.case_file.parent)
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(7000)
                page.goto(url)
                for tab, form, more, result, export, count in (
                        ("timeline", "#filters", "#eventFilters", "#results", "#json", 1),
                        ("combined", "#combinedForm", "#combinedMore", "#combinedRows", "#combinedJson", 2)):
                    self.navigate(page, tab)
                    if tab == "combined":
                        page.fill("#combinedPath", str(second))
                        page.press("#combinedPath", "Enter")
                        page.wait_for_selector("#combinedRun:enabled")
                    page.press(more + " > summary", "Enter")
                    field = page.locator(form).get_by_label("Linux task IDs", exact=True)
                    field.fill("UID -1")
                    field.press("Enter")
                    page.get_by_text("Use different, same", exact=False).first.wait_for()
                    self.assertTrue(field.evaluate("e=>document.activeElement===e"))
                    field.fill("EUID 0")
                    field.press("Enter")
                    page.locator(export + '[href*="task_ids="]').wait_for()
                    self.assertIn("Task UID 1001", page.inner_text(result))
                    self.assertIn("EUID 0", page.inner_text(result))
                    with page.expect_download() as download:
                        page.press(export, "Enter")
                    data = json.loads(download.value.path().read_bytes())
                    self.assertEqual(len(data["records"]), count)
                    if tab == "timeline":
                        page.press("#results button.event", "Enter")
                        panel = page.locator("#record[open]")
                        panel.wait_for()
                        for label in ("Task snapshot", "User and effective user", "Group and effective group", "CSV row 2", "EUID"):
                            self.assertIn(label, panel.inner_text())
                        self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                        page.keyboard.press("Escape")
                if page.is_hidden("#investigation"):
                    page.press("#combinedControls > summary", "Enter")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("pslist effective")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "linux-task-ids")
                self.assertTrue(page.is_enabled("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(4).wait_for()
                self.assertIn("Incomplete", page.inner_text("#traceRows"))
                self.assertIn("Undated", rows.last.inner_text())
                self.assertIn("Reserved", page.inner_text("#traceRows"))
                self.assertIn("2 user ID differences", page.inner_text("#traceCoverage"))
                rows.first.locator("summary").press("Enter")
                for label in ("worker/2:0", "UID", "CSV row 2", "01:02:03.123456789"):
                    self.assertIn(label, rows.first.inner_text())
                for node in [rows.first, *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.locator(".uuidCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="2 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), "EUID 0")
                self.assertIn("Incomplete", rows.last.inner_text())
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    body = download.value.path().read_bytes()
                    for text in (b"1001", b"EGID", b"User ID comparison", b"CSV row 2"):
                        self.assertIn(text, body)
                    self.assertNotIn(b"OMIT_", body)
                rows.first.locator("summary").press("Enter")
                rows.first.locator(".openStopEvent").press("Enter")
                page.locator("#record[open]").wait_for()
                self.assertIn("worker/2:0", page.inner_text("#record"))

    def test_linux_pam_sessions(self):
        from tests.test_linux_pam import pair

        first, second = pair(self.case_file.parent)
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(7000)
                page.goto(url)
                for tab, form, more, result, export, count in (
                        ("timeline", "#filters", "#eventFilters", "#results", "#json", 1),
                        ("combined", "#combinedForm", "#combinedMore", "#combinedRows", "#combinedJson", 2)):
                    self.navigate(page, tab)
                    if tab == "combined":
                        page.fill("#combinedPath", str(second))
                        page.press("#combinedPath", "Enter")
                        page.wait_for_selector("#combinedRun:enabled")
                    page.press(more + " > summary", "Enter")
                    field = page.locator(form).get_by_label("PAM “by”", exact=True)
                    field.fill("UID -1")
                    field.press("Enter")
                    page.get_by_text("Enter an exact PAM", exact=False).first.wait_for()
                    self.assertTrue(field.evaluate("e=>document.activeElement===e"))
                    field.fill("UID 42")
                    field.press("Enter")
                    page.locator(export + '[href*="pam_by="]').wait_for()
                    self.assertIn("By Vale", page.inner_text(result))
                    self.assertIn("By UID 00042", page.inner_text(result))
                    with page.expect_download() as download:
                        page.press(export, "Enter")
                    data = json.loads(download.value.path().read_bytes())
                    self.assertEqual(len(data["records"]), count)
                    if tab == "timeline":
                        page.press("#results button.event", "Enter")
                        panel = page.locator("#record[open]")
                        panel.wait_for()
                        for label in ("Session target", "Reported by field", "Vale", "su-l", "Line 1", "+05:45"):
                            self.assertIn(label, panel.inner_text())
                        self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                        page.keyboard.press("Escape")
                if page.is_hidden("#investigation"):
                    page.press("#combinedControls > summary", "Enter")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("pam_unix sudo")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "linux-pam")
                self.assertTrue(page.is_enabled("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(5).wait_for()
                self.assertIn("Unresolved", page.inner_text("#traceRows"))
                self.assertIn("Undated", rows.last.inner_text())
                self.assertIn("closed", page.inner_text("#traceRows"))
                rows.first.locator("summary").press("Enter")
                for label in ("Vale", "PAM by UID", "Line 1 · byte offset 0", "13:30:01.123456789"):
                    self.assertIn(label, rows.first.inner_text())
                for node in [rows.first, *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.locator(".uuidCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="2 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), "by UID 00042")
                self.assertIn("edge-b", rows.last.inner_text())
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    body = download.value.path().read_bytes()
                    for text in (b"00042", b"Vale", b"Decoded SHA-256", b"Line 1"):
                        self.assertIn(text, body)
                    self.assertNotIn(b"OMIT_TOKEN", body)
                rows.first.locator("summary").press("Enter")
                rows.first.locator(".openStopEvent").press("Enter")
                page.locator("#record[open]").wait_for()
                self.assertIn("Vale", page.inner_text("#record"))

    def test_linux_audit_sessions(self):
        from tests.test_audit_sessions import pair

        first, second = pair(self.case_file.parent)
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")
                events = page.locator("#results button.event")
                events.nth(1).wait_for()
                self.assertIn("Session 0", events.first.inner_text())
                events.first.press("Enter")
                panel = page.locator("#record[open]")
                panel.wait_for()
                for text in ("PAM:session_open", "Decoded SHA-256", "Original gzip file", "1735689600.021"):
                    self.assertIn(text, panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#combinedRun", "Enter")
                merged = page.locator("#combinedRows details")
                merged.nth(2).wait_for()
                self.assertIn("Session 000", merged.nth(1).inner_text())
                self.assertIn("Node edge-b", merged.nth(1).inner_text())
                if page.is_hidden("#investigation"):
                    page.press("#combinedControls > summary", "Enter")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("auditd user_start")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "audit-sessions")
                self.assertTrue(page.is_enabled("#traceStart"))
                self.assertFalse(page.locator("#traceValue").evaluate("e=>e.required"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(4).wait_for()
                self.assertEqual(rows.count(), 5)
                self.assertIn("2 starts · 1 end", page.inner_text("#traceCoverage"))
                self.assertIn("session end failed", rows.nth(3).inner_text())
                self.assertIn("Undated", rows.last.inner_text())
                self.assertEqual(rows.nth(3).locator("button").count(), 0)
                rows.first.locator("summary").press("Enter")
                for label in ("9007199254740993", "Decoded SHA-256", "PAM:session_open", "Line 1 · byte offset 0"):
                    self.assertIn(label, rows.first.inner_text())
                for node in [rows.first, *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.get_by_role("button", name="Review this session ID").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="3 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), "0")
                self.assertIn("edge-b", rows.nth(1).inner_text())
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in ("USER_END", "9007199254740993", "PAM:session_open", "edge-b", "Decoded SHA-256"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(b"OMIT_TOKEN", data)
                    self.assertNotIn(b"Audit session end failed", data)

    def test_linux_audit_review(self):
        from strata.sample_unix import AUDIT, put

        root = self.case_file.parent
        paths = []
        for host in ("lab-a", "lab-b"):
            put(root / host, "audit.log.1", AUDIT.replace(b"lab-a", host.encode()).replace(b"Brook", b"Example.exe"))
            path = root / (host + ".sqlite")
            case.build(root / host, path, title=host)
            paths.append(path)
        url = self.base + self.app.register(paths[0])
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 860})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#kind+.ftChoice", "Enter")
                page.get_by_role("option", name="Linux Audit authentication", exact=True).click()
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="kind=Linux"]')
                rows = page.locator("#results button.event")
                self.assertEqual(rows.count(), 2)
                self.assertIn("Account ID 1002", rows.last.inner_text())
                self.assertIn("Serial 72", rows.first.inner_text())
                rows.first.scroll_into_view_if_needed()
                rows.first.press("Enter")
                panel = page.locator("#record[open]")
                panel.wait_for()
                for field in ("Record clock", "1735689600.017", "Login UID", "Unset (4294967295)", "byte offset"):
                    self.assertIn(field, panel.inner_text())
                for button in ("pivot", "programPivot", "pidPivot", "sessionPivot"):
                    self.assertTrue(page.is_hidden("#"+button))
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(paths[1]))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("l")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "linux")
                page.fill("#traceValue", "Example.exe")
                page.press("#traceRun", "Enter")
                hits = page.locator("#traceRows")
                hits.locator("article").nth(1).wait_for()
                hits.locator("article").first.scroll_into_view_if_needed()
                self.assertEqual(hits.locator("article").count(), 2)
                for marker in ("Node lab-a", "Node lab-b", "Address 192.0.2.41"):
                    self.assertIn(marker, hits.inner_text())
                hits.locator("summary").first.press("Enter")
                self.assertIn("Source SHA-256", hits.inner_text())
                self.assertNotIn("OMIT_TOKEN", hits.inner_text())
                self.assertTrue(hits.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_hostname_layout_filter_and_exports(self):
        from strata.sample_unix import put

        root = self.case_file.parent / "host-layout"
        for label in ("etc/hostname", "copy/etc/hostname", ".Trash-42/files/saved/etc/hostname"):
            put(root, label, b"unit-test.invalid\r\n")
        path = root.with_suffix(".sqlite")
        case.build(root, path)
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 930})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "hosts")
                rows = page.locator(".hostSetting")
                rows.nth(2).wait_for()
                for mark in ("Collection root", "Nested path", "Trash layout"):
                    self.assertIn(mark, page.inner_text("#hostRows"))
                pick = page.get_by_role("combobox", name="Source layout")
                pick.press("Enter")
                page.keyboard.press("End")
                page.keyboard.press("Enter")
                page.wait_for_selector('#hostJSON[href*="layout=Trash"]')
                self.assertEqual(rows.count(), 1)
                self.assertIn("Trash layout", rows.inner_text())
                self.assertTrue(pick.evaluate("e=>document.activeElement===e"))
                rows.locator("summary").press("Enter")
                self.assertIn(".Trash-42/files/saved/etc/hostname", rows.inner_text())
                self.assertTrue(page.locator("#hostView").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as event:
                        page.press("#host"+fmt, "Enter")
                    data = event.value.path().read_bytes()
                    self.assertIn(b".Trash-42/files/saved/etc/hostname", data)
                    self.assertNotIn(b"copy/etc/hostname", data)
                rows.locator("button").press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("Trash layout", page.inner_text("#record"))
                page.keyboard.press("Escape")
                page.press("#hostReset", "Enter")
                rows.nth(2).wait_for()
                self.assertEqual(page.input_value("#hostLayout"), "")
                page.press("#hostNames", "Enter")
                self.assertTrue(page.is_hidden("#hostLayoutFilter"))

    def test_configured_names_keyboard_and_cross_case(self):
        from strata.sample_unix import fixtures

        linux, mac = fixtures(self.case_file.parent)
        for folder in (linux, mac):
            case.build(folder, folder.with_suffix(".sqlite"))
        url = self.base + self.app.register(mac.with_suffix(".sqlite"))
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                page.locator("#caseTitle").wait_for()
                self.navigate(page, "hosts")
                panel = page.locator("#hostView")
                rows = panel.locator(".hostSetting")
                rows.nth(2).wait_for()
                self.assertEqual(page.get_attribute("#hostConfigured", "aria-pressed"), "true")
                for marker in ("Display name", "Local host name", "System/System/HostName", "Undated"):
                    self.assertIn(marker, panel.inner_text())
                page.press("#hostChanges", "Enter")
                page.locator("#hostStatus").filter(has_text="0 name change events").wait_for()
                page.press("#hostConfigured", "Enter")
                page.fill("#hostSearch", "NODE")
                page.press("#hostSearch", "Enter")
                page.wait_for_selector('#hostJSON[href*="scope=configured"][href*="q=NODE"]')
                self.assertEqual(rows.count(), 1)
                rows.locator("summary").press("Enter")
                self.assertIn("SHA-256", rows.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as event:
                        page.press("#host"+fmt, "Enter")
                    exported = event.value.path().read_bytes()
                    self.assertIn(b"lab-node.example", exported)
                    self.assertNotIn(b"Lab Desk", exported)
                rows.locator("button").press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("System/System/HostName", page.inner_text("#record"))
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(page.is_hidden("#programPivot"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(linux.with_suffix(".sqlite")))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("c")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "hostnames")
                page.fill("#traceValue", "lab-node.example")
                page.press("#traceRun", "Enter")
                hits = page.locator("#traceRows")
                hits.locator("article").nth(1).wait_for()
                self.assertEqual(hits.locator("article").count(), 2)
                for marker in ("Static host name", "Host name", "Configuration only", "Collection root", "etc/hostname"):
                    self.assertIn(marker, hits.inner_text())
                self.assertTrue(hits.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_dhcp_settings(self):
        from tests.test_registry_dhcp import CLIENT, SERVER, fixtures, reg

        first, second = fixtures(self.case_file.parent / "dhcp")
        with closing(manager.readonly(first)) as db:
            sha, = db.execute("SELECT DISTINCT sha256 FROM sources").fetchone()
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Windows DHCP settings").press("Enter")
                self.assertIn(sha, page.inner_text("#families"))
                pending = []
                route = url+"timeline?*"
                page.route(route, pending.append)
                self.navigate(page, "relationships")
                page.wait_for_selector("#relID:disabled")
                self.assertTrue(page.is_disabled("#relForm [type=submit]"))
                self.assertEqual(len(pending), 1)
                pending.pop().continue_()
                page.unroute(route)
                page.fill("#relID", "1")
                page.press("#relID", "Enter")
                page.wait_for_selector("#relFocus:focus")
                for label in ("DHCP client IPv4", "DHCP server IPv4"):
                    self.assertIn(label, page.inner_text("#relKeys"))

                def select_dhcp(form):
                    selector = form+" [name=activity]"
                    options = page.locator(selector+" option").evaluate_all("opts=>opts.map(o=>o.value)")
                    page.press(selector+"+.ftChoice", "Enter")
                    page.keyboard.press("End")
                    for _ in range(options[::-1].index("dhcp")):
                        page.keyboard.press("ArrowUp")
                    page.keyboard.press("Enter")
                    self.assertEqual(page.input_value(selector), "dhcp")

                self.navigate(page, "timeline")
                select_dhcp("#filters")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=dhcp"]')
                target = page.locator("#results button.event").filter(has_text=CLIENT)
                self.assertIn("Scheduled expiry", target.inner_text())
                self.assertIn("DHCP disabled", page.inner_text("#results"))
                target.press("Enter")
                dialog = page.locator("#record[open]")
                dialog.wait_for()
                for value in (sha, SERVER, "Main hive SHA-256", reg.INTERFACE, "Lease clocks", "1773302400"):
                    self.assertIn(value, dialog.inner_text())
                self.assertTrue(page.is_hidden("#programPivot"))
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedAdd", "Enter")
                select_dhcp("#combinedForm")
                page.press("#combinedRun:enabled", "Enter")
                hits = page.locator("#combinedRows details")
                hits.nth(2).wait_for()
                self.assertIn("Scheduled expiry", hits.first.inner_text())
                self.assertIn("DHCP disabled", hits.last.inner_text())
                if not page.locator("#combinedControls").evaluate("e=>e.open"):
                    page.locator("#combinedControls > summary").press("Enter")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "dhcp")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                self.assertIn("lease obtained time", page.inner_text("#traceLimits"))
                self.assertIn("DHCP disabled", rows.last.locator("summary").inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                summary = rows.filter(has_text=CLIENT).first.locator("summary")
                self.assertIn("2026-03-12 09:00:00", summary.text_content())
                self.assertTrue(summary.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                summary.press("Enter")
                details = page.locator(".interfaceRow[open]")
                for value in (sha, reg.INTERFACE, "Main hive SHA-256", "1773306000", "3600 seconds", "DhcpIPAddress, DhcpServer"):
                    self.assertIn(value, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#traceValue", SERVER)
                self.assertTrue(page.is_hidden("#traceReport"))
                page.press("#traceValue", "Enter")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for value in (sha, reg.INTERFACE, "1773302400", "Scheduled expiry"):
                        self.assertIn(value.encode(), data)
                    self.assertNotIn(b"OMIT_TOKEN", data)

    def test_core_report_clock_review(self):
        from tests.test_core_report import fixtures, NATIVE, EXPORT, BOOT
        from hashlib import sha256

        first, second = fixtures(self.case_file.parent / "core-review")
        digest = sha256(NATIVE).hexdigest()
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Linux native journal").press("Enter")
                self.assertIn(digest, page.inner_text("#families"))
                self.navigate(page, "timeline")
                choices = page.locator("#filters [name=activity] option").evaluate_all("opts=>opts.map(o=>o.value)")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.press("End")
                for _ in range(choices[::-1].index("linux-coredumps")):
                    page.keyboard.press("ArrowUp")
                page.keyboard.press("Enter")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=linux-coredumps"]')
                event = page.locator("#results button.event").filter(has_text="SIGSEGV")
                for text in ("PID 7351", "Truncated dump", "Reception UTC", "Crash 2025-01-01T00:00:00.1234560Z"):
                    self.assertIn(text, event.inner_text())
                event.press("Enter")
                page.wait_for_selector("#record[open]")
                for text in (digest, "COREDUMP_PID", "COREDUMP_TIMESTAMP", "1735689600123456", "index slot"):
                    self.assertIn(text, page.inner_text("#record"))
                self.assertIn("7351", page.inner_text("#timelinePid"))
                self.assertTrue(page.is_hidden("#pidPivot"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "linux-coredumps")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(3).wait_for()
                self.assertIn("1 undated", page.inner_text("#traceCoverage"))
                summaries = rows.locator("summary.coreLine")
                for item in summaries.all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for text in ("Editor Worker", "Truncated dump", "00:00:01.1234560", "00:00:00.1234560"):
                    self.assertIn(text, summaries.first.inner_text())
                self.assertIn("Crash after reception", summaries.nth(1).inner_text())
                self.assertTrue(summaries.nth(1).locator(".coreOrder").evaluate("e=>e.clientWidth>100 && e.clientHeight<44"))
                self.assertIn("Repeated", summaries.nth(2).inner_text())
                self.assertIn("Undated", summaries.last.inner_text())
                summaries.first.press("Enter")
                details = page.locator("#traceRows .interfaceRow[open]")
                for text in (digest, "COREDUMP_TIMESTAMP offset", "Native DATA object", BOOT):
                    self.assertIn(text, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                details.locator(".bootCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="Linux core dump reports · 3 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), BOOT)
                self.assertEqual(rows.count(), 3)
                self.assertEqual(rows.locator(".bootCompare").count(), 0)
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in (digest, sha256(EXPORT).hexdigest(), "COREDUMP_TIMESTAMP offset", "Repeated"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(b"OMIT_TOKEN", data)

    def test_windows_error_report_comparison(self):
        from tests.test_wer import fixtures, CRASH, VARIANT, GUID
        from hashlib import sha256

        first, second = fixtures(self.case_file.parent / "wer-comparison")
        digest = sha256(CRASH).hexdigest()
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Windows Error Reporting").press("Enter")
                self.assertIn(digest, page.inner_text("#families"))
                self.navigate(page, "timeline")
                choices = page.locator("#filters [name=activity] option").evaluate_all("opts=>opts.map(o=>o.value)")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.press("End")
                for _ in range(choices[::-1].index("wer")):
                    page.keyboard.press("ArrowUp")
                page.keyboard.press("Enter")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=wer"]')
                event = page.locator("#results button.event").filter(has_text="c0000005")
                self.assertIn("Review.dll", event.inner_text())
                event.press("Enter")
                page.wait_for_selector("#record[open]")
                for text in (digest, GUID, "EventTime · line 4", "133801632000000007", "Sig[5].Value"):
                    self.assertIn(text, page.inner_text("#record"))
                for control in ("#pivot", "#programPivot", "#timelinePid"):
                    self.assertTrue(page.is_hidden(control))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "wer")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(3).wait_for()
                self.assertIn("1 undated", page.inner_text("#traceCoverage"))
                summaries = rows.locator("summary.werLine")
                for item in summaries.all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for text in ("Éditeur.exe", "2 rows · same hash", "Same ID · 2 hashes", "00:00:00.0000007"):
                    self.assertIn(text, summaries.first.inner_text())
                self.assertIn("Zero EventTime", summaries.last.inner_text())
                summaries.first.press("Enter")
                details = page.locator("#traceRows .interfaceRow[open]")
                for text in (digest, "Same SHA-256 example", "Same ID, different hash example", "Sig[2].Name"):
                    self.assertIn(text, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                details.locator(".werCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="Windows error reports · 3 records").wait_for()
                self.assertEqual(page.input_value("#traceValue"), GUID)
                self.assertEqual(rows.count(), 3)
                self.assertEqual(rows.locator(".werCompare").count(), 0)
                self.assertIn("00:00:00.0000009", summaries.last.inner_text())
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in (digest, sha256(VARIANT).hexdigest(), "Same ID, different hash example"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(b"AppHangB1", data)
                    self.assertNotIn(b"OMIT_TOKEN", data)

    def test_unified_log_review(self):
        from hashlib import sha256
        from tests.test_unified_log import fixtures, FIRST, BOOT, TICK

        first, second = fixtures(self.case_file.parent / "unified")
        url = self.base + self.app.register(first)
        digest = sha256(FIRST).hexdigest()
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                summary = page.locator("#families > details > summary").filter(has_text="macOS Unified Log")
                summary.wait_for()
                summary.press("Enter")
                page.locator("#families details[open] .clockCounts").wait_for()
                for token in (digest, "Exact UTC", "Undated", "NDJSON line 2"):
                    self.assertIn(token, page.inner_text("#families"))
                self.navigate(page, "timeline")
                self.choose_mac_activity(page, "macos-unified")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=macos-unified"]')
                events = page.locator("#results button.event")
                self.assertEqual(events.count(), 2)
                self.assertIn("org.example.render", events.first.inner_text())
                events.first.press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for token in (digest, BOOT, TICK, "10:00:00.123456789+0545", "NDJSON line 1"):
                    self.assertIn(token, record.inner_text())
                self.assertNotIn("OMIT_TOKEN", record.inner_text())
                for control in ("#pivot", "#programPivot", "#pidPivot"):
                    self.assertTrue(page.is_hidden(control))
                self.assertIn("42", page.inner_text("#timelinePid"))
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "macos-unified")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                self.assertIn("2 UTC readings", rows.first.inner_text())
                self.assertIn("Undated", rows.last.inner_text())
                for item in rows.locator("summary").all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.first.locator("summary").press("Enter")
                rows.first.locator(".uuidCompare").wait_for()
                self.assertIn(TICK, rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.locator(".uuidCompare").press("Enter")
                page.wait_for_selector("#inventoryTitle:has-text('2 records')")
                self.assertEqual(page.input_value("#traceValue"), BOOT.lower()+"@"+TICK)
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#trace"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    for value in (digest, TICK, "Distinct citations", "NDJSON line 1"):
                        self.assertIn(value.encode(), data)
                    self.assertNotIn(b"OMIT_TOKEN", data)
                    self.assertNotIn(b"NDJSON line 2", data)
                rows.first.locator("summary").press("Enter")
                rows.first.get_by_role("button", name="Open record in case B").press("Enter")
                record.wait_for()
                self.assertIn("Network", record.inner_text())

    def test_macos_process_starts(self):
        from hashlib import sha256
        from tests.test_mac_starts import pair, IPS, CSV, ROW, CLOCK

        raw = CSV + ROW.replace(CLOCK, CLOCK[:-4])
        first, second = pair(self.case_file.parent / "process-starts", tasks=raw)
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "macos-crashes")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.first.locator("summary").press("Enter")
                rows.first.get_by_role("button", name="Compare starts for PID 7251").press("Enter")
                rows.nth(2).wait_for()
                self.assertEqual(page.input_value("#traceMode"), "macos-process-starts")
                self.assertEqual(page.input_value("#traceValue"), "7251")
                self.assertTrue(page.is_hidden("#traceStart"))
                self.assertIn("1 unresolved start", page.inner_text("#traceCoverage"))
                self.assertIn("Mixed readings", rows.first.inner_text())
                self.assertIn("05:14:00.123456789", rows.first.inner_text())
                self.assertIn("Shared digits", rows.nth(1).inner_text())
                self.assertIn("Zone unspecified", rows.last.inner_text())
                for item in rows.locator("summary").all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.first.locator("summary.processClockLine").press("Enter")
                for label in ("B R1 · Different label", "/captureTime", sha256(IPS).hexdigest(), "00.123456789 +0545"):
                    self.assertIn(label, rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#trace"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    for value in ("CSV row 3", "/procLaunch", "Shared digits", sha256(raw).hexdigest(), "Zone unspecified"):
                        self.assertIn(value.encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                rows.last.locator("summary").press("Enter")
                rows.last.get_by_role("button", name="Open record in case B").press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for marker in ("Example Worker", "CSV row 3", "Zone unspecified", "IPS launch", sha256(raw).hexdigest()):
                    self.assertIn(marker, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_macos_crash_report_review(self):
        from tests.test_mac_crashes import fixtures, IPS, PEER
        from hashlib import sha256

        first, second = fixtures(self.case_file.parent / "crash-reports")
        url = self.base + self.app.register(first)
        digest = sha256(IPS).hexdigest()
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="macOS crash reports").press("Enter")
                self.assertIn(digest, page.inner_text("#families"))
                self.navigate(page, "timeline")
                self.choose_mac_activity(page, "macos-crashes")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=macos-crashes"]')
                event = page.locator("#results button.event").filter(has_text="SIGSEGV")
                self.assertIn("PID 7251", event.inner_text())
                self.assertIn("EXC_BAD_ACCESS", event.inner_text())
                event.press("Enter")
                page.wait_for_selector("#record[open]")
                for text in (digest, "/captureTime", "11:01:30.005 +0545", "Explicit offset in report"):
                    self.assertIn(text, page.inner_text("#record"))
                for control in ("#pivot", "#programPivot", "#pidPivot"):
                    self.assertTrue(page.is_hidden(control))
                self.assertIn("7251", page.inner_text("#timelinePid"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "macos-crashes")
                self.assertTrue(page.is_enabled("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(3).wait_for()
                self.assertIn("4 records", page.inner_text("#inventoryTitle"))
                self.assertIn("1 undated", page.inner_text("#traceCoverage"))
                summaries = rows.locator("summary.crashLine")
                for item in summaries.all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for text in ("ExampleApp", "PID 7251", "05:14:00.123456789", "Launch"):
                    self.assertIn(text, summaries.first.inner_text())
                self.assertIn("No known offset", summaries.last.inner_text())
                self.assertIn("Undated", summaries.last.inner_text())
                summaries.first.press("Enter")
                details = page.locator("#traceRows .interfaceRow[open]")
                for text in (digest, "/procLaunch", "10:59:00.123456789 +0545", "2025-04-21T05:14:00.123456789Z"):
                    self.assertIn(text, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.fill("#traceValue", "SIGABRT")
                self.assertTrue(page.is_hidden("#traceReport"))
                page.press("#traceValue", "Enter")
                rows.first.wait_for()
                self.assertEqual(rows.count(), 1)
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in (sha256(PEER).hexdigest(), "/captureTime", "07:20:00 -0000"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(digest.encode(), data)
                    self.assertNotIn(b"OMIT_TOKEN", data)

    def test_launchd_schedule_review(self):
        from tests.test_launchd import fixtures, AGENT, DAEMON
        from hashlib import sha256

        first, second = fixtures(self.case_file.parent / "launchd-schedules")
        url = self.base + self.app.register(first)
        digest = sha256(AGENT).hexdigest()
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="macOS launchd").press("Enter")
                self.assertIn(digest, page.inner_text("#families"))
                self.navigate(page, "timeline")
                self.choose_mac_activity(page, "launchd-schedules")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=launchd-schedules"]')
                event = page.locator("#results button.event").filter(has_text="StartCalendarInterval[0]")
                self.assertIn("Hour 0", event.inner_text())
                self.assertIn("Disabled = true", event.inner_text())
                event.press("Enter")
                page.wait_for_selector("#record[open]")
                for text in (digest, "Root dictionary · StartCalendarInterval[0]", "Omitted fields", "Month, Day"):
                    self.assertIn(text, page.inner_text("#record"))
                for control in ("#pivot", "#programPivot", "#taskPivot"):
                    self.assertTrue(page.is_hidden(control))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "launchd-schedules")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(4).wait_for()
                self.assertIn("5 schedule settings", page.inner_text("#traceStatus"))
                self.assertIn("300 seconds", rows.first.inner_text())
                self.assertIn("Check warnings", page.inner_text("#traceCoverage"))
                page.fill("#traceValue", "StartCalendarInterval")
                self.assertTrue(page.is_hidden("#traceReport"))
                page.press("#traceValue", "Enter")
                rows.nth(3).wait_for()
                self.assertEqual(rows.count(), 4)
                summaries = rows.locator("summary.launchdLine")
                for item in summaries.all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for text in ("Array index 0", "LaunchAgents", "Disabled = true", "Weekday 7", "Minute 0"):
                    self.assertIn(text, summaries.first.inner_text())
                self.assertIn("Unsupported value omitted", summaries.nth(1).inner_text())
                self.assertIn("LaunchDaemons", summaries.last.inner_text())
                self.assertIn("Weekday 0", summaries.last.inner_text())
                self.assertNotIn("Array index", summaries.last.inner_text())
                summaries.first.press("Enter")
                details = page.locator("#traceRows .interfaceRow[open]")
                for text in (digest, "StartCalendarInterval[0]", "Omitted fields", "Binary plist"):
                    self.assertIn(text, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for text in (digest, sha256(DAEMON).hexdigest(), "StartCalendarInterval[2]", "Weekday"):
                        self.assertIn(text.encode(), data)
                    self.assertNotIn(b"StartInterval", data)
                    self.assertNotIn(b"OMIT_TOKEN", data)

    def test_linux_trash_metadata(self):
        from hashlib import sha256
        from tests.test_linux_trash import fixtures, NAME, DATA, PREFIX

        first, second = fixtures(self.case_file.parent / "trash-review")
        url = self.base + self.app.register(first)
        digest = sha256(DATA).hexdigest()
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 950})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Linux Trash metadata").press("Enter")
                self.assertIn(digest, page.inner_text("#families"))
                self.navigate(page, "timeline")
                event = page.locator("#results button.event").filter(has_text=NAME)
                self.assertIn("Local time only", event.inner_text())
                event.press("Enter")
                page.wait_for_selector("#record[open]")
                for token in (digest, "2024-11-03T01:15:00", "Path value", "First Path and DeletionDate used"):
                    self.assertIn(token, page.inner_text("#record"))
                self.assertTrue(page.is_hidden("#programPivot"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "linux-trash")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows summary.trashLine")
                rows.nth(3).wait_for()
                self.assertEqual(rows.filter(has_text="Invalid DeletionDate").count(), 1)
                self.assertEqual(rows.filter(has_text="First Path used").count(), 2)
                for row in rows.all():
                    self.assertTrue(row.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#traceValue", NAME)
                self.assertTrue(page.is_hidden("#traceReport"))
                page.press("#traceValue", "Enter")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                rows.last.press("Enter")
                details = page.locator("#traceRows .interfaceRow[open]")
                self.assertIn("Folder metadata only", rows.first.inner_text())
                self.assertIn("File lead · inode 14", rows.last.inner_text())
                for text in (digest, "Inode", f"Line 3 · byte offset {len(PREFIX)}", "/.Trash-42/info/renamed.trashinfo",
                             "/.Trash-42/files/renamed", "Inode 14 · volume byte 19712"):
                    self.assertIn(text, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    self.assertIn(digest.encode(), data)
                    self.assertIn(b"2024-11-03T01:15:00", data)
                    self.assertNotIn(b"OMIT_", data)
                    self.assertNotIn(b"unsafe.trashinfo", data)
                    self.assertIn(b"/.Trash-42/files/renamed", data)
                    self.assertIn(b"Volume SHA-256", data)
                self.assertEqual(rows.first.locator("..").locator(".peerSource").count(), 0)
                button = details.get_by_role("button", name="Open item inode")
                rows.last.focus()
                page.keyboard.press("Tab")
                page.keyboard.press("Tab")
                self.assertTrue(button.evaluate("e=>document.activeElement===e"))
                page.keyboard.press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("/.Trash-42/files/renamed", page.inner_text("#record"))
                self.assertIn("Inode 14 · volume byte 19712", page.inner_text("#record"))
                self.assertNotIn("OMIT_ITEM", page.inner_text("#record"))

    def test_cron_scope_and_exports(self):
        from hashlib import sha256
        from tests.test_linux_cron import fixtures, SPOOL, PREFIX

        first, second = fixtures(self.case_file.parent / "cron-review")
        url = self.base + self.app.register(first)
        digest = sha256(SPOOL).hexdigest()
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Linux cron").press("Enter")
                self.assertIn(digest, page.inner_text("#families"))
                self.navigate(page, "timeline")
                event = page.locator("#results button.event").filter(has_text="15 4 * * MON-FRI")
                self.assertIn("Spool filename only", event.inner_text())
                event.press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn(digest, page.inner_text("#record"))
                self.assertTrue(page.is_hidden("#programPivot"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "linux-cron")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows summary.cronLine")
                rows.nth(4).wait_for()
                self.assertEqual(rows.filter(has_text="Spool filename").count(), 4)
                self.assertEqual(rows.filter(has_text="User field").count(), 1)
                page.fill("#traceValue", "15 4 * * MON-FRI")
                self.assertTrue(page.is_hidden("#traceReport"))
                page.press("#traceValue", "Enter")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                for row in rows.all():
                    self.assertIn("Brook", row.inner_text())
                    self.assertTrue(row.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.last.press("Enter")
                details = page.locator("#traceRows .interfaceRow[open]")
                for text in (digest, "Inode", f"Line 3 · byte offset {len(PREFIX)}", "/var/spool/cron/Brook"):
                    self.assertIn(text, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    self.assertIn(digest.encode(), data)
                    self.assertIn(b"Spool filename", data)
                    self.assertNotIn(b"@reboot", data)
                    self.assertNotIn(b"OMIT_", data)

    def test_systemd_timer_review(self):
        from tests.test_systemd_timers import fixtures, TIMER, SERVICE
        from hashlib import sha256

        first, second = fixtures(self.case_file.parent / "timer-review")
        url = self.base + self.app.register(first)
        digest = sha256(TIMER).hexdigest()
        lead = sha256(SERVICE).hexdigest()
        locator = f"Line 4 · byte offset {TIMER.index(b'OnBootSec')}"
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Linux systemd timers").press("Enter")
                self.assertIn(digest, page.inner_text("#families"))
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.press("l")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#filters [name=activity]"), "systemd-timers")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=systemd-timers"]')
                event = page.locator("#results button.event").filter(has_text="OnBootSec")
                self.assertIn("Cleared at Line 8", event.inner_text())
                event.press("Enter")
                page.wait_for_selector("#record[open]")
                for text in (digest, locator, "collect.service", "Explicit Unit"):
                    self.assertIn(text, page.inner_text("#record"))
                for control in ("#pivot", "#programPivot", "#taskPivot"):
                    self.assertTrue(page.is_hidden(control))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "systemd-timers")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(3).wait_for()
                self.assertIn("12 timer settings", page.inner_text("#traceStatus"))
                self.assertIn("List reset", page.inner_text("#traceRows"))
                page.fill("#traceValue", "OnBootSec")
                self.assertTrue(page.is_hidden("#traceReport"))
                page.press("#traceValue", "Enter")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                summaries = rows.locator("summary.timerLine")
                for row in summaries.all():
                    self.assertIn("Cleared at Line 8", row.inner_text())
                    self.assertTrue(row.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertIn("Service lead R", summaries.first.inner_text())
                self.assertNotIn("Service lead", summaries.last.inner_text())
                summaries.first.press("Enter")
                details = page.locator("#traceRows .interfaceRow[open]")
                for text in (digest, lead, locator, "Target locator", "Service source"):
                    self.assertIn(text, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for value in (digest, lead, "OnBootSec", "Reset at", "Service locator"):
                        self.assertIn(value.encode(), data)
                    self.assertNotIn(b"OnCalendar", data)
                    self.assertNotIn(b"OMIT_TOKEN", data)

    def test_hosts_file_review(self):
        from tests.test_hosts_file import fixtures, RAW
        from hashlib import sha256

        first, second = fixtures(self.case_file.parent / "hosts-inventory")
        url = self.base + self.app.register(first)
        digest = sha256(RAW).hexdigest()
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Hosts file mappings").press("Enter")
                self.assertIn(digest, page.inner_text("#families"))
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.press("h")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#filters [name=activity]"), "hosts-file")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=hosts-file"]')
                target = page.locator("#results button.event").filter(has_text="alias.example")
                self.assertIn("Line 2 · Name 2", target.inner_text())
                target.press("Enter")
                page.wait_for_selector("#record[open]")
                for text in (digest, "Name offset", "192.0.2.14", "Undated hosts file"):
                    self.assertIn(text, page.inner_text("#record"))
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(page.is_hidden("#programPivot"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "hosts-file")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(3).wait_for()
                self.assertIn("4 static mappings", page.inner_text("#traceStatus"))
                self.assertIn("does not establish a DNS lookup", page.inner_text("#traceLimits"))
                page.fill("#traceValue", "app.example")
                self.assertTrue(page.is_hidden("#traceReport"))
                page.press("#traceValue", "Enter")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                for i in range(2):
                    cells = rows.nth(i).locator("summary > span")
                    self.assertEqual(cells.nth(3).locator("bdi").inner_text(), "2")
                    self.assertEqual(cells.nth(4).locator("bdi").inner_text(), "A, B")
                    for col in (1, 2):
                        self.assertTrue(cells.nth(col).locator("bdi").evaluate(
                            "e=>e.getBoundingClientRect().width>=72 && e.getBoundingClientRect().height<32"))
                rows.first.locator("summary").press("Enter")
                details = page.locator(".interfaceRow[open]")
                for text in (digest, "Name offset", "Line 2", "APP.example."):
                    self.assertIn(text, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for value in (digest, "APP.example.", "2001:0DB8::14", "Name offset", "A, B"):
                        self.assertIn(value.encode(), data)
                    self.assertNotIn(b"alias.example", data)
                    self.assertNotIn(b"OMIT_TOKEN", data)

    def test_interface_inventory(self):
        from tests.test_mac_interfaces import fixtures, MAC
        first, second = fixtures(self.case_file.parent / "interfaces")
        with closing(manager.readonly(first)) as db:
            sha, = db.execute("SELECT sha256 FROM sources").fetchone()
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="macOS network interfaces").press("Enter")
                self.assertIn(sha, page.inner_text("#families"))
                self.navigate(page, "timeline")
                self.choose_mac_activity(page, "network-interfaces")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=network-interfaces"]')
                target = page.locator("#results button.event").filter(has_text=MAC)
                self.assertIn("Locally administered", target.inner_text())
                target.press("Enter")
                page.wait_for_selector("#record[open]")
                for text in (sha, MAC, "Interfaces[0]", "Undated interface configuration"):
                    self.assertIn(text, page.inner_text("#record"))
                self.assertTrue(page.is_hidden("#programPivot"))
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(page.locator("#record").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation form details summary").press("Enter")
                page.fill("#traceStart", "2025-01-01T00:00:00")
                self.choose_trace_mode(page, "network-interfaces")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(4).wait_for()
                self.assertIn("5 interface records", page.inner_text("#traceStatus"))
                self.assertIn("Matches are leads", page.inner_text("#traceLimits"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                summary = rows.filter(has_text=MAC).first.locator("summary")
                self.assertEqual(summary.locator(":scope > span").last.locator("bdi").inner_text(), "B")
                if width == 320:
                    self.assertTrue(summary.evaluate("""e=>Array.from(e.querySelectorAll(":scope>span>bdi")).every(
                        v=>v.getBoundingClientRect().left-v.previousElementSibling.getBoundingClientRect().right>=6)"""))
                    self.assertTrue(summary.locator("span:nth-child(3) bdi").evaluate("e=>e.getClientRects().length===1 && e.clientHeight<30"))
                summary.press("Enter")
                details = page.locator(".interfaceRow[open]")
                for text in (sha, "Interfaces[0]", "NetworkInterfaces.plist", "Same address in cases"):
                    self.assertIn(text, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#traceValue", MAC.upper().replace(":", "-"))
                self.assertTrue(page.is_hidden("#traceReport"))
                page.press("#traceValue", "Enter")
                rows.nth(1).wait_for()
                self.assertEqual(rows.count(), 2)
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    for value in (sha, MAC, "Interfaces[0]", "Same address in cases"):
                        self.assertIn(value.encode(), data)
                    self.assertNotIn(b"OMIT_TOKEN", data)
                    self.assertNotIn(b"bridge0", data)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))

    def test_macos_privacy(self):
        from strata.sample_unix import tcc

        folder = self.case_file.parent / "privacy-input"
        tcc(folder / "Library/Application Support/com.apple.TCC/TCC.db")
        dest = folder.with_suffix(".sqlite")
        source, = case.build(folder, dest)["sources"]
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="macOS privacy settings").press("Enter")
                card = page.locator(".clockSource").filter(has_text=source["sha256"])
                card.wait_for()
                self.assertIn("1 dated · 1 undated", card.inner_text())
                self.assertIn("unresolved modification time", card.inner_text())
                self.assertTrue(card.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.press("m")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#filters [name=activity]"), "privacy")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=privacy"]')
                rows = page.locator("#results button.event")
                rows.nth(1).wait_for()
                self.assertIn("Stored · Allowed", rows.first.inner_text())
                self.assertIn("Path omitted", rows.last.inner_text())
                rows.first.press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for field in ("access · rowid 1", "org.example.viewer", "WAL excluded", "1735689600",
                              "does not establish effective permission", "auth_value", source["sha256"]):
                    self.assertIn(field, record.inner_text())
                self.assertTrue(record.locator("#pivot").is_hidden())
                self.assertTrue(record.locator("#programPivot").is_hidden())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("m")
                active = page.locator("#ftChoiceList .ftActive")
                for _ in range(page.locator("#traceMode option").count()):
                    label = active.inner_text()
                    self.assertTrue(label.startswith("macOS"), label)
                    if "privacy" in label:
                        break
                    page.keyboard.press("ArrowDown")
                else:
                    self.fail("macOS privacy review was unreachable by keyboard")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "macos")
                page.fill("#traceValue", "org.example.viewer")
                page.press("#traceRun", "Enter")
                hit = page.locator("#traceRows article")
                hit.locator("summary").press("Enter")
                self.assertIn("kTCCServiceCamera", hit.inner_text())
                self.assertIn("Stored · Allowed", hit.inner_text())
                self.assertTrue(hit.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#combinedForm [name=activity]+.ftChoice", "Enter")
                page.keyboard.press("m")
                page.keyboard.press("Enter")
                page.press("#combinedRun:enabled", "Enter")
                merged = page.locator("#combinedRows details")
                merged.nth(1).wait_for()
                self.assertEqual(merged.count(), 2)
                self.assertIn("Stored · Denied", merged.last.inner_text())
                self.assertIn("Row modified", merged.first.inner_text())
                self.assertNotIn("OMIT_TOKEN", page.locator("body").inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_network_profile_events(self):
        from strata import sample_evtx, sample_registry

        folder = self.case_file.parent / "profile-events"
        folder.mkdir()
        (folder / "SOFTWARE").write_bytes(sample_registry.network_profiles())
        (folder / "profiles.evtx").write_bytes(sample_evtx.network_profile_events())
        dest = folder.with_suffix(".sqlite")
        case.build(folder, dest, title="Profile review")
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 870})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "timeline")

                def select_events(form):
                    page.press(form+" [name=activity]+.ftChoice", "Enter")
                    for key in ("w", "ArrowDown", "Enter"):
                        page.keyboard.press(key)
                    self.assertEqual(page.input_value(form+" [name=activity]"), "profile-events")

                select_events("#filters")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=profile-events"]')
                rows = page.locator("#results button.event")
                self.assertEqual(rows.count(), 2)
                for value in ("Example / <Guest>", "Category code 0", "Host demo.invalid", "GUID", "Event 10000"):
                    self.assertIn(value, rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.press("Enter")
                dialog = page.locator("#record[open]")
                dialog.wait_for()
                for value in ("Recorded network profile", "Profile GUID", "State code", "Internet access", "EVTX record 301"):
                    self.assertIn(value, dialog.inner_text())
                self.assertNotIn("OMIT_TOKEN", dialog.inner_text())
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(dialog.locator("#programPivot").is_hidden())
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                for key in ("n", "ArrowDown", "Enter"):
                    page.keyboard.press(key)
                self.assertEqual(page.input_value("#traceMode"), "network-profiles")
                page.fill("#traceValue", sample_registry.NETWORK_KEY.split("{")[-1][:-1])
                page.press("#traceRun", "Enter")
                hits = page.locator("#traceRows article")
                hits.first.wait_for()
                self.assertEqual(hits.count(), 3)
                self.assertIn("Same GUID in this case · R", hits.first.inner_text())
                self.assertIn("Recorded names differ", hits.first.inner_text())
                hits.first.locator("summary").press("Enter")
                self.assertIn("EVTX record 301", hits.first.inner_text())
                self.assertTrue(hits.first.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                select_events("#combinedForm")
                page.press("#combinedRun:enabled", "Enter")
                matches = page.locator("#combinedRows details")
                matches.first.wait_for()
                self.assertEqual(matches.count(), 2)
                self.assertIn("Category code 0", matches.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                with page.expect_download() as download:
                    page.press("#combinedJson", "Enter")
                report = json.loads(download.value.path().read_bytes())
                self.assertEqual([r["details"]["Event ID"] for r in report["records"]], [10000, 10001])

    def test_network_profile_review(self):
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 870})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.url)
                self.navigate(page, "timeline")

                def select_profiles(form):
                    page.press(form+" [name=activity]+.ftChoice", "Enter")
                    page.keyboard.press("w")
                    page.keyboard.press("Enter")
                    self.assertEqual(page.input_value(form+" [name=activity]"), "network-profiles")

                select_profiles("#filters")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=network-profiles"]')
                rows = page.locator("#results button.event")
                self.assertEqual(rows.count(), 1)
                for value in ("Example / Guest", "Created", "02:30:00.000 local", "Last connected", "01:30:00.123 local"):
                    self.assertIn(value, rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.press("Enter")
                dialog = page.locator("#record[open]")
                dialog.wait_for()
                for value in ("Recorded profile clocks", "DateLastConnected SYSTEMTIME", "Main hive SHA-256",
                              "Undated snapshot", "Profile GUID", "Key last write FILETIME", "offset unknown"):
                    self.assertIn(value, dialog.inner_text())
                self.assertNotIn("OMIT_TOKEN", dialog.inner_text())
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(dialog.locator("#programPivot").is_hidden())
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                for key in ("n", "ArrowDown", "Enter"):
                    page.keyboard.press(key)
                self.assertEqual(page.input_value("#traceMode"), "network-profiles")
                page.fill("#traceValue", "Example / Guest")
                page.press("#traceRun", "Enter")
                hit = page.locator("#traceRows article")
                hit.locator("summary").press("Enter")
                for value in ("DateCreated SYSTEMTIME", "Main hive SHA-256", "Last connected", "No replay recorded"):
                    self.assertIn(value, hit.inner_text())
                self.assertTrue(hit.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                select_profiles("#combinedForm")
                page.press("#combinedRun:enabled", "Enter")
                matches = page.locator("#combinedRows details")
                matches.first.wait_for()
                self.assertIn("01:30:00.123 local", matches.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                with page.expect_download() as download:
                    page.press("#combinedJson", "Enter")
                report = json.loads(download.value.path().read_bytes())
                self.assertTrue(all(r["time"] is None and r["kind"] == "Windows network profiles"
                                    for r in report["records"]))

    def test_host_label_review(self):
        from tests.test_host_labels import fixtures

        data = fixtures()
        paths = []
        for name in ("linux", "macos"):
            folder = self.case_file.parent / name
            for label, raw in data[name].items():
                source = folder / label
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(raw)
            path = folder.with_suffix(".sqlite")
            case.build(folder, path, title=name.title()+" labels")
            paths.append(path)
        url = self.base + self.app.register(paths[0])
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#eventFilters summary", "Enter")
                field = page.locator("#filters [name=host_label]")
                field.fill("localhost")
                field.press("Enter")
                page.locator("#filterWarning").filter(has_text="ASCII host").wait_for()
                self.assertTrue(page.is_hidden("#exports"))
                field.fill("DEMO.invalid.")
                field.press("Enter")
                page.wait_for_selector('#json[href*="host_label=DEMO.invalid."]')
                rows = page.locator("#results button.event")
                self.assertEqual(rows.count(), 3)
                self.assertIn("Authentication log · Demo.Invalid", rows.first.inner_text())
                self.assertTrue(page.locator("#filters").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                config = rows.filter(has_text="Configuration · Static host name")
                config.press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("Source SHA-256", page.inner_text("#record"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(paths[1]))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.type("rec")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "host-label")
                page.fill("#traceValue", "demo.invalid")
                page.press("#traceRun", "Enter")
                hits = page.locator("#traceRows article")
                hits.nth(3).wait_for()
                self.assertEqual(hits.count(), 4)
                self.assertIn("reused", page.inner_text("#traceLimits"))
                self.assertTrue(page.locator("#traceRows").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.locator("#investigation summary").first.press("Enter")
                page.press("#combinedMore > summary", "Enter")
                page.fill("#combinedForm [name=host_label]", "demo.invalid")
                page.press("#combinedRun:enabled", "Enter")
                entries = page.locator("#combinedRows details")
                entries.nth(3).wait_for()
                self.assertEqual(entries.count(), 4)
                self.assertIn("Configuration · Host name", page.inner_text("#combinedRows"))
                self.assertTrue(page.locator("#combinedRows").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_timezone_declarations(self):
        from strata.sample_unix import fixtures

        linux, _ = fixtures(self.case_file.parent)
        peer = linux.with_suffix(".sqlite")
        case.build(linux, peer, title="Timezone file")
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8500)
                page.goto(self.url)
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.type("timez")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#filters [name=activity]"), "timezone-setting")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=timezone-setting"]')
                row = page.locator("#results button.event")
                self.assertIn("Eastern Standard Time", row.inner_text())
                self.assertIn("Base bias 300 min", row.inner_text())
                row.press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for text in ("Main hive SHA-256", "Key last write FILETIME", "TimeZoneKeyName",
                             "DaylightBias (minutes)", "-60", "No timestamps were converted"):
                    self.assertIn(text, record.inner_text())
                self.assertTrue(record.locator("#pivot").is_hidden())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(peer))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.type("timez")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "timezones")
                page.press("#traceRun", "Enter")
                hits = page.locator("#traceRows article")
                hits.nth(1).wait_for()
                self.assertEqual(hits.count(), 2)
                self.assertIn("Asia/Kathmandu", hits.last.inner_text())
                self.assertIn("Clear UTC bounds", page.inner_text("#traceLimits"))
                hits.first.locator("summary").press("Enter")
                for text in ("Main hive SHA-256", "Key last write FILETIME", "ControlSet001", "Replayed"):
                    self.assertIn(text, hits.first.inner_text())
                self.assertTrue(hits.first.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.locator("#investigation summary").first.press("Enter")
                page.press("#combinedForm [name=activity]+.ftChoice", "Enter")
                page.keyboard.type("timez")
                page.keyboard.press("Enter")
                page.press("#combinedRun:enabled", "Enter")
                page.wait_for_selector("#combinedJson[href]")
                merged = page.locator("#combinedRows details")
                merged.nth(1).wait_for()
                self.assertEqual(merged.count(), 2)
                self.assertIn("Configuration only", merged.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_windows_version_review(self):
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.url)
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.press("o")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#filters [name=activity]"), "os-version")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=os-version"]')
                rows = page.locator("#results button.event")
                self.assertEqual(rows.count(), 1)
                for marker in ("Example Windows", "24H2", "CurrentBuild 26100", "UBR 1234"):
                    self.assertIn(marker, rows.first.inner_text())
                rows.first.press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for text in ("Main hive SHA-256", "Key last write FILETIME", "Undated snapshot",
                             "CurrentBuildNumber", "26100", "24H2", "UBR", "1234", "cannot date installation"):
                    self.assertIn(text, record.inner_text())
                self.assertTrue(record.locator("#programPivot").is_hidden())
                self.assertTrue(record.locator("#pivot").is_hidden())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("o")
                page.keyboard.press("Enter")
                page.fill("#traceValue", "26100")
                page.press("#traceRun", "Enter")
                hit = page.locator("#traceRows article")
                hit.locator("summary").press("Enter")
                for text in ("Version declaration", "Main hive SHA-256", "CurrentBuild 26100",
                             "UBR 1234", "Key last write FILETIME", "No replay recorded"):
                    self.assertIn(text, hit.inner_text())
                self.assertTrue(hit.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#combinedForm [name=activity]+.ftChoice", "Enter")
                page.keyboard.press("o")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#combinedForm [name=activity]"), "os-version")
                page.press("#combinedRun:enabled", "Enter")
                merged = page.locator("#combinedRows details")
                merged.nth(1).wait_for()
                self.assertEqual(merged.count(), 2)
                self.assertIn("UBR 1234", merged.first.inner_text())
                merged.first.locator("summary").first.press("Enter")
                merged.first.locator(".mergeEvidence").wait_for()
                self.assertIn("Main hive SHA-256", merged.first.inner_text())
                self.assertTrue(merged.first.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_release_inventory_trace(self):
        from strata.sample_unix import fixtures

        cases = []
        for folder in fixtures(self.case_file.parent):
            dest = folder.with_suffix(".sqlite")
            case.build(folder, dest)
            cases.append(dest)
        url = self.base + self.app.register(cases[0])
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(cases[1]))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("o")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "releases")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows")
                rows.locator("article").nth(1).wait_for()
                self.assertEqual(rows.locator("article").count(), 2)
                for marker in ("Example Linux", "12.1", "Example OS", "14.2", "Build 23X001"):
                    self.assertIn(marker, rows.inner_text())
                rows.locator("summary").last.press("Enter")
                self.assertIn("Source SHA-256", rows.inner_text())
                self.assertIn("Root dictionary", rows.inner_text())
                self.assertTrue(rows.evaluate("e => e.scrollWidth <= e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
                page.fill("#traceValue", "23X001")
                page.press("#traceRun", "Enter")
                rows.locator("article").filter(has_text="Build 23X001").wait_for()
                self.assertEqual(rows.locator("article").count(), 1)

    def test_package_receipts(self):
        from hashlib import sha256
        from tests.test_mac_receipts import fixture, ID, RAW

        path = fixture(self.case_file.parent, "receipt-review")
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 930})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="macOS package receipts").press("Enter")
                self.assertIn("filename differs", page.inner_text("#families"))
                self.navigate(page, "timeline")
                self.choose_mac_activity(page, "package-receipts")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=package-receipts"]')
                button = page.locator("#results button.event")
                self.assertEqual(button.count(), 1)
                self.assertIn("Receipt version 2.1.104", button.inner_text())
                self.assertIn("Filename differs", button.inner_text())
                button.press("Enter")
                dialog = page.locator("#record[open]")
                for token in ("Installer receipt", "InstallDate", "PackageIdentifier", "Date bits", sha256(RAW).hexdigest()):
                    self.assertIn(token, dialog.inner_text())
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(dialog.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.type("packages")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "packages")
                page.fill("#traceValue", ID)
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows")
                open_history = rows.get_by_role("button", name="Open history A")
                open_history.wait_for()
                self.assertEqual(rows.locator("article").count(), 2)
                self.assertIn("Same-case history leads · 1", rows.inner_text())
                self.assertIn("Receipt version 2.1.104", rows.inner_text())
                self.assertNotIn("OMIT_", rows.inner_text())
                self.assertTrue(rows.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                open_history.press("Enter")
                dialog.filter(has_text="Install history entry recorded").wait_for()
                self.assertIn("Root array · index 0", dialog.inner_text())
                page.keyboard.press("Escape")
                self.assertTrue(open_history.evaluate("e=>document.activeElement===e"))

    def test_package_history_trace(self):
        from strata.sample_unix import fixtures

        for folder, term, expected in zip(fixtures(self.case_file.parent), ("example-tool", "org.example.helper"),
                                           ("Offset unknown", "Version 2.1")):
            dest = folder.with_suffix(".sqlite")
            case.build(folder, dest)
            url = self.base + self.app.register(dest)
            for width in (340, 1366):
                with closing(self.browser.new_page(viewport={"width": width, "height": 880})) as page:
                    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                    page.set_default_timeout(9000)
                    page.goto(url)
                    self.navigate(page, "combined")
                    page.locator("#investigation summary").first.press("Enter")
                    page.locator("#investigation .ftChoice").first.press("Enter")
                    page.keyboard.press("p")
                    page.keyboard.press("Enter")
                    self.assertEqual(page.input_value("#traceMode"), "packages")
                    self.assertFalse(page.locator("#traceValue").evaluate("e=>e.required"))
                    page.fill("#traceValue", term)
                    page.press("#traceRun", "Enter")
                    rows = page.locator("#traceRows")
                    rows.locator("article").first.wait_for()
                    self.assertIn(expected, rows.inner_text())
                    self.assertEqual(rows.locator("article").count(), 2 if folder.name == "linux" else 1)
                    rows.locator("summary").first.press("Enter")
                    self.assertIn("Source SHA-256", rows.inner_text())
                    self.assertIn("byte offset" if folder.name == "linux" else "Root array", rows.inner_text())
                    self.assertNotIn("OMIT_TOKEN", rows.inner_text())
                    self.assertTrue(rows.evaluate("e => e.scrollWidth <= e.clientWidth+1"))
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))

    def test_quarantine_roles_and_host_search(self):
        from tests.test_quarantine import NAME, fixture

        folder = self.case_file.parent / "quarantine-input"
        fixture(folder / NAME)
        dest = folder.with_suffix(".sqlite")
        case.build(folder, dest)
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 870})) as page:
                remote, errors = [], []

                def offline(route):
                    if route.request.url.startswith(self.base):
                        route.continue_()
                    else:
                        remote.append(route.request.resource_type)
                        route.abort()

                page.route("**/*", offline)
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")
                rows = page.locator("#results button.event")
                rows.first.wait_for()
                self.assertIn("Origin host · Review.Example", rows.first.inner_text())
                self.assertIn("Data host · 2001:db8::42", rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for label in ("Quarantine URL fields", "Origin URL host", "Data URL host", "WAL excluded",
                              "Quarantine clock", "Date bits", "rowid 9007199254740993"):
                    self.assertIn(label, record.inner_text())
                self.assertNotIn("OMIT_", record.inner_text())
                self.assertTrue(record.locator("#pivot").is_hidden())
                self.assertTrue(record.locator("#programPivot").is_hidden())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("h")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "domain")
                page.fill("#traceValue", "review.example")
                page.press("#traceRun", "Enter")
                hit = page.locator("#traceRows article")
                hit.locator("summary").press("Enter")
                for label in ("Review.Example", "Origin URL host", "Data URL host", "Main database SHA-256",
                              "Source computer unrecorded", "Main database only"):
                    self.assertIn(label, hit.inner_text())
                self.assertNotIn("OMIT_", hit.inner_text())
                self.assertTrue(hit.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.assertFalse(errors)
                self.assertEqual(remote, [])

    def test_fsevents_keyboard_and_citations(self):
        from tests.test_fsevents import LOG, NAME
        from strata.sample_unix import put

        folder = self.case_file.parent / "events"
        put(folder, ".fseventsd/" + NAME, LOG)
        path = folder.with_suffix(".sqlite")
        case.build(folder, path, title="Synthetic volume changes")
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.fill("#match", "Example/change-C")
                page.press("#match", "Enter")
                page.wait_for_selector('#json[href*="change-C"]')
                rows = page.locator("#results button.event")
                self.assertEqual(rows.count(), 1)
                self.assertIn("Node 18446744073709551611", rows.first.inner_text())
                self.assertIn("No per-event timestamp", rows.first.inner_text())
                rows.first.press("Enter")
                panel = page.locator("#record[open]")
                panel.wait_for()
                for marker in ("Volume activity", "Decoded page", "0xfffffffe", "3SLD", "byte offset 102",
                               "18446744073709551611", "Example/change-C", "Decoded SHA-256"):
                    self.assertIn(marker, panel.inner_text())
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(page.is_hidden("#programPivot"))
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                for key in ("m", "ArrowDown", "ArrowDown", "Enter"):
                    page.keyboard.press(key)
                self.assertEqual(page.input_value("#traceMode"), "macos")
                page.fill("#traceValue", "18446744073709551611")
                page.press("#traceRun", "Enter")
                hits = page.locator("#traceRows article")
                hits.nth(1).wait_for()
                self.assertEqual(hits.count(), 2)
                hits.first.locator("summary").press("Enter")
                self.assertIn("18446744073709551611", hits.first.inner_text())
                self.assertIn("Source SHA-256", hits.first.inner_text())
                self.assertTrue(hits.first.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_safari_downloads_keyboard_and_citations(self):
        from strata.sample_unix import SAFARI_DOWNLOADS, put

        folder = self.case_file.parent / "safari-downloads"
        put(folder, "Library/Safari/Downloads.plist", SAFARI_DOWNLOADS)
        path = folder.with_suffix(".sqlite")
        case.build(folder, path, title="Synthetic Safari")
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                remote = []

                def offline(route):
                    if route.request.url.startswith(self.base):
                        route.continue_()
                    else:
                        remote.append(route.request.resource_type)
                        route.abort()

                page.route("**/*", offline)
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.press("b")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#filters [name=activity]"), "download")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=download"]')
                rows = page.locator("#results button.event")
                self.assertEqual(rows.count(), 3)
                self.assertIn("No date keys recorded", rows.last.inner_text())
                self.assertIn("Review.zip", rows.first.inner_text())
                page.fill("#match", "review.zip")
                page.press("#match", "Enter")
                page.wait_for_selector('#json[href*="q=review.zip"]')
                self.assertEqual(rows.count(), 2)
                rows.first.evaluate("e=>e.scrollIntoView({block:'center'})")
                rows.first.press("Enter")
                panel = page.locator("#record[open]")
                panel.wait_for()
                for marker in ("Entry clock", "DownloadEntryDateAddedKey", "Date bits", "DownloadHistory[0]",
                               "Review.zip", "Progress bytes", "files.example"):
                    self.assertIn(marker, panel.inner_text())
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(page.is_hidden("#programPivot"))
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertNotIn("OMIT_TOKEN", panel.inner_text())
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("h")
                page.keyboard.press("Enter")
                page.fill("#traceValue", "files.example")
                page.press("#traceRun", "Enter")
                hits = page.locator("#traceRows article")
                hits.nth(1).wait_for()
                self.assertEqual(hits.count(), 2)
                hits.last.locator("summary").press("Enter")
                hits.last.evaluate("e=>e.scrollIntoView({block:'start'})")
                for marker in ("DownloadEntryDateFinishedKey", "Source SHA-256", "Review.zip"):
                    self.assertIn(marker, hits.last.inner_text())
                self.assertTrue(hits.last.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.assertEqual(remote, [])

    def test_quarantine_history_recovery(self):
        from strata import quarantine, sample_apfs, sample_unix

        root = self.case_file.parent
        main, wal = sample_unix.quarantine_wal(root / "generated")
        folder = root / "launch-services"
        sample_unix.put(folder, quarantine.NAME, main)
        sample_unix.put(folder, quarantine.SIDECARS[0], wal)
        image = root / "quarantine.raw"
        image.write_bytes(sample_apfs.image(directory="Library/Preferences", name=quarantine.NAME, payload=main,
                                           sidecar=(quarantine.SIDECARS[0], wal)))
        self.check_sqlite_recovery(folder, image, quarantine.KIND, quarantine.SIDECARS[0], "Launch Services events",
                                   ("LSQuarantineEvent · rowid -4", "changed.example", "Launch Services database"))

    def test_safari_history_recovery(self):
        from strata import sample_apfs, sample_unix

        root = self.case_file.parent
        main, wal = sample_unix.safari_wal(root / "generated")
        folder = root / "safari-wal"
        sample_unix.put(folder, "Library/Safari/History.db", main)
        sample_unix.put(folder, "Library/Safari/History.db-wal", wal)
        image = root / "safari.raw"
        image.write_bytes(sample_apfs.image(directory="Library/Safari", name="History.db", payload=main,
                                           sidecar=("History.db-wal", wal)))
        self.check_sqlite_recovery(folder, image, "macOS Safari history", "History.db-wal", "Safari visits",
                                   ("history_items.id=6", "history_items.id=9"))

    def test_lastlog2_recovery(self):
        from strata import sample_ext4, sample_unix

        root = self.case_file.parent
        main, wal = sample_unix.lastlog2_wal(root / "generated")
        folder = root / "lastlog2-wal"
        sample_unix.put(folder, "var/lib/lastlog/lastlog2.db", main)
        sample_unix.put(folder, "var/lib/lastlog/lastlog2.db-wal", wal)
        image = root / "lastlog2.raw"
        image.write_bytes(sample_ext4.image(directory=b"var/lib/lastlog", name=b"lastlog2.db", payload=main,
                                           sidecar=(b"lastlog2.db-wal", wal)))
        self.check_sqlite_recovery(folder, image, "Linux lastlog2", "lastlog2.db-wal", "Lastlog2 entries",
                                   ("Lastlog2 · rowid 23", "Lastlog2 · rowid 24", "192.0.2.62"))

    def check_sqlite_recovery(self, folder, image, family, sidecar, scope, markers):
        for width, source in ((320, folder), (1366, image)):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.base)
                page.locator("#libNew").wait_for()
                page.press("#libNew", "Enter")
                if source == folder:
                    page.press("#folder", "Enter")
                page.press("#typePath", "Enter")
                page.fill("#sourcePath", str(source))
                page.press("#inspect", "Enter")
                panel = page.locator("#historyPanel")
                panel.wait_for()
                self.assertTrue(page.is_checked("#historyWal"))
                if source == folder:
                    self.assertIn("1 WAL file", panel.inner_text())
                page.press("#historyWal", "ArrowLeft")
                self.assertTrue(page.is_checked("#historyMain"))
                page.press("#historyMain", "ArrowRight")
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.fill("#name", f"{family} WAL {width}")
                page.press("#create", "Enter")
                page.locator("#view").wait_for()
                page.press("#view", "Enter")
                self.navigate(page, "coverage")
                # A nested summary can be attached while its family is still
                # closed. Wait for each disclosure before sending the next key.
                heading = page.locator("#families > details > summary").filter(has_text=family)
                heading.wait_for()
                heading.press("Enter")
                inventory = page.locator("#families > details[open] .historyInventory")
                files = inventory.locator("summary")
                files.wait_for()
                files.press("Enter")
                inventory.locator("details[open] .historyFacts").wait_for()
                for field in ("Committed WAL", sidecar, "Reconstructed view", "Changed from main"):
                    self.assertIn(field, inventory.inner_text())
                self.assertTrue(inventory.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                inventory.locator("[data-history-source]").press("Enter")
                page.locator("#historyCompare").wait_for()
                self.assertEqual(page.get_attribute("#timeline", "aria-current"), "page")
                self.assertEqual(page.evaluate("document.activeElement.id"), "removeLogScope")
                self.assertIn(scope, page.inner_text("#sourceScopeProvider"))
                if family == "macOS quarantine":
                    self.assertIn("Quarantine timeline", inventory.text_content())
                    self.assertIn("IDs can be reused", page.inner_text("#historyCompare"))
                if family == "Linux lastlog2":
                    self.assertIn("Account timeline", inventory.text_content())
                    self.assertIn("exact account names", page.inner_text("#historyCompare"))
                for change in ("added", "changed"):
                    page.press(f'#historyCompare [data-compare="{change}"]', "Enter")
                    page.wait_for_selector(f'#json[href*="history_change={change}"]')
                    self.assertEqual(page.locator("#results button.event").count(), 1)
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.press("#results button.event", "Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for marker in (*markers, "WAL commit frame", sidecar):
                    self.assertIn(marker, record.inner_text())
                self.assertNotIn("OMIT_TOKEN", record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_safari_history_keyboard_and_host(self):
        from strata.sample_unix import safari

        folder = self.case_file.parent / "safari-inputs"
        safari(folder / "Library/Safari/History.db")
        dest = folder.with_suffix(".sqlite")
        case.build(folder, dest)
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                remote = []
                def offline(route):
                    if route.request.url.startswith(self.base):
                        route.continue_()
                    else:
                        remote.append(route.request.resource_type)
                        route.abort()
                page.route("**/*", offline)
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                for key in ("b", "ArrowDown", "Enter"):
                    page.keyboard.press(key)
                self.assertEqual(page.input_value("#filters [name=activity]"), "visit")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=visit"]')
                results = page.locator("#results")
                self.assertEqual(results.locator("button.event").count(), 2)
                for label in ("Load flagged unsuccessful", "Marked synthesized", "2001:db8::10", "Review.Example"):
                    self.assertIn(label, results.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                results.locator("button.event").first.press("Enter")
                page.wait_for_selector("#record[open]")
                record = page.locator("#record")
                for field in ("history_visits.id=12", "history_items.id=8", "WAL excluded", "0.123456789"):
                    self.assertIn(field, record.inner_text())
                self.assertNotIn("OMIT_TOKEN", record.inner_text())
                self.assertTrue(record.locator("#pivot").is_hidden())
                self.assertTrue(record.locator("#programPivot").is_hidden())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("h")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "domain")
                page.fill("#traceValue", "review.example")
                page.press("#traceRun", "Enter")
                hit = page.locator("#traceRows article")
                hit.locator("summary").press("Enter")
                for field in ("Review.Example", "Web host", "Source computer unrecorded",
                              "history_visits.id=11", "Source SHA-256"):
                    self.assertIn(field, hit.inner_text())
                self.assertTrue(hit.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                self.assertEqual(remote, [])

    def test_windows_process_clocks(self):
        from hashlib import sha256
        from tests.test_process_clocks import pair, SEC, PAYLOAD, LIST

        first, second = pair(self.case_file.parent / "process-clocks")
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "windows-processes")
                page.press("#moduleReviewOnly input", "Space")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.first.locator("summary").press("Enter")
                rows.first.get_by_role("button", name="Compare event clocks for PID 88").press("Enter")
                page.wait_for_selector("#inventoryTitle:has-text('1 record')")
                self.assertEqual(page.input_value("#traceMode"), "windows-process-clocks")
                self.assertIn("No event row", rows.first.inner_text())
                self.assertTrue(page.is_hidden("#traceStart"))
                page.fill("#traceValue", "0x2a")
                page.press("#traceRun", "Enter")
                rows.nth(3).wait_for()
                self.assertIn("2 different computer labels", page.inner_text("#traceCoverage"))
                self.assertIn("2 creation events", page.text_content("#traceCoverage"))
                self.assertIn("2 memory rows", page.text_content("#traceCoverage"))
                for label in ("one.invalid", "Security 4688", "+0.0000001"):
                    self.assertIn(label, rows.first.inner_text())
                self.assertIn("-0.0000001", rows.nth(1).inner_text())
                self.assertIn("Mixed readings", rows.last.inner_text())
                for item in rows.locator("summary").all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.nth(1).locator("summary").press("Enter")
                for label in (PAYLOAD, "Logged minus UtcTime", "+0.0000002", "B R1 · pslist"):
                    self.assertIn(label, rows.nth(1).inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#trace"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    for value in ("CSV row 2", "EVTX record 11", "-0.0000001", sha256(SEC).hexdigest(), sha256(LIST).hexdigest()):
                        self.assertIn(value.encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                rows.nth(1).get_by_role("button", name="Open record in case A").press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for marker in ("two.invalid", "EVTX record 23", PAYLOAD):
                    self.assertIn(marker, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_windows_process_comparison(self):
        from hashlib import sha256
        from tests.test_process_review import build, LIST, SCAN

        path = build(self.case_file.parent / "process-review")
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.type("memory")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#filters [name=activity]"), "windows-processes")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=windows-processes"]')
                events = page.locator("#results button.event")
                self.assertEqual(events.count(), 3)
                self.assertIn("Pool scan", events.filter(has_text="other.exe").inner_text())
                self.assertIn("Exit recorded", events.filter(has_text="other.exe").inner_text())
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("psscan visibility")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "windows-processes")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                self.assertIn("Indexed fields agree", rows.first.inner_text())
                self.assertIn("Scan only", rows.last.inner_text())
                self.assertIn("Exit recorded", rows.last.inner_text())
                page.press("#traceCoverage summary", "Enter")
                self.assertIn("CSV labels only", page.inner_text("#traceCoverage"))
                for item in rows.locator("summary").all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.first.locator("summary").press("Enter")
                for label in ("0xffffabcd12345678", "CSV row 2", sha256(SCAN).hexdigest(), "00.0000001 +0200"):
                    self.assertIn(label, rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.locator(".uuidCompare").press("Enter")
                page.wait_for_selector("#inventoryTitle:has-text('2 records')")
                self.assertEqual(page.input_value("#traceValue"), "42")
                page.press("#moduleReviewOnly input", "Space")
                self.assertTrue(page.is_disabled("#traceValue"))
                page.press("#traceRun", "Enter")
                page.wait_for_selector("#inventoryTitle:has-text('1 record')")
                self.assertEqual(rows.count(), 1)
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#trace"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    for value in ("other.exe", "CSV row 3", "Scan only", sha256(LIST).hexdigest(), "Recorded exit"):
                        self.assertIn(value.encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                    self.assertNotIn(b"example.exe", data)
                rows.first.locator("summary").press("Enter")
                rows.first.get_by_role("button", name="Open record in case A").press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for marker in ("other.exe", "CSV row 3", "psscan", "stale", sha256(SCAN).hexdigest()):
                    self.assertIn(marker, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_windows_module_comparison(self):
        from hashlib import sha256
        from tests.test_module_review import build, BASE, LIST, SCAN

        path = build(self.case_file.parent/"review")
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                family = page.locator("#families > details > summary").filter(has_text="Memory observations")
                family.wait_for()
                family.press("Enter")
                for raw in (LIST, SCAN):
                    self.assertIn(sha256(raw).hexdigest(), page.inner_text("#families"))
                self.navigate(page, "timeline")
                page.press("#filters [name=activity]+.ftChoice", "Enter")
                page.keyboard.type("kernel")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#filters [name=activity]"), "kernel-modules")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="activity=kernel-modules"]')
                events = page.locator("#results button.event")
                self.assertEqual(events.count(), 3)
                self.assertIn("Pool scan", events.filter(has_text="PoolOnly.sys").inner_text())
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("modscan")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "windows-modules")
                self.assertTrue(page.is_hidden("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(2).wait_for()
                self.assertIn("Fields agree", rows.first.inner_text())
                self.assertIn("Scan only", rows.last.inner_text())
                for item in rows.locator("summary").all():
                    self.assertTrue(item.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.first.locator("summary").press("Enter")
                rows.first.locator(".uuidCompare").wait_for()
                self.assertIn(sha256(SCAN).hexdigest(), rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.locator(".uuidCompare").press("Enter")
                page.wait_for_selector("#inventoryTitle:has-text('2 records')")
                self.assertEqual(page.input_value("#traceValue"), "base:"+BASE)
                page.press("#moduleReviewOnly input", "Space")
                self.assertTrue(page.is_disabled("#traceValue"))
                page.press("#traceRun", "Enter")
                page.wait_for_selector("#inventoryTitle:has-text('1 record')")
                self.assertEqual(rows.count(), 1)
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as saved:
                        page.press("#trace"+fmt, "Enter")
                    data = saved.value.path().read_bytes()
                    for value in ("PoolOnly.sys", "CSV row 3", "Scan only", sha256(LIST).hexdigest()):
                        self.assertIn(value.encode(), data)
                    self.assertNotIn(b"OMIT_", data)
                    self.assertNotIn(b"Example.sys", data)
                rows.first.locator("summary").press("Enter")
                rows.first.get_by_role("button", name="Open record in case A").press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(page.is_hidden("#programPivot"))
                for marker in ("PoolOnly.sys", "CSV row 3", "modscan", "stale", sha256(SCAN).hexdigest()):
                    self.assertIn(marker, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_linux_login_addresses(self):
        from hashlib import sha256
        from tests.test_login_addresses import fixtures, HOST, IP, V6, PLAIN, FAILED

        first, second = fixtures(self.case_file.parent/"accounting")
        url = self.base + self.app.register(first)
        digest = sha256(PLAIN).hexdigest()
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                family = page.locator("#families > details > summary").filter(has_text="Linux login accounting")
                family.wait_for()
                family.press("Enter")
                self.assertIn(digest, page.inner_text("#families"))
                for tab, form, more, run, link in (
                        ("timeline", "#filters", "#eventFilters", "#filters [type=submit]", "#json"),
                        ("combined", "#combinedForm", "#combinedMore", "#combinedRun:enabled", "#combinedJson")):
                    self.navigate(page, tab)
                    if tab == "combined":
                        page.fill("#combinedPath", str(second))
                        page.press("#combinedPath", "Enter")
                        page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                    page.press(form+" [name=activity]+.ftChoice", "Enter")
                    choices = page.locator(form+" [name=activity] option").evaluate_all("opts=>opts.map(o=>o.value)")
                    page.keyboard.press("End")
                    for _ in range(choices[::-1].index("linux-login-conflicts")):
                        page.keyboard.press("ArrowUp")
                    page.keyboard.press("Enter")
                    self.assertEqual(page.input_value(form+" [name=activity]"), "linux-login-conflicts")
                    page.press(more+" > summary", "Enter")
                    page.fill(form+" [name=principal]", "River")
                    page.fill(form+" [name=ip]", IP)
                    page.press(run, "Enter")
                    page.locator(link+"[href]").wait_for()
                    if tab == "timeline":
                        row = page.locator("#results button.event")
                        row.wait_for()
                        self.assertIn("Different IP literals", row.inner_text())
                        row.press("Enter")
                        record = page.locator("#record[open]")
                        record.wait_for()
                        for marker in (HOST, IP, V6, digest, "Record 2", "Address byte offset", "732"):
                            self.assertIn(marker, record.inner_text())
                        self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                        page.keyboard.press("Escape")
                    else:
                        hits = page.locator("#combinedRows details")
                        hits.nth(1).wait_for()
                        self.assertEqual(hits.count(), 2)
                        self.assertIn("IPv6 candidate", hits.last.inner_text())
                        self.assertIn("Undated observations", page.inner_text("#combinedRows"))
                        self.assertIn("Invalid or unset login clock", hits.last.inner_text())
                        with page.expect_download() as download:
                            page.press(link, "Enter")
                        rows = json.loads(download.value.path().read_bytes())["records"]
                        self.assertEqual(len(rows), 2)
                        self.assertEqual(rows[1]["details"]["Decoded SHA-256"], sha256(FAILED).hexdigest())
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                if not page.locator("#combinedControls").evaluate("e=>e.open"):
                    page.press("#combinedControls > summary", "Enter")
                page.locator("#investigation summary").first.press("Enter")
                self.choose_trace_mode(page, "ip")
                page.fill("#traceValue", IP)
                page.press("#traceRun", "Enter")
                hits = page.locator("#traceRows article")
                hits.nth(2).wait_for()
                hits.last.locator("summary").press("Enter")
                hits.last.locator("details[open] dd").first.wait_for()
                self.assertNotIn("Observed value", hits.last.inner_text())
                for marker in ("IPv6 candidate", "Decoded SHA-256", "Gzip · decoded log", IP):
                    self.assertIn(marker, hits.last.inner_text())
                self.assertTrue(hits.last.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_lastlog2_account_and_remote_host(self):
        from strata.sample_unix import lastlog2

        folder = self.case_file.parent / "login-input"
        lastlog2(folder / "var/lib/lastlog/lastlog2.db")
        dest = folder.with_suffix(".sqlite")
        case.build(folder, dest, title="Synthetic Linux")
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 890})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(7000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#eventFilters > summary", "Enter")
                page.fill("#filters [name=principal]", "Vale")
                page.fill("#filters [name=ip]", "2001:db8::27")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="principal=Vale"]')
                row = page.locator("#results button.event")
                for marker in ("Vale", "sshd", "pts/9", "2001:db8::27", "Main database only"):
                    self.assertIn(marker, row.inner_text())
                row.press("Enter")
                record = page.locator("#record[open]")
                for marker in ("Lastlog2 · rowid 23", "WAL excluded", "2147483648", "PAM service", "Main database SHA-256"):
                    self.assertIn(marker, record.inner_text())
                self.assertTrue(record.locator("#pivot").is_hidden())
                self.assertTrue(record.locator("#programPivot").is_hidden())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("l")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "linux")
                page.fill("#traceValue", "Vale")
                page.press("#traceRun", "Enter")
                hit = page.locator("#traceRows article")
                hit.locator("summary").press("Enter")
                for marker in ("Source computer unrecorded", "Remote · 2001:db8::27", "WAL excluded",
                               "Lastlog2 · rowid 23", "Source SHA-256"):
                    self.assertIn(marker, hit.inner_text())
                self.assertEqual(hit.locator("dd").filter(has_text="Vale").count(), 1)
                self.assertTrue(hit.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_native_journal_index_and_clocks(self):
        from strata import sample_unix, sample_journal
        folder = self.case_file.parent / "native"
        raw, offsets, _, arrays = sample_journal.build(compact=True, chained=True)
        sample_unix.put(folder, "system.journal", raw)
        path = folder.with_suffix(".sqlite")
        source, = case.build(folder, path, title="Synthetic native journal")["sources"]
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 884})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Linux native journal").press("Enter")
                card = page.locator(".journalSource").filter(has_text=source["sha256"])
                card.wait_for()
                self.assertIn("Recorded UTC 2", card.inner_text())
                self.assertTrue(card.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                card.locator(".sourceReview").press("Enter")
                rows = page.locator("#results button.event")
                rows.nth(1).wait_for()
                self.assertIn("Sequence 2", rows.first.inner_text())
                self.assertIn("Reception UTC", rows.first.inner_text())
                self.assertTrue(rows.first.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.nth(1).press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for label in ("Entry clocks", "Journal index", "Compact", "Entry 1",
                              "index slot " + str(arrays[0]+24), "byte offset " + str(offsets[0]),
                              "Unit data offset", sample_journal.BOOT, "1735689600123456"):
                    self.assertIn(label, record.inner_text())
                self.assertTrue(record.locator("#pivot").is_hidden())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "clock")
                clocks = page.locator("#clockRows")
                clocks.locator(".clockEntry summary").press("Enter")
                self.assertEqual(page.get_attribute("#clockJournal", "aria-pressed"), "true")
                for label in ("-3.000001", source["sha256"], sample_journal.BOOT, "index slot", "Monotonic 2.000000 s"):
                    self.assertIn(label, clocks.inner_text())
                self.assertTrue(clocks.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.press("#clockOrigin", "Enter")
                page.wait_for_selector('#clockJSON[href*="scope=journal-source"]')
                self.assertIn("+0.000006", clocks.inner_text())
                self.assertNotIn("OMIT_TOKEN", page.inner_text("body"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_journal_clocks_and_unit_trace(self):
        from strata import sample_unix

        src = self.case_file.parent / "logs"
        sample_unix.put(src, "journal.export", sample_unix.JOURNAL)
        dest = src.with_suffix(".sqlite")
        source, = case.build(src, dest)["sources"]
        other = self.case_file.parent / "earlier"
        sample_unix.put(other, "node.journal-export",
                        sample_unix.JOURNAL.replace(b"1735689600123456", b"1735689600123455"))
        second = other.with_suffix(".sqlite")
        case.build(other, second)
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Linux journal export").press("Enter")
                card = page.locator(".clockSource").filter(has_text=source["sha256"])
                card.wait_for()
                for label in ("1 dated · 1 undated", "Recorded UTC 1", "Missing 1", "Entry 2", "reception"):
                    self.assertIn(label, card.inner_text())
                self.assertTrue(card.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.navigate(page, "timeline")
                row = page.locator("#results button.event").filter(has_text="example.service").first
                row.wait_for()
                self.assertIn("Reception UTC", row.inner_text())
                self.assertIn("Missing reception time", page.inner_text("#results"))
                self.assertTrue(row.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                row.press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for label in ("1735689600123456", "Source Unix microseconds", "Boot ID", "Entry 1"):
                    self.assertIn(label, record.inner_text())
                self.assertTrue(record.locator("#pivot").is_hidden())
                self.assertTrue(record.locator("#programPivot").is_hidden())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.keyboard.press("l")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "linux")
                page.fill("#traceValue", "example.service")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows")
                rows.locator("article").nth(1).wait_for()
                rows.locator("summary").first.press("Enter")
                for label in ("Monotonic 123456 µs", "Missing", source["sha256"], "Entry 1"):
                    self.assertIn(label, rows.inner_text())
                self.assertNotIn("OMIT_TOKEN", page.inner_text("body"))
                self.assertTrue(rows.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.locator("#investigation summary").first.press("Enter")
                page.fill("#combinedPath", str(second))
                page.press("#combinedAdd", "Enter")
                page.press("#combinedRun:enabled", "Enter")
                merged = page.locator("#combinedRows")
                merged.locator("details").nth(3).wait_for()
                self.assertEqual(merged.inner_text().count("Reception UTC"), 2)
                self.assertEqual(merged.inner_text().count("Missing reception time"), 2)
                self.assertTrue(merged.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_unix_account_context(self):
        from tests.test_unix_accounts import build

        first, second = build(self.case_file.parent / "accounts")
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(7500)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#eventFilters > summary", "Enter")
                field = page.locator("#filters").get_by_label("Unix UID", exact=True)
                field.fill("42")
                field.press("Enter")
                page.locator('#json[href*="uid=42"]').wait_for()
                page.locator("#results button.event").filter(has_text="Listed UID 00042").first.press("Enter")
                rec = page.locator("#record[open]")
                rec.wait_for()
                for label in ("Local account declaration", "Primary GID", "Line 2 · byte offset 13"):
                    self.assertIn(label, rec.inner_text())
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(rec.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.get_by_role("option", name="Unix UID · accounts, logins and memory", exact=True).wait_for()
                page.keyboard.type("unix")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "unix-uid")
                page.fill("#traceValue", "4294967295")
                page.press("#traceRun", "Enter")
                self.assertIn("Enter a decimal Unix UID", page.inner_text("#traceStatus"))
                self.assertTrue(page.is_hidden("#traceJSON"))
                page.fill("#traceValue", "00042")
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows")
                rows.locator("summary").first.wait_for()
                self.assertIn("2 listed names", page.locator("#traceCoverage").inner_text())
                for label in ("Listed UID 00042", "First short name only", "Process UID", "PAM session UID"):
                    self.assertIn(label, rows.inner_text() + page.locator("#traceCoverage").inner_text())
                rows.locator("article").filter(has_text="Creek").locator("summary").first.press("Enter")
                self.assertIn("Default user record", rows.inner_text())
                self.assertTrue(rows.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as event:
                        page.press("#trace" + fmt, "Enter")
                    raw = event.value.path().read_bytes()
                    self.assertIn(b"Creek", raw)
                    self.assertNotIn(b"OMIT_", raw)
                self.assertEqual(len(json.loads(raw)["records"]), 8)

    def test_unix_uid_scope(self):
        from tests.test_unix_uid import build

        first, second = build(self.case_file.parent / "uid")
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(6500)
                page.goto(url)
                for tab, form, more, rows, link, expected in (
                        ("timeline", "#filters", "#eventFilters", "#results", "#json", 4),
                        ("combined", "#combinedForm", "#combinedMore", "#combinedRows", "#combinedJson", 5)):
                    self.navigate(page, tab)
                    if tab == "combined":
                        page.fill("#combinedPath", str(second))
                        page.press("#combinedPath", "Enter")
                        page.wait_for_selector("#combinedRun:enabled")
                    page.press(more + " > summary", "Enter")
                    field = page.locator(form).get_by_label("Unix UID", exact=True)
                    field.fill("4294967295")
                    field.press("Enter")
                    page.get_by_text("Enter a decimal Unix UID", exact=False).first.wait_for()
                    self.assertTrue(field.evaluate("e=>document.activeElement===e"))
                    self.assertTrue(page.locator(link).is_hidden())
                    field.fill("00042")
                    self.assertTrue(page.locator(form).evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                    field.press("Enter")
                    page.locator(link + '[href*="uid=00042"]').wait_for()
                    result = page.locator(rows)
                    for label in ("Slot 42 · byte offset 12264", "PAM session UID 00042", "Host example",
                                  "Task UID 42", "EUID 0"):
                        self.assertIn(label, result.inner_text())
                    if tab == "combined":
                        self.assertIn("Process UID 42", result.inner_text())
                    self.assertIn("UID 42 can be reused", page.locator(
                        "#combinedNotice" if tab == "combined" else "#filterWarning").inner_text())
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                    with page.expect_download() as event:
                        page.press(link, "Enter")
                    data = json.loads(event.value.path().read_bytes())
                    self.assertEqual(data["filters"]["uid"], "42")
                    self.assertEqual(len(data["records"]), expected)
                    self.assertTrue(all(r["locator"] and r["sha256"] for r in data["records"]))

    def test_linux_and_mac_trace(self):
        from strata.sample_unix import fixtures

        for folder, option, target, expected in zip(fixtures(self.case_file.parent),
                ("Linux · journal, logins, Audit, services and cron", "macOS · FSEvents, Safari, privacy and system records"), ("River", "org.example.demo"),
                ("SSH authentication accepted", "launchd job configured")):
            path = folder.with_suffix(".sqlite")
            case.build(folder, path)
            url = self.base + self.app.register(path)
            for width in (320, 1366):
                with self.subTest(system=folder.name, width=width), closing(
                        self.browser.new_page(viewport={"width": width, "height": 800})) as page:
                    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                    page.goto(url)
                    self.navigate(page, "combined")
                    page.locator("#investigation summary").first.press("Enter")
                    page.locator("#investigation .ftChoice").first.press("Enter")
                    page.get_by_role("option", name=option, exact=True).click()
                    page.fill("#traceValue", target)
                    page.press("#traceRun", "Enter")
                    page.locator("#traceRows summary").first.press("Enter")
                    rows = page.locator("#traceRows")
                    self.assertIn(expected, rows.inner_text())
                    self.assertNotIn("OMIT_TOKEN", rows.inner_text())
                    self.assertNotIn("NTFS reference", page.locator("#traceCoverage").inner_text())
                    if width > 480:
                        self.assertTrue(rows.locator("details[open] dl").first.evaluate("""dl =>
                            [...dl.querySelectorAll('dt')].every(dt => Math.abs(dt.getBoundingClientRect().top -
                            dt.nextElementSibling.getBoundingClientRect().top) <= 3)"""))
                    self.assertTrue(rows.evaluate("e => e.scrollWidth <= e.clientWidth"))
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))

    def test_ext4_ownership_filters(self):
        from tests.test_ext4_ownership import build, image, UID, GID

        path, _ = build(self.case_file.parent, "volume", image())
        other, _ = build(self.case_file.parent, "swapped", image(GID, UID))
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(7000)
                page.goto(url)
                for tab, form, more, rows, link in (
                        ("timeline", "#filters", "#eventFilters", "#results", "#json"),
                        ("combined", "#combinedForm", "#combinedMore", "#combinedRows", "#combinedJson")):
                    self.navigate(page, tab)
                    if tab == "combined":
                        page.fill("#combinedPath", str(other))
                        page.press("#combinedPath", "Enter")
                        page.wait_for_selector("#combinedRun:enabled")
                    page.press(more+" > summary", "Enter")
                    field = page.locator(form).get_by_label("Inode ownership", exact=True)
                    field.fill("UID 4294967295")
                    field.press("Enter")
                    page.get_by_text("Enter UID or GID followed", exact=False).first.wait_for()
                    self.assertTrue(field.evaluate("e=>document.activeElement===e"))
                    self.assertTrue(page.locator(link).is_hidden())
                    if width == 320:
                        self.assertGreater(field.evaluate("e=>e.clientWidth"), 200)
                    field.fill(f"uid {UID}")
                    self.assertTrue(page.locator(form).evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                    field.press("Enter")
                    page.locator(link+'[href*="inode_owner="]').wait_for()
                    result = page.locator(rows)
                    for text in (f"Owner UID {UID}", f"Group GID {GID}", "/linked.log", "/auth.log"):
                        self.assertIn(text, result.inner_text())
                    notice = page.locator("#combinedNotice" if tab == "combined" else "#filterWarning")
                    self.assertIn("Stored inode ownership only", notice.inner_text())
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                    with page.expect_download() as event:
                        page.press(link, "Enter")
                    data = json.loads(event.value.path().read_bytes())
                    self.assertEqual(data["filters"]["inode_owner"], f"UID {UID}")
                    self.assertEqual(len(data["records"]), 8)
                    self.assertTrue(all(r["details"]["UID high (+120)"] == 32769 for r in data["records"]))
                if not page.locator("#combinedControls").evaluate("e=>e.open"):
                    page.press("#combinedControls > summary", "Enter")
                page.press("#investigation summary >> nth=0", "Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.get_by_role("option", name="Linux · ext4 ownership", exact=True).click()
                page.fill("#traceValue", f"GID {GID}")
                page.press("#traceRun", "Enter")
                page.locator("#traceRows summary").first.press("Enter")
                trace = page.locator("#traceRows")
                self.assertIn("UID high (+120)", trace.inner_text())
                self.assertIn("Inode 11", trace.inner_text())
                self.assertIn("Hard links", page.inner_text("#traceLimits"))
                self.assertTrue(trace.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_disk_uid_inventory(self):
        from tests.test_owner_inventory import build

        first, second = build(self.case_file.parent / "inventory")
        url = self.base + self.app.register(first)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(second))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                scope = page.locator("#investigation form details")
                scope.locator("summary").press("Enter")
                page.fill("#traceStart", "2025-01-01T00:00:00")
                choice = page.locator("#investigation .ftChoice").first
                choice.press("Enter")
                page.get_by_role("option", name="Disk · UID inventory by volume", exact=True).wait_for()
                page.keyboard.type("disk")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "disk-uids")
                self.assertTrue(scope.is_hidden())
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows")
                rows.locator("summary").first.wait_for()
                coverage = page.locator("#traceCoverage")
                coverage.locator(".inventoryScope > summary").press("Enter")
                self.assertIn("2 UID groups · 3 distinct inodes", coverage.inner_text())
                self.assertIn("1 UID group · 9 distinct inodes", coverage.inner_text())
                coverage.locator(".inventoryScope > summary").press("Enter")
                self.assertIn("2 names · check reuse", rows.inner_text())
                self.assertIn("Creek", rows.inner_text())
                self.assertEqual(rows.locator(".ownerGroup").count(), 3)
                summary = rows.locator(".ownerGroup").filter(has_text="River")
                summary.locator(".ownerLine").press("Enter")
                sources = summary.locator(".reviewSource")
                sources.nth(1).locator("summary").press("Enter")
                sources.nth(1).locator("dl").wait_for()
                self.assertIn("Line 2 · byte offset 13", sources.nth(1).inner_text())
                sources.nth(1).locator("summary").press("Enter")
                sources.first.locator("summary").press("Enter")
                sources.first.locator("dl").wait_for()
                self.assertIn("Example UTC", summary.inner_text())
                self.assertIn("Source SHA-256", summary.inner_text())
                page.fill("#traceValue", "4294967295")
                self.assertTrue(page.is_hidden("#traceCSV"))
                page.press("#traceRun", "Enter")
                self.assertIn("Enter a decimal Unix UID", page.inner_text("#traceStatus"))
                page.fill("#traceValue", "00042")
                page.press("#traceRun", "Enter")
                rows.locator("summary").first.wait_for()
                self.assertEqual(rows.locator(".ownerGroup").count(), 1)
                self.assertNotIn("Creek", rows.inner_text())
                self.assertTrue(rows.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace" + fmt, "Enter")
                    data = download.value.path().read_bytes()
                    self.assertIn(b"Distinct inodes", data)
                    self.assertIn(b"River", data)
                    self.assertNotIn(b"OMIT_", data)
                self.assertEqual(len(json.loads(data)["records"]), 3)
                choice.press("Enter")
                page.keyboard.press("Home")
                page.keyboard.press("Enter")
                self.assertTrue(scope.is_visible())
                self.assertTrue(page.input_value("#traceStart").startswith("2025-01-01"))

    def test_cross_volume_inode_ownership(self):
        from tests.test_inode_owners import build, UID, GID

        paths, pos = build(self.case_file.parent)
        url = self.base + self.app.register(paths[0])
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(7000)
                page.goto(url)
                self.navigate(page, "timeline")
                page.press("#eventFilters > summary", "Enter")
                owner = page.locator("#filters").get_by_label("Inode ownership", exact=True)
                owner.fill(f"GID {GID}")
                owner.press("Enter")
                page.locator('#json[href*="inode_owner"]').wait_for()
                self.assertEqual(page.locator("#results button.event").count(), 4)
                self.assertIn(f"Owner UID {UID}", page.inner_text("#results"))
                page.locator("#results button.event").first.press("Enter")
                details = page.locator("#record[open]")
                for item in ("2a000180", "UID bytes (+72)", "Group GID", "Volume XID", str(pos)):
                    self.assertIn(item, details.inner_text())
                self.assertTrue(details.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(paths[2]))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.press("#combinedMore > summary", "Enter")
                field = page.locator("#combinedForm").get_by_label("Inode ownership", exact=True)
                field.fill(f"UID {UID}")
                field.press("Enter")
                page.locator('#combinedJson[href*="inode_owner"]').wait_for()
                results = page.locator("#combinedRows")
                self.assertEqual(results.locator("details").count(), 12)
                self.assertEqual(results.inner_text().count(f"Owner UID {UID}"), 12)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                if not page.locator("#combinedControls").evaluate("e=>e.open"):
                    page.press("#combinedControls > summary", "Enter")
                page.locator("#investigation summary").first.press("Enter")
                page.locator("#investigation .ftChoice").first.press("Enter")
                page.get_by_role("option", name="Disk · ext4 and APFS ownership", exact=True).click()
                page.fill("#traceValue", f"UID {UID}")
                page.press("#traceRun", "Enter")
                coverage = page.locator("#traceCoverage")
                coverage.get_by_text("1 inode · 2 paths", exact=False).wait_for()
                self.assertIn("1 inode · 1 path", coverage.inner_text())
                self.assertTrue(coverage.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                with page.expect_download() as event:
                    page.press("#traceJSON", "Enter")
                data = json.loads(event.value.path().read_bytes())
                self.assertEqual([c["path_count"] for c in data["cases"]], [1, 2])
                self.assertEqual({r["kind"] for r in data["records"]}, {"Linux ext4 metadata", "macOS APFS metadata"})

    def test_investigation_trace_and_offline_choice(self):
        for width, zoom in ((320, 1), (390, 1), (1220, 1.5), (1440, 1)):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 760})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(6000)
                page.goto(self.url)
                page.evaluate("z=>document.body.style.zoom=z", zoom)
                self.navigate(page, "combined")
                page.locator("#investigation summary").first.press("Enter")
                page.fill("#traceValue", "precision.txt")
                page.press("#traceRun", "Enter")
                page.locator("#traceRows summary").first.press("Enter")
                self.assertIn(str(self.usn), page.locator("#traceRows").inner_text())
                self.assertIn("1 observation ·", page.locator("#traceStatus").inner_text())
                self.assertIn("1 match ·", page.locator("#traceCoverage").inner_text())
                self.assertTrue(page.locator("#traceRows time").first.evaluate(
                    "el=>el.clientHeight<=Math.ceil(parseFloat(getComputedStyle(el).lineHeight))"))
                self.assertTrue(page.locator("#traceRows dd,#traceCoverage section,#traceRows article").evaluate_all(
                    "xs=>xs.length>0 && xs.every(x=>x.scrollWidth<=x.clientWidth+2)"))
                page.fill("#traceValue", "")
                self.assertTrue(page.is_hidden("#traceReport"))
                page.goto(self.base)
                page.click("#libNew")
                page.click("#memory")
                page.click("#typePath")
                page.fill("#sourcePath", str(self.case_file.parent / "inputs" / "$J"))
                page.click("#inspect")
                page.wait_for_selector("#runVol")
                self.assertFalse(page.is_checked("#runVol"))
                page.press("#runVol", "Space")
                self.assertTrue(page.is_disabled("#attachMemory"))
                page.press("#runVol", "Space")
                self.assertFalse(page.is_disabled("#attachMemory"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_file_scope_distinguishes_equal_basenames(self):
        root = self.case_file.parent
        folder = root / "paths"
        folder.mkdir()
        paths = ["\\\\files.invalid\\share\\" + "資料   " * 12 + name + "\\notes.txt"
                 for name in ("Straße", "Strasse")]
        for number, path in enumerate(paths):
            (folder / f"{number}.lnk").write_bytes(sample.link(path))
        index = root / "paths.sqlite"
        case.build(folder, index)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.base + self.app.register(index))
            self.navigate(page, "history")
            buttons = page.locator("#files .file")
            buttons.first.wait_for()
            self.assertCountEqual(buttons.locator("small bdi").all_inner_texts(), paths)
            button = buttons.filter(has_text="Straße")
            button.press("Enter")
            page.locator("#detail .subject p").filter(has_text="Straße").wait_for()
            page.press("#scopeFile", "Enter")
            page.wait_for_selector("#results .event")
            self.assertEqual(page.locator("#scopeName bdi").inner_text(), paths[0])
            self.assertEqual(page.locator("#results .event-path").all_inner_texts(), paths[:1])
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_file_history_paging_keeps_keyboard_position(self):
        root = self.case_file.parent
        folder = root / "history"
        folder.mkdir()
        with (folder / "$J").open("wb") as journal:
            for i in range(1, 103):
                row = sample.usn("same.txt", i + 50, 256, "08:00:00", i)
                remaining = 4096 - journal.tell() % 4096
                if len(row) > remaining:
                    journal.write(bytes(remaining))
                journal.write(row)
        index = root / "history.sqlite"
        case.build(folder, index)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.base + self.app.register(index))
            self.navigate(page, "history")
            page.press("#next", "Enter")
            page.wait_for_selector("#files .file:nth-child(61):focus")
            page.keyboard.press("Enter")
            page.wait_for_selector("#files .file.chosen:focus")
            related = "#detail [data-mode=related]"
            page.press(related, "Enter")
            page.wait_for_selector(related + "[aria-pressed=true]:focus")
            page.press("#older", "Enter")
            page.wait_for_selector("#detail [data-record='100']:focus")
            self.assertEqual(page.locator("#detail .event").count(), 101)
            page.press("#detail [data-mode=history]", "Enter")
            page.wait_for_selector("#scopeFile")

            def move_focus(route):
                page.focus("#search")
                route.continue_()

            page.route(self.base + "**/related?**", move_focus)
            page.press(related, "Enter")
            page.wait_for_selector("#older")
            self.assertTrue(page.locator("#search:focus").is_visible())

    def test_timeline_rows_keep_fractional_seconds_at_zoom(self):
        with closing(self.browser.new_page(viewport={"width": 1280, "height": 800})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url)
            page.wait_for_selector("#caseTitle")
            page.evaluate("document.body.style.zoom=2")
            self.navigate(page, "history")
            page.fill("#search", "precision.txt")
            for panel in ("#detail", "#results"):
                if panel == "#results":
                    page.press("#scopeFile", "Enter")
                row = page.locator(panel + " .event").filter(has_text="precision.txt").first
                row.wait_for()
                clock = row.locator("time")
                self.assertEqual(clock.get_attribute("datetime"), self.record_time)
                self.assertEqual(clock.text_content(), self.record_time[11:-1])
                self.assertTrue(clock.locator("small").is_visible())
                self.assertTrue(page.locator(panel).evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(row.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                row.press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn(self.record_time, page.locator("#record").inner_text())
                page.keyboard.press("Escape")
                self.assertTrue(row.evaluate("e=>e===document.activeElement"))

    def test_find_activity_in_both_timelines(self):
        from strata import timeline

        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(7000)
                page.goto(self.url)
                menu = page.locator("#ftChoiceList")
                requests = []
                page.on("request", lambda r: requests.append(r.url))
                for combined in (False, True):
                    self.navigate(page, "combined" if combined else "timeline")
                    form = page.locator("#combinedForm" if combined else "#filters")
                    select = form.locator("select[name=activity]")
                    picker = form.get_by_role("combobox", name="Activity", exact=True)
                    rows = page.locator("#combinedRows [data-result]" if combined else "#results button.event")
                    export = page.locator("#combinedJson" if combined else "#json")
                    if combined:
                        page.fill("#combinedPath", str(self.other))
                        page.press("#combinedAdd", "Enter")
                        page.locator("#combinedCases [role=listitem]").nth(1).wait_for()
                    else:
                        rows.first.wait_for()
                    self.assertEqual(select.input_value(), "")
                    values = select.locator("option").evaluate_all("os=>os.map(o=>o.value)")
                    self.assertCountEqual(values, ["", *timeline.ACTIONS])
                    self.assertEqual(picker.input_value(), "All activity")
                    picker.press("Enter")
                    menu.get_by_role("group", name="File systems").wait_for()
                    self.assertEqual(menu.get_by_role("option").count(), len(values))
                    page.keyboard.type("macos package")
                    self.assertEqual(menu.get_by_role("option").all_text_contents(), ["macOS package receipts"])
                    self.assertEqual(select.input_value(), "")
                    for term, label in (("linux pam", "Linux PAM sessions"),
                                        ("Volatility lsmod", "Kernel modules"),
                                        ("prefetch", "Program activity"),
                                        ("TCC", "macOS privacy settings")):
                        picker.fill(term)
                        self.assertEqual(menu.get_by_role("option").all_text_contents(), [label])
                    picker.fill("MOTW")
                    self.assertEqual(menu.locator(".ftActive").inner_text(), "Zone identifiers")
                    picker.press("Enter")
                    self.assertEqual(select.input_value(), "zone")
                    self.assertEqual(picker.input_value(), "Zone identifiers")
                    if combined:
                        page.press("#combinedRun", "Enter")
                        page.wait_for_selector("#combinedControls:not([open])")
                        self.assertIn("Activity · Zone identifiers", page.inner_text("#combinedSummary"))
                        page.press("#combinedControls > summary", "Enter")
                    else:
                        self.assertTrue(page.is_hidden("#exports"))
                        page.press("#filters [type=submit]", "Enter")
                        page.wait_for_selector('#json[href*="activity=zone"]')
                        self.assertIn("Zone identifiers", page.inner_text("#selectedFilters"))
                    rows.first.wait_for()
                    self.assertEqual(rows.count(), 4 if combined else 2)
                    href = export.get_attribute("href")
                    self.assertIn("activity=zone", href)
                    requests.clear()
                    picker.press("Enter")
                    picker.fill("precision.txt")
                    picker.press("Enter")
                    self.assertEqual(menu.inner_text(), "No matching activities")
                    self.assertEqual(picker.get_attribute("aria-expanded"), "true")
                    picker.fill("apfs")
                    self.assertIn("APFS WhereFroms attributes", menu.inner_text())
                    self.assertEqual(menu.locator(".ftActive").inner_text(), "APFS directory entries")
                    for el in (menu, picker, *menu.get_by_role("option").all()):
                        self.assertTrue(el.evaluate("""e=>{
                            const r=e.getBoundingClientRect();
                            return r.left>=0 && r.right<=innerWidth+1 && e.scrollWidth<=e.clientWidth+1;
                        }"""))
                    picker.press("ArrowDown")
                    picker.press("Escape")
                    self.assertEqual(picker.input_value(), "Zone identifiers")
                    self.assertTrue(picker.evaluate("e=>e===document.activeElement"))
                    picker.click()
                    picker.fill("task scheduler")
                    picker.press("Tab")
                    self.assertEqual(picker.input_value(), "Zone identifiers")
                    self.assertEqual(rows.count(), 4 if combined else 2)
                    self.assertEqual(export.get_attribute("href"), href)
                    self.assertEqual(requests, [])
                    for fmt in ("json", "csv"):
                        with page.expect_download() as download:
                            page.press("#combined"+fmt.title() if combined else "#"+fmt, "Enter")
                        raw = download.value.path().read_bytes()
                        self.assertNotIn(b"MOTW", raw)
                        records = (json.loads(raw)["records"] if fmt == "json" else
                                   list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))))
                        self.assertEqual(len(records), 4 if combined else 2)
                        self.assertTrue(all(r["sha256"] and r["locator"] for r in records))
                    picker.press("Enter")
                    picker.fill("ntfs junction")
                    menu.get_by_role("option", name="NTFS reparse points").click()
                    self.assertEqual(select.input_value(), "ntfs-links")
                    self.assertEqual(rows.count(), 0)
                    self.assertTrue(export.is_hidden())

    def test_dropdown_distinguishes_repeated_prefix_from_cycling(self):
        with closing(self.browser.new_page(viewport={"width": 390, "height": 760})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(4000)
            page.goto(self.url)
            self.navigate(page, "timeline")
            select = page.locator("#kind")
            select.evaluate("""e=>{
                const label=e.options[1].text;
                e.options[2].text=label[0]+label;
            }""")
            control = page.locator("#kind + .ftChoice")
            control.evaluate('e=>e.scrollIntoView({block:"center"})')
            control.press("Enter")
            page.keyboard.type(select.evaluate("e=>e.options[2].text.slice(0,4)"))
            page.keyboard.press("Enter")
            self.assertEqual(select.evaluate("e=>e.selectedIndex"), 2)
            # With no double initial left, a repeated key cycles matches.
            select.evaluate("e=>{e.options[2].text=e.options[1].text; e.selectedIndex=0;}")
            control.press("Enter")
            page.keyboard.type(select.evaluate("e=>e.options[1].text[0].repeat(2)"))
            page.keyboard.press("Enter")
            self.assertEqual(select.evaluate("e=>e.selectedIndex"), 2)

    def test_timeline_dropdown_keeps_active_option_visible_on_resize(self):
        with closing(self.browser.new_page(viewport={"width": 1100, "height": 680})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(4000)
            page.goto(self.url)
            self.navigate(page, "timeline")
            control = page.locator("#filters [name=activity] + .ftChoice")
            control.evaluate('e=>e.scrollIntoView({block:"center"})')
            control.press("Enter")
            page.keyboard.press("End")
            active = page.locator("#ftChoiceList .ftActive")
            option = active.text_content()
            height = page.locator("#ftChoiceList").evaluate("e=>e.clientHeight")
            page.set_viewport_size({"width": 1100, "height": 400})
            page.wait_for_function("h=>document.getElementById('ftChoiceList').clientHeight<h", arg=height)
            self.assertEqual(active.text_content(), option)
            self.assertTrue(active.evaluate("""e=>{
                const row=e.getBoundingClientRect(), box=e.closest('[role=listbox]').getBoundingClientRect();
                return row.top>=box.top && row.bottom<=box.bottom && box.bottom<=innerHeight;
            }"""))
            page.keyboard.press("Enter")
            self.assertEqual(control.input_value(), option)
            self.assertTrue(control.evaluate("e=>e===document.activeElement"))

    def test_zoomed_dialogs_keep_close_button_reachable(self):
        with closing(self.browser.new_page(viewport={"width": 1080, "height": 510})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())

            def check(selector):
                dialog = page.locator(selector + "[open]")
                dialog.wait_for(timeout=4000)
                self.assertTrue(dialog.evaluate("""e=>{
                    const r=e.getBoundingClientRect(), close=e.querySelector(".modalhead button");
                    const b=close.getBoundingClientRect();
                    return r.top>=-1 && r.bottom<=innerHeight+1 && r.left>=-1 && r.right<=innerWidth+1 &&
                        close.contains(document.elementFromPoint(b.left+b.width/2,b.top+b.height/2));
                }"""), selector)
                page.keyboard.press("Escape")

            page.goto(self.url + "#record=" + str(self.record))
            page.evaluate("document.body.style.zoom=2")
            check("#record")
            self.navigate(page, "relationships")
            page.fill("#relID", str(self.record))
            page.press("#relID", "Enter")
            page.press("#relFocus [data-focus]", "Enter")
            check("#relInspect")
            page.press("#caseTitle", "Enter")
            check("#caseName")
            page.goto(self.base)
            page.evaluate("document.body.style.zoom=2")
            page.press("#open", "Enter")
            check("#existing")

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
                    page.press("#relID", "Enter")
                    page.wait_for_selector("#relFocus:focus", timeout=5000)
                    page.press("#relFocus [data-focus]", "Enter")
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
                clock = row.locator("summary time")
                self.assertEqual(clock.get_attribute("datetime"), self.record_time)
                self.assertEqual(clock.text_content(), self.record_time[11:-1])
                row.locator("summary").click()
                field = row.locator("dt").get_by_text("USN", exact=True).locator("../..")
                self.assertEqual(field.locator("dd").inner_text(), str(self.usn))

    def test_combined_transcript_interpretations(self):
        from tests.test_transcript_zones import FILENAME, ZONE, transitions

        folder = self.case_file.parent / "transcripts"
        folder.mkdir()
        (folder / FILENAME).write_bytes(transitions())
        zoned, fixed = [folder.with_suffix(s) for s in (".zoned.sqlite", ".fixed.sqlite")]
        case.build(folder, zoned, title="Regional clock", transcript_zone=ZONE)
        case.build(folder, fixed, title="Fixed clock", transcript_offset="-05:00")
        url = self.base + self.app.register(zoned)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 880})) as page:
                errors, remote = [], []
                page.on("pageerror", lambda error: errors.append(str(error)))

                def offline(route):
                    if route.request.url.startswith(self.base):
                        route.continue_()
                    else:
                        remote.append(route.request.resource_type)
                        route.abort()

                page.route("**/*", offline)
                page.set_default_timeout(9500)
                page.goto(url)
                self.navigate(page, "combined")
                page.press("#combinedRecent+.ftChoice", "Enter")
                page.keyboard.press("End")
                page.keyboard.press("Enter")
                page.fill("#combinedPath", str(fixed))
                page.press("#combinedAdd", "Enter")
                page.press("#combinedMore summary", "Enter")
                choice = page.locator("#combinedMore [name=source_match]+.ftChoice")
                choice.press("Enter")
                page.keyboard.press("t")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("[name=source_match]"), "clocks")
                page.press("#combinedRun:enabled", "Enter")
                box = page.locator("#sourceMatchSummary")
                box.wait_for()
                self.assertIn("6 of 6 shared markers", box.inner_text())
                rows = page.locator("#combinedRows details")
                self.assertEqual(rows.count(), 12)
                self.assertIn("Same UTC, different basis", rows.first.inner_text())
                self.assertIn("Case B · R1", rows.first.inner_text())
                self.assertIn("UTC differs", page.locator("#combinedRows").inner_text())
                self.assertIn("Dated and undated", rows.last.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.last.locator("summary").press("Enter")
                rows.last.locator(".mergeEvidence").wait_for()
                for value in ("UTC candidates", "05:30:00", "06:30:00", "Session offset", "SHA-256"):
                    self.assertIn(value, rows.last.inner_text())
                self.assertTrue(rows.last.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("Json", "Csv"):
                    with page.expect_download() as event:
                        page.press("#combined"+fmt, "Enter")
                    data = event.value.path().read_bytes()
                    self.assertIn(b"clock_peers", data)
                    self.assertNotIn(b"DO-NOT-RETAIN", data)
                page.press("#combinedControls > summary", "Enter")
                page.press("#combinedClear", "Enter")
                self.assertTrue(box.is_hidden())
                self.assertEqual(rows.count(), 0)
                self.assertFalse(errors)
                self.assertFalse(remote)

    def test_combined_hash_review(self):
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.url)
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.fill("#combinedForm input[name=q]", "precision.txt")
                page.press("#combinedMore summary", "Enter")
                choice = page.locator("#combinedMore [name=source_match]+.ftChoice")
                choice.press("Enter")
                page.keyboard.press("End")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("[name=source_match]"), "shared")
                page.press("#combinedRun:enabled", "Enter")
                summary = page.locator("#sourceMatchSummary")
                summary.wait_for()
                self.assertIn("1 shared source hash", summary.inner_text())
                self.assertIn("2 checked", summary.inner_text())
                self.assertIn("independent corroboration", summary.inner_text())
                rows = page.locator("#combinedRows details")
                self.assertEqual(rows.count(), 2)
                self.assertIn("also in case B", rows.first.inner_text())
                self.assertIn("also in case A", rows.last.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.locator("summary").press("Enter")
                rows.first.locator(".mergeEvidence").wait_for()
                self.assertIn("SHA-256", rows.first.inner_text())
                for fmt in ("Json","Csv"):
                    with page.expect_download() as event:
                        page.press("#combined"+fmt, "Enter")
                    raw = event.value.path().read_bytes()
                    self.assertIn(b"source_hash_peer_indexes", raw)
                    if fmt == "Json":
                        self.assertEqual(json.loads(raw)["records"][0]["source_hash_peer_indexes"], [1])
                page.press("#combinedControls > summary", "Enter")
                page.press("#combinedForm [name=scope]+.ftChoice", "Enter")
                page.keyboard.press("End")
                page.keyboard.press("Enter")
                self.assertTrue(summary.is_hidden())
                self.assertTrue(page.is_hidden("#combinedExports"))
                page.press("#combinedRun:enabled", "Enter")
                summary.wait_for()
                self.assertIn("1 checked", summary.inner_text())
                self.assertIn("No shared source hashes", page.inner_text("#combinedStatus"))
                self.assertEqual(rows.count(), 0)
                choice.press("Enter")
                for key in ("Home","ArrowDown","Enter"):
                    page.keyboard.press(key)
                page.press("#combinedRun:enabled", "Enter")
                rows.first.wait_for()
                self.assertIn("No other case matches", rows.first.inner_text())
                self.assertIn("Check the locator", rows.first.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                page.press("#combinedControls > summary", "Enter")
                page.press("#combinedClear", "Enter")
                self.assertTrue(summary.is_hidden())
                self.assertEqual(page.input_value("[name=source_match]"), "")

    def test_combined_fields_preserve_hash_scope_and_filter_one_row(self):
        with closing(self.browser.new_page(viewport={"width": 320, "height": 610})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url)
            self.navigate(page, "combined")
            page.fill("#combinedPath", str(self.other))
            page.click("#combinedAdd")
            for kind, label in (("Zone.Identifier", "Stream SHA-256"), ("Browser visits", "Main database SHA-256"),
                                ("PowerShell transcripts", "Source SHA-256")):
                if not page.locator("#combinedControls").evaluate("e=>e.open"):
                    page.press("#combinedControls > summary", "Enter")
                page.select_option("#combinedForm select[name=kind]", kind, force=True, timeout=4000)
                page.press("#combinedRun:enabled", "Enter")
                items = page.locator("#combinedRows details").filter(has_text=kind)
                for i in range(2):
                    items.nth(i).locator("summary").press("Enter", timeout=5000)
                first, second = [items.nth(i).locator(".mergeEvidence") for i in range(2)]
                search = first.get_by_role("searchbox")
                search.fill("SHA-256")
                self.assertIn(label, first.inner_text())
                self.assertNotIn("Case row ID", first.inner_text())
                self.assertIn("Case row ID", second.inner_text())
                search.fill("")
                if kind == "PowerShell transcripts":
                    self.assertIn("Local clock and frame", first.inner_text())
                    self.assertIn("Time basis", first.inner_text())
                self.assertTrue(first.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_coverage_clock_citations(self):
        from tests.test_report import clock_case

        root = self.case_file.parent
        path = clock_case(root)
        with closing(manager.readonly(path)) as db:
            record = db.execute("SELECT id FROM events ORDER BY id LIMIT 1").fetchone()[0]
        notebook.Notebook(root).save(path, record, "Review source order")
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 850})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(url)
                self.navigate(page, "coverage")
                summary = page.locator("#families summary").filter(has_text="Linux authentication")
                summary.press("Enter")
                refs = page.locator("#families details[open] .coverageRefs")
                refs.scroll_into_view_if_needed()
                first, last = refs.locator("dd").all_text_contents()
                self.assertIn("2 inputs tied", first)
                self.assertIn("alpha", last)
                self.assertEqual(summary.locator("time").all_text_contents(),
                                 ["2025-01-01T12:00:00.0000000Z", "2025-01-01T12:00:00.000000001Z"])
                self.assertTrue(refs.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.navigate(page, "findings")
                with page.expect_download() as saved:
                    page.get_by_role("button", name="HTML report").press("Enter")
                # The download belongs to the first context. Read it before releasing that renderer.
                html = saved.value.path().read_text(encoding="utf-8")
                page.close()
                with closing(self.browser.new_page(viewport={"width": width, "height": 850})) as preview:
                    preview.route("**/*", lambda r: r.abort())
                    preview.set_content(html)
                    row = preview.locator(".reportCoverage tbody tr").filter(has_text="Linux authentication")
                    row.evaluate("e=>e.scrollIntoView({block:'center'})")
                    self.assertIn("2 inputs tied", row.inner_text())
                    self.assertTrue(preview.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                    self.assertTrue(row.locator("th,td").evaluate_all(
                        "cells=>cells.every(e=>e.scrollWidth<=e.clientWidth+1)"))
                    preview.emulate_media(media="print")
                    self.assertEqual(row.evaluate("e=>getComputedStyle(e).display"), "table-row")

    def test_scoped_finding_downloads(self):
        from csv import DictReader
        from io import StringIO

        notes = notebook.Notebook(self.case_file.parent)
        with closing(manager.readonly(self.case_file)) as db:
            other, = db.execute("SELECT id FROM events WHERE id<>? ORDER BY id LIMIT 1", (self.record,)).fetchone()
        for width in (320, 1366):
            notes.save(self.case_file, other, "Exclude this synthetic note")
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(self.url)
                self.navigate(page, "findings")
                page.wait_for_selector("#findingExports")
                self.assertIn("2 of 2", page.inner_text("#pickedCount"))
                self.assertIn("full evidence coverage", page.inner_text("#findingDisclosure"))
                self.assertTrue(page.locator("[data-pick]").first.is_hidden())
                page.press("#pickFindings", "Space")
                self.assertTrue(page.locator("[data-fmt=csv]").is_disabled())
                page.press("#pickAll", "Enter")
                self.assertEqual(page.locator("[data-pick]:checked").count(), 2)
                page.press("#pickNone", "Enter")
                checkbox = page.get_by_role("checkbox", name=f"Include record {self.record}", exact=True)
                checkbox.press("Space")
                self.assertIn("1 of 2", page.inner_text("#pickedCount"))
                self.assertIn("inventory omitted", page.inner_text("#findingDisclosure"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.assertTrue(page.locator("#findingExports").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                for fmt in ("html", "csv", "json"):
                    button = page.locator(f"[data-fmt={fmt}]")
                    with page.expect_download() as event:
                        button.press("Enter")
                    saved = event.value
                    body = saved.path().read_bytes()
                    self.assertEqual(saved.suggested_filename, "STRATA-findings."+fmt)
                    self.assertIn(b"Check the locator", body)
                    self.assertNotIn(b"Exclude this synthetic note", body)
                    self.assertNotIn(b"LongCaseName", body)
                    if fmt == "csv":
                        row, = DictReader(StringIO(body.decode("utf-8-sig")))
                        self.assertEqual(row["time"], self.record_time)
                    if fmt == "json":
                        self.assertEqual(json.loads(body)["scope"], "selected")
                    self.assertTrue(button.evaluate("e=>document.activeElement===e"))
                notes.save(self.case_file, other, "Changed in another window")
                page.press("[data-fmt=csv]", "Enter")
                page.wait_for_selector("#reloadFindings:focus")
                self.assertIn("changed", page.inner_text("#exportNotice"))
                self.assertTrue(page.locator("[data-fmt=json]").is_disabled())
                page.press("#reloadFindings", "Enter")
                page.get_by_text("Changed in another window").wait_for()
                page.wait_for_selector("#findingCount:focus")
                self.assertEqual(page.locator("[data-pick]:checked").count(), 0)
                self.assertTrue(page.locator("[data-fmt=csv]").is_disabled())
                self.assertTrue(page.locator("#pickFindings").is_checked())

    def test_finding_clock_and_keyboard(self):
        with closing(self.browser.new_page(viewport={"width": 320, "height": 680})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url)
            self.navigate(page, "findings")
            clock = page.locator(".findingMeta time")
            clock.wait_for()
            self.assertEqual(clock.text_content(), self.record_time)
            self.assertTrue(clock.evaluate("e => e.scrollWidth <= e.clientWidth"))
            page.press("[data-edit]", "Enter")
            page.wait_for_selector("#findingText:focus")
            page.press("#saveFinding", "Enter")
            page.wait_for_selector("#openNote:focus")
            page.keyboard.press("Escape")
            page.wait_for_selector("[data-edit]:focus")
            page.press("[data-remove]", "Enter")
            page.wait_for_selector("#keepFinding:focus")
            page.press("#deleteFinding", "Enter")
            page.wait_for_selector("#openNote:focus")
            page.keyboard.press("Escape")
            page.wait_for_selector("#findingCount:focus")
            self.assertTrue(page.locator("#findingList .empty").is_visible())

    def test_finding_paste_preserves_unicode_and_survives_failed_save(self):
        with closing(self.browser.new_page(viewport={"width": 1080, "height": 510})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url)
            page.evaluate("document.body.style.zoom=2")
            self.navigate(page, "findings")
            page.press("[data-edit]", "Enter")
            page.wait_for_selector("#findingText:focus")
            field = page.locator("#findingText")
            note = chr(0x20000) * (notebook.MAX_NOTE - len(self.title)) + self.title
            field.press("Control+a")
            page.keyboard.insert_text(note + "x")
            self.assertEqual(field.input_value(), note + "x")
            self.assertEqual(field.get_attribute("aria-invalid"), "true")
            self.assertTrue(page.is_disabled("#saveFinding"))

            def visible(selector):
                return page.locator(selector).evaluate("""e=>{
                    const r=e.getBoundingClientRect();
                    return e.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2));
                }""")

            self.assertTrue(visible("#noteMessage"))
            self.assertTrue(visible("#noteLength"))
            field.press("Backspace")
            self.assertEqual(field.input_value(), note)
            page.route(self.url + "findings", lambda r: r.fulfill(
                status=409, content_type="application/json", body='{"error":"Try again"}'), times=1)
            page.press("#saveFinding", "Enter")
            page.wait_for_selector("#noteMessage:text-is('Try again')")
            page.wait_for_selector("#saveFinding:focus")
            self.assertTrue(visible("#noteMessage"))
            self.assertTrue(visible("#saveFinding"))
            self.assertEqual(field.input_value(), note)
            page.keyboard.press("Enter")
            page.wait_for_selector("#openNote:focus")
            page.keyboard.press("Escape")
            page.wait_for_selector("[data-edit]:focus")
            self.assertEqual(page.locator(".findingNote").text_content(), note)

    def test_origin_verification_and_keyboard_return(self):
        with closing(manager.readonly(self.case_file)) as db:
            stream, start, raw, sha = db.execute("""
                SELECT z.id, d.time, d.details, s.sha256 FROM events d
                JOIN sources s ON d.source_id=s.id JOIN events z ON d.name=z.name
                JOIN sources other ON z.source_id=other.id WHERE s.kind=? AND other.kind=?
            """, (case.BROWSER, case.ZONE)).fetchone()
        data = json.loads(raw)
        with closing(self.browser.new_page(viewport={"width": 390, "height": 750})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url + "#record=" + str(stream))
            page.press("[data-origin-compare]", "Enter")
            choice = page.locator("[data-origin-index]").first
            choice.wait_for()
            self.assertIn(start, choice.text_content())
            self.assertIn(data["End time (UTC)"], choice.text_content())
            self.assertIn(data["Download state"], choice.text_content())
            source = page.locator(".originOutput .reviewSource").first
            source.locator("summary").press("Enter")
            for value in (sha, data["History sidecar SHA-256"], data["History view SHA-256"]):
                self.assertIn(value, source.inner_text())
            choice.press("Enter")
            page.wait_for_selector("[data-origin-back]:focus")
            visit = page.locator("button[data-visit]").last
            visit.press("Enter")
            page.wait_for_selector("[data-visit-back]:focus")
            page.press("[data-visit-back]", "Enter")
            page.wait_for_selector("button[data-visit]:focus")
            self.assertTrue(visit.evaluate("e => e === document.activeElement"))
            page.press("[data-origin-back]", "Enter")
            page.wait_for_selector("[data-origin-index]:focus")
            self.assertTrue(source.locator("dl").is_visible())

    def test_comparison_focus_on_missing_input_and_results(self):
        with closing(self.browser.new_page(viewport={"width": 390, "height": 750})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url)
            self.navigate(page, "connections")
            page.wait_for_selector("#pairPath")
            page.press("#pairRun", "Enter")
            page.wait_for_selector("#pairPath:focus")
            page.fill("#pairPath", str(self.other))
            page.press("#pairRun", "Enter")
            page.wait_for_selector("#pairSummary:focus", timeout=5000)
            self.assertTrue(page.locator("#pairExports").is_visible())
            self.assertTrue(page.locator("#comparison").evaluate("e => e.scrollWidth <= e.clientWidth + 1"))

    def test_pid_warning_and_literal_image_at_narrow_width(self):
        from strata import sample_evtx

        root = self.case_file.parent
        folder = root / "process"
        folder.mkdir()
        image = "C:\\資料   " + "x" * 127 + "\\review.exe"
        start = (("NewProcessId", "0x20"), ("NewProcessName", image))
        end = (("ProcessId", "0x20"), ("ProcessName", image))
        rows = [(i, code, fields, f"2026-01-03T10:00:0{i}.0000000Z")
                for i, (code, fields) in enumerate(((4688, start), (4689, end), (4688, start)), 1)]
        (folder / "Security.evtx").write_bytes(sample_evtx.generate(rows))
        index = root / "process.sqlite"
        case.build(folder, index)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.base + self.app.register(index) + "#record=1")
            page.press("#pidPivot:visible", "Enter")
            page.wait_for_selector(".pidChosen")
            self.assertIn("Possible PID reuse", page.locator("#pidNotices").inner_text())
            self.assertEqual(page.locator(".pidIdentity strong bdi").all_inner_texts(), [image] * 3)
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_review_pagers_keep_keyboard_focus_visible(self):
        from strata import clock, hosts, log_coverage, pids, programs, sessions

        views = (("clock", "clock", clock), ("hosts", "host", hosts), ("coverage", "log", log_coverage),
                 ("processes", "pid", pids), ("programs", "program", programs), ("sessions", "session", sessions))
        with closing(self.browser.new_page(viewport={"width": 320, "height": 410})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url)
            for tab, key, module in views:
                with self.subTest(view=tab), patch.object(module, "PAGE_SIZE", 1):
                    self.navigate(page, tab)
                    if key == "pid":
                        page.press("#comparePid", "Enter")
                        page.fill("#pidComputer", "demo.invalid")
                        page.fill("#pidNumber", "3280")
                        page.press("#pidSearch", "Enter")
                    elif key == "log":
                        page.locator(".logOpen[aria-label*='Security.evtx']").first.press("Enter")
                    for move, ready in (("Next", "Prev"), ("Prev", "Next")):
                        # Buttons exist before the first fetch. A hidden pager
                        # cannot accept keyboard focus even when enabled.
                        page.press(f"#{key}{move}:visible:enabled", "Enter")
                        page.wait_for_selector(f"#{key}{ready}:enabled")
                        self.assertTrue(page.locator(f"#{key}Status").evaluate("""e=>{
                            const r=e.getBoundingClientRect();
                            return e===document.activeElement && e.contains(document.elementFromPoint(
                                r.left+r.width/2, r.top+r.height/2));
                        }"""))

    def test_timeline_filter_summary_and_drafts(self):
        for width in (320, 768, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 880})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(7500)
                page.goto(self.url)
                self.navigate(page, "timeline")
                page.locator(".chartPlot button").first.wait_for()
                first = page.locator("#results button.event").first
                self.assertTrue(first.evaluate("e=>e.getBoundingClientRect().bottom <= innerHeight"))
                if width == 1366:
                    self.assertTrue(first.locator("time").evaluate("""e=>
                        Math.abs(e.getBoundingClientRect().top-e.querySelector('small').getBoundingClientRect().top)<5
                        && e.scrollWidth<=e.clientWidth+1"""))
                    self.assertTrue(page.locator("#results .day").first.get_by_text("Activity & path").is_visible())
                self.assertTrue(page.is_hidden("#timelineSelection"))
                panel = page.locator("#eventFilters")
                summary = panel.locator("summary")
                summary.press("Enter")
                page.fill("#start", "2026-03-12T07:58:00")
                page.fill("#end", "2026-03-12T07:57:00")
                page.press("#applyDetails", "Enter")
                self.assertTrue(page.locator("#end").evaluate("e=>e===document.activeElement"))
                self.assertIn("end time", page.inner_text("#filterWarning"))
                self.assertTrue(page.is_hidden("#exports"))
                page.fill("#end", "2026-03-12T08:00:00")
                page.press("#applyDetails", "Enter")
                page.wait_for_selector("#eventFilters:not([open]) > summary:focus")
                self.assertTrue(summary.evaluate("e=>e.getBoundingClientRect().top>=40"))
                active = page.locator("#selectedFilters")
                self.assertIn("2026-03-12 07:58:00", active.inner_text())
                self.assertIn("2026-03-12 08:00:00", active.inner_text())
                self.assertIn("5 matching records", page.inner_text("#matches"))
                self.assertIn("exclude undated", page.inner_text("#exportNote"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                for fmt in ("csv", "json"):
                    with page.expect_download() as download:
                        page.press("#"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    if fmt == "csv":
                        csvrows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
                    else:
                        export = json.loads(data)
                        self.assertEqual(export["filters"], {"start": "2026-03-12T07:58:00", "end": "2026-03-12T08:00:00"})
                        self.assertEqual(len(export["records"]), 5)
                        lease, = [r for r in export["records"] if r["kind"] == "Windows DHCP settings"]
                        self.assertEqual(lease["time"], "2026-03-12T08:00:00.0000000Z")
                        self.assertEqual([(r["locator"], r["sha256"]) for r in export["records"]],
                                         [(r["locator"], r["sha256"]) for r in csvrows])
                page.press('[data-remove-filter="end"]', "Enter")
                page.wait_for_selector('#json[href*="start="]:not([href*="end="])')
                self.assertEqual(page.input_value("#end"), "")
                self.assertEqual(active.locator("button").count(), 1)
                self.assertTrue(summary.evaluate("e=>e===document.activeElement"))
                page.fill("#match", "Travel")
                self.assertTrue(page.is_hidden("#timelineSelection"))
                self.assertIsNone(page.get_attribute("#csv", "href"))
                self.assertIsNone(page.get_attribute("#json", "href"))
                self.navigate(page, "coverage")
                self.navigate(page, "timeline")
                self.assertIn("1 advanced condition set", page.inner_text("#matches"))
                self.assertTrue(page.is_hidden("#exports"))
                page.press("#match", "Enter")
                page.wait_for_selector('#json[href*="q=Travel"]')
                self.assertEqual(active.locator("button").count(), 2)
                page.press("#resetFilters", "Enter")
                page.wait_for_selector('#json[href]:not([href*="start="])')
                self.assertTrue(page.is_hidden("#timelineSelection"))
                text = "<img src=x>   " + "Ω" * 150
                page.fill("#match", text)
                page.press("#match", "Enter")
                active.locator("button").wait_for()
                self.assertEqual(active.locator("bdi").text_content(), text)
                self.assertEqual(active.locator("img").count(), 0)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                self.assertTrue(page.is_hidden("#exports"))
                page.press('[data-remove-filter="q"]', "Enter")
                page.wait_for_selector("#json:visible")
                self.assertTrue(page.is_hidden("#timelineSelection"))

    def test_chart_bounds_keyboard_and_focus_during_reload(self):
        with closing(self.browser.new_page(viewport={"width": 390, "height": 640})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url)
            self.navigate(page, "timeline")
            page.press("#eventFilters > summary", "Enter")
            for selector, value in zip(("#start", "#end"), self.bounds):
                page.fill(selector, value[:19].removesuffix(":00"))
            page.press("#filters button[type=submit]", "Enter")
            bars = page.locator(".chartPlot button:enabled")
            bars.first.wait_for()
            self.assertGreater(bars.count(), 1)
            self.assertEqual(page.locator(".chartAxis span").all_text_contents(),
                             [t[:19].replace("T", " ") for t in self.bounds])
            bars.first.press("End")
            self.assertEqual(bars.last.get_attribute("tabindex"), "0")
            label = bars.last.get_attribute("aria-label")
            page.keyboard.press("Enter")
            page.wait_for_selector("#chartBack:focus")
            self.assertEqual(page.locator("#selectedFilters button").count(), 2)
            self.assertIn(page.input_value("#start").replace("T", " "), page.inner_text("#selectedFilters"))
            page.keyboard.press("Enter")
            page.wait_for_selector(".chartPlot button:focus")
            self.assertTrue(bars.last.evaluate("e=>e===document.activeElement"))
            self.assertEqual(page.locator("#chartNote").text_content(), label)

            def move_focus(route):
                page.focus("#match")
                route.fallback()

            page.route("**/histogram?**", move_focus, times=1)
            page.keyboard.press("Enter")
            page.wait_for_selector("#chartBack")
            self.assertTrue(page.locator("#match").evaluate("e=>e===document.activeElement"))

    def test_timeline_context_and_paging_focus(self):
        from strata import timeline

        with closing(self.browser.new_page(viewport={"width": 320, "height": 480})) as page, patch.object(timeline, "PAGE_SIZE", 1):
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url + "#record=" + str(self.record))
            page.press("#record[open] #context", "Enter")
            page.wait_for_selector("#more:enabled")
            self.assertTrue(page.locator("#start").evaluate("e=>e===document.activeElement"))
            self.assertIn("start=", page.get_attribute("#json", "href"))
            self.assertIn("end=", page.get_attribute("#csv", "href"))
            for move, label in (("more", "2–2"), ("prev", "1–1")):
                page.press("#" + move, "Enter")
                page.locator("#matches").filter(has_text=label).wait_for()
                self.assertTrue(page.locator("#matches").evaluate("""e=>{
                    const b=e.getBoundingClientRect();
                    return document.activeElement===e && e.contains(document.elementFromPoint(
                        b.left+b.width/2,b.top+b.height/2));
                }"""))

    def test_transcript_clock_choices_and_offline_validation(self):
        from strata import transcripts
        from tests.test_transcript_zones import ZONE

        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)

            def inspect():
                page.goto(self.base)
                page.click("#libNew")
                page.click("#folder")
                page.click("#typePath")
                page.fill("#sourcePath", str(self.case_file.parent / "inputs"))
                page.press("#sourcePath", "Enter")
                page.wait_for_selector("#transcriptPanel")
                self.assertEqual(page.input_value("#transcriptMode"), "")
                self.assertTrue(page.is_enabled("#create"))
                page.select_option("#transcriptMode", "zone")

            inspect()
            field = page.locator("#transcriptZone")
            self.assertTrue(field.evaluate("(e,name)=>Array.from(e.list.options).some(o=>o.value===name)", ZONE))
            for typo in ("  ", ZONE.lower()):
                field.fill(typo)
                self.assertEqual(field.get_attribute("aria-invalid"), "true")
                self.assertTrue(page.is_disabled("#create"))
                self.assertIn("exact", page.inner_text("#transcriptStatus"))
            field.fill(ZONE)
            self.assertTrue(page.is_enabled("#create"))
            self.assertTrue(page.locator("#transcriptPanel").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
            page.select_option("#transcriptMode", "offset")
            self.assertTrue(field.is_disabled())
            self.assertEqual(field.input_value(), "")
            page.fill("#transcriptOffset", "+05:45")
            self.assertTrue(page.is_enabled("#create"))
            with patch.object(transcripts, "zone_names", return_value=[]):
                inspect()
                self.assertIn("unavailable", page.inner_text("#transcriptStatus"))
                self.assertTrue(page.is_disabled("#create"))
                page.select_option("#transcriptMode", "")
                self.assertTrue(page.is_enabled("#create"))

    def test_recentdocs_order_and_undated_citations(self):
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 840})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(8000)
                page.goto(self.url)
                self.navigate(page, "timeline")
                page.press("#kind+.ftChoice", "Enter")
                page.keyboard.type("recent")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#kind"), "RecentDocs")
                page.press("#filters [type=submit]", "Enter")
                page.wait_for_selector('#json[href*="kind=RecentDocs"]')
                row = page.locator("#results button.event").filter(has_text="MRU 1 of 1")
                row.wait_for()
                self.assertIn("Value 0", row.inner_text())
                self.assertTrue(row.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                row.press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for text in ("RecentDocs order", "MRU position", "MRUListEx byte offset", "Undated",
                             "Key last write (shared)", "SHA-256", "cannot date a reference", "RecentDocs / 0"):
                    self.assertIn(text, record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.assertTrue(row.evaluate("e=>e===document.activeElement"))
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.select_option("#combinedForm select[name=kind]", "RecentDocs", force=True)
                page.press("#combinedRun:enabled", "Enter")
                entries = page.locator("#combinedRows details").filter(has_text="MRU 1 of 1")
                entries.nth(1).locator("summary").press("Enter")
                entries.nth(1).locator(".mergeEvidence").wait_for()
                self.assertIn("RecentDocs order", entries.nth(1).inner_text())
                self.assertTrue(entries.nth(1).evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_registry_paging_and_key_clock(self):
        from strata import timeline

        with closing(self.browser.new_page(viewport={"width": 320, "height": 480})) as page, patch.object(timeline, "PAGE_SIZE", 1):
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url)
            self.navigate(page, "registry")
            page.press("#regNext:visible:enabled", "Enter")
            page.wait_for_selector("#regBack:enabled")
            self.assertTrue(page.locator("#regCount").evaluate("""e=>{
                const b=e.getBoundingClientRect();
                return document.activeElement===e && e.contains(document.elementFromPoint(
                    b.left+b.width/2,b.top+b.height/2));
            }"""))
            clock = page.locator("#regRows .regTime")
            self.assertIn(clock.get_attribute("title"), clock.inner_text())
            self.assertTrue(clock.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_task_paging_respects_focus_changes_while_loading(self):
        from strata import tasks

        with closing(self.browser.new_page(viewport={"width": 390, "height": 640})) as page, patch.object(tasks, "PAGE_SIZE", 1):
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url)
            self.navigate(page, "tasks")
            page.wait_for_selector("#taskNext:enabled")

            def move_focus(route):
                page.focus("#taskSearch")
                route.fallback()

            page.route("**/tasks?**offset=1", move_focus, times=1)
            page.press("#taskNext", "Enter")
            page.wait_for_selector("#taskPrev:enabled")
            self.assertTrue(page.locator("#taskSearch").evaluate("e=>e===document.activeElement"))
            page.press("#taskPrev", "Enter")
            page.wait_for_selector("#taskPrev:disabled")
            page.wait_for_selector("#taskRows [data-group]:focus")
            page.keyboard.press("Enter")
            page.wait_for_selector("#taskRows [data-record]")
            page.press("#taskBack", "Enter")
            page.wait_for_selector("#taskRows [data-group]:focus")

    def test_journal_source_clocks(self):
        from strata.sample_unix import JOURNAL_BOOT, journal_reading, put

        folder = self.case_file.parent / "source-clocks"
        raw = (b"_SOURCE_REALTIME_TIMESTAMP=1735689602000001\n" + journal_reading(1735689600000000, 5)
               + b"_SOURCE_REALTIME_TIMESTAMP=1735689601000000\n" + journal_reading(1735689601000001, None)
               + b"_SOURCE_REALTIME_TIMESTAMP=1735689600123456\n" + journal_reading(None, 7)
               + b"_SOURCE_REALTIME_TIMESTAMP=1\n_SOURCE_REALTIME_TIMESTAMP=2\n" + journal_reading(5, 8))
        put(folder, "journal.export", raw)
        path = folder.with_suffix(".sqlite")
        source, = case.build(folder, path)["sources"]
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 900})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(url)
                self.navigate(page, "clock")
                page.wait_for_selector('#clockJournal[aria-pressed="true"]')
                page.press("#clockOrigin", "Enter")
                page.wait_for_selector('#clockJSON[href*="scope=journal-source"]')
                self.assertEqual(page.get_attribute("#clockOrigin", "aria-pressed"), "true")
                rows = page.locator("#clockRows")
                self.assertIn("2 comparable", page.inner_text("#clockCounts"))
                self.assertEqual(rows.locator("[data-clock-interval]").count(), 2)
                self.assertEqual(rows.locator("[data-clock-record]").count(), 4)
                for text in ("-2.000001", "+0.000001", "Missing", "Repeated"):
                    self.assertIn(text, rows.inner_text())
                page.fill("#clockHost", "JOURNAL")
                page.fill("#clockBoot", JOURNAL_BOOT)
                page.fill("#clockMinimum", "2.000001")
                page.press("#clockDirection+.ftChoice", "Enter")
                page.keyboard.press("n")
                page.keyboard.press("Enter")
                page.wait_for_selector('#clockCSV[href*="direction=negative"][href*="scope=journal-source"]')
                self.assertEqual(rows.locator(".clockEntry").count(), 1)
                rows.locator("summary").press("Enter")
                for text in (source["sha256"], JOURNAL_BOOT, "Entry 1", "1735689602000001",
                             "_SOURCE_REALTIME_TIMESTAMP", "__REALTIME_TIMESTAMP"):
                    self.assertIn(text, rows.inner_text())
                self.assertNotIn("OMIT_TOKEN", page.inner_text("body"))
                self.assertTrue(page.locator("#clockView").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as event:
                        page.press("#clock"+fmt, "Enter")
                    payload = event.value.path().read_bytes()
                    self.assertIn(b"-2.000001", payload)
                    self.assertIn(source["sha256"].encode(), payload)
                    self.assertNotIn(b"OMIT_TOKEN", payload)
                    self.assertNotIn(b"+0.000001", payload)
                rows.locator("[data-clock-record]").press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("Entry 1", page.inner_text("#record"))
                page.keyboard.press("Escape")
                rows.locator("[data-clock-interval]").press("Enter")
                page.wait_for_selector("#chronology")
                start, end = [page.input_value("#filters [name="+key+"]") for key in ("start", "end")]
                self.assertEqual(start[:16], "2025-01-01T00:00")
                self.assertEqual(end, "2025-01-01T00:00:02")
                self.navigate(page, "clock")
                page.press("#clockJournal", "Enter")
                page.wait_for_selector('#clockJournal[aria-pressed="true"]')
                self.assertTrue(page.is_hidden("#clockOriginIntro"))
                self.assertEqual(page.input_value("#clockBoot"), "")

    def test_journal_sequences(self):
        import csv
        import io
        import json
        from tests.test_journal_sequences import BOOT, ID, pair

        native, exported = pair(self.case_file.parent)
        url = self.base + self.app.register(exported)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 910})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "boots")
                group = page.locator(".journalGroup").filter(has_text=BOOT[:12].upper())
                group.locator("[data-journal-group]").press("Enter")
                readings = page.locator(".journalEntry")
                readings.nth(2).wait_for()
                self.assertIn(ID.upper(), readings.first.inner_text())
                self.assertIn(str(2**64-1), readings.nth(1).inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                readings.first.locator("button").press("Enter")
                page.wait_for_selector("#record[open]")
                for label in ("Export sequence", "Sequence number offset", "Sequence ID offset", ID.upper()):
                    self.assertIn(label, page.inner_text("#record"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(native))
                page.press("#combinedPath", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.locator("#investigation summary").first.press("Enter")
                picker = page.get_by_role("combobox", name="Review", exact=True)
                picker.press("Enter")
                picker.fill("systemd seqnum")
                picker.press("Enter")
                self.assertEqual(page.input_value("#traceMode"), "journal-sequences")
                self.assertTrue(page.is_enabled("#traceStart"))
                page.press("#traceRun", "Enter")
                rows = page.locator("#traceRows .interfaceRow")
                rows.nth(5).wait_for()
                self.assertEqual(rows.count(), 6)
                self.assertIn("1 entry with conflicting readings", page.inner_text("#traceCoverage"))
                self.assertIn("Readings agree", rows.first.inner_text())
                self.assertIn("Boot ID, Reception", rows.nth(2).inner_text())
                self.assertIn("Undated", rows.nth(4).inner_text())
                self.assertIn(str(2**64-1), rows.nth(4).inner_text())
                self.assertIn("Unassigned", rows.last.inner_text())
                self.assertEqual(rows.last.locator("button").count(), 0)
                rows.nth(2).locator("summary").press("Enter")
                for label in ("Boot ID", "Recorded timestamp", "Source SHA-256", "Record locator"):
                    self.assertIn(label, rows.nth(2).inner_text())
                for node in [rows.nth(2), *rows.locator("summary").all()]:
                    self.assertTrue(node.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.nth(2).locator(".uuidCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="2 records").wait_for()
                self.assertEqual(page.input_value("#traceValue").lower(), ID+":2")
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#trace"+fmt, "Enter")
                    data = download.value.path().read_bytes()
                    records = (json.loads(data)["records"] if fmt == "JSON" else
                               list(csv.DictReader(io.StringIO(data.decode("utf-8-sig")))))
                    self.assertEqual(len(records), 2)
                    self.assertIn("index slot", records[0]["locator"])
                    self.assertIn("Entry 2 · byte offset", records[1]["locator"])
                    self.assertIn(b"Boot ID, Reception", data)
                    self.assertNotIn(b"OMIT_", data)
                rows.first.locator("summary").press("Enter")
                rows.first.locator(".uuidCompare").press("Enter")
                page.locator("#inventoryTitle").filter(has_text="5 records").wait_for()
                self.assertEqual(page.input_value("#traceValue").lower(), ID)

    def test_journal_boot_groups(self):
        from strata import boots, sample_journal
        from strata.sample_unix import JOURNAL_BOOT, JOURNAL_CLOCKS, journal_reading, put

        folder = self.case_file.parent / "boot-groups"
        put(folder, "archive.journal", sample_journal.build(compact=True)[0])
        put(folder, "journal.export", JOURNAL_CLOCKS + journal_reading(5, 2**64-1, None))
        put(folder, "previous.journal-export", journal_reading(10, 3, JOURNAL_BOOT))
        path = folder.with_suffix(".sqlite")
        sources = case.build(folder, path, title="Journal review")["sources"]
        sha = next(s["sha256"] for s in sources if s["path"].endswith("journal.export"))
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 920})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "boots")
                groups = page.locator(".journalGroup")
                groups.nth(3).wait_for()
                self.assertEqual(page.get_attribute("#bootJournal", "aria-pressed"), "true")
                self.assertIn("8 entries", page.inner_text("#bootCounts"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.fill("#journalBoot", "0"*32)
                page.press("#journalBoot", "Enter")
                page.wait_for_selector("#bootError:not(:empty)")
                self.assertTrue(page.is_hidden("#bootExports"))
                page.fill("#journalBoot", JOURNAL_BOOT.upper())
                page.press("#journalBoot", "Enter")
                page.wait_for_selector('#bootJSON[href*="boot='+JOURNAL_BOOT.upper()+'"]')
                self.assertEqual(groups.count(), 2)
                group = groups.filter(has_text=sha)
                group.locator('[data-bound="latest"]').press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("Entry 2", page.inner_text("#record"))
                self.assertIn("1735689604123457", page.inner_text("#record"))
                page.keyboard.press("Escape")
                group.locator("summary").press("Enter")
                self.assertIn(sha, group.inner_text())
                self.assertIn("1 undated", group.inner_text())
                with patch.object(boots, "PAGE_SIZE", 2):
                    group.locator("[data-journal-group]").press("Enter")
                    page.wait_for_selector('#bootCSV[href*="scope=journal-entries"]')
                    self.assertIn("1735689600123456", page.inner_text("#bootRows"))
                    self.assertTrue(page.locator("#bootStatus").evaluate("e=>e===document.activeElement"))
                    page.press("#bootNext:enabled", "Enter")
                    page.wait_for_selector("#bootPrev:enabled")
                    self.assertIn("Undated", page.inner_text("#bootRows"))
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                    for fmt in ("CSV", "JSON"):
                        with page.expect_download() as download:
                            page.press("#boot"+fmt, "Enter")
                        payload = download.value.path().read_bytes()
                        for value in (sha, "1735689600123456", "4000000"):
                            self.assertIn(value.encode(), payload)
                        self.assertNotIn(b"OMIT_TOKEN", payload)
                        self.assertNotIn(b"previous.journal-export", payload)
                    page.locator(".journalEntry button").last.press("Enter")
                    page.wait_for_selector("#record[open]")
                    self.assertIn("Entry 4", page.inner_text("#record"))
                    page.keyboard.press("Escape")
                    page.press("#journalBack", "Enter")
                    page.wait_for_selector("[data-journal-group]:focus")
                page.press("#journalMissing", "Space")
                page.wait_for_selector('#bootCSV[href*="boot=missing"]')
                self.assertEqual(groups.count(), 1)
                groups.locator("[data-journal-group]").press("Enter")
                page.wait_for_selector(".journalEntry")
                self.assertIn(str(2**64-1), page.inner_text("#bootRows"))
                page.press("#bootWindows", "Enter")
                page.wait_for_selector('#bootJSON[href*="scope=all"]')
                self.assertTrue(page.is_hidden("#journalFilter"))
                self.assertNotIn("boot=", page.get_attribute("#bootJSON", "href"))

    def test_journal_elapsed_clocks(self):
        from strata.sample_unix import JOURNAL_BOOT, JOURNAL_CLOCKS, put

        folder = self.case_file.parent / "journal-clocks"
        put(folder, "journal.export", JOURNAL_CLOCKS)
        path = folder.with_suffix(".sqlite")
        source, = case.build(folder, path)["sources"]
        url = self.base + self.app.register(path)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 900})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "clock")
                rows = page.locator("#clockRows")
                rows.locator(".clockEntry").nth(2).wait_for()
                self.assertEqual(page.get_attribute("#clockJournal", "aria-pressed"), "true")
                self.assertIn("Suspend", page.inner_text("#clockJournalIntro"))
                for text in ("+3.000001", "-2.000002", "Unresolved reception time", "Monotonic 1.000001 s"):
                    self.assertIn(text, rows.inner_text())
                page.fill("#clockBoot", "0"*32)
                page.press("#clockBoot", "Enter")
                page.wait_for_selector('#clockBoot[aria-invalid="true"]')
                self.assertTrue(page.locator("#clockExports").is_hidden())
                page.fill("#clockBoot", JOURNAL_BOOT)
                page.fill("#clockMinimum", "2.000002")
                page.press("#clockDirection+.ftChoice", "Enter")
                page.keyboard.press("n")
                page.keyboard.press("Enter")
                page.wait_for_selector('#clockCSV[href*="direction=negative"][href*="scope=journal"]')
                self.assertEqual(rows.locator(".clockEntry").count(), 1)
                rows.locator("summary").press("Enter")
                for text in (source["sha256"], JOURNAL_BOOT, "Entry 2", "Entry 3", "1735689603123456"):
                    self.assertIn(text, rows.inner_text())
                self.assertTrue(page.locator("#clockView").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as event:
                        page.press("#clock"+fmt, "Enter")
                    payload = event.value.path().read_bytes()
                    self.assertIn(b"-2.000002", payload)
                    self.assertIn(source["sha256"].encode(), payload)
                    self.assertNotIn(b"OMIT_TOKEN", payload)
                    self.assertNotIn(b"+3.000001", payload)
                rows.locator('[data-clock-marker="current"]').press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("Entry 3", page.inner_text("#record"))
                page.keyboard.press("Escape")
                page.press("#clockLinux", "Enter")
                page.wait_for_selector('#clockJSON[href*="scope=wtmp"]')
                self.assertTrue(page.locator("#clockBoot").is_hidden())
                self.assertNotIn("boot=", page.get_attribute("#clockJSON", "href"))
                page.press("#clockJournal", "Enter")
                rows.locator("[data-clock-interval]").nth(1).press("Enter")
                page.wait_for_selector("#chronology")
                start, end = [page.input_value("#filters [name="+key+"]") for key in ("start", "end")]
                self.assertTrue(start and start < end)

    def test_gzip_log_coordinates(self):
        from tests.test_gzip_logs import packed
        from strata.sample_unix import CLOCK_PAIR, put

        folder = self.case_file.parent / "rotations"
        put(folder, "var/log/wtmp.2.gz", packed(CLOCK_PAIR))
        put(folder, "var/log/wtmp.3.gz", packed(CLOCK_PAIR)[:-4])
        dest = folder.with_suffix(".sqlite")
        case.build(folder, dest)
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 900})) as page:
                errors = []
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "coverage")
                family = page.locator("#families details").filter(has_text="wtmp.3.gz")
                family.locator("summary").press("Enter")
                family.get_by_text("Incomplete gzip member", exact=False).wait_for()
                self.assertIn("Byte offsets refer to the decoded log", family.inner_text())
                self.assertIn("No records indexed", family.inner_text())
                self.assertTrue(family.locator(".sources").evaluate("e=>e.scrollHeight<=e.clientHeight+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                self.navigate(page, "clock")
                rows = page.locator("#clockRows")
                rows.locator(".clockEntry summary").press("Enter")
                self.assertIn("Gzip · decoded log · Record 2 · byte offset 384", rows.inner_text())
                self.assertTrue(rows.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                rows.locator('[data-clock-marker="current"]').press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                self.assertIn("Decoded SHA-256", record.inner_text())
                self.assertIn("Original gzip file", record.inner_text())
                self.assertNotIn("OMIT_", record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertFalse(errors)

    def test_linux_clock_markers_and_interval(self):
        from strata.sample_unix import CLOCK_PAIR, put, wtmp

        folder = self.case_file.parent / "accounting"
        put(folder, "var/log/wtmp.1", CLOCK_PAIR + wtmp(3, 0))
        case_file = folder.with_suffix(".sqlite")
        case.build(folder, case_file)
        url = self.base + self.app.register(case_file)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 900})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                page.wait_for_selector("#caseTitle")
                self.navigate(page, "clock")
                rows = page.locator("#clockRows")
                rows.locator(".clockEntry").nth(1).wait_for()
                self.assertEqual(page.get_attribute("#clockLinux", "aria-pressed"), "true")
                self.assertIn("Unpaired NEW_TIME", rows.inner_text())
                self.assertIn("Unresolved", rows.inner_text())
                self.assertIn("No marker", rows.inner_text())
                self.assertIn("-300.000001", rows.inner_text())
                self.assertIn("import warnings", page.inner_text("#clockNotices"))
                page.fill("#clockMinimum", "300.000001")
                page.wait_for_selector('#clockCSV[href*="minimum=300.000001"]')
                self.assertIn("scope=wtmp", page.get_attribute("#clockJSON", "href"))
                self.assertEqual(rows.locator(".clockEntry").count(), 1)
                rows.locator("summary").press("Enter")
                for marker in ("Record 2 · byte offset 384", "123455 µs", "SHA-256"):
                    self.assertIn(marker, rows.inner_text())
                self.assertTrue(page.locator("#clockView").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                rows.locator('[data-clock-marker="current"]').press("Enter")
                page.wait_for_selector("#record[open]")
                self.assertIn("NEW_TIME", page.inner_text("#record"))
                self.assertIn("byte offset 384", page.inner_text("#record"))
                page.keyboard.press("Escape")
                page.press("#clockWindows", "Enter")
                page.wait_for_selector("#clockRows .clockEmpty")
                self.assertNotIn("wtmp", page.get_attribute("#clockJSON", "href"))
                page.press("#clockLinux", "Enter")
                rows.locator("[data-clock-interval]").press("Enter")
                page.wait_for_selector("#chronology")
                start, end = [page.input_value("#filters [name="+key+"]") for key in ("start", "end")]
                self.assertTrue(start and start < end)

    def test_clock_citations_are_keyboard_accessible_and_wrap(self):
        from strata import clock

        with closing(manager.readonly(self.case_file)) as db:
            event = clock.page(db, {})["records"][0]
        with closing(self.browser.new_page(viewport={"width": 320, "height": 740})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url)
            self.navigate(page, "clock")
            source = page.locator("#clockRows .eventCitation").first
            source.locator("summary").press("Space")
            self.assertTrue(source.evaluate("e=>e.open && e.querySelector('summary')===document.activeElement"))
            for key in ("provider", "channel", "computer", "locator", "sha256", "time", "previous_raw", "current_raw"):
                self.assertIn(event[key], source.inner_text())
            self.assertTrue(page.locator("#clockView").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
            self.assertTrue(source.locator("code").evaluate_all("xs=>xs.every(e=>e.scrollWidth<=e.clientWidth+1)"))

    def test_shutdown_clock_timeline_pivot(self):
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 900})) as page:
                errors = []
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(10000)
                page.goto(self.url)
                self.navigate(page, "timeline")
                page.select_option("#timeScope", "undated", force=True)
                self.navigate(page, "boots")
                page.fill("#bootComputer", "other")
                page.wait_for_selector('#bootJSON[href*="computer=other"]')
                panel = page.locator("#shutdownClocks")
                self.assertIn("Registry ShutdownTime · 1 value", panel.inner_text())
                self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.press("#shutdownReview", "Enter")
                page.wait_for_selector("#kind+.ftChoice:focus")
                self.assertEqual(page.input_value("#timeScope"), "")
                self.assertEqual(page.input_value("#kind"), "Windows shutdown clock")
                rows = page.locator("#results button.event")
                rows.first.wait_for()
                self.assertEqual(rows.count(), 1)
                self.assertIn("ControlSet001", rows.first.inner_text())
                self.assertEqual(rows.first.inner_text().count("Replayed"), 1)
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                rows.first.press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                for marker in ("11:30:02.2345678Z", "11:30:03.0000000Z", "Key last write FILETIME",
                               "Data offset in hive view", "Main hive SHA-256", "Recovered hive SHA-256"):
                    self.assertIn(marker, record.inner_text())
                self.assertTrue(page.is_hidden("#bootPivot"))
                self.assertTrue(page.is_hidden("#pivot"))
                self.assertTrue(page.is_hidden("#programPivot"))
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.press("#context", "Enter")
                page.wait_for_selector('#csv[href*="start="]')
                self.assertEqual(page.input_value("#kind"), "")
                self.assertIn("ShutdownTime", page.inner_text("#results"))
                self.assertGreater(rows.count(), 1)
                self.assertFalse(errors)

    def test_boot_source_and_filter_keyboard(self):
        from strata import boots

        with closing(manager.readonly(self.case_file)) as db:
            event = boots.page(db, {"scope": "stop"})["records"][0]
        with closing(self.browser.new_page(viewport={"width": 320, "height": 740})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url + "#record=" + str(event["id"]))
            page.press("#bootPivot:visible", "Enter")
            page.wait_for_selector("#bootFocus:focus")
            with patch.object(boots, "PAGE_SIZE", 1):
                page.set_viewport_size({"width": 320, "height": 410})
                page.press('[data-boot-scope="all"]', "Enter")
                page.wait_for_selector("#bootNext:enabled")
                page.press("#bootNext", "Enter")
                page.wait_for_selector("#bootPrev:enabled")
                self.assertTrue(page.locator("#bootStatus").evaluate("""e=>{
                    const r=e.getBoundingClientRect();
                    return e===document.activeElement && e.contains(document.elementFromPoint(
                        r.left+r.width/2, r.top+r.height/2));
                }"""))
            page.press('[data-boot-scope="service"]', "Enter")
            page.wait_for_selector('#bootJSON[href*="scope=service"]')
            selected = page.locator('[data-boot-record="selected"]')
            source = selected.locator("..")
            source.locator("summary").press("Space")
            for key in ("computer", "locator", "sha256", "time"):
                self.assertIn(event[key], source.inner_text())
            self.assertTrue(page.locator("#bootView").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
            selected.press("Enter")
            page.wait_for_selector("#record[open]")
            page.keyboard.press("Escape")
            self.assertTrue(selected.evaluate("e=>e===document.activeElement"))
            page.press("#bootClearAnchor", "Enter")
            page.wait_for_selector("#bootComputer:focus")

    def test_session_to_pid_preserves_source_fields_and_keyboard_return(self):
        from strata import sessions

        with closing(manager.readonly(self.case_file)) as db:
            groups = sessions.page(db, {})["records"]
            index, group = next((i, g) for i, g in enumerate(groups) if g["processes"])
            rows = sessions.page(db, {"group": group["id"]})["records"]
            pos, event = next((i, r) for i, r in enumerate(rows) if r["kind"] == "process")
        with closing(self.browser.new_page(viewport={"width": 390, "height": 750})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url)
            self.navigate(page, "sessions")
            item = page.locator(".sessionGroup").nth(index)
            self.assertEqual(item.locator("bdi").first.evaluate("e=>getComputedStyle(e).whiteSpace"), "break-spaces")
            item.press("Enter")
            page.press("#sessionBack", "Enter")
            page.wait_for_selector(".sessionGroup:focus")
            self.assertTrue(item.evaluate("e=>e===document.activeElement"))
            item.press("Enter")
            source = page.locator(".sessionSource").nth(pos)
            for panel in ("#sessionView", "#pidView"):
                source.locator("summary").press("Space")
                for value in ("Case row", event["computer"], event["locator"], event["sha256"]):
                    self.assertIn(value, source.inner_text())
                self.assertTrue(page.locator(panel).evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                if panel == "#sessionView":
                    source.locator("[data-session-record]").press("Enter")
                    page.press("#pidPivot:visible", "Enter")
                    source = page.locator(".pidChosen .pidSource")

    def test_transfer_clock_coverage_and_filename_lead_at_narrow_width(self):
        with closing(manager.readonly(self.case_file)) as db:
            row, = db.execute("SELECT id FROM events WHERE action='Upload completed'").fetchone()
            source, = [s for s in case.summary(db)["sources"] if s["kind"] == "Cloud transfers"]
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url)
            self.navigate(page, "coverage")
            page.locator("#families summary").filter(has_text="Cloud transfers").press("Enter")
            card = page.locator(".clockSource").filter(has_text=source["sha256"])
            self.assertIn("Inferred UTC 2", card.inner_text())
            self.assertTrue(card.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
            self.navigate(page, "relationships")
            page.fill("#relID", str(row))
            page.press("#relID", "Enter")
            page.press("#relFocus .reviewSource summary", "Enter")
            ref = page.locator("#relFocus .reviewSource")
            for label in ("Client filename only", "Year evidence 2", "Client callback", source["sha256"]):
                self.assertIn(label, ref.inner_text())
            self.assertTrue(ref.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
            page.press("#relKeys button", "Enter")
            page.wait_for_selector("#relStatus:focus")
            page.locator("#relRows [data-follow]").first.press("Enter")
            page.wait_for_selector("#relLink")
            self.assertIn("lead only", page.locator("#relLink").inner_text())
            for selector in ("#relLink bdi", "#relKeys bdi", "#relFocus>div:nth-child(2) bdi"):
                label = page.locator(selector).first
                label.evaluate("e=>e.textContent='A   B'")
                self.assertEqual(label.inner_text(), "A   B")
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_replayed_service_citation_at_narrow_width(self):
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url)
            self.navigate(page, "indicators")
            page.fill("#iocText", "service,ExampleService")
            page.press("#iocForm [type=submit]", "Enter")
            source = page.locator(".iocSample .reviewSource").filter(has_text="Main hive SHA-256")
            summary = source.locator("summary")
            summary.press("Enter")
            self.assertTrue(summary.evaluate("e=>e.matches(':focus-visible')"))
            for value in ("Replayed", "Fields differ", "Automatic", "Configuration only", "SYSTEM.LOG1"):
                self.assertIn(value, source.inner_text())
            hashes = source.locator("dt").filter(has_text="SHA-256")
            self.assertEqual(hashes.count(), 3)
            digests = hashes.evaluate_all("labels=>labels.map(e=>e.nextElementSibling.innerText)")
            self.assertEqual(len(set(digests)), 3)
            for digest in digests:
                self.assertRegex(digest, "^[0-9a-f]{64}$")
            self.assertTrue(source.evaluate("""e=>[e,...e.querySelectorAll('dd,dt')].every(
                node=>node.scrollWidth<=node.clientWidth+1) && document.documentElement.scrollWidth<=innerWidth+1"""))
            self.navigate(page, "programs")
            page.locator("#programRows button[data-item]").filter(has_text="example.exe").first.press("Enter")
            program = page.locator(".programObservation .reviewSource").filter(has_text="Main hive SHA-256")
            program.locator("summary").press("Enter")
            self.assertIn("ExampleService", program.inner_text())
            for digest in digests:
                self.assertIn(digest, program.inner_text())

    def test_relationship_startup_warning_and_focus_at_narrow_width(self):
        from tests.test_boot_paths import HOST, process
        from tests.test_connections import event, write_case
        marker = event("Security-Auditing", 4608, 8)
        rows = {1: process(1), 2: process(2), 3: process(9), 4: marker, 5: dict(marker, time=None)}
        path = write_case(self.case_file.parent / "links.sqlite", HOST, rows)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.base + self.app.register(path))
            self.navigate(page, "relationships")
            page.fill("#relID", "1")
            page.press("#relID", "Enter")
            page.locator("#relKeys button").filter(has_text="Process GUID").press("Enter")
            status = page.locator("#relStatus:focus")
            status.wait_for(timeout=5000)
            self.assertIn("excluded 1 process GUID match ", status.inner_text())
            self.assertIn("undated startup", status.inner_text())
            self.assertTrue(status.evaluate("""e=>{
                const r=e.getBoundingClientRect();
                return r.top>=0 && r.bottom<=innerHeight && e.scrollWidth<=e.clientWidth+1;
            }"""))
            page.press('#relRows [data-follow="2"]', "Enter")
            page.wait_for_selector("#relFocus:focus")
            self.assertIn("undated startup", page.locator("#relLink").inner_text())

    def test_connection_summary_preserves_account_spacing_and_wraps(self):
        from tests.test_connections import CLIENT, SERVER, winrm, write_case

        client, server = winrm()
        name = "Review  " + "字" * 50
        server[41]["data"]["TargetUserName"] = name
        account = server[42]["data"]["User"] = "LAB\\" + name
        root = self.case_file.parent
        url = self.base + self.app.register(write_case(root / "client.sqlite", CLIENT, client))
        peer = write_case(root / "server.sqlite", SERVER, server)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 620})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(url)
            self.navigate(page, "connections")
            page.fill("#pairPath", str(peer))
            page.press("#pairRun", "Enter")
            title = page.locator(".pairRow summary")
            self.assertEqual(title.locator("bdi").inner_text(), account)
            title.press("Enter")
            self.assertIn(account, page.locator(".pairSides").inner_text())
            self.assertTrue(page.locator("#comparison").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_rdp_summary_keeps_utc_separate_from_account_support(self):
        from tests.test_connections import ACCOUNT, CLIENT, SERVER, rdp, write_case

        client, server = rdp()
        domain, user = ACCOUNT.split("\\")
        server[22]["data"].update(EventXML_User=user, EventXML_DomainName=domain)
        root = self.case_file.parent
        url = self.base + self.app.register(write_case(root / "client.sqlite", CLIENT, client))
        peer = write_case(root / "server.sqlite", SERVER, server)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 600})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(url)
            self.navigate(page, "connections")
            page.fill("#pairPath", str(peer))
            page.press("#pairRun", "Enter")
            page.wait_for_selector("#pairSummary:focus")
            page.fill("#pairSearch", ACCOUNT)
            row = page.locator(".pairRow summary")
            self.assertEqual(row.locator("bdi").inner_text(), ACCOUNT)
            self.assertIn("1149 · Domain conflict", row.inner_text())
            self.assertEqual(row.locator("time").text_content(), client[12]["time"])
            self.assertTrue(row.evaluate("""e=>[e,...e.children].every(n=>n.scrollWidth<=n.clientWidth+1)"""))

    def test_competing_sessions_keyboard_and_pagination(self):
        from tests.test_connections import CLIENT, SERVER, winrm, write_case
        client, server = winrm()
        server[88] = dict(server[43], time=client[32]["time"])
        client.update({i: client[32] for i in range(100, 125)})
        root = self.case_file.parent
        url = self.base + self.app.register(write_case(root / "client.sqlite", CLIENT, client))
        peer = write_case(root / "server.sqlite", SERVER, server)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 750})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(url)
            self.navigate(page, "connections")
            page.fill("#pairPath", str(peer), timeout=5000)
            page.press("#pairRun", "Enter")
            page.press("#pairMoreGaps", "Enter", timeout=5000)
            last = page.locator(".pairGap").last
            self.assertEqual(page.locator(".pairGap").count(), 26)
            self.assertTrue(last.locator("strong:focus").is_visible())
            conflict = last.locator(".pairConflict").filter(has_text="after the shell")
            self.assertIn("26 competing client events", conflict.inner_text())
            conflict.locator("summary").press("Space")
            conflict.locator(".pairToggle").first.press("Enter", timeout=3000)
            self.assertIn("Locator", conflict.locator(".pairSourceDetails").first.inner_text())
            self.assertEqual(conflict.locator('[data-side="server"]').count(), 3)
            self.assertTrue(page.locator("#comparison").evaluate("e => e.scrollWidth <= e.clientWidth + 1"))

    def test_combined_status_stays_visible_without_taking_focus_back(self):
        from strata import timeline

        with closing(self.browser.new_page(viewport={"width": 320, "height": 410})) as page, patch.object(timeline, "PAGE_SIZE", 1):
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url)
            self.navigate(page, "combined")
            page.fill("#combinedPath", str(self.other))
            page.press("#combinedAdd", "Enter")
            page.press("#combinedRun:enabled", "Enter")
            status = page.locator("#combinedStatus")

            def check_focus():
                self.assertTrue(status.evaluate("""e=>{
                    const b=e.getBoundingClientRect();
                    return document.activeElement===e && e.contains(document.elementFromPoint(
                        b.left+b.width/2,b.top+b.height/2));
                }"""))

            page.wait_for_selector("#combinedNext:visible:enabled")
            check_focus()
            page.press("#combinedNext", "Enter")
            page.wait_for_selector("#combinedPrev:visible:enabled")
            check_focus()

            def move_focus(route):
                page.focus("#combinedControls > summary")
                route.fallback()

            page.route("**/combined?**", move_focus, times=1)
            page.press("#combinedPrev", "Enter")
            page.wait_for_selector("#combinedPrev:visible:disabled")
            self.assertTrue(page.locator("#combinedControls > summary").evaluate("e=>document.activeElement===e"))
            page.keyboard.press("Enter")
            page.fill("#combinedForm input[name=q]", "absent" * 12)
            page.press("#combinedRun:enabled", "Enter")
            status.filter(has_text="No records").wait_for()
            check_focus()
            self.assertTrue(page.locator("#combinedExports").is_hidden())

    def test_undated_filters_and_keyboard(self):
        with closing(self.browser.new_page(viewport={"width": 1100, "height": 740})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url)
            for tab, form, more, run, export in (
                    ("timeline", "#filters", "#eventFilters", "#filters [type=submit]", "#json"),
                    ("combined", "#combinedForm", "#combinedMore", "#combinedRun", "#combinedJson")):
                self.navigate(page, tab)
                if tab == "combined":
                    page.fill("#combinedPath", str(self.other))

                    def move_during_add(route):
                        page.focus("#combinedMore > summary")
                        route.fallback()

                    page.route("**/api/peer", move_during_add, times=1)
                    page.click("#combinedAdd")
                    page.wait_for_selector("#combinedRun:enabled")
                    self.assertTrue(page.locator("#combinedMore > summary").evaluate("e => e === document.activeElement"))
                page.press(more + " summary", "Enter")
                control = page.locator(form + " [name=time_scope] + .ftChoice")
                control.press("Enter")
                page.keyboard.press("End")
                page.keyboard.press("Enter")
                self.assertTrue(control.evaluate("e => e === document.activeElement"))
                for width in (1100, 390, 320):
                    page.set_viewport_size({"width": width, "height": 740})
                    self.assertTrue(page.locator(form).evaluate("e => e.scrollWidth <= e.clientWidth + 1"))
                page.click(run)
                link = page.locator(export + '[href*="time_scope=undated"]')
                link.wait_for()
                self.assertTrue(link.is_visible())

    def test_monthly_trigger_review_and_citations(self):
        from hashlib import sha256
        from tests.test_task_schedule import MONTHLY, definition

        root = self.case_file.parent / "monthly-review"
        tasks = root / "Windows" / "System32" / "Tasks"
        tasks.mkdir(parents=True)
        raw = definition(MONTHLY)
        digest = sha256(raw).hexdigest()
        (tasks / "Quarter").write_bytes(raw)
        (tasks / "Other").write_bytes(definition("<BootTrigger/>"))
        dest = root.with_suffix(".sqlite")
        case.build(root, dest)
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with self.subTest(width=width), closing(self.browser.new_page(
                    viewport={"width": width, "height": 900})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                page.goto(url)
                self.navigate(page, "tasks")
                groups = page.locator("#taskRows [data-group]")
                groups.nth(1).wait_for()
                page.fill("#taskSearch", "Week Last")
                page.press("#taskSearch", "Enter")
                page.locator('#taskJSON[href*="Week+Last"]').wait_for()
                self.assertEqual(groups.count(), 1)
                groups.first.press("Enter")
                plan = page.get_by_role("region", name="Configured triggers")
                plan.wait_for()
                items = plan.locator(".taskTrigger")
                self.assertEqual(items.count(), 2)
                self.assertIn("December, February", items.first.inner_text())
                self.assertIn("31, 1, Last", items.first.inner_text())
                self.assertIn("Trigger enabled · No", items.last.inner_text())
                self.assertIn("2, Last", items.last.inner_text())
                self.assertIn("Friday, Tuesday", items.last.inner_text())
                self.assertTrue(plan.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                page.press("#taskRows [data-record]", "Enter")
                page.wait_for_selector("#record[open]")
                for text in ("Configured trigger 2", "Week positions", "September", digest):
                    self.assertIn(text, page.inner_text("#record"))
                page.keyboard.press("Escape")
                for fmt in ("CSV", "JSON"):
                    with page.expect_download() as download:
                        page.press("#task"+fmt, "Enter")
                    payload = download.value.path().read_bytes()
                    for token in ("weeks_of_month", "days_of_month", "February", digest):
                        self.assertIn(token.encode(), payload)
                    self.assertNotIn(b"private-value", payload)
                    self.assertNotIn(b"BootTrigger", payload)

    def test_declared_task_uri_remains_distinct_at_narrow_width(self):
        from tests.test_task_import import BASE, definition

        root = self.case_file.parent
        folder = root / "scheduled"
        task_dir = folder / BASE
        task_dir.mkdir(parents=True)
        name = "Review   K"
        uri = "\\Review   K "
        (task_dir / name).write_bytes(definition(uri, r"C:\Tools\review.exe"))
        index = root / "scheduled.sqlite"
        case.build(folder, index)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.base + self.app.register(index))
            self.navigate(page, "tasks")
            page.press("#taskRows [data-group]", "Enter")
            warning = page.locator(".taskEntry .taskNotice")
            self.assertEqual(warning.locator("bdi").inner_text(), uri)
            self.assertIn("ends in a space", warning.inner_text())
            self.assertEqual(page.locator("#taskName").inner_text(), "\\" + name)
            self.assertIn("File path and URI differ", page.locator("#taskCaution").inner_text())
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_task_instance_counts_and_keyboard_return_at_narrow_width(self):
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url)
            self.navigate(page, "tasks")
            page.locator("#taskRows [data-group]").filter(has_text="Daily report").first.press("Enter", timeout=5000)
            button = page.locator(".taskEntry").filter(has_text="Task started").locator("[data-follow]").first
            button.press("Enter", timeout=5000)
            panel = page.locator("#taskInstanceReview")
            panel.wait_for(timeout=5000)
            self.assertEqual(panel.locator("dd").all_inner_texts(), ["1", "1", "0", "0", "0", "0", "0", "0"])
            self.assertEqual(page.locator("#taskRows .taskEntry").count(), 3)
            self.assertTrue(panel.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
            page.press("#taskClear:focus", "Enter", timeout=3000)
            page.wait_for_selector("#taskRows [data-follow]:focus", timeout=3000)
            self.assertTrue(button.evaluate("e=>e===document.activeElement"))
            self.assertTrue(panel.is_hidden())

    def test_task_queue_roles_and_collision_are_readable_at_narrow_width(self):
        from strata import sample_evtx
        from tests.test_task_activity import GUID, NAME, QUEUED
        from tests.test_session_evtx import LOGGED

        root = self.case_file.parent
        folder = root / "events"
        folder.mkdir()
        fields = [("TaskName", NAME), ("RunningTaskInstanceId", GUID)]
        rows = [(1, 324, fields + [("QueuedTaskInstanceId", QUEUED.lower())], LOGGED),
                (2, 324, fields + [("QueuedTaskInstanceId", GUID.strip("{}"))], LOGGED)]
        (folder / "Microsoft-Windows-TaskScheduler%4Operational.evtx").write_bytes(
            sample_evtx.generate(rows, scheduler=True))
        path = root / "queue.sqlite"
        case.build(folder, path)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.base + self.app.register(path))
            self.navigate(page, "tasks")
            page.press("#taskRows [data-group]", "Enter")
            row = page.locator(".taskEntry").filter(has_text="Record 1")
            row.wait_for()
            self.assertEqual(row.locator(".taskReference bdi").all_inner_texts(), [QUEUED.lower(), GUID])
            conflict = page.locator(".taskEntry").filter(has_text="Record 2")
            self.assertEqual(conflict.locator(".taskFollow").count(), 1)
            conflict.locator(".taskFollow").press("Enter")
            panel = page.locator("#taskInstanceReview")
            panel.wait_for()
            self.assertIn("same ID", panel.inner_text())
            self.assertEqual(panel.locator("dd").all_inner_texts(), ["0", "0", "0", "0", "0", "1", "2", "0"])
            self.assertTrue(page.locator("#taskView").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_task_process_verification_and_keyboard_return(self):
        with closing(manager.readonly(self.case_file)) as db:
            anchor, = db.execute("SELECT id FROM events WHERE action='Task process created'").fetchone()
            pid, sha = db.execute("""
                SELECT json_extract(details,'$.NewProcessId'),sha256 FROM events e
                JOIN sources s ON e.source_id=s.id WHERE action='Process created'
                AND json_extract(details,'$.NewProcessId') IS NOT NULL
                AND json_extract(details,'$.NewProcessName')=(
                    SELECT json_extract(details,'$.Path') FROM events WHERE id=?)""", (anchor,)).fetchone()
        with closing(self.browser.new_page(viewport={"width": 320, "height": 700})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url + "#record=" + str(anchor))
            panel = page.locator("#processComparison")
            candidate = panel.locator("[data-candidate]").first
            source = panel.locator("[data-candidate] + .reviewSource").first
            source.locator("summary").press("Enter")
            for value in (pid, sha, "NewProcessId"):
                self.assertIn(value, source.inner_text())
            self.assertTrue(panel.evaluate("e => e.scrollWidth <= e.clientWidth"))
            candidate.press("Enter")
            # The original button can still be focused while the record loads.
            panel.locator("button:focus", has_text="Return to Scheduler event").press("Enter")
            page.wait_for_selector("#processComparison [data-candidate]:focus")
            self.assertTrue(candidate.evaluate("e => e === document.activeElement"))

    def test_prefetch_slot_review(self):
        from tests.test_prefetch import compressed, sample as prefetch

        folder = self.case_file.parent / "slots"
        folder.mkdir()
        target = r"\Device\Demo\TRIAL.EXE"
        data = prefetch(runs=(2**64-1, 0, 116444736001234567), paths=(target, target))
        (folder / "Trial.exe-01020304.pf").write_bytes(compressed(data))
        dest = folder.with_suffix(".sqlite")
        source, = case.build(folder, dest)["sources"]
        url = self.base + self.app.register(dest)
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 870})) as page:
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(7000)
                page.goto(url)
                self.navigate(page, "coverage")
                page.locator("#families summary").filter(has_text="Prefetch").press("Enter")
                card = page.locator(".clockSource").filter(has_text=source["sha256"])
                card.wait_for()
                self.assertIn("1 dated · 1 undated", card.inner_text())
                self.assertIn("decoded offset 128", card.inner_text())
                self.assertTrue(card.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.navigate(page, "timeline")
                rows = page.locator("#results button.event")
                rows.nth(1).wait_for()
                self.assertIn("Slot 3", rows.first.inner_text())
                self.assertIn("Candidate path", rows.first.inner_text())
                self.assertNotIn(target, rows.first.inner_text())
                self.assertIn("Slot 1", rows.last.inner_text())
                self.assertIn("Outside supported UTC range", rows.last.inner_text())
                self.navigate(page, "programs")
                page.locator("#programRows button[data-item]").filter(has_text="Trial.exe").press("Enter")
                page.locator(".programObservation").nth(1).wait_for()
                page.press("#programClass + .ftChoice", "Enter")
                page.keyboard.press("End")
                page.keyboard.press("Enter")
                self.assertEqual(page.input_value("#programClass"), "Metadata")
                page.wait_for_selector('#programJson[href*="category=Metadata"]', state="attached")
                hit = page.locator(".programObservation")
                hit.locator("summary").press("Enter")
                for text in ("No UTC", "18446744073709551615", "decoded offset 128", "Decoded run count offset",
                             "MAM XPRESS Huffman", "Decoded path offset", "Matching entries", "One candidate",
                             "Path bytes (UTF-16LE)", "Verify execution independently", source["sha256"]):
                    self.assertIn(text, hit.inner_text())
                self.assertTrue(hit.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(hit.locator(".reviewSource dl").evaluate("""(dl, narrow) =>
                    [...dl.querySelectorAll('dt')].every(dt => {
                      const label=dt.getBoundingClientRect(), value=dt.nextElementSibling.getBoundingClientRect();
                      return narrow ? value.top >= label.bottom : Math.abs(label.top-value.top) <= 3;
                    })""", width == 320))
                hit.locator("button[data-observation]").press("Enter")
                record = page.locator("#record[open]")
                record.wait_for()
                self.assertIn("18446744073709551615", record.inner_text())
                self.assertIn(target, record.inner_text())
                self.assertIn("Decoded path offset", record.inner_text())
                self.assertTrue(record.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                page.keyboard.press("Escape")
                self.navigate(page, "combined")
                page.fill("#combinedPath", str(self.other))
                page.press("#combinedAdd", "Enter")
                page.wait_for_selector("#combinedRun:enabled")
                page.fill("#combinedForm [name=q]", "Trial.exe")
                page.press("#combinedRun:enabled", "Enter")
                merged = page.locator("#combinedRows details")
                merged.nth(1).wait_for()
                self.assertEqual(merged.count(), 2)
                self.assertIn("Slot 3", merged.first.inner_text())
                self.assertIn("Candidate path", merged.first.inner_text())
                self.assertIn("Outside supported UTC range", merged.last.inner_text())
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))

    def test_program_observations_and_counts(self):
        with closing(manager.readonly(self.case_file)) as db:
            name, when, locator, digest = db.execute(
                """SELECT p.name, p.time, e.locator, s.sha256 FROM program_index p
                   JOIN events e ON p.id=e.id JOIN sources s ON e.source_id=s.id
                   WHERE p.source='Security' AND p.time IS NOT NULL LIMIT 1""").fetchone()
        with closing(self.browser.new_page(viewport={"width": 320, "height": 750})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url)
            self.navigate(page, "programs")
            button = page.locator("#programRows button[data-item]").filter(has_text=name).first
            button.wait_for()
            button.locator(".programTotal").evaluate("e => e.firstChild.textContent = (2**46).toLocaleString()")
            title = button.locator(":scope > span").first
            self.assertGreater(title.bounding_box()["width"], 200)
            button.press("Enter")
            observation = page.locator(".programObservation").filter(has_text=locator).first
            self.assertEqual(observation.locator("time").text_content(), when)
            observation.locator("summary").press("Enter")
            self.assertIn(digest, observation.inner_text())
            self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), 320)
            page.press("#programBack", "Enter")
            page.wait_for_selector("button[data-item]:focus")

    def test_library_preview_limit_and_exact_spans(self):
        from strata import library

        root = self.case_file.parent
        folder = root / "clocks"
        folder.mkdir()
        (folder / "auth.log").write_bytes(
            b"2025-01-01T12:00:00Z lab sshd[11]: Accepted publickey for River from 192.0.2.9 port 2134 ssh2\n"
            b"2025-01-01T12:00:00.000000001Z lab sshd[12]: Failed password for River from 192.0.2.9 port 2134 ssh2\n")
        (folder / "etc").mkdir()
        (folder / "etc" / "hostname").write_bytes(b"lab.example\n")
        path = root / "clock.sqlite"
        case.build(folder, path, title="Linux clock review")
        before = path.read_bytes()
        recents = [{"path": str(path), "title": "Linux clock review"},
                   {"path": str(self.other), "title": "Second case"}]
        for width in (320, 1366):
            with closing(self.browser.new_page(viewport={"width": width, "height": 880})) as page, \
                    patch.object(self.app, "recent", return_value=recents):
                page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
                page.set_default_timeout(9000)
                with patch.object(library, "_metadata", side_effect=library._PreviewLimit):
                    page.goto(self.base)
                    message = page.locator("#caseInspector .libPreviewLimit")
                    message.wait_for()
                    self.assertIn("Refresh cases", message.inner_text())
                    self.assertIn("Preview limit", page.inner_text("#caseGrid"))
                    self.assertEqual(page.locator("#caseInspector table").count(), 0)
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                page.fill("#libSearch", "Linux clock")
                page.press("#libRefresh", "Enter")
                table = page.get_by_role("table", name="Indexed artifact ranges")
                table.wait_for()
                self.assertTrue(message.is_hidden())
                self.assertEqual(page.input_value("#libSearch"), "Linux clock")
                self.assertEqual(page.locator("#caseGrid [data-inspect]").count(), 1)
                row = table.locator("tbody tr").filter(has_text="Linux authentication")
                self.assertEqual(row.locator(".libTime").all_text_contents(),
                                 ["2025-01-01T12:00:00.0000000Z", "2025-01-01T12:00:00.000000001Z"])
                self.assertEqual(row.locator(".rangeLine").count(), 1)
                self.assertNotIn("unverified", row.inner_text())
                self.assertTrue(page.locator(".libScroll").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                if width == 1366:
                    self.assertTrue(table.locator("thead th").nth(1).evaluate(
                        "e=>getComputedStyle(e).whiteSpace==='nowrap'"))
                if width == 320:
                    self.assertTrue(row.locator(".libTime").evaluate_all(
                        "els=>els.every(e=>e.scrollWidth<=e.clientWidth+1 && e.clientHeight<24)"))
                page.fill("#libSearch", "")
                page.locator("#caseGrid [data-inspect]").first.press("ArrowDown")
                self.assertEqual(page.inner_text("#caseInspector h3"), "Second case")
                page.keyboard.press("ArrowUp")
                self.assertEqual(page.inner_text("#caseInspector h3"), "Linux clock review")
                page.press("#inspectOpen", "Enter")
                page.wait_for_selector("#timeline", state="attached")
        self.assertEqual(path.read_bytes(), before)

    def test_library_counts_and_toolbar_fit_beside_sidebar(self):
        from strata import library

        cards = library.browser_inventory(self.case_file.parent, self.app.recent())
        total = 2**53 + 1
        cards[0].update(serial="F" * 96, records=str(total))
        cards[0]["kinds"][0].update(n=str(total), issues=str(total))
        with closing(self.browser.new_page()) as page, patch.object(library, "browser_inventory", return_value=cards):
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.base)
            page.wait_for_selector("#caseGrid [data-inspect]")
            count = page.locator("#caseGrid .libRow:not(.libLabels) span:nth-child(3)").first
            self.assertEqual(count.text_content(), f"{total:,}")
            self.assertIn(f"{total:,}", page.locator(".libScroll").text_content())
            for width, zoom in ((320, 1), (390, 1), (1100, 1), (1120, 2), (1440, 1)):
                with self.subTest(width=width, zoom=zoom):
                    page.set_viewport_size({"width": width, "height": 780})
                    page.evaluate("z=>document.body.style.zoom=z", zoom)
                    self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth+1"))
                    self.assertTrue(page.locator("#quit").evaluate("e=>e.getBoundingClientRect().right<=innerWidth+1"))
                    self.assertTrue(count.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
                    self.assertTrue(page.locator(".libScroll").evaluate("e=>e.scrollWidth<=e.clientWidth+1"))

    def test_coverage_json_remains_available_when_filters_match_no_events(self):
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.url)
            self.navigate(page, "coverage")
            opener = page.locator(".logOpen[aria-label*='Security.evtx']").first
            opener.press("Enter")
            page.wait_for_selector("#logCSV:visible")
            page.fill("#logCode", "0")
            page.wait_for_selector("#logJSON[href*='event_id=0']:visible")
            self.assertTrue(page.locator("#logCSV").is_hidden())
            with page.expect_download() as report:
                page.press("#logJSON", "Enter")
            data = json.loads(report.value.path().read_bytes())
            self.assertEqual(data["filters"]["event_id"], "0")
            self.assertEqual(data["records"], [])
            self.assertEqual(data["source"]["sha256"], page.locator("#logSource code").text_content())
            self.assertTrue(page.locator("#logExplorer").evaluate("e => e.scrollWidth <= e.clientWidth + 1"))
            page.press("#logFilter button[type=reset]", "Enter")
            page.wait_for_selector("#logCSV:visible")
            page.press("#logBack", "Enter")
            self.assertTrue(opener.evaluate("e => document.activeElement === e"))

    def test_inventory_ranges(self):
        with closing(self.browser.new_page(viewport={"width": 390, "height": 750})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.base)
            row = page.locator("#caseInspector tbody tr").filter(has_text="USN Journal")
            row.wait_for()
            self.assertEqual(row.locator(".libTime").all_text_contents(), list(self.bounds))
            page.goto(self.url)
            self.navigate(page, "coverage")
            family = page.locator("#families > details > summary").filter(has_text="USN Journal")
            family.wait_for()
            self.assertEqual(family.locator("time").all_text_contents(), list(self.bounds))
            for width in (390, 720, 1100):
                with self.subTest(width=width):
                    page.set_viewport_size({"width": width, "height": 750})
                    self.assertTrue(family.locator(".total").is_visible())
                    self.assertTrue(family.evaluate("e => e.scrollWidth <= e.clientWidth"))
                    lines = family.locator(".badge").evaluate("""e => {
                        const range = document.createRange();
                        range.selectNodeContents(e);
                        return range.getClientRects().length;
                    }""")
                    self.assertEqual(lines, 1)

    def test_failed_logon_details_separate_the_requester_at_narrow_width(self):
        from tests.test_session_evtx import binary

        root = self.case_file.parent
        folder = root / "events"
        folder.mkdir()
        fields = [("SubjectUserName", "Operator"), ("SubjectLogonId", "0X000A"), ("Status", "0xc000006d")]
        (folder / "Security.evtx").write_bytes(binary(4625, fields).getvalue())
        path = root / "logons.sqlite"
        case.build(folder, path)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.base + self.app.register(path))
            self.navigate(page, "timeline")
            event = page.locator("#results .event")
            event.wait_for()
            self.assertIn("Target account unavailable", event.inner_text())
            self.assertIn("Status 0xc000006d", event.inner_text())
            self.assertNotIn("Operator", event.inner_text())
            event.press("Enter")
            page.wait_for_selector("#record[open]")
            text = page.locator("#content").text_content()
            for label in ("Failure details", "Requesting subject", "Operator", "0X000A", "attempt failed"):
                self.assertIn(label, text)
            self.assertTrue(page.locator("#content").evaluate("e=>e.scrollWidth<=e.clientWidth"))
            page.keyboard.press("Escape")
            self.assertTrue(event.evaluate("e=>e===document.activeElement"))

    def test_unusable_defender_clock_is_visible_in_timeline_and_leads(self):
        from strata import sample_evtx
        from tests.test_defender import CHANNEL, PROVIDER, STAMP, TOKEN

        root = self.case_file.parent
        folder = root / "events"
        folder.mkdir()
        invalid = STAMP.replace("-12T", "-30T")
        entries = [(1, 1116, [("Detection ID", TOKEN), ("Detection Time", invalid)], STAMP)]
        (folder / "Defender.evtx").write_bytes(sample_evtx.generate(entries, provider=PROVIDER, channel=CHANNEL))
        path = root / "clock.sqlite"
        case.build(folder, path)
        with closing(self.browser.new_page(viewport={"width": 320, "height": 548})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.set_default_timeout(5000)
            page.goto(self.base + self.app.register(path))
            self.navigate(page, "timeline")
            event = page.locator("#results .event")
            event.wait_for()
            self.assertIn("Unusable Defender", event.inner_text())
            event.press("Enter")
            page.wait_for_selector("#record[open]")
            self.assertIn(invalid, page.locator("#content").inner_text())
            page.keyboard.press("Escape")
            self.assertTrue(event.evaluate("e=>e===document.activeElement"))
            self.navigate(page, "leads")
            warning = page.locator(".leadEvidence .leadClockWarning")
            warning.wait_for()
            self.assertIn("Detection Time", warning.inner_text())
            self.assertIn(invalid, page.locator(".leadEvidence").inner_text())
            self.assertTrue(warning.evaluate("e=>e.scrollWidth<=e.clientWidth+1"))
            self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 320)

    def test_keyboard_focus_keeps_lead_citation_below_sticky_headings(self):
        with closing(self.browser.new_page()) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url)
            self.navigate(page, "leads")
            sample = page.locator(".leadItem details[open]").first
            sample.wait_for(timeout=8000)
            row = sample.locator(".leadEvidence").first
            for width in (320, 1180):
                page.set_viewport_size({"width": width, "height": 500})
                height = row.evaluate("e=>Math.ceil(e.getBoundingClientRect().height)")
                # Give the row just enough space below the workbench bar
                # and, in the wider layout, the sticky results heading.
                for viewport in (height + (64 if width == 320 else 102), max(180, height - 30)):
                    page.set_viewport_size({"width": width, "height": viewport})
                    sample.locator("summary").focus()
                    page.keyboard.press("Tab")
                    page.wait_for_function("""()=> {
                        const row=document.querySelector(".leadEvidence:focus");
                        if(!row) return false;
                        const rect=row.getBoundingClientRect();
                        const bar=document.querySelector(".ftTop").getBoundingClientRect();
                        const strip=document.querySelector(".leadMain .leadStrip");
                        const top=getComputedStyle(strip).position==="sticky" ?
                            strip.getBoundingClientRect().bottom : bar.bottom;
                        return rect.top>=top-1 && rect.top<innerHeight &&
                            (rect.height>innerHeight-top || rect.bottom<=innerHeight+1);
                    }""", timeout=2500)
                    self.assertTrue(row.evaluate("e=>e===document.activeElement"))

    def test_lead_group_jump_keeps_keyboard_focus_visible(self):
        with closing(self.browser.new_page(viewport={"width": 390, "height": 610})) as page:
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(self.base) else r.abort())
            page.goto(self.url)
            self.navigate(page, "leads")
            group = page.locator("#leadGroups button").first
            group.wait_for(timeout=8000)
            group.evaluate("b=>b.scrollIntoView({block:'end'})")
            group.press("Enter")
            heading = page.locator("#leadCount:focus")
            heading.wait_for(timeout=3000)
            self.assertTrue(heading.evaluate("""e=>{
                const r=e.getBoundingClientRect();
                return e.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2));
            }"""))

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
                target = "資料   " + "x" * 200
                row.locator(".event-path").evaluate("(e,t) => e.textContent = t", target)
                self.assertEqual(row.locator(".event-path").inner_text(), target)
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
