import hashlib
import io
import os
import sqlite3
import threading
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from strata import case, jobs, memory, sample, sample_tasks
from strata.__main__ import main
from strata.manager import Manager, case_name, readonly
from strata.web import query
from tests.test_images import mbr, ntfs, ewf_part
from tests.test_vmdk import descriptor


class ManagerTests(unittest.TestCase):
    def test_standalone_reuses_existing_library_without_migrating_it(self):
        from strata.manager import default_library
        with patch.dict("os.environ", STRATA_STANDALONE="1"), patch.object(Path, "home", return_value=self.base):
            new, old = self.base / "STRATA Cases", self.base / "Filetrail Cases"
            self.assertEqual(default_library(), new)
            old.mkdir()
            self.assertEqual(default_library(), old)
            self.assertFalse(new.exists())
            new.mkdir()
            self.assertEqual(default_library(), new)
            self.assertTrue(old.is_dir())

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.library = self.base / "Cases"
        self.gui = Manager(self.library)
        self.addCleanup(self.gui.close)

    def source(self, name, data):
        p = self.base / name
        p.write_bytes(data)
        return p

    def submit(self, data, title, volume=None):
        return self.gui.action("create", {"key": data["key"], "directory": str(self.library),
                                          "title": title, "volume": volume})

    def result(self):
        self.gui.worker.join(5)
        self.assertFalse(self.gui.worker.is_alive())
        return self.gui.state()["job"]

    def test_worker_refusal_does_not_publish_an_import_or_consume_the_selection(self):
        raw = sample_tasks.minidump()
        source = self.source("synthetic.dmp", raw)
        inspected = self.gui.inspect(str(source), "memory")
        args = {"key": inspected["key"], "title": "Retry", "directory": str(self.library), "memory_os": "windows"}
        for error in (RuntimeError("OMIT_RUNTIME"), OSError("OMIT_OS")):
            with patch.object(threading.Thread, "start", side_effect=error), patch.object(case, "build") as build:
                with self.assertRaises(jobs.WorkerUnavailable) as refused:
                    self.gui.action("create", args)
                self.assertNotIn("OMIT_", str(refused.exception))
                build.assert_not_called()
            self.assertIsNone(self.gui.worker)
            self.assertIsNone(self.gui.state()["job"])
            self.assertEqual(list(self.library.iterdir()), [])
        entry = self.gui.action("create", args)
        self.assertEqual(entry["state"], "running")
        self.assertFalse(self.gui.worker.daemon)
        self.assertEqual(self.result()["state"], "done")
        self.assertEqual(source.read_bytes(), raw)
        self.assertTrue((self.library / "Retry.sqlite").is_file())

    def test_close_after_worker_refusal_never_joins_an_unstarted_thread(self):
        capture = self.source("test.raw", b"unmapped")
        inspected = self.gui.inspect(str(capture), "memory")
        with patch.object(threading.Thread, "start", side_effect=RuntimeError):
            with self.assertRaises(jobs.WorkerUnavailable):
                self.submit(inspected, "Refused")
        self.gui.close()
        self.assertFalse(Path(self.gui.temp.name).exists())

    def test_memory_fragment_date_is_opt_in(self):
        raw = (b'\0\r\n2026-06-19 23:40:13 ALLOW TCP 192.0.2.17 198.51.100.2 50320 443 '
               b'0 - 0 0 0 - - - SEND 4900\r\n')
        capture = self.source("capture.vmem", raw)
        inspected = self.gui.inspect(str(capture), "memory")
        with self.assertRaises(ValueError):
            self.gui.start(inspected["key"], "Invalid", str(self.library), firewall_offset="+14:10")
        for n, offset in enumerate((None, "-02:30")):
            capture_info = self.gui.inspect(str(capture), "memory")
            job = self.gui.action("create", {"key": capture_info["key"], "directory": str(self.library),
                                             "title": f"Capture {n}", "firewall_offset": offset})
            self.assertEqual(self.result()["state"], "done")
            with closing(readonly(Path(job["path"]))) as db:
                source, = case.summary(db)["sources"]
                clock = source["firewall_clock"]
                self.assertEqual(clock["counts"], {"Fixed offset" if offset else "Undated": 1})
                self.assertEqual(clock["basis"].get("UTC offset"), offset)
                row, = query(db, "timeline", {"activity": "firewall", "ip": "198.51.100.2"})["records"]
                self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(row["time"], "2026-06-20T02:10:13.0000000Z" if offset else None)
                self.assertIn("offset 3", row["locator"])
        self.assertEqual(capture.read_bytes(), raw)

    def memory_case(self):
        image = self.source("workstation.raw", ntfs())
        folder = self.base / "Volatility exports"
        folder.mkdir()
        for name in ("dc-pslist.csv", "ws-pslist.csv", "ws-cmdline.csv", "notes.csv"):
            (folder / name).write_bytes(memory.sample())
        (folder / "nested").mkdir()
        (folder / "nested" / "other-pslist.csv").write_bytes(memory.sample())
        inspected = self.gui.inspect(str(image), "image")
        selection = self.gui.action("inspect-memory", {"key": inspected["key"], "directory": str(folder)})
        self.assertEqual(selection["files"], ["dc-pslist.csv", "ws-pslist.csv"])
        args = {"key": inspected["key"], "directory": str(self.library), "title": "Workstation", "volume": 1,
                "memory_key": selection["memory_key"], "memory_files": ["ws-pslist.csv"]}
        return image, folder, args

    def test_optional_memory_selection(self):
        image, folder, args = self.memory_case()
        with self.assertRaisesRegex(ValueError, "outside"):
            self.gui.action("create", dict(args, directory=str(folder / "nested")))
        for names in ([], ["ws-cmdline.csv"], ["../ws-pslist.csv"], ["ws-pslist.csv"] * 2):
            with self.subTest(names=names), self.assertRaises(ValueError):
                self.gui.action("create", dict(args, memory_files=names))
        other = self.gui.inspect(str(self.source("other.img", ntfs(33))), "image")
        with self.assertRaises(ValueError):
            self.gui.action("create", dict(args, key=other["key"]))
        self.gui.action("create", args)
        result = self.result()
        self.assertEqual(result["state"], "done", result)
        with closing(readonly(Path(result["path"]))) as db:
            sources = case.summary(db)["sources"]
            memory_source, = (s for s in sources if s["kind"] == case.MEMORY)
            self.assertEqual(memory_source["path"], "Memory/ws-pslist.csv")
            self.assertEqual(memory_source["sha256"], hashlib.sha256(memory.sample()).hexdigest())
            self.assertTrue(any(s["kind"] == "MFT" for s in sources))
            self.assertEqual(query(db, "timeline", {"kind": case.MEMORY})["total"], 1)

    def test_changed_or_uninspected_memory_rejected(self):
        image, folder, args = self.memory_case()
        (folder / "extra-pslist.csv").write_bytes(memory.sample())
        with self.assertRaisesRegex(ValueError, "changed"):
            self.gui.action("create", dict(args, memory_files=["extra-pslist.csv"]))
        (folder / "ws-pslist.csv").write_bytes(memory.sample() + b"\n")
        with self.assertRaisesRegex(ValueError, "changed"):
            self.gui.action("create", args)
        with self.assertRaisesRegex(ValueError, "disk image"):
            self.gui.inspect_memory(self.gui.inspect(str(folder), "folder")["key"], str(folder))
        self.assertFalse(self.library.exists())

    def test_memory_symlinks_ignored(self):
        image, folder, args = self.memory_case()
        link = self.base / "folder-link"
        try:
            link.symlink_to(folder, target_is_directory=True)
            (folder / "link-pslist.csv").symlink_to(folder / "ws-pslist.csv")
        except OSError:
            self.skipTest("Symlinks unavailable")
        with self.assertRaises(ValueError):
            case.inspect_memory(link)
        self.assertNotIn("link-pslist.csv", case.inspect_memory(folder))

    def test_cli_image_with_optional_memory(self):
        image, folder, _ = self.memory_case()
        out = self.base / "selected.sqlite"
        argv = ["strata", "ingest", str(image), str(out), "--memory-dir", str(folder),
                "--memory-file", "ws-pslist.csv"]
        with patch("sys.argv", argv), redirect_stdout(io.StringIO()):
            main()
        with closing(readonly(out)) as db:
            records = query(db, "timeline", {"kind": case.MEMORY})["records"]
            self.assertEqual(len(records), 1, [s["warnings"] for s in case.summary(db)["sources"]
                                               if s["kind"] == case.MEMORY])
            record, = records
            self.assertEqual(record["source"], "Memory/ws-pslist.csv")
        with self.assertRaisesRegex(ValueError, "outside"):
            case.build(image, folder / "unsafe.sqlite", memory_dir=folder)
        with self.assertRaisesRegex(ValueError, "only to disk images"):
            case.build(folder, self.base / "invalid.sqlite", memory_dir=folder)
        with self.assertRaisesRegex(ValueError, "requires"):
            case.build(image, self.base / "invalid.sqlite", memory_files=["ws-pslist.csv"])

    def test_memory_path_and_handle_can_have_distinct_stable_metadata(self):
        image, folder, _ = self.memory_case()
        source = folder / "ws-pslist.csv"
        out = self.base / "verified.sqlite"
        info = source.lstat()
        original = os.fstat

        def handle_stat(fd):
            st = original(fd)
            if st.st_ino != info.st_ino:
                return st
            # Simulate Windows reporting different device IDs and timestamps.
            return SimpleNamespace(st_mode=st.st_mode, st_dev=info.st_dev + 1, st_ino=st.st_ino,
                                   st_size=st.st_size, st_mtime_ns=st.st_mtime_ns, st_ctime_ns=info.st_ctime_ns + 1)

        with patch.object(os, "fstat", handle_stat):
            result = case.build(image, out, memory_dir=folder, memory_files=[source.name])
        row, = (s for s in result["sources"] if s["kind"] == case.MEMORY)
        self.assertEqual((row["n"], row["issues"]), (1, 0), row["warnings"])
        self.assertEqual(row["sha256"], hashlib.sha256(memory.sample()).hexdigest())

    def test_memory_changed_at_worker_handoff(self):
        _, folder, args = self.memory_case()
        build = case.build

        def change_then_build(*a, **kwargs):
            (folder / "ws-pslist.csv").write_bytes(memory.sample() + b"\n")
            return build(*a, **kwargs)

        with patch.object(case, "build", change_then_build):
            self.gui.action("create", args)
            result = self.result()
        self.assertEqual(result["state"], "failed")
        self.assertIn("Memory CSV evidence changed", result["message"])
        self.assertFalse(Path(result["path"]).exists())

    def test_memory_handle_change_during_read_aborts_import(self):
        image, folder, _ = self.memory_case()
        out = self.base / "changed-handle.sqlite"
        original = os.fstat
        changed = None

        def handle_stat(fd):
            st = original(fd)
            if fd != changed:
                return st
            return SimpleNamespace(st_mode=st.st_mode, st_dev=st.st_dev, st_ino=st.st_ino,
                                   st_size=st.st_size, st_mtime_ns=st.st_mtime_ns, st_ctime_ns=st.st_ctime_ns + 1)

        def read(stream, *args, **kwargs):
            nonlocal changed
            memory.read(stream, *args, **kwargs)
            changed = stream.fileno()

        with patch.dict(case.READERS, {case.MEMORY: read}), patch.object(os, "fstat", handle_stat):
            with self.assertRaisesRegex(ValueError, "Memory CSV evidence changed while reading"):
                case.build(image, out, memory_dir=folder, memory_files=["ws-pslist.csv"])
        self.assertFalse(out.exists())

    def test_malformed_selected_memory_retains_warning_and_digest(self):
        image, folder, _ = self.memory_case()
        data = b"Unknown header"
        (folder / "ws-pslist.csv").write_bytes(data)
        result = case.build(image, self.base / "warning.sqlite", memory_dir=folder, memory_files=["ws-pslist.csv"])
        row, = (s for s in result["sources"] if s["kind"] == case.MEMORY)
        self.assertEqual((row["n"], row["issues"]), (0, 1))
        self.assertEqual(row["sha256"], hashlib.sha256(data).hexdigest())

    def test_selected_memory_open_errors_and_wrong_handles_stop_publication(self):
        image, folder, _ = self.memory_case()
        out = self.base / "failed.sqlite"
        other = folder / "dc-pslist.csv"
        original = case._open_regular

        def wrong_file(path):
            return original(other)

        def unavailable(path):
            raise PermissionError("File unavailable")

        for opener, error in ((wrong_file, ValueError), (unavailable, PermissionError)):
            with self.subTest(opener=opener), patch.object(case, "_open_regular", opener):
                with self.assertRaises(error):
                    case.build(image, out, memory_dir=folder, memory_files=["ws-pslist.csv"])
                self.assertFalse(out.exists())

    def test_memory_changed_after_read_before_publication(self):
        image, folder, _ = self.memory_case()
        out = self.base / "late.sqlite"

        def change(message):
            if message == "Saving case":
                (folder / "ws-pslist.csv").write_bytes(memory.sample() + b"\n")

        with self.assertRaisesRegex(ValueError, "Memory CSV evidence changed"):
            case.build(image, out, memory_dir=folder, progress=change)
        self.assertFalse(out.exists())

    def test_memory_mutation_during_image_import(self):
        image, folder, _ = self.memory_case()
        out = self.base / "changed.sqlite"

        def change(message):
            if message == "Opening disk image":
                (folder / "ws-pslist.csv").write_bytes(memory.sample() + b"\n")

        with self.assertRaisesRegex(ValueError, "Memory CSV evidence changed"):
            case.build(image, out, memory_dir=folder, progress=change)
        self.assertFalse(out.exists())

    def test_images_and_history(self):
        raw = mbr(ntfs(), ntfs(99))
        images = [self.source("workstation.raw", raw)]
        images.append(self.source("workstation.E01", ewf_part(1, raw[:32768], len(raw), False)))
        self.source("workstation.E02", ewf_part(2, raw[32768:], len(raw), True))
        self.source("data-flat.vmdk", raw)
        images.append(self.source("data.vmdk", descriptor(f'RW {len(raw)//512} FLAT "data-flat.vmdk" 0')))
        for image, kind in zip(images, ("Raw", "E01", "VMDK")):
            with self.subTest(image=image):
                data = self.gui.action("inspect", {"path": str(image), "kind": "image"})
                self.assertEqual([1,2], [v["number"] for v in data["volumes"]])
                self.assertEqual(data["format"], kind)
                with self.assertRaises(ValueError):
                    self.submit(data, kind)
                self.submit(data, kind, 2)
                result = self.result()
                self.assertEqual(result["state"], "done", result)
                path = self.library / (kind+".sqlite")
                self.assertEqual(str(path), result["path"])
                with self.assertRaisesRegex(ValueError, "already exists"):
                    self.submit(data, kind, 2)
                db = readonly(path)
                try:
                    info = query(db, "summary", {})
                    self.assertEqual(info["title"], kind)
                    self.assertEqual(info["image"]["serial"], "0000000000000063")
                    with self.assertRaises(sqlite3.OperationalError):
                        db.execute("UPDATE info SET title = 'test'")
                finally:
                    db.close()
                self.gui.action("dismiss", {"id": result["id"]})
                self.assertIsNone(self.gui.state()["job"])

        other = Manager(self.library)
        self.addCleanup(other.close)
        self.assertEqual(len(other.recent()), 3)
        saved = other.recent()[0]
        name = saved["path"]
        result = other.action("open", {"path": name})
        self.assertEqual(other.views[result["url"].split("/")[1]], Path(name))
        other.action("forget", {"path": name})
        self.assertEqual(len(other.recent()), 2)
        self.assertTrue(Path(name).exists())

    def test_artifact_folder_and_demo(self):
        self.assertTrue(self.gui.demo().startswith("view/"))
        self.assertFalse(self.gui.recent())
        folder = self.base/"Evidence"
        sample.generate(folder)
        inspected = self.gui.inspect(str(folder), "folder")
        self.assertEqual(inspected["count"], 21)
        with self.assertRaisesRegex(ValueError, "outside"):
            self.gui.start(inspected["key"], "Test", str(folder))
        self.submit(inspected, "Case 42")
        self.assertEqual(self.result()["records"], 88)

    def test_bad_input_and_source_changes(self):
        for invalid in ("", "..", "../Test", "A/B", "NUL", "One:Two", "A"*101):
            with self.assertRaises(ValueError):
                case_name(invalid)
        wrong = self.source("wrong.sqlite", b"unrelated")
        with self.assertRaises(ValueError):
            self.gui.register(wrong)
        self.assertFalse(self.gui.recent())
        img = self.source("changed.dd", ntfs())
        inspected = self.gui.inspect(str(img), "image")
        img.write_bytes(b"changed")
        self.submit(inspected, "Test", 1)
        self.assertEqual(self.result()["state"], "failed")
        self.assertFalse((self.library / "Test.sqlite").exists())

    def test_cancel_and_single_worker(self):
        started = threading.Event()
        def wait_for_cancel(*args, **kwargs):
            started.set()
            if kwargs["cancel"].wait(3):
                raise case.ImportCancelled()
            self.fail("Missing cancellation")

        image = self.source("sample.dd", ntfs())
        data = self.gui.inspect(str(image), "image")
        with patch("strata.manager.case.build", side_effect=wait_for_cancel):
            job = self.submit(data, "Case", 1)
            self.assertTrue(started.wait(1))
            with self.assertRaisesRegex(ValueError, "current import"):
                self.submit(data, "Other", 1)
            self.gui.action("cancel", {"id": job["id"]})
            self.assertEqual(self.result()["state"], "cancelled")
        self.assertFalse(self.gui.recent())
