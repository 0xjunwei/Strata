"""Flat synthetic RAM, exact offsets and an isolated Volatility renderer contract."""
from contextlib import closing
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from strata import assistant, case, combined, investigation, notebook, raw_memory, sample_tasks, timeline, volatility
from strata.manager import readonly


class FlatMemory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.notes = notebook.Notebook(self.root / "notes")

    def build(self, system, raw=None, **kwargs):
        source = self.root / (system + ".raw")
        source.write_bytes(sample_tasks.flat(system) if raw is None else raw)
        before = source.read_bytes()
        dest = source.with_suffix(".sqlite")
        report = case.build(source, dest, fmt="memory", memory_os=system, **kwargs)
        self.assertEqual(source.read_bytes(), before)
        self.assertNotIn(b"OMIT_", dest.read_bytes())
        return dest, report["sources"]

    def test_offsets_hashes_privacy_review_and_findings(self):
        paths = []
        for system, banner in sample_tasks.BANNERS.items():
            with patch.object(raw_memory, "CHUNK", 4096):
                path, (source,) = self.build(system)
            paths.append(path)
            self.assertEqual(source["kind"], case.MEMORY)
            self.assertEqual(source["issues"], 0)
            self.assertEqual(source["sha256"], sha256(sample_tasks.flat(system)).hexdigest())
            self.assertIn("Platform selected", source["memory_run"])
            with closing(readonly(path)) as db:
                self.assertEqual(timeline.histogram(db, {})["undated"], 1)
                self.assertEqual(timeline.page(db, {"time_scope": "dated"})["total"], 0)
                self.assertEqual(timeline.page(db, {"pid": "42"})["total"], 0)
                row, = timeline.page(db, {"time_scope": "undated"})["records"]
                data = json.loads(row["details"])
                self.assertEqual(data["Banner SHA-256"], sha256(banner).hexdigest())
                self.assertEqual(data["Banner bytes"], len(banner))
                self.assertEqual(data["File offset"], "4093")
                self.assertEqual(data["Capture SHA-256"], source["sha256"])
                self.notes.save(path, row["id"], "Check symbols")
            options = {"scope": "timeline", "paths": True}
            self.assertNotIn(data["Kernel release"], json.dumps(assistant.preview(path, self.notes, options)))
            shown = json.dumps(assistant.preview(path, self.notes, dict(options, details=True)))
            self.assertIn(data["Kernel release"], shown)
            self.assertNotIn("OMIT_", shown)
        linux, mac = investigation.scan(paths, "memory-banner")["records"]
        self.assertEqual(mac["details"]["Build target"], "RELEASE_ARM64_T6000")
        self.assertEqual(linux["details"]["Kernel release"], "6.8.0-42-generic")
        self.assertEqual(investigation.scan(paths, "memory-banner", "23.4.0")["records"], [mac])
        self.assertFalse(investigation.scan(paths, "memory-banner", start="2020-01-01T00:00")["records"])
        for mode in ("memory-kernel", "memory-process"):
            self.assertFalse(investigation.scan(paths, mode)["records"])
        query = {"scope": "findings"}
        page = combined.page(paths, query, lambda _: self.notes)
        self.assertEqual(len(page["records"]), 2)
        for fmt in ("csv", "json"):
            export = b"".join(combined.export(paths, query, lambda _: self.notes, fmt, page["fingerprint"]))
            for value in (b"File offset 4093", b"Check symbols", b"Banner SHA-256", mac["sha256"].encode()):
                self.assertIn(value, export)
            self.assertNotIn(b"OMIT_", export)

    def test_boundary_repeats_malformed_and_limits(self):
        banner = sample_tasks.BANNERS["linux"]
        def scan(raw):
            hits, warnings = [], []
            raw_memory.read(BytesIO(raw), lambda *args: hits.append(args[-1]), warnings.append,
                            system="linux", digest="a"*64, check=lambda: None)
            return hits, " ".join(warnings)
        with patch.object(raw_memory, "CHUNK", 67):
            raw = b"\0".join((banner, banner, banner.replace(b"6.8", b"6.9"), banner))
            hits, warnings = scan(raw)
            self.assertEqual([h["File offset"] for h in hits], ["0", str(len(banner)+1), str(2*(len(banner)+1))])
            self.assertIn("Different", warnings)
            self.assertIn("Skipped 1", warnings)
        with patch.object(raw_memory, "LIMIT", 1):
            self.assertIn("partial", scan(raw)[1])
            self.assertIn("partial", scan(b"Linux version \0"*4)[1])
        for data in (banner + b"A"*520 + b"\0", b"Linux version 1.0.0 \0", banner.replace(b"SMP", b"\xff") + b"\0"):
            hits, warnings = scan(data)
            self.assertFalse(hits)
            self.assertNotIn("OMIT_", warnings)
        with self.assertRaises(case.ImportCancelled):
            raw_memory.read(BytesIO(banner), self.fail, self.fail, system="linux", digest="a"*64,
                            check=lambda: (_ for _ in ()).throw(case.ImportCancelled()))

    def test_platform_selection_is_explicit(self):
        _, (s,) = self.build("macos", sample_tasks.flat("linux"))
        self.assertEqual(s["n"], 0)
        self.assertIn("No supported kernel", s["warnings"])
        self.assertEqual(s["memory_run"]["Platform selected"], "macOS")
        for raw in (b"", b"\x7fELF", b"EMiL", b"\xcf\xfa\xed\xfe", b"\x1f\x8b"):
            with self.assertRaisesRegex(ValueError, "flat RAM"):
                self.build("linux", raw)
        src = self.root / "linux.raw"
        for fmt, os_name, offset in (("memory", {}, None), ("memory", "linux", "+01:00"),
                                     ("auto", "macos", None), ("memory", "automatic", None)):
            with self.assertRaises(ValueError):
                case.build(src, self.root/"invalid", fmt=fmt, memory_os=os_name, firewall_offset=offset)
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            volatility.run(None, src, "mac.unlisted", self.root, lambda: None)

    def test_plugin_observations_retain_capture_and_export_provenance(self):
        rendered = {"linux.pslist.PsList": sample_tasks.LINUX, "mac.pslist.PsList": sample_tasks.MAC,
                    "linux.lsmod.Lsmod": b"TreeDepth,Offset,Module Name,Code Size\n0,0xff,example_lkm,0x1000\n",
                    "mac.lsmod.Lsmod": sample_tasks.MODULES["mac.lsmod.Lsmod.csv"]}
        def plugin(python, capture, name, folder, check):
            out = folder / "rows.csv"
            out.write_bytes(rendered[name])
            return out, "2.28.0", "1.0"
        paths = []
        with patch.object(volatility, "interpreter"), patch.object(volatility, "run", plugin):
            for system in sample_tasks.BANNERS:
                path, sources = self.build(system, volatility=True)
                paths.append(path)
                self.assertEqual(len(sources), 3)
                self.assertTrue(all(s["n"] == 1 for s in sources))
                for r in investigation.scan([path], "memory")["records"]:
                    if r["action"] == raw_memory.ACTION:
                        continue
                    d = r["details"]
                    self.assertIn(d["Plugin"], volatility.UNIX_PLUGINS[system])
                    self.assertEqual(d["Capture SHA-256"], sha256(sample_tasks.flat(system)).hexdigest())
                    self.assertEqual(r["sha256"], sha256(rendered[d["Plugin"]]).hexdigest())
                    self.assertEqual(d["Volatility version"], "2.28.0")
        tasks = investigation.scan(paths, "memory-process", "73")["records"]
        self.assertEqual(len(tasks), 2)
        self.assertTrue(tasks[0]["time"].endswith(".1234560Z"))
        self.assertIsNone(tasks[1]["time"])
        self.assertEqual(len(investigation.scan(paths, "memory-kernel")["records"]), 2)

    def test_unavailable_symbols_and_mutation(self):
        with patch.object(volatility, "interpreter"), patch.object(volatility, "run", side_effect=ValueError("OMIT_FAILURE")):
            path, sources = self.build("linux", volatility=True)
            self.assertEqual(sum(s["memory_run"].get("Status") == "Failed" for s in sources), 2)
            self.assertEqual(len(investigation.scan([path], "memory-banner")["records"]), 1)
        with patch.dict(os.environ, STRATA_VOL_PYTHON=""):
            with self.assertRaisesRegex(ValueError, "STRATA_VOL_PYTHON"):
                self.build("macos", volatility=True)
        def changed(python, capture, name, folder, check):
            capture.write_bytes(b"replacement")
            raise ValueError
        with patch.object(volatility, "interpreter"), patch.object(volatility, "run", changed):
            with self.assertRaisesRegex(ValueError, "changed"):
                self.build("macos", volatility=True)
        self.assertFalse((self.root / "macos.sqlite").exists())

    def test_worker_uses_fixed_plugins_and_offline_settings(self):
        capture = self.root / "sample flat.raw"
        capture.write_bytes(sample_tasks.flat("linux"))
        for system, plugins in volatility.UNIX_PLUGINS.items():
            for plugin in plugins:
                with self.subTest(system=system, plugin=plugin), patch.object(volatility.subprocess, "Popen") as popen:
                    folder = self.root / plugin
                    folder.mkdir()
                    (folder / "versions.json").write_text('["2.28.0","1.0"]')
                    (folder / "rows.csv").write_bytes(b"header\n")
                    child = popen.return_value.__enter__.return_value
                    child.returncode = 0
                    child.poll.return_value = 0
                    volatility.run(Path(sys.executable), capture, plugin, folder, lambda: None)
                    args, = popen.call_args.args
                    self.assertEqual(args[-3:], ["-f", str(capture), plugin])
                    for flag in ("-I", "--offline", "Load Arguments", "File output"):
                        self.assertIn(flag, args)
                    opts = popen.call_args.kwargs
                    self.assertEqual(opts["cwd"], folder)
                    self.assertEqual(opts["env"]["TZ"], "UTC0")
                    self.assertNotIn("PYTHONPATH", opts["env"])
                    self.assertEqual(opts["stdin"], subprocess.DEVNULL)

    def test_cli_from_flat_bytes_to_review(self):
        paths = []
        def cli(*args):
            result = subprocess.run([sys.executable, "-X", "utf8", "-m", "strata", *args],
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
            self.assertEqual(result.returncode, 0)
            return result.stdout
        for system in sample_tasks.BANNERS:
            src = self.root / (system + ".raw")
            src.write_bytes(sample_tasks.flat(system))
            dest = src.with_suffix(".sqlite")
            cli("ingest", src, dest, "--format", "memory", "--memory-os", system)
            paths.append(dest)
        rows = json.loads(cli("trace", *paths, "--mode", "memory-banner"))["records"]
        self.assertEqual([r["details"]["Platform"] for r in rows], ["Linux", "macOS"])
