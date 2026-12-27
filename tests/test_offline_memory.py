"""Offline engine contract tests use the project's existing synthetic CSV."""
import hashlib
from contextlib import closing
import io
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from strata import case, memory, volatility
from strata.manager import readonly


class OfflineMemory(unittest.TestCase):
    def test_optional_run_coverage_and_provenance(self):
        def plugin(python, capture, name, folder, check):
            if not name.startswith("ps"):
                raise ValueError
            csv = folder / "rows.csv"
            csv.write_bytes(memory.sample())
            return csv, "3.0", "1.0"

        with TemporaryDirectory() as temp:
            source, out = Path(temp, "flat"), Path(temp, "case")
            source.write_bytes(bytes(1024))
            with patch.dict(os.environ, STRATA_VOL_PYTHON=""):
                with self.assertRaisesRegex(ValueError, "STRATA_VOL"):
                    case.build(source, out, fmt="memory", volatility=True)
                self.assertFalse(out.exists())
            with patch.object(volatility, "interpreter"), patch.object(volatility, "run", plugin):
                summary = case.build(source, out, fmt="memory", volatility=True)
            runs = [s["memory_run"] for s in summary["sources"] if "memory_run" in s]
            self.assertEqual(len(runs), len(volatility.PLUGINS))
            self.assertEqual(sum(r["Status"] == "Parsed" for r in runs), 3)
            self.assertEqual({r["Capture SHA-256"] for r in runs}, {hashlib.sha256(source.read_bytes()).hexdigest()})
            with closing(readonly(out)) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 3)
                self.assertEqual(db.execute("SELECT count(DISTINCT json_extract(details,'$.Plugin')) FROM events").fetchone()[0], 3)

    def test_process_tree_needs_continuity_and_matching_ppid(self):
        from strata import investigation

        def process(depth, pid, ppid, second):
            return dict(path="a", source="tree", id=pid, time=str(second),
                        details={"CSV method": "pstree", "Tree depth": str(depth), "PID": str(pid), "PPID": str(ppid)})
        stack = {}
        parent = process(0, 1, 0, 1)
        child = process(1, 2, 1, 3)
        investigation._annotate_tree(parent, stack)
        investigation._annotate_tree(child, stack)
        self.assertEqual(child["details"]["Tree parent case row"], "1")
        parent["details"]["Exited (UTC)"] = "3"
        for bad in (process(1, 2, 1, 3), process(1, 2, 4, 2), process(3, 2, 1, 2)):
            investigation._annotate_tree(bad, stack)
            self.assertIn("Tree caution", bad["details"])

    def test_column_allowlist(self):
        for plugin, columns, row, field in (
            ("handles", "PID,Process,Offset,HandleValue,Type,GrantedAccess,Name", "1,a,0x1,0x2,File,0x3,a", "Handle"),
            ("svcscan", "PID,Offset,Start,State,Type,Name,Display", "1,0x1,Auto,Running,Win32,a,a", "Service"),
            ("malfind", "PID,Process,Start VPN,End VPN,Tag,Protection", "1,a,0x1,0x2,Vad,READ", "Start VPN"),
        ):
            with self.subTest(plugin=plugin):
                data = (columns + ",Disasm,Cmd,Binary\r\n" + row + ",excluded,excluded,excluded\r\n").encode()
                results = []
                memory.read(io.BytesIO(data), lambda *a, **k: results.append(a), self.fail, filename=plugin+".csv")
                self.assertIn(field, results[0][-1])
                self.assertNotIn("excluded", repr(results))
                memory.read(io.BytesIO(data), self.fail, lambda _: None, filename="pslist.csv")
