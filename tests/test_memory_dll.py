"""Synthetic Volatility module observations and case provenance."""
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from strata import case, memory, timeline
from strata.manager import readonly


ROW = {"TreeDepth": 0, "PID": 672, "Process": "host.exe", "Base": "0xFFFFAAAA00001000",
       "Size": "0x1b000", "Name": "plugin.dll", "Path": r"C:\Apps\plugin.dll", "LoadCount": -1,
       "LoadTime": "2026-03-12 23:37:01.123000 UTC", "File output": "private"}


def render(*rows, plain=False):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, rows[0], escapechar=None if plain else "\\", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode()


class ModuleTests(unittest.TestCase):
    def parse(self, blob):
        self.records, self.warnings = [], []

        def emit(path, action, loc, meta, *, time):
            self.records.append((path, action, loc, meta, time))

        memory.read(io.BytesIO(blob), emit, self.warnings.append)

    def test_csv_name_and_renderer(self):
        for name in ("dlllist.csv", "windows.dlllist.DllList.csv", "machine_DLLLIST.CSV"):
            self.assertTrue(memory.supported(name))
        for name in ("notdlllist.csv", "dlllist.csv.txt", "dlllist.vmem"):
            self.assertFalse(memory.supported(name))
        row = dict(ROW, CommandLine="private command", Offset="0x1234", UserName="private")
        self.parse(b"\xef\xbb\xbf" + render(row))
        self.assertFalse(self.warnings)
        (path, action, locator, fields, time), = self.records
        self.assertEqual((path, action, locator), (ROW["Path"], "Memory module observed", "CSV row 2"))
        self.assertEqual(fields["Process"], "host.exe")
        self.assertEqual(fields["PID"], 672)
        self.assertEqual(fields["Module path"], path)
        self.assertEqual(fields["Module name"], "plugin.dll")
        self.assertEqual(fields["Module base"], ROW["Base"])
        self.assertEqual(fields["Module size"], ROW["Size"])
        self.assertEqual(time, "2026-03-12T23:37:01.1230000Z")
        self.assertEqual(fields["Loaded (UTC)"], time)
        self.assertEqual(fields["Time basis"], "Module load")
        self.assertNotIn("Offset", fields)
        self.assertNotIn("Created (UTC)", fields)
        self.assertNotIn("private", json.dumps(self.records))

    def test_plain_and_escaped_paths_remain_inert(self):
        paths = (r"\\server\share\more, here.dll", r"\\?\C:\目录\plugin.dll",
                 r"\SystemRoot\System32\core.dll", r"C:\One\bin\host.exe")
        for plain in (False, True):
            self.parse(render(*(dict(ROW, Path=p, Name=p.split("\\")[-1]) for p in paths), plain=plain))
            self.assertFalse(self.warnings)
            self.assertEqual([r[0] for r in self.records], list(paths))

    def test_no_fallback_time_or_name_inference(self):
        row = dict(ROW, LoadTime="N/A", Base="-", Size="Unreadable", Name="--",
                   Process="Unparsable", CreateTime="2026-03-12T10:00:00Z")
        self.parse(render(row, dict(row, LoadTime="-", Path="", Name="orphan.dll")))
        self.assertFalse(self.warnings)
        first, second = self.records
        self.assertEqual(first[0], ROW["Path"])
        self.assertEqual(set(first[3]), {"PID", "Module path", "Context", *memory.CSV_FIELDS})
        self.assertEqual(second[0], "orphan.dll")
        self.assertEqual(set(second[3]), {"PID", "Module name", "Context", *memory.CSV_FIELDS})
        self.assertIsNone(first[-1])
        self.assertIsNone(second[-1])
        del row["LoadTime"]
        self.parse(render(row))
        self.assertIsNone(self.records[0][-1])

    def test_reject_ambiguous_columns_and_malformed_values(self):
        for column in ("Base", "PID", "Path"):
            self.parse(render({k: v for k, v in ROW.items() if k != column}))
            self.assertTrue(self.warnings)
            self.assertFalse(self.records)
        self.parse(render(dict(ROW, PPID=4, ImageFileName="other.exe")))
        self.assertIn("ambiguous", self.warnings[0])
        self.assertFalse(self.records)
        invalid = (dict(PID=-1), dict(PID=2**32), dict(PID=""), dict(Name="", Path=""),
                   dict(Base="0x10000000000000000"), dict(Size="0x100000000"),
                   dict(Size="0x7h"), dict(Name="../plugin.dll"), dict(Name="app.exe bad"),
                   dict(Path="private\0file"), dict(Path="private\nfile"), dict(LoadTime="bad\0clock"),
                   dict(Path="p" * 33000 + "/bad.dll"))
        self.parse(render(*(dict(ROW, **r) for r in invalid), ROW))
        self.assertEqual(len(self.warnings), len(invalid))
        self.assertNotIn("private", str(self.warnings))
        (last,) = self.records
        self.assertEqual(last[2], f"CSV row {len(invalid)+3}")

    def test_bad_load_clock_never_becomes_a_module_label(self):
        self.parse(render(dict(ROW, LoadTime="OMIT_PRIVATE")))
        (_, _, _, fields, moment), = self.records
        self.assertIsNone(moment)
        self.assertEqual(fields["Load time status"], "Invalid clock (value omitted)")
        self.assertNotIn("OMIT_PRIVATE", str((fields, self.warnings)))
        self.assertNotIn("Loaded (UTC)", fields)

    def test_module_indicators_keep_loader_and_process_roles_separate(self):
        from strata import indicators, observables, programs, relationship_keys

        with TemporaryDirectory() as folder:
            source = Path(folder) / "source"
            source.mkdir()
            path = r"\\files.example\library" + "\\" + ROW["Name"]
            (source / "dlllist.csv").write_bytes(render(ROW, dict(ROW, Path=path, LoadTime="-")))
            output = Path(folder) / "case.sqlite"
            case.build(source, output)
            items = observables.parse("\n".join((
                ROW["Name"], ROW["Process"], ROW["Path"], path, "domain,files.example", "filename,private")))
            result, = indicators.scan([output], items)["cases"]
            self.assertEqual([r["count"] for r in result["results"]], [2, 2, 1, 1, 1, 0])
            self.assertEqual(result["results"][0]["by_field"], {"Module name": 2})
            self.assertEqual(result["results"][1]["by_field"], {"Process": 2})
            self.assertEqual(result["results"][4]["by_field"], {"Module path": 1})
            self.assertIn("loader entry", " ".join(result["warnings"]))
            with closing(readonly(output)) as db:
                self.assertEqual(programs.page(db, {})["total"], 0)
                record = json.loads(b"".join(timeline.export(db, {}, "json")))["records"][0]
                keys = relationship_keys.extract(record, "filename")
                roles = {k.value: set(k.fields) for k in keys}
                self.assertEqual(roles[ROW["Name"]], {"Module path", "Module name"})
                self.assertEqual(roles[ROW["Process"]], {"Process"})

    def test_provenance_separate_rows_and_timeline(self):
        with TemporaryDirectory() as folder:
            source = Path(folder) / "source"
            source.mkdir()
            export = source / "sample-dlllist.csv"
            blob = render(ROW, dict(ROW, LoadTime="-"))
            export.write_bytes(blob)
            self.assertEqual(list(case.inspect_memory(source)), [export.name])
            output = Path(folder) / "case.sqlite"
            case.build(source, output)
            with closing(readonly(output)) as db:
                filters = {"kind": case.MEMORY, "q": "plugin.dll"}
                report = json.loads(b"".join(timeline.export(db, filters, "json")))
                first, second = report["records"]
                self.assertEqual([r["locator"] for r in (first, second)], ["CSV row 2", "CSV row 3"])
                self.assertEqual(first["sha256"], sha256(blob).hexdigest())
                self.assertEqual(first["details"]["Module path"], ROW["Path"])
                self.assertNotIn("private", str(report))
                self.assertIsNone(second["time"])
                counts = timeline.histogram(db, filters)
                self.assertEqual((counts["dated"], counts["undated"]), (1, 1))
                self.assertEqual(len(case.search(db, "plugin.dll")), 2)
            self.assertEqual(export.read_bytes(), blob)
