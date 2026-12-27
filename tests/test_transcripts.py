"""Synthetic transcript metadata only. Inputs never evaluate commands."""
import io
import json
import random
import unittest
from unittest.mock import patch

from strata import transcripts


FRAME = "*" * 22
START = "20250801080000"
COMMAND = "20250801080100"
END = "20250801080500"
APP = r"C:\Program Files\PowerShell\7\pwsh.exe"
FILENAME = "PowerShell_transcript.TEST-WS.AC345678.20250801080000.txt"


def header(product="Windows PowerShell", stamp=START, host=None, *, extra=()):
    if host is None:
        host = f'"{APP}" -File DO-NOT-RETAIN'
    return [FRAME, product + " transcript start", "Start time: " + stamp,
            r"Username: LAB\Avery", r"RunAs User: NT AUTHORITY\SYSTEM", "Configuration Name: ",
            "Machine: TEST-WS (Microsoft Windows NT 10.0.0.0)", "Host Application: " + host,
            "Process ID: 77", "PSVersion: 7.5.1", "PSEdition: Core", "GitCommitId: 7.5.1",
            "PSCompatibleVersions: 1.0, 2.0, 3.0, 4.0", *extra, FRAME]


def marker(stamp=COMMAND):
    return [FRAME, "Command start time: " + stamp, FRAME]


def footer(product="Windows PowerShell", stamp=END):
    return [FRAME, product + " transcript end", "End time: " + stamp, FRAME]


def raw(lines, encoding="utf-8", bom=b"", sep="\r\n"):
    return bom + sep.join(lines).encode(encoding)


class TranscriptTests(unittest.TestCase):
    def parse(self, data, **kwargs):
        rows, warnings = [], []

        def emit(path, action, locator, details, time):
            rows.append((path, action, locator, details, time))

        transcripts.read(io.BytesIO(data), emit, warnings.append, **kwargs)
        self.assertNotIn("DO-NOT-RETAIN", json.dumps([rows, warnings]))
        return rows, warnings

    def test_name_selection(self):
        for name in (FILENAME.lower(), r"C:\Docs\\" + FILENAME.upper(), "PowerShell_transcript.1234.txt"):
            self.assertTrue(transcripts.supported(name))
        for name in ("a.txt", "PowerShell_transcript..txt", "PowerShell_transcript.txt",
                     FILENAME + ".bat", "Not" + FILENAME, "PowerShell_transcript.x:1.txt"):
            self.assertFalse(transcripts.supported(name))

    def test_headers_markers_body_and_physical_offsets_across_chunk_boundaries(self):
        lines = header() + ["PS> DO-NOT-RETAIN", "偁੬ AÖḆ🌍"] + marker() + ["DO-NOT-RETAIN"] + footer()
        for encoding, bom in (("utf-8", b""), ("utf-8", b"\xef\xbb\xbf"),
                              ("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")):
            source = raw(lines, encoding, bom)
            for size in (1, 9, 32, 8192):
                with self.subTest(encoding=encoding, chunk=size), patch.object(transcripts, "_CHUNK", size):
                    rows, warnings = self.parse(source)
                    self.assertFalse(warnings, warnings)
                    self.assertEqual([r[1] for r in rows],
                                     ["Transcript started", "Command time recorded", "Transcript ended"])
                    offsets = [len(bom), source.index(raw(marker(), encoding)), source.index(raw(footer(), encoding))]
                    for row, offset, stamp in zip(rows, offsets, (START, COMMAND, END)):
                        path, _, locator, fields, time = row
                        self.assertEqual(path, APP)
                        self.assertTrue(locator.endswith(f"byte offset {offset}"))
                        self.assertEqual(fields["Byte offset"], offset)
                        self.assertEqual(fields["Session offset"], len(bom))
                        self.assertEqual(fields["Encoding"], encoding)
                        self.assertEqual(fields["Recorded time"], stamp)
                        self.assertIsNone(time)
                        self.assertNotIn("UTC offset", fields)
                        self.assertEqual(fields["PID"], 77)
                        self.assertEqual(fields["User"], r"LAB\Avery")
                        self.assertEqual(fields["RunAs user"], r"NT AUTHORITY\SYSTEM")
                        self.assertEqual(fields["Machine"], "TEST-WS")
                        self.assertEqual(fields["PSVersion"], "7.5.1")
                        self.assertEqual(fields["PSEdition"], "Core")

    def test_utc_offset_and_session_identity_change(self):
        first = header(host=APP + " DO-NOT-RETAIN") + footer()
        second = header("PowerShell", host="powershell.exe DO-NOT-RETAIN") + marker() + footer("PowerShell")
        rows, warnings = self.parse(raw(first + second, sep="\n"), utc_offset="+08:00")
        self.assertFalse(warnings)
        self.assertEqual([r[-1] for r in rows], ["2025-08-01T00:00:00.0000000Z", "2025-08-01T00:05:00.0000000Z",
                                                "2025-08-01T00:00:00.0000000Z", "2025-08-01T00:01:00.0000000Z",
                                                "2025-08-01T00:05:00.0000000Z"])
        self.assertEqual(rows[0][0], APP)
        self.assertEqual(rows[-1][0], "powershell.exe")
        self.assertEqual(rows[-1][3]["UTC offset"], "+08:00")
        self.assertNotEqual(rows[-1][3]["Session offset"], rows[0][3]["Session offset"])
        rows, _ = self.parse(raw(first), utc_offset="-05:30")
        self.assertEqual(rows[0][-1], "2025-08-01T13:30:00.0000000Z")
        for offset in ("UTC", "+14:01", "-23:30", 0, True, "+8:00", "+00:60"):
            with self.assertRaises(ValueError):
                self.parse(raw(first), utc_offset=offset)

    def test_duplicate_fields_omitted_and_non_metadata_never_echoed(self):
        fields = ["Machine: VENDOR", "Host Application: DO-NOT-RETAIN", "Process ID: 78",
                  "Username: DO-NOT-RETAIN", "RunAs User: DO-NOT-RETAIN", "PSVersion: 5.1"]
        rows, warnings = self.parse(raw(header(extra=fields) + footer()))
        self.assertTrue(warnings)
        self.assertEqual(rows[0][0], "PowerShell transcript")
        for key in ("Machine", "PID", "Host executable", "User", "RunAs user", "PSVersion"):
            self.assertNotIn(key, rows[0][3])

    def test_forged_output_incomplete_frames_and_bad_dates(self):
        for lines in (marker() + footer(), ["PowerShell transcript start", "Start time: " + START],
                      header(stamp="20250230123456"), header(extra=["Start time: " + START]),
                      header(extra=["Unknown text: DO-NOT-RETAIN"]), header()[:-1]):
            rows, warnings = self.parse(raw(lines))
            self.assertFalse(rows)
            self.assertTrue(warnings)
        rows, warnings = self.parse(raw(header() + ["Command start time: " + COMMAND, "PS> DO-NOT-RETAIN"]
                                        + marker("bad") + footer() + marker()))
        self.assertEqual([r[1] for r in rows], ["Transcript started", "Transcript ended"])
        self.assertTrue(warnings)

    def test_boundaries_and_host_validation(self):
        for app in (r"..\DO-NOT-RETAIN.exe", "x -a DO-NOT-RETAIN.exe", "DO-NOT-RETAIN:bad.exe",
                    '"DO-NOT-RETAIN.exe', r"C:\test\..\DO-NOT-RETAIN.exe", r"C:\x\host -a DO-NOT-RETAIN.exe"):
            rows, warnings = self.parse(raw(header(host=app) + footer()))
            self.assertTrue(warnings)
            self.assertNotIn("Host executable", rows[0][3])
        lines = header() + ["z" * 800000] + marker() + footer()
        rows, _ = self.parse(raw(lines, "utf-16-le", b"\xff\xfe"))
        self.assertEqual(len(rows), 3)
        with patch.object(transcripts, "_MAX_EVENTS", 1):
            rows, warnings = self.parse(raw(header() + marker() + footer()))
            self.assertEqual(len(rows), 1)
            self.assertTrue(warnings)

        def stop():
            raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.parse(raw(header()), check=stop)

    def test_partial_metadata_and_missing_end_visible(self):
        data = raw([FRAME, "PowerShell transcript start", "Start time: " + START, FRAME])
        rows, warnings = self.parse(data)
        self.assertEqual(len(rows), 1)
        self.assertGreaterEqual(len(warnings), 2)
        self.assertEqual(rows[0][0], "PowerShell transcript")

    def test_random_mutations_never_expose_body_or_crash(self):
        rng = random.Random(45)
        for enc, bom in (("utf-8", b""), ("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")):
            base = raw(header(host="pwsh.exe") + marker() + footer(), enc, bom)
            for _ in range(200):
                data = bytearray(base)
                for _ in range(4):
                    data[rng.randrange(len(data))] = rng.randrange(256)
                self.parse(data)

    def test_damaged_boundary_does_not_inherit_previous_session(self):
        for boundary in (header(), footer()):
            for border in ([], [FRAME[:-1]], [" " + FRAME]):
                with self.subTest(boundary=boundary[1], border=border):
                    # An isolated title in output is insufficient to break the session.
                    first = header() + ["", boundary[1], "DO-NOT-RETAIN"] + marker() + [""]
                    title = boundary[1] if border else "\ufeff" + boundary[1]
                    damaged = border + [title] + boundary[2:] + marker() + footer()
                    last = header(host="pwsh") + footer()
                    rows, warnings = self.parse(raw(first + damaged + last, "utf-16-le", b"\xff\xfe"))
                    self.assertEqual([r[1] for r in rows], ["Transcript started", "Command time recorded",
                                                           "Transcript started", "Transcript ended"])
                    self.assertEqual([r[0] for r in rows], [APP, APP, "pwsh", "pwsh"])
                    self.assertTrue(any("unframed transcript boundary" in w for w in warnings))

    def test_partial_appended_session_breaks_prior_host_association(self):
        first = raw(header() + [""])
        second = raw(header(host="pwsh") + footer(), bom=b"\xef\xbb\xbf")
        rows, issues = self.parse(first + second)
        self.assertTrue(issues)
        self.assertEqual(rows[1][0], "pwsh")
        self.assertEqual(rows[1][3]["Session offset"], len(first) + 3)
        self.assertEqual(rows[2][3]["Session offset"], rows[1][3]["Session offset"])
        truncated = first + raw(header()[:3]) + b"\n\xff\n" + raw(marker() + footer())
        rows, issues = self.parse(truncated)
        self.assertEqual([r[1] for r in rows], ["Transcript started"])
        self.assertTrue(issues)

    def test_ingest_scoped_export_and_unknown_clock(self):
        from contextlib import closing
        from hashlib import sha256
        from pathlib import Path
        import sqlite3
        from tempfile import TemporaryDirectory
        from strata import case, timeline

        original = raw(header() + marker() + ["DO-NOT-RETAIN"] + footer() + header() + footer())
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "input"
            source.mkdir()
            (source / FILENAME).write_bytes(original)
            (source / "output.txt").write_bytes(original)
            for offset, dated in ((None, 0), ("-07:00", 5)):
                index = root / f"case{dated}.sqlite"
                case.build(source, index, transcript_offset=offset)
                with closing(sqlite3.connect(index)) as db:
                    self.assertEqual(db.execute("SELECT COUNT(DISTINCT entity) FROM events").fetchone(), (2,))
                    filters = {"kind": transcripts.KIND}
                    self.assertEqual(timeline.histogram(db, filters)["dated"], dated)
                    report = json.loads(b"".join(timeline.export(db, filters, "json")))
                    self.assertEqual(len(report["records"]), 5)
                    for r in report["records"]:
                        self.assertEqual(r["sha256"], sha256(original).hexdigest())
                        self.assertEqual(r["details"]["PID"], 77)
                    self.assertNotIn("DO-NOT-RETAIN", json.dumps(report))
                    self.assertNotIn(b"DO-NOT-RETAIN", index.read_bytes())
            self.assertEqual((source / FILENAME).read_bytes(), original)

    def test_supported_hosts_and_ambiguous_positional_arguments(self):
        for app, target in (
            ("pwsh\tDO-NOT-RETAIN", "pwsh"),
            ('"PowerShell" -File DO-NOT-RETAIN', "PowerShell"),
            (r"\\server\folder\shell.exe /DO-NOT-RETAIN", r"\\server\folder\shell.exe"),
            (r'"D:\Apps\Audit Shell.exe" DO-NOT-RETAIN', r"D:\Apps\Audit Shell.exe"),
            (r"C:\Program Files\Tools\worker.exe -arg DO-NOT-RETAIN.exe", r"C:\Program Files\Tools\worker.exe"),
        ):
            rows, warnings = self.parse(raw(header(host=app) + footer()))
            self.assertFalse(warnings)
            self.assertEqual(rows[0][0], target)
        for app in (r"C:\Tools\shell DO-NOT-RETAIN.exe", r"C:\Tools\worker.dll DO-NOT-RETAIN\file.exe",
                    r"C:\Tools\shell -arg DO-NOT-RETAIN\file.exe", "DO-NOT-RETAIN", "https://example.test/a.exe"):
            rows, warnings = self.parse(raw(header(host=app) + footer()))
            self.assertTrue(warnings)
            self.assertEqual(rows[0][0], "PowerShell transcript")
            self.assertNotIn("Host executable", rows[0][3])

    def test_invalid_header_values_do_not_leak(self):
        lines = header()
        for index, value in ((3, "Username: LAB\\x\\DO-NOT-RETAIN"),
                             (4, "RunAs User: DO-NOT-RETAIN@example.com\\a"),
                             (5, "Configuration Name: DO-NOT-RETAIN"),
                             (6, "Machine: DO-NOT-RETAIN (unclosed"),
                             (8, "Process ID: 4294967296"), (9, "PSVersion: DO-NOT-RETAIN"),
                             (10, "PSEdition: DO-NOT-RETAIN")):
            lines[index] = value
        rows, warnings = self.parse(raw(lines + footer()))
        self.assertTrue(warnings)
        self.assertEqual(len(rows), 2)
        for key in ("User", "RunAs user", "Machine", "PID", "PSVersion", "PSEdition"):
            self.assertNotIn(key, rows[0][3])
