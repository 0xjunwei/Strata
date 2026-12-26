"""Shortcut and Jump List roles in cross-source searches."""
import json
import ntpath
import sqlite3
import struct
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from strata import case, indicators, observables, readers, relationship_keys, relationships, timeline


SHARE = r"\\FILES.example\Design$"
TARGET = r"C:\Local\New.pdf"
DEST = r"\\Files.example\Design$\Prior.pdf"
DETAILS = {
    "Tracker machine": "DESK-2", "DestList host": "desk-2", "DestList path": DEST,
    "Network share": SHARE, "Mapped drive": "Z:", "Common suffix": "Old.pdf",
    "Local base path": r"C:\Other", "Network path": SHARE + r"\Old.pdf",
    "Relative path": r".\ignored.exe", "Working directory": r"C:\Scratch",
    "Link description": "ignored.example", "Link arguments": "https://ignored.example/?secret",
    "Volume serial": "1234ABCD", "Tracker file ID": "12345678-0000-0000-0000-000000000001",
}


def keys(data, action="Jump List reference", path=TARGET, kind="Jump Lists"):
    row = dict(kind=kind, name=ntpath.basename(path), path=path, details=data, action=action)
    return {(k.kind, k.key): k.fields for k in relationship_keys.extract(row)}


class LinkKeys(unittest.TestCase):
    def test_paired_roles_are_distinct_without_synthesizing_a_target(self):
        self.assertEqual(keys(DETAILS), {
            ("domain", "desk-2"): ("DestList host", "Tracker machine"),
            ("domain", "files.example"): ("DestList path", "Network share"),
            ("path", TARGET.casefold()): ("Path",),
            ("path", DEST.casefold()): ("DestList path",),
            ("path", SHARE.casefold()): ("Network share",),
            ("filename", "new.pdf"): ("Name",),
            ("filename", "prior.pdf"): ("DestList path",),
        })
        shortcut = keys(DETAILS, "Shortcut reference", kind="Shortcuts")
        self.assertEqual(shortcut[("domain", "desk-2")], ("Tracker machine",))
        self.assertNotIn(("path", DEST.casefold()), shortcut)
        self.assertEqual(len(shortcut), 5)
        legacy = keys({"Path type": "Relative"}, path=r"..\New.pdf")
        self.assertEqual(legacy, {("filename", "new.pdf"): ("Name",)})

    def test_orphan_has_no_shell_link_roles_and_no_inferred_connection(self):
        row = {**DETAILS, "DestList host": "192.0.2.9"}
        self.assertEqual(keys(row, "DestList reference", DEST), {
            ("ip", "192.0.2.9"): ("DestList host",),
            ("domain", "files.example"): ("DestList path",),
            ("path", DEST.casefold()): ("DestList path",),
            ("filename", "prior.pdf"): ("DestList path",),
        })
        for value in ("https://example.org/item.exe", "shell:AppsFolder", r"::{GUID}\Plan.docx",
                      "Plan.docx", r"..\Plan.docx", r"C:\A\..\Plan.docx", r"\\Server", r"\\\a\bad",
                      r"\\server\share\\x.txt", r"C:\A\ bad", "C:\\A\\bad\n", "C:\\a.exe:extra"):
            with self.subTest(value=value):
                self.assertEqual(keys({"DestList path": value}, "DestList reference", value), {})

    def test_untrusted_host_text_and_unrelated_sources(self):
        for bad in ("", "  desk", "bad:3389", "host/path", "http://x.test", "name@example",
                    r"DOMAIN\user", "192.0.2.2:445", "[2001:db8::1]", "123.456", "bad\n", None, {}):
            with self.subTest(value=bad):
                data = {"Tracker machine": bad, "DestList host": bad, "Network share": bad}
                self.assertEqual(keys(data), keys({}))
        self.assertEqual(keys(DETAILS, kind="RecentDocs"), keys({}, kind="RecentDocs"))
        for value in (r"C:\folder", SHARE + r"\child", r"\\?\Test", r"\\.\Device", r"\\a\..\file"):
            self.assertEqual(keys({"Network share": value}), keys({}))
        self.assertEqual(keys({"Tracker machine": "a" * 16, "DestList host": "b" * 17}), keys({}))
        self.assertEqual(keys(DETAILS, "Other"), keys({}))

    def test_icon_metadata_never_becomes_a_launch_or_connection(self):
        icon = r"\\ICONS.example\Public\Project.ico"
        data = {**DETAILS, "Icon location": icon}
        expected = {("domain", "icons.example"): ("Icon location",),
                    ("path", icon.casefold()): ("Icon location",),
                    ("filename", "project.ico"): ("Icon location",)}
        self.assertEqual(keys(data), {**keys(DETAILS), **expected})
        for kind in ("Shortcuts", "Jump Lists"):
            self.assertEqual(keys(data, "Shortcut icon reference", icon, kind), expected)
        self.assertEqual(keys(data, "DestList reference", DEST),
                         keys(DETAILS, "DestList reference", DEST))
        data["Icon location"] = r"\\192.0.2.8\Icons\New.ico"
        self.assertEqual(keys(data)[("ip", "192.0.2.8")], ("Icon location",))
        self.assertFalse(any(key[0] == "tcp" for key in keys(data)))
        for invalid in ("app.ico", r"\\a", r"\\?\UNC\host\icons", r"\\host\share\..\app.ico",
                        "https://example.org/ico", r"\\host:8080\app", "\\\\host\\share\n", {}):
            with self.subTest(icon=invalid):
                self.assertFalse(keys({"Icon location": invalid}, "Shortcut icon reference", icon))

    def test_conflicting_index_entry_is_counted_only_on_its_own_row(self):
        mismatched = {**DETAILS, "DestList path match": "Different"}
        roles = keys(mismatched)
        self.assertNotIn(("path", DEST.casefold()), roles)
        self.assertEqual(roles[("domain", "desk-2")], ("Tracker machine",))
        self.assertEqual(keys(mismatched, "DestList reference", DEST)[("domain", "desk-2")], ("DestList host",))
        self.assertFalse(keys({}, path=r"::{GUID}\Display.exe"))
        self.assertFalse(keys({}, path=r"\\?\UNC\files\share\Alias.exe"))

    def test_unc_icon_from_real_bytes_agrees_in_sweep_and_timeline(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        folder = root / "input"
        folder.mkdir()
        icon = r"\\192.0.2.25\Icons\project.ico"
        for index, target in enumerate(("", r"C:\Docs\brief.pdf")):
            flags = 0xc0 | (8 if target else 0)
            data = readers.LINK + struct.pack("<I", flags) + bytes(52)
            for field in (target, icon):
                if field:
                    data += struct.pack("<H", len(field)) + field.encode("utf-16le")
            (folder / f"link{index}.lnk").write_bytes(data + bytes(4))
        path = root / "case.sqlite"
        case.build(folder, path)
        sweep = indicators.scan([path], observables.parse("ip,192.0.2.25\npath," + icon))
        results = sweep["cases"][0]["results"]
        self.assertEqual([r["by_field"] for r in results], [{"Icon location": 2}] * 2)
        with closing(sqlite3.connect(path)) as db:
            rows = timeline.page(db, {"activity": "shortcut", "ip": "192.0.2.25"})["records"]
            self.assertEqual({r["action"] for r in rows}, {"Shortcut reference", "Shortcut icon reference"})
            self.assertEqual({r["id"] for r in rows}, {r["id"] for r in results[0]["samples"]})

    def test_sweep_and_follow_keep_roles_separate_without_exposing_arguments(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "test.sqlite"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(case.SCHEMA)
            db.execute("INSERT INTO info VALUES ('Example',0)")
            case.build_paths(db)
            for i, (kind, dest, action, data) in enumerate((
                ("Jump Lists", TARGET, "Jump List reference", DETAILS),
                ("Jump Lists", DEST, "DestList reference", {"DestList path": DEST}),
                ("Shortcuts", DEST, "Shortcut reference", {}),
            ), 1):
                db.execute("INSERT INTO sources(id,kind,path,sha256) VALUES (?,?,?,?)",
                           (i, kind, f"artifact-{i}", "a" * 64))
                name = ntpath.basename(dest)
                db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,NULL,?,?)",
                           (i, i, f"item:{i}", name, name.casefold(), dest, action, "sample", json.dumps(data)))
            db.create_function("fold", 1, str.casefold, deterministic=True)
            db.executescript(case.INDEXES)
        sweep = indicators.scan([path], observables.parse("\n".join((
            "domain,files.example", "path," + DEST, "domain,desk-2", "filename,ignored.exe",
            "domain,ignored.example", "path," + SHARE + r"\Old.pdf", "path,Z:\\Old.pdf"))))
        results = sweep["cases"][0]
        self.assertEqual([r["count"] for r in results["results"]], [3, 3, 1, 0, 0, 0, 0])
        self.assertEqual(results["results"][1]["by_field"], {"DestList path": 2, "Path": 1})
        self.assertIn("Shortcuts and Jump Lists", " ".join(results["warnings"]))
        self.assertNotIn("secret", json.dumps(sweep))
        explorer = relationships.Explorer()
        for start, end in ((1, 3), (3, 2)):
            state = explorer.action("example", path, {"action": "open", "id": start})
            index, = [i for i, k in enumerate(state["keys"]) if k["kind"] == "path" and k["value"] == DEST]
            step = {"action": "follow", "reviewed": state["reviewed"], "field": index, "id": end, "target": 0}
            result = explorer.action("example", path, step)
            data = explorer.report("example", result["reviewed"])
            link, = data["links"]
            self.assertIn("Shortcuts and Jump Lists", link["caution"])
            self.assertEqual(set(link["from_fields"] + link["to_fields"]), {"DestList path", "Path"})
            self.assertNotIn("secret", json.dumps(data))
