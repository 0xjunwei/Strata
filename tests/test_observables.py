import csv
import io
import unittest

from strata import observables


class ObservableTests(unittest.TestCase):
    def test_plain_and_typed_rows(self):
        digest = "AB" * 32
        rows = observables.parse("\n".join([
            "192.0.2.90", "198.51.100.7:3389", "[2001:db8:1::1]:0443", digest, r"C:\Users\One\a.exe",
            r"\Windows\Explorer.EXE", r"\\SERVER\Team\Work v2.pdf", r"CORP\Alice", "User@example.org",
            "Notes.PDF", "account,Local User", "task,Invoices", "service,Service v2", "domain,E.Example.",
        ]))
        self.assertEqual([(x["kind"], x["key"]) for x in rows], [
            ("ip", "192.0.2.90"), ("tcp", "198.51.100.7:3389"), ("tcp", "[2001:db8:1::1]:443"),
            ("sha256", digest.lower()), ("path", r"c:\users\one\a.exe"), ("path", r"\windows\explorer.exe"),
            ("path", r"\\server\team\work v2.pdf"), ("account", r"corp\alice"),
            ("account", "user@example.org"), ("filename", "notes.pdf"), ("account", "local user"),
            ("task", r"\invoices"), ("service", "service v2"), ("domain", "e.example"),
        ])
        self.assertTrue(all(set(row) == {"kind", "value", "key", "label"} for row in rows))
        self.assertEqual(rows[3]["value"], digest)
        self.assertTrue(all(row["label"] == "" for row in rows))

    def test_case_csv_and_privacy(self):
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["Type", "Observable", "Confidence or role", "Assessment", "Evidence"])
        values = [("Network", "192.0.2.2"), ("TCP", "192.0.2.3:443"), ("SHA-256", "01" * 32),
                  ("Script name", "Read, Plan.ps1"), ("Task", r"\TaskA"), ("Account", "Casey"),
                  ("Service", "Example"), ("Path", "C:/users/test.txt")]
        for kind, value in values:
            writer.writerow([kind, value, "omit private details", "Assessment, with\nnewlines", "omit details"])
        rows = observables.parse("\ufeff" + output.getvalue())
        self.assertEqual([row["kind"] for row in rows],
                         ["ip", "tcp", "sha256", "filename", "task", "account", "service", "path"])
        self.assertEqual(rows[3]["key"], "read, plan.ps1")
        self.assertTrue(all(row["label"] == "Assessment, with newlines" for row in rows))
        self.assertNotIn("omit", repr(rows))

    def test_labels_and_duplicate_keys_preserve_first_order(self):
        rows = observables.parse("TYPE, observable,Label,Assessment\r\n"
                                 "Network,::ffff:192.0.2.1,,\r\n"
                                 "Account,Guest,Guest label,Account assessment\r\n"
                                 "ip,192.0.2.1,IP label,\r\n"
                                 "Account,GUEST,,Ignored duplicate\r\n"
                                 "Filename,Guest," + "x" * 200 + ",\r\n")
        self.assertEqual(rows[0], {"kind": "ip", "value": "::ffff:192.0.2.1",
                                   "key": "192.0.2.1", "label": "IP label"})
        self.assertEqual(rows[1]["label"], "Account assessment")
        self.assertEqual(rows[2]["label"], "x" * 180)
        self.assertEqual(len(rows), 3)

    def test_network_normalization(self):
        self.assertEqual(observables.key("ip", "::FFFF:c000:203"), "192.0.2.3")
        self.assertEqual(observables.key("tcp", "[::ffff:192.0.2.8]:65535"), "192.0.2.8:65535")
        self.assertEqual(observables.key("ip", "2001:0DB8:0000:0000::0010"), "2001:db8::10")
        self.assertEqual(observables.key("domain", "WIN10-WS"), "win10-ws")
        self.assertEqual(observables.key("domain", "BÜCHER.Example."), "xn--bcher-kva.example")
        self.assertEqual(observables.key("account", "Alex@Example.org"), "alex@example.org")

    def test_windows_scopes_remain_distinct(self):
        paths = [r"C:\Logs\Act.txt", r"\Logs\Act.txt", r"D:\Logs\Act.txt", r"\\host\Logs\Act.txt"]
        keys = [observables.key("path", path) for path in paths]
        self.assertEqual(len(set(keys)), 4)
        self.assertEqual(observables.key("path", "//HOST/logs//act.TXT"), keys[-1])
        self.assertEqual(observables.key("task", "folder/subtask"), r"\folder\subtask")
        self.assertEqual(observables.key("task", "Update"), observables.key("task", r"\Update"))
        self.assertNotEqual(observables.key("account", "Lee"), observables.key("account", r"org\Lee"))

    def test_reject_unsupported_or_ambiguous_input(self):
        invalid = {
            "ip": ("999.0.0.1", "192.0.2.0/24", "192.0.2.0:80", "fe80::a%2"),
            "tcp": ("2001:db8::1:443", "example.org:443", "10.0.0.1:0", "[::1]:65536", "[192.0.2.3]:20"),
            "sha256": ("01" * 16, "X" * 64),
            "domain": ("*.example", "https://host", "host:443", "-label", "192.0.2.1", "a..b"),
            "account": ("a@@b", "user@", "\\user", r"corp\one\two", r"..\user"),
            "filename": (r"a\b", "a*", "?.txt", "..", "abc\0.exe"),
            "task": ("../task", "/a/../b", r"\\host\task"),
            "service": ("*/", "a?b", "a\nb"),
            "path": (r"C:folder\x", r"folder\x", r"C:\..\x", "/x/../y", r"\\host", r"\\host\..\x",
                     r"C:\a\b*", r"\??\x.txt"),
            "unsupported": ("xyz",),
        }
        for kind, examples in invalid.items():
            for value in (*examples, "", None):
                with self.subTest(kind=kind, value=value), self.assertRaises(ValueError):
                    observables.key(kind, value)

    def test_no_silent_partial_results_and_physical_line_numbers(self):
        for tail in ("Unexpected,abc", "sha-256,xyz", "999.0.0.1", "192.0.2.2:65536",
                     "ip,", "account,User,extra", '"unfinished', "service,a*b"):
            with self.subTest(tail=tail), self.assertRaisesRegex(ValueError, "Line 4"):
                observables.parse("\n192.0.2.1\n\n" + tail)
        with self.assertRaisesRegex(ValueError, "Line 4"):
            observables.parse('Type,Observable,Label\r\nip,192.0.2.1,"multi\r\nline"\r\nbad,x,label')
        with self.assertRaisesRegex(ValueError, "Line 2"):
            observables.parse("Type,Observable\nip,192.0.2.1,extra")
        with self.assertRaisesRegex(ValueError, "Line 1"):
            observables.parse("Type,Observable,Label,Label\nip,192.0.2.1,x,y")
        for empty in (None, "", " \t\n", "Type,Observable\n", "filename,  ", '""'):
            with self.subTest(empty=empty), self.assertRaises(ValueError):
                observables.parse(empty)

    def test_input_budgets_and_linear_rejection(self):
        self.assertEqual(len(observables.parse("\n".join(f"name{i}" for i in range(128)))), 128)
        with self.assertRaisesRegex(ValueError, "Line 129"):
            observables.parse("same.exe\n" * 129)
        with self.assertRaisesRegex(ValueError, "128 KiB"):
            observables.parse("é" * 65537)
        with self.assertRaisesRegex(ValueError, "Line 1"):
            observables.parse("1" * 32000 + ".1.2.3x")

    def test_encoding_and_unsupported_rows(self):
        for bad in ("asset\0", "\ud800", "asset\udfff"):
            with self.assertRaisesRegex(ValueError, "Line 2"):
                observables.parse("Type,Observable,Label\r\nip,192.0.2.2," + bad)
        with self.assertRaisesRegex(ValueError, "Line 3 .*Unsupported.*URL"):
            observables.parse("Type,Observable\naccount,Casey\nURL,https://example.invalid")
        self.assertEqual(observables.parse("[Archived] Notes.txt")[0]["kind"], "filename")
