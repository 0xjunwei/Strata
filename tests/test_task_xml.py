"""Synthetic task definitions. No live scheduler or command execution."""
import io
import json
import unittest

from strata import task_xml


NAME = r"\Example\Daily"
NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"
ACTION = "<Exec><Command>example.exe</Command></Exec>"
COM = "{52D78001-38EF-48EE-81B1-050607080910}"


def document(fields="", actions=ACTION):
    return f"<Task>{fields}<Actions>{actions}</Actions></Task>"


class TaskXMLTests(unittest.TestCase):
    def parse(self, source, *, name=NAME, **options):
        raw = source.encode() if isinstance(source, str) else source
        stream = io.BytesIO(raw)
        records, warnings = [], []

        def emit(path, action, locator, details):
            self.assertEqual((path, action, locator), (name, "Scheduled task definition", "Task"))
            self.assertEqual(details["Task name"], name)
            records.append(details)

        task_xml.read(stream, emit, warnings.append, task_name=name, **options)
        self.assertEqual(stream.getvalue(), raw)
        self.assertNotIn("private-value", json.dumps([records, warnings]))
        return records, warnings

    def test_supported_encodings_and_qualified_document(self):
        task = fr'''<Task xmlns="{NS}" version="1.4">
          <RegistrationInfo><URI>\Example\Daily</URI><Description>private-value</Description>
            <Date>2025-12-15T13:45:32</Date></RegistrationInfo>
          <Principals><Principal id="owner">
            <UserId>NORTHWIND\Zoë</UserId><RunLevel>LeastPrivilege</RunLevel><LogonType>S4U</LogonType>
          </Principal></Principals>
          <Settings><Enabled>true</Enabled><Hidden>0</Hidden></Settings>
          <Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger><CalendarTrigger/></Triggers>
          <Actions Context="owner">
            <Exec><Command>C:\Program Files\測試\print.exe</Command>
              <Arguments>private-value</Arguments><WorkingDirectory>private-value</WorkingDirectory></Exec>
            <ComHandler><ClassId>{COM}</ClassId><Data>private-value</Data></ComHandler>
            <Exec><Command>&quot;%windir%\Example.cmd&quot;</Command></Exec>
            <ShowMessage><Body>private-value</Body></ShowMessage>
            <SendEmail><To>private-value</To></SendEmail>
          </Actions>
          <Data>private-value</Data>
        </Task>'''
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"):
            declared = "UTF-8" if encoding.startswith("utf-8") else "UTF-16"
            with self.subTest(encoding=encoding):
                xml = f'<?xml version="1.0" encoding="{declared}"?>' + task
                (row,), issues = self.parse(xml.encode(encoding))
                self.assertEqual(issues, [])
                self.assertEqual(row["Declared URI"], NAME)
                self.assertNotIn("URI mismatch", row)
                self.assertEqual(row["Task version"], "1.4")
                self.assertEqual(row["Principal"], r"NORTHWIND\Zoë")
                self.assertEqual(row["Principal type"], "User")
                self.assertEqual(row["Run level"], "LeastPrivilege")
                self.assertEqual(row["Logon type"], "S4U")
                self.assertIs(row["Enabled"], True)
                self.assertIs(row["Hidden"], False)
                self.assertEqual(row["Triggers"], ["LogonTrigger", "CalendarTrigger"])
                self.assertEqual(row["Actions"], ["Exec", "ComHandler", "Exec", "ShowMessage", "SendEmail"])
                self.assertEqual(row["Action count"], 5)
                self.assertEqual(row["COM class IDs"], [COM])
                self.assertEqual(row["Executables"],
                                 [r"C:\Program Files\測試\print.exe", r"%windir%\Example.cmd"])
                self.assertEqual(row["Executable action numbers"], [1, 3])
                self.assertEqual(row["COM action numbers"], [2])
                self.assertNotIn("2025-12-15", str(row))

    def test_declared_uri_keeps_distinct_unicode_and_trailing_spaces(self):
        for leaf, declared in (("K", "K"), ("i\u0307", "İ"), ("Daily", "Daily ")):
            with self.subTest(leaf=leaf):
                name = "\\Folder\\" + leaf
                uri = "\\Folder\\" + declared
                fields = f"<RegistrationInfo><URI>{uri}</URI></RegistrationInfo>"
                (row,), warnings = self.parse(document(fields), name=name)
                self.assertTrue(row["URI mismatch"])
                self.assertEqual(row["Declared URI"], uri)
                self.assertTrue(any("URI differs" in warning for warning in warnings))

    def test_prefixed_names_group_and_different_file_location(self):
        task = fr'''<t:Task xmlns:t="{NS}">
          <t:RegistrationInfo><t:URI>\Example\Weekly</t:URI></t:RegistrationInfo>
          <t:Principals><t:Principal><t:GroupId>Users</t:GroupId></t:Principal></t:Principals>
          <t:Actions><t:Exec><t:Command><![CDATA[C:\R&D\review.exe]]></t:Command></t:Exec></t:Actions>
        </t:Task>'''
        (row,), issues = self.parse(task)
        self.assertEqual(len(issues), 1)
        self.assertTrue(row["URI mismatch"])
        self.assertEqual(row["Declared URI"], r"\Example\Weekly")
        self.assertEqual(row["Principal type"], "Group")
        self.assertEqual(row["Principal"], "Users")
        self.assertEqual(row["Executables"], [r"C:\R&D\review.exe"])
        self.assertNotIn("Enabled", row)
        self.assertNotIn("Hidden", row)

    def test_unqualified_task_and_case_variants(self):
        fields = r"<RegistrationInfo><URI>\EXAMPLE\daily</URI></RegistrationInfo>"
        (row,), issues = self.parse(document(fields))
        self.assertFalse(issues)
        self.assertEqual(row["Declared URI"], r"\EXAMPLE\daily")
        self.assertNotIn("URI mismatch", row)
        self.assertEqual(row["Executables"], ["example.exe"])
        self.assertEqual(row["Triggers"], [])

    def test_ignore_nested_lookalikes_and_foreign_fields(self):
        action = ('<Exec><Command xmlns="urn:foreign">private-value.exe</Command>'
                  '<Data><Command>private-value.exe</Command></Data></Exec>'
                  '<Exec xmlns="urn:foreign"><Command>private-value.exe</Command></Exec>'
                  '<Unknown-private-value/>' + ACTION)
        fields = '<Settings><Enabled xmlns="urn:foreign">true</Enabled></Settings>'
        (row,), issues = self.parse(document(fields, action))
        self.assertTrue(issues)
        self.assertEqual(row["Executables"], ["example.exe"])
        self.assertEqual(row["Actions"], ["Exec", "Unknown", "Unknown", "Exec"])
        self.assertNotIn("Enabled", row)

    def test_omit_ambiguous_fields_without_losing_other_actions(self):
        fields = '''<Principals><Principal><UserId>private-value</UserId><GroupId>Users</GroupId>
                    <RunLevel>private-value</RunLevel></Principal></Principals>
                    <Settings><Enabled>1</Enabled><Enabled>0</Enabled><Hidden>no</Hidden></Settings>'''
        actions = '<Exec><Command>private-value.exe</Command><Command>x.exe</Command></Exec>' + ACTION
        (row,), issues = self.parse(document(fields, actions))
        self.assertTrue(issues)
        self.assertFalse({"Principal", "Run level", "Enabled", "Hidden"} & row.keys())
        self.assertEqual(row["Executables"], ["example.exe"])
        self.assertEqual(row["Executable action numbers"], [2])
        self.assertEqual(row["Action count"], 2)

    def test_principal_context_must_match(self):
        fields = '<Principals><Principal id="owner"><UserId>private-value</UserId></Principal></Principals>'
        source = document(fields).replace("<Actions>", '<Actions Context="different">')
        (row,), issues = self.parse(source)
        self.assertTrue(issues)
        self.assertNotIn("Principal", row)

    def test_bad_command_values_do_not_become_targets(self):
        for value in (None, False, 5, "", " ", "bad\nfile.exe", "a\x00.exe", "x" * 4097 + ".exe",
                      '"example.exe" private-value', "example.exe private-value.exe", "run -arg x.exe",
                      "run.exe /c private-value", "https://example.invalid/a.exe", "app.exe:stream.exe",
                      "bad?.exe", "missing.extension", "=?name.exe"):
            with self.subTest(value=str(value)[:50]):
                self.assertIsNone(task_xml.command(value))
        (row,), issues = self.parse(document(actions='<Exec><Command>a.exe private-value</Command></Exec>'))
        self.assertTrue(issues)
        self.assertEqual(row["Executables"], [])

    def test_dtd_and_external_declarations_rejected_before_processing(self):
        for declaration in ('<!DOCTYPE Task>', '<!DOCTYPE Task SYSTEM "urn:private-value">',
                            '<!DOCTYPE Task [<!ENTITY x "private-value">]>',
                            '<!DOCTYPE Task [<!ENTITY % x SYSTEM "urn:private-value"> %x;]>'):
            for encoding in ("utf-8", "utf-16", "utf-16-be"):
                with self.subTest(encoding=encoding, declaration=declaration):
                    rows, issues = self.parse((declaration + document()).encode(encoding))
                    self.assertFalse(rows)
                    self.assertTrue(issues)

    def test_wrong_root_bad_encoding_missing_actions_and_trailing_data(self):
        for data in (b"", b"\xff", "<NotTask/>", "<Task/>", document() + "private-value",
                     document(actions=""), document("<Actions>" + ACTION + "</Actions>"),
                     document().replace("<Task>", '<Task xmlns="urn:private-value">'),
                     '<?xml version="1.0" encoding="private-value"?>' + document(),
                     '<?xml version="1.0" encoding="utf-16"?>' + document()):
            with self.subTest(data=data):
                rows, issues = self.parse(data)
                self.assertFalse(rows)
                self.assertTrue(issues)

    def test_bound_work_and_validate_task_location(self):
        for data in (b" " * (task_xml.MAX_BYTES + 1), document("<a>" * 41 + "</a>" * 41),
                     document("<a/>" * 4096), document(actions=ACTION * 33),
                     document('<a xmlns="' + "x" * 257 + '"/>')):
            rows, issues = self.parse(data)
            self.assertFalse(rows)
            self.assertTrue(issues)
        for name in ("", "\\", r"\..\x", r"\\share\task", r"C:\x", "\\test\nx", r"\a:stream"):
            rows, issues = self.parse(document(), name=name)
            self.assertFalse(rows)
            self.assertTrue(issues)

    def test_cancellation_during_parse_propagates(self):
        def cancel():
            nonlocal calls
            calls += 1
            if calls > 1:
                raise RuntimeError("Canceled")
        calls = 0
        with self.assertRaisesRegex(RuntimeError, "Canceled"):
            self.parse(document("<a/>" * 70), check=cancel)
