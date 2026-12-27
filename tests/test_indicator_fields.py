"""Indicator candidates from the actual field names used by STRATA readers."""
import ntpath
import unittest

from strata import case, evtx, memory, observables
from strata.indicator_fields import fields


ALL = frozenset(observables.KINDS)
SHA = "A01b" * 16
SID = "S-1-5-21-234-567-891-1001"
SECURITY = "Microsoft-Windows-Security-Auditing"
SYSMON = "Microsoft-Windows-Sysmon"


def row(source, path, data, kinds=ALL, history=None, status=None):
    return list(fields(kinds, source, ntpath.basename(path), path, history, status, data))


def event(provider, number, **data):
    item = evtx.compact(dict(provider=provider, event_id=number, channel="Example",
                             record_id=123, computer="work.example", time=None, data=data))
    return row(case.EVENTS, item["path"], item["meta"])


class IndicatorFieldsTests(unittest.TestCase):
    def test_ntfs_name_and_path_stay_distinct_from_the_drive(self):
        path = r"\Users\Casey\test.zip"
        for source, status in (("MFT", "snapshot"), ("USN Journal", "reconstructed")):
            result = row(source, "test.zip", {}, history=path, status=status)
            self.assertEqual(result, [("filename", "test.zip", "Name"), ("path", path, "Historical path")])
            for bad in ("partial", "unresolved", None):
                self.assertEqual(row(source, "test.zip", {}, {"path"}, path, bad), [])

    def test_file_hashes_never_match_the_source_hash_or_an_unlabelled_string(self):
        data = {"File SHA-256": SHA, "Browser SHA-256": SHA.lower(), "Source SHA-256": "F" * 64,
                "Prefetch hash": SHA, "sha256": SHA, "Hash": SHA, "note": "SHA256=" + SHA}
        self.assertEqual(row("MFT", "a.exe", data, {"sha256"}), [("sha256", SHA, "File SHA-256")])
        self.assertEqual(row(case.BROWSER, "a.exe", data, {"sha256"}),
                         [("sha256", SHA.lower(), "Browser SHA-256")])
        for source in (case.EVENTS, case.PREFETCH, "USN Journal", "Unknown"):
            self.assertEqual(row(source, "a.exe", data, {"sha256"}), [])

    def test_sysmon_hash_lists_require_whole_algorithm_and_digest(self):
        for field, number in (("Hash", 15), ("Hashes", 1)):
            values = event(SYSMON, number, **{field: f"MD5=bad, SHA256={SHA},IMPHASH=bad"})
            self.assertIn(("sha256", SHA, field), values)
            for invalid in (f"NOTSHA256={SHA}", f"SHA256={SHA}0", f"MD5={SHA}", f"SHA256={SHA} extra"):
                self.assertEqual(row(case.EVENTS, "x", {field: invalid}, {"sha256"}), [])

    def test_quoted_service_paths_are_stable_across_projection_and_review(self):
        path = r"\\files.invalid\Apps\My Service.exe"
        for provider, number, field in (("Service Control Manager", 7045, "ImagePath"),
                                        (SECURITY, 4697, "ServiceFileName")):
            for pad in ("", " ", "\u00a0"):
                raw = {field: f'  "{pad}{path}" excluded', "ServiceName": "ExampleService"}
                projected = evtx._activity_fields(provider.lower(), number, raw, omitted := set())
                item = evtx.compact(dict(provider=provider, event_id=number, channel="Example",
                                         record_id=123, computer="work.example", time=None,
                                         data=projected, omitted_fields=list(omitted)))
                meta = item["meta"]
                self.assertNotIn("excluded", str(item))
                self.assertEqual(meta["ServiceName"], "ExampleService")
                if pad:
                    self.assertNotIn("Service executable", meta)
                    self.assertIn("Service executable", meta["Service fields omitted"])
                else:
                    self.assertEqual(meta["Service executable"], path)
        for value in (" " + path, path + " ", path + " excluded.exe"):
            legacy = {"Category": "Service", "Service executable": value}
            self.assertFalse(row(case.EVENTS, path, legacy, {"path", "filename", "domain"}))

    def test_evtx_display_is_not_a_file(self):
        task = event(SECURITY, 4698, TaskName=r"\Office\Reports", SubjectUserName="Casey")
        self.assertIn(("task", r"\Office\Reports", "TaskName"), task)
        ticket = event(SECURITY, 4769, ServiceName="HOST$", TargetUserName="Casey")
        self.assertFalse(any(k in ("service", "filename", "path") for k, *_ in ticket + task))
        service = event("Service Control Manager", 7045, ServiceName="TestService",
                        ImagePath=r'"C:\Apps\My Service.exe" extra')
        self.assertIn(("service", "TestService", "ServiceName"), service)
        self.assertIn(("filename", "My Service.exe", "Service executable"), service)
        self.assertIn(("path", r"C:\Apps\My Service.exe", "Service executable"), service)

    def test_account_pairs_are_specific_and_only_explicit_names_are_bare(self):
        result = event(SECURITY, 4624, TargetUserName="Casey", TargetDomainName="LAB", TargetUserSid=SID,
                       SubjectUserName="Admin", SubjectDomainName="OTHER", User=r"LAB\Queue",
                       ParentUser="Manager@example.org")
        self.assertEqual({value for kind, value, _ in result if kind == "account"},
                         {"Casey", r"LAB\Casey", SID, "Admin", r"OTHER\Admin", r"LAB\Queue", "Manager@example.org"})
        group = event(SECURITY, 4732, TargetUserName="Admins", TargetSid="S-1-5-32-544", MemberSid=SID)
        self.assertEqual([r for r in group if r[0] == "account"], [("account", SID, "MemberSid")])

    def test_defender_file_resources_and_process_paths(self):
        path = r"C:\Users\CASEY~1\Temp\Demo.vbs"
        parsed = event("Microsoft-Windows-Windows Defender", 1116,
                       **{"Path": "file:_" + path + ";url:ignored", "Process Name": "Unknown"})
        self.assertIn(("path", path, "Path"), parsed)
        self.assertEqual([v for k, v, _ in parsed if k == "filename"], ["Demo.vbs"])
        older = {"Category": "Defender", "Path": "containerfile:_" + path + ";file:_ignored"}
        self.assertEqual(row(case.EVENTS, "label", older, {"filename"}), [("filename", "Demo.vbs", "Path")])
        unrelated = {"CommandLine": path, "Threat Name": "Demo.vbs", "TargetObject": path}
        self.assertEqual(row(case.EVENTS, path, unrelated, {"path", "filename"}), [])

    def test_defender_resource_lookups_keep_drive_namespaces_and_unc_hosts(self):
        from strata import defender, relationship_keys

        drive = r"C:\Apps\My Service.exe"
        remote = r"\\files.invalid\Apps\My Service.exe"
        keys = []
        for value in (drive, "\\\\?\\" + drive, remote):
            data = evtx.compact(dict(provider=defender.PROVIDER, event_id=1009, channel=defender.CHANNEL,
                                     record_id=123, computer="work.example", time=None,
                                     data={"Path": "file:_" + value}))["meta"]
            candidates = row(case.EVENTS, value, data)
            self.assertIn(("path", value, "Path"), candidates)
            self.assertIn(("filename", "My Service.exe", "Path"), candidates)
            self.assertEqual(("domain", "files.invalid", "Path") in candidates, value == remote)
            key, = relationship_keys.extract({"kind": case.EVENTS, "details": data}, "path")
            self.assertEqual(key.value, value)
            keys.append(key.key)
        self.assertEqual(len(set(keys)), 3)
        for data in ({"Path": remote, "Defender fields omitted": "Path"},
                     {"Path": "url:_https://example.invalid/;file:_" + remote},
                     {"Path": remote + " /option"}):
            self.assertFalse(row(case.EVENTS, remote, {"Category": "Defender", **data},
                                 {"filename", "domain", "path"}))

    def test_network_endpoints_are_numeric_explicit_and_same_side(self):
        data = dict(SourceIp="::ffff:192.0.2.4", SourcePort=12345, DestinationIp="2001:db8::7",
                    DestinationPort="443", SourceHostname="WS01", DestinationHostname="host.example")
        values = event(SYSMON, 3, Protocol="Tcp", **data)
        self.assertEqual({observables.key(k, v) for k, v, _ in values if k == "tcp"},
                         {"192.0.2.4:12345", "[2001:db8::7]:443"})
        self.assertIn(("domain", "WS01", "SourceHostname"), values)
        self.assertIn(("ip", "2001:db8::7", "DestinationIp"), values)
        for protocol in (None, "udp", "tcp-ish"):
            self.assertEqual(row(case.EVENTS, "", dict(data, Protocol=protocol), {"tcp"}), [])
        for port in ("*", -1, 65536, 0, "0x50", {}, None):
            self.assertEqual(row(case.EVENTS, "", dict(SourceIp="192.0.2.1", DestinationPort=443,
                                                     SourcePort=port, Protocol="tcp"), {"tcp"}), [])
        self.assertEqual(row(case.EVENTS, "", dict(SourceIp="x192.0.2.1", SourcePort=80,
                                                  Protocol="tcp"), {"tcp", "ip"}), [])

    def test_hostnames_and_dns_queries_are_labeled_without_inferring_tcp(self):
        query = event(SYSMON, 22, QueryName="192.0.2.71")
        self.assertIn(("ip", "192.0.2.71", "QueryName"), query)
        for value, pair in (("dc.example:3389", ("domain", "dc.example")),
                            ("[2001:db8::9]:3389", ("ip", "2001:db8::9"))):
            self.assertEqual(row(case.EVENTS, value, {"TargetServerName": value}),
                             [(*pair, "TargetServerName")])

    def test_share_fields_do_not_imply_a_complete_local_file_path(self):
        values = event(SECURITY, 5145, ShareName=r"\\files.example\share", ShareLocalPath=r"D:\Docs",
                       RelativeTargetName=r"dir\demo.dat", IpAddress="192.0.2.45", IpPort=445)
        self.assertIn(("domain", "files.example", "ShareName"), values)
        self.assertIn(("filename", "demo.dat", "RelativeTargetName"), values)
        self.assertEqual([v for k, v, _ in values if k == "path"], [r"D:\Docs"])
        self.assertFalse(any(k == "tcp" for k, *_ in values))

    def test_browser_url_uses_host_only_and_keeps_field(self):
        data = {"URL [0]": "https://Files.Example:8443/other.exe?name=bad.example",
                "Referrer": "https://[2001:db8::1]/", "Current path": r"C:\demo.crdownload",
                "Tab URL": "https://[broken", "URL [1]": "https://bad.example:70000/",
                "MIME type": "https://ignored.example", "URL [x]": "https://ignored.example"}
        result = row(case.BROWSER, r"C:\demo.exe", data)
        self.assertEqual([r for r in result if r[0] in ("domain", "ip", "tcp")],
                         [("domain", "Files.Example", "URL [0]"), ("ip", "2001:db8::1", "Referrer")])
        self.assertEqual([v for k, v, _ in result if k == "filename"], ["demo.exe", "demo.crdownload"])

    def test_module_paths_require_a_loader_observation_and_valid_filename(self):
        def extract(path, action="Memory module observed"):
            data = {"Module path": path, "Process": "demo.exe"}
            return list(fields(ALL, case.MEMORY, "", "", None, None, data, action=action))

        process = [("filename", "demo.exe", "Process")]
        for value in (r"\\files.example\share", r"C:\..\sample.dll", "https://files.example/sample.dll",
                      "folder\\sample.dll", "sample.dll\n", "C:\\*\\sample.dll"):
            with self.subTest(value=value):
                self.assertEqual(extract(value), process)
        path = r"\Device\HarddiskVolume2\sample.dll"
        self.assertEqual(extract(path, "Memory process observed"), process)
        self.assertIn(("path", path, "Module path"), extract(path))
        self.assertIn(("filename", "sample.dll", "Module path"), extract(path))

    def test_memory_owner_and_sessions_user_are_different_types(self):
        path, _, data, _ = memory._observation("network", dict(proto="TCPv4", state="ESTABLISHED",
            owner="demo.exe", pid="17", localaddr="192.0.2.1", localport="47111",
            foreignaddr="192.0.2.2", foreignport="443"))
        result = row(case.MEMORY, path, data)
        self.assertIn(("filename", "demo.exe", "Owner"), result)
        self.assertIn(("tcp", "192.0.2.2:443", "Foreign address + Foreign port"), result)
        self.assertFalse(any(r[0] == "account" for r in result))
        result = row(case.MEMORY, "a.exe", {"Process": "a.exe", "User name": "LAB/Casey"})
        self.assertIn(("account", r"LAB\Casey", "User name (DOMAIN/user)"), result)
        self.assertIn(("filename", "a.exe", "Process"), result)

    def test_parser_specific_file_paths_and_sids(self):
        target = r"\\files.example\reports\demo.exe"
        for source in ("Shortcuts", "Jump Lists", "RecentDocs", "Recycle Bin", case.PCA, case.USERASSIST):
            self.assertEqual(row(source, target, {}), [
                ("filename", "demo.exe", "Name"), ("path", target, "Path"),
                ("domain", "files.example", "Path")])
        path = r"\Device\HarddiskVolume4\Tools\demo.exe"
        self.assertIn(("account", SID, "UserID"), row(case.SRUM, path, {"UserID": SID}))
        prefetch = {"Candidate executable path": path}
        self.assertEqual(row(case.PREFETCH, "demo.exe", prefetch, {"path"}),
                         [("path", path, "Candidate executable path")])
        self.assertEqual(row("Shortcuts", r"..\demo.exe", {}, {"path"}), [])
