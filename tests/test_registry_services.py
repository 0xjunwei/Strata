"""Synthetic SYSTEM hives assembled in memory."""
import io
import json
import unittest
from types import SimpleNamespace

from strata import registry_services as services
from strata import sample_registry
from strata.sample import stamp


def system_hive(current=(2,), *, selected=True, with_select=True, account=r"NT AUTHORITY\LocalService"):
    keys = {r"ControlSet001\Services\Inactive": {"ImagePath": r"C:\ignored.exe", "Start": 4}}
    if with_select:
        # A case-insensitive duplicate is ambiguous even if the two integers agree.
        keys["Select"] = {"Default": 1, **dict(zip(("Current", "CURRENT"), current))}
    if selected:
        keys.update({
            r"ControlSet002\Services\Demo": {
                "Start": 2, "Type": 32, "ObjectName": account,
                "ImagePath": r'"C:\Program Files\Demo\host.exe" --excluded',
                "Description": "excluded", "Password": "excluded",
            },
            r"ControlSet002\Services\Demo\Parameters": {
                "ServiceDll": r"%SystemRoot%\System32\Demo.dll", "PrivateSetting": "excluded",
            },
            r"ControlSet002\Services\ExampleDriver": {"Start": 0, "Type": 1},
            r"ControlSet002\Services\Administrative": {"Other": "excluded"},
        })
    return io.BytesIO(sample_registry.hive(keys, timestamp=stamp("09:12:34")))


class RegistryServicesTests(unittest.TestCase):
    def parse(self, **kwargs):
        events, warnings = [], []

        def emit(path, action, locator, meta, *, time):
            events.append((path, action, locator, meta, time))
        stream = system_hive(**kwargs)
        before = stream.getvalue()
        services.read(stream, emit, warnings.append)
        self.assertEqual(before, stream.getvalue())
        self.assertNotIn("excluded", json.dumps([events, warnings]))
        return events, warnings

    def test_configured_account_preserves_recorded_whitespace(self):
        for account in (" Operator", "Operator "):
            events, warnings = self.parse(account=account)
            self.assertEqual(events[0][3]["Account"], account)
            self.assertFalse(warnings)

    def test_selected_set_only_and_no_event_time(self):
        events, warnings = self.parse()
        self.assertEqual(warnings, [])
        service, driver = events
        path, action, locator, meta, when = service
        self.assertIsNone(when)
        self.assertEqual(action, "Service configuration snapshot")
        self.assertEqual(path, r"C:\Program Files\Demo\host.exe")
        self.assertEqual(meta["Image path"], path)
        self.assertEqual(meta["Service DLL"], r"%SystemRoot%\System32\Demo.dll")
        self.assertEqual(meta["Account"], r"NT AUTHORITY\LocalService")
        self.assertEqual(meta["Start mode"], "Automatic")
        self.assertEqual(meta["Service type"], "Win32 shared process")
        self.assertEqual(meta["Control set"], "ControlSet002")
        self.assertEqual(meta["Service name"], "Demo")
        self.assertEqual(meta["Registry key"], locator)
        self.assertEqual(locator, r"ControlSet002\Services\Demo")
        self.assertIn("09:12:34", meta["Key last write (UTC)"])
        self.assertEqual(driver[0], "ExampleDriver")
        self.assertEqual(driver[3]["Service type"], "Kernel driver")
        self.assertEqual(driver[3]["Start value"], 0)
        self.assertIsNone(driver[4])

    def test_missing_invalid_duplicate_or_ambiguous_does_not_fall_back(self):
        for opts in [{"selected": False}, {"with_select": False},
                     *({"current": x} for x in [(), (0,), (1, 2), (2, 2), ("2",), (1000,)])]:
            with self.subTest(opts=opts):
                events, warnings = self.parse(**opts)
                self.assertEqual(events, [])
                self.assertTrue(warnings)

    def test_unsupported_value_data_never_read(self):
        class Unreadable:
            def __init__(self, name):
                self.name, self.type, self.size = name, 1, 20000

            @property
            def data(self):
                raise AssertionError("Read forbidden value data")

        key = SimpleNamespace(values=lambda: [Unreadable("ImagePath"), Unreadable("Other")])
        values, bad = services._values(key, {"imagepath"}, lambda: None)
        self.assertTrue(bad)
        self.assertEqual(values, {})

    def test_malformed_hive_and_parameters_do_not_leak_raw_data(self):
        for raw in (b"excluded", b"regf" + bytes(508), sample_registry.hive({
            "Select": {"Current": 1},
            sample_registry.SERVICE: {"ImagePath": b"excluded", "ObjectName": "excluded://secret"},
        })):
            warnings = []
            services.read(io.BytesIO(raw), self.fail, warnings.append)
            self.assertTrue(warnings)
            self.assertNotIn("excluded", json.dumps(warnings))

    def test_cancel_during_traversal(self):
        ticks = 0

        def stop():
            nonlocal ticks
            ticks += 1
            if ticks == 5:
                raise InterruptedError
        with self.assertRaises(InterruptedError):
            services.read(system_hive(), self.fail, self.fail, check=stop)
