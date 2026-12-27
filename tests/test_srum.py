from datetime import datetime, timezone, timedelta
from io import BytesIO
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from strata import srum


class SrumTests(unittest.TestCase):
    def test_citation_preserves_integer_precision_and_rejects_other_fields(self):
        maximum = 2**64 - 1
        fields = {"Bytes sent": maximum, "Bytes received": False, "AutoIncId": maximum,
                  "UserID": "S-1-5-18", "Other": "ignored"}
        self.assertEqual(srum.citation(fields), {"Bytes sent": str(maximum), "AutoIncId": str(maximum),
                                                "UserID": fields["UserID"]})
        fields.update({"Bytes sent": -1, "AutoIncId": 2**64, "UserID": "invalid"})
        self.assertEqual(srum.citation(fields), {})

    @patch("strata.srum.SRU")
    def test_interval_and_mapping(self, reader):
        class EseInt(int):
            pass

        row = dict(AutoIncId=EseInt(123), AppId=r"\device\volume1\Sync.exe",
                   UserId="S-1-5-18", BytesSent=5000, BytesRecvd=300,
                   TimeStamp=datetime(2026, 2, 2, 8, 30, tzinfo=timezone(timedelta(hours=8))))
        reader.return_value.get_table_entries.return_value = [
            SimpleNamespace(**dict(row, AppId=None)), SimpleNamespace(**row)]
        found, warnings = [], []
        srum.read(BytesIO(), lambda *args, time: found.append((*args, time)), warnings.append)
        self.assertEqual(len(warnings), 1)
        record, = found
        self.assertEqual(record[2], "Network Data Usage · row 123")
        self.assertEqual(record[3]["Bytes sent"], 5000)
        self.assertEqual(record[3]["UserID"], "S-1-5-18")
        self.assertEqual(record[4], "2026-02-02T00:30:00.0000000Z")

    @patch("strata.srum.SRU")
    def test_missing_table_and_bad_timestamp(self, reader):
        reader.return_value.get_table.return_value = None
        warnings = []
        srum.read(BytesIO(), self.fail, warnings.append)
        self.assertIn("absent", warnings[0])
        with self.assertRaises(ValueError):
            srum._row(SimpleNamespace(AutoIncId=1, AppId="tool.exe", UserId=None, BytesSent=0,
                                      BytesRecvd=0, TimeStamp=datetime(2020, 1, 1)))
