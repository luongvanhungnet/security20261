import json
import unittest
from dataclasses import asdict

from sentinelnet.zeek_log import normalize_log

BASE_ROW = {
    "ts": 1700000000.25,
    "uid": "CTestTcp",
    "id.orig_h": "192.0.2.10",
    "id.orig_p": 49152,
    "id.resp_h": "2001:db8::20",
    "id.resp_p": 8080,
    "proto": "tcp",
    "duration": 0.5,
    "orig_bytes": 0,
    "resp_bytes": 0,
    "orig_pkts": 4,
    "resp_pkts": 2,
    "conn_state": "SF",
}


class NormalizeLogTest(unittest.TestCase):
    def normalize(self, lines):
        connections = []
        report = normalize_log(lines, "day01", connections.append)
        return [asdict(connection) for connection in connections], asdict(report)

    def test_json_and_tsv_have_the_same_schema_and_values(self):
        columns = ["service", *reversed(BASE_ROW), "extra"]
        tsv_lines = [
            r"#separator \x09",
            "#unset_field\t-",
            "#fields\t" + "\t".join(columns),
            "#types\t" + "\t".join("string" for _ in columns),
            "\t".join(str(BASE_ROW.get(column, "-")) for column in columns),
            "#close\t2026-12-15-00-00-00",
        ]
        json_result = self.normalize([json.dumps({**BASE_ROW, "extra": 123})])
        self.assertEqual(self.normalize(tsv_lines), json_result)
        records, report = json_result
        self.assertEqual(report, {"accepted": 1, "rejected": 0, "reasons": {}})
        self.assertEqual(records, [{
            "capture_id": "day01",
            "uid": "CTestTcp",
            "ts": 1700000000.25,
            "orig_h": "192.0.2.10",
            "orig_p": 49152,
            "resp_h": "2001:db8::20",
            "resp_p": 8080,
            "proto": "tcp",
            "service": None,
            "duration": 0.5,
            "orig_bytes": 0,
            "resp_bytes": 0,
            "orig_pkts": 4,
            "resp_pkts": 2,
            "conn_state": "SF",
            "orig_ip_bytes": None,
            "resp_ip_bytes": None,
            "missed_bytes": None,
            "history": None,
        }])

    def test_invalid_json_rows_are_counted_and_later_rows_survive(self):
        lines = [
            "",
            "{",
            "[]",
            json.dumps({**BASE_ROW, "uid": None}),
            json.dumps({**BASE_ROW, "id.resp_p": True}),
            json.dumps({**BASE_ROW, "id.resp_p": 65536}),
            json.dumps({**BASE_ROW, "id.orig_h": "invalid"}),
            json.dumps({**BASE_ROW, "duration": -1}),
            json.dumps({**BASE_ROW, "ts": "inf"}),
            json.dumps({**BASE_ROW, "resp_pkts": -1}),
            "\udcff",
            json.dumps(BASE_ROW),
        ]
        records, report = self.normalize(lines)
        self.assertEqual(len(records), 1)
        self.assertEqual(report, {
            "accepted": 1,
            "rejected": 10,
            "reasons": {
                "invalid_json": 1,
                "json_not_object": 1,
                "missing_field:uid": 1,
                "invalid_field:id.resp_p": 2,
                "invalid_field:id.orig_h": 1,
                "invalid_field:duration": 1,
                "invalid_field:ts": 1,
                "invalid_field:resp_pkts": 1,
                "invalid_utf8": 1,
            },
        })

    def test_tsv_metadata_controls_separator_and_missing_values(self):
        required = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto")
        data = "|".join(str(BASE_ROW[column]) for column in required)
        lines = [
            r"#separator \x7c",
            "#unset_field|UNSET",
            "#empty_field|EMPTY",
            data,
            "#fields|" + "|".join((*required, "service", "orig_bytes")),
            data,
            f"{data}|EMPTY|UNSET",
        ]
        records, report = self.normalize(lines)
        self.assertEqual(records[0]["service"], "")
        self.assertIsNone(records[0]["orig_bytes"])
        self.assertIsNone(records[0]["duration"])
        self.assertEqual(report, {
            "accepted": 1,
            "rejected": 2,
            "reasons": {"missing_tsv_fields": 1, "tsv_column_count": 1},
        })
