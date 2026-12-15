import unittest
from pathlib import Path

from sentinelnet.iot23 import LabeledConnection, read_iot23

CAPTURES = Path(__file__).resolve().parents[1] / "examples" / "iot23" / "captures"


class IoT23Test(unittest.TestCase):
    def test_plain_and_combined_columns_map_binary_labels(self) -> None:
        for number, missing, invalid in ((1, 1, 0), (2, 0, 1), (3, 1, 0)):
            with self.subTest(capture=number):
                capture_id = f"sample-{number:02}"
                path = CAPTURES / capture_id / "bro" / "conn.log.labeled"
                rows: list[LabeledConnection] = []
                with path.open(encoding="utf-8") as stream:
                    report = read_iot23(stream, capture_id, rows.append)
                self.assertEqual([row.label for row in rows], [0, 0, 1, 1])
                self.assertEqual(report.accepted_by_class, {0: 2, 1: 2})
                self.assertEqual((report.missing_labels, report.invalid_labels), (missing, invalid))
                self.assertEqual(rows[0].connection.resp_p, 53)
                self.assertIsNone(rows[2].connection.duration)
                self.assertIsNone(rows[2].connection.orig_bytes)
                self.assertEqual(rows[0].connection.capture_id, capture_id)

    def test_label_markers_and_other_row_rejections_are_distinct(self) -> None:
        header = (
            "#unset_field\tNA\n"
            "#empty_field\tEMPTY\n"
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto"
            "\ttunnel_parents\tlabel\tdetailed-label\n"
        )
        base = "1\ta\t192.0.2.1\t12345\t198.51.100.1\t53\tudp\t-\t"
        rows: list[LabeledConnection] = []
        report = read_iot23(
            [*header.splitlines(),
             base + "NA\t-", base + "EMPTY\t-", base + "\t-", base.rstrip("\t"),
             base + "Unknown\t-", base + "Benign", base + "Malicious\t-\textra",
             base.replace("\t53\t", "\t65536\t") + "Malicious\t-"],
            "capture", rows.append,
        )
        self.assertEqual(report.missing_labels, 4)
        self.assertEqual(report.invalid_labels, 1)
        self.assertEqual(report.other_rejections, {
            "tsv_column_count": 1, "invalid_field:id.resp_p": 1,
        })
        self.assertEqual([row.label for row in rows], [0])

    def test_missing_label_column_is_a_schema_error(self) -> None:
        with self.assertRaisesRegex(ValueError, "header containing label"):
            read_iot23(["#fields\tts\tuid"], "capture", self.fail)
