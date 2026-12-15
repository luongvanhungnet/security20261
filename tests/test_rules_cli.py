import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinelnet.__main__ import main
from sentinelnet.pipeline import normalize_file

PROJECT = Path(__file__).resolve().parent.parent
SAMPLE = PROJECT / "examples" / "zeek" / "day01-tcp-dns" / "conn.log"
FIXTURE_CONFIG = PROJECT / "tests" / "fixtures" / "rules" / "config.json"


class RulesCliTest(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = Path(self.enterContext(TemporaryDirectory()))

    def run_rules(self, *args: str) -> tuple[int, str, str]:
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(["rules", *args])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_zeek_json_and_day_two_normalized_output_produce_identical_scores(self) -> None:
        normalized = self.workspace / "connections.jsonl"
        normalize_file(SAMPLE, normalized, "sample")
        zeek = self.run_rules(str(SAMPLE), "--capture-id", "sample")
        self.assertEqual(zeek, self.run_rules(str(normalized), "--input-format", "normalized"))
        status, stdout, stderr = zeek
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(stderr), {"accepted": 2, "rejected": 0, "reasons": {}})
        self.assertEqual([json.loads(line) for line in stdout.splitlines()], [
            {"capture_id": "sample", "uid": "CDay01Dns", "ts": 1700000000.0,
             "orig_h": "192.0.2.10", "rule_score": 0.0, "matches": []},
            {"capture_id": "sample", "uid": "CDay01Tcp", "ts": 1700000000.25,
             "orig_h": "192.0.2.10", "rule_score": 0.0, "matches": []},
        ])

    def test_zeek_tsv_returns_matches_and_reports_invalid_rows(self) -> None:
        path = self.workspace / "traffic.log"
        path.write_text(
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tconn_state\n"
            "2\tb\t192.0.2.10\t49152\t192.0.2.20\t443\ttcp\tREJ\n"
            "malformed\n"
            "1\ta\t192.0.2.10\t49152\t192.0.2.20\t443\ttcp\tS0\n",
            encoding="utf-8",
        )
        status, stdout, stderr = self.run_rules(str(path), "--config", str(FIXTURE_CONFIG))
        self.assertEqual(status, 0)
        rows = [json.loads(line) for line in stdout.splitlines()]
        self.assertEqual([row["uid"] for row in rows], ["a", "b"])
        self.assertEqual(rows[-1]["capture_id"], "traffic")
        self.assertEqual(rows[-1]["rule_score"], 1 / 3)
        self.assertEqual(rows[-1]["matches"], [
            {"rule_id": "HIGH_FAILURE_RATE", "value": 1.0, "threshold": 0.75},
        ])
        self.assertEqual(json.loads(stderr), {
            "accepted": 2, "rejected": 1, "reasons": {"tsv_column_count": 1},
        })

    def test_normalized_input_keeps_capture_ids_and_rejects_invalid_rows(self) -> None:
        path = self.workspace / "connections.jsonl"
        base = {
            "ts": 1, "uid": "a", "orig_h": "192.0.2.10", "orig_p": 49152,
            "resp_h": "192.0.2.20", "resp_p": 443, "proto": "tcp", "conn_state": "S0",
        }
        path.write_text(
            "\n".join(json.dumps(row) for row in [
                {**base, "capture_id": "first"},
                base,
                {**base, "capture_id": "second", "uid": "b"},
            ]),
            encoding="utf-8",
        )
        status, stdout, stderr = self.run_rules(
            str(path), "--input-format", "normalized", "--config", str(FIXTURE_CONFIG)
        )
        self.assertEqual(status, 0)
        rows = [json.loads(line) for line in stdout.splitlines()]
        self.assertEqual([(row["capture_id"], row["rule_score"]) for row in rows], [
            ("first", 0), ("second", 0),
        ])
        self.assertEqual(json.loads(stderr), {
            "accepted": 2, "rejected": 1, "reasons": {"missing_field:capture_id": 1},
        })

    def test_normalized_input_cannot_override_capture_id(self) -> None:
        status, stdout, stderr = self.run_rules(
            str(SAMPLE), "--input-format", "normalized", "--capture-id", "override"
        )
        self.assertEqual(status, 1)
        self.assertEqual(stdout, "")
        self.assertIn("--capture-id only applies to Zeek input", stderr)
