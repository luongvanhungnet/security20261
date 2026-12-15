import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sentinelnet.__main__ import main
from sentinelnet.model_artifact import DEFAULT_MODEL_PATH
from sentinelnet.rule_config import DEFAULT_RULE_CONFIG
from sentinelnet.thresholds import DEFAULT_THRESHOLDS_PATH

ROOT = Path(__file__).resolve().parent.parent
TEST_FILE = ROOT / "examples" / "iot23" / "prepared" / "test.jsonl"
PCAP = ROOT / "examples" / "pcap" / "day01-tcp-dns.pcap"


class EvaluateCliTest(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(self.enterContext(TemporaryDirectory()))
        self.output = self.workspace / "reports"

    def run_evaluate(self, *options, test_path=TEST_FILE):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(["evaluate", str(test_path), *map(str, options)])
        return status, stdout.getvalue(), stderr.getvalue()

    @patch("sentinelnet.extraction.shutil.which", return_value=None)
    def test_default_inputs_and_output_directory_write_consistent_reports(self, _which):
        with patch("sentinelnet.evaluation.DEFAULT_EVALUATION_DIR", self.output):
            status, stdout, stderr = self.run_evaluate()
        self.assertEqual((status, stderr), (0, ""))
        json_path, md_path = self.output / "results.json", self.output / "results.md"
        self.assertEqual(json.loads(stdout), {
            "json": str(json_path), "markdown": str(md_path), "evaluated_rows": 4, "excluded_rows": 0,
        })
        report = json.loads(json_path.read_text())
        self.assertEqual(report["test"]["class_counts"], {"Benign": 2, "Malicious": 2})
        self.assertEqual(report["test"]["metrics"]["hybrid"]["tp"], 2)
        timing = report["pcap_timing"]
        self.assertEqual((timing["pcap"], timing["log_source"], timing["alerts"]), (str(PCAP), "sample", 1))
        self.assertGreaterEqual(timing["elapsed_seconds"], 0)
        markdown = md_path.read_text()
        self.assertIn("| TN | FP | FN | TP |", markdown)
        self.assertIn("| hybrid | 0.4999400552403375 | 2 | 0 | 0 | 2 |", markdown)
        self.assertIn(f"{timing['elapsed_seconds']:.6f} giây", markdown)

    @patch("sentinelnet.extraction.shutil.which", return_value=None)
    def test_honors_overrides_and_reports_exclusions(self, _which):
        test_path = self.workspace / "test.jsonl"
        test_path.write_text(TEST_FILE.read_text() + "{}\n")
        pcap = self.workspace / "copy.pcap"
        pcap.write_bytes(PCAP.read_bytes())
        model = self.workspace / "model.joblib"
        model.write_bytes(DEFAULT_MODEL_PATH.read_bytes())
        config = self.workspace / "rules.json"
        config.write_bytes(DEFAULT_RULE_CONFIG.read_bytes())
        thresholds = self.workspace / "thresholds.json"
        threshold_data = json.loads(DEFAULT_THRESHOLDS_PATH.read_text())
        threshold_data["thresholds"]["hybrid"] = 1.0
        thresholds.write_text(json.dumps(threshold_data))

        status, stdout, stderr = self.run_evaluate(
            "--pcap", pcap, "--artifact", model, "--config", config,
            "--thresholds", thresholds, "--output-dir", self.output, test_path=test_path,
        )
        self.assertEqual((status, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["excluded_rows"], 1)
        report = json.loads((self.output / "results.json").read_text())
        self.assertEqual(report["model_artifact"], str(model))
        self.assertEqual(report["rule_config"], str(config))
        self.assertEqual(report["thresholds_file"], str(thresholds))
        self.assertEqual(report["test"]["metrics"]["hybrid"]["fn"], 2)
        self.assertEqual(report["pcap_timing"]["pcap"], str(pcap))
        self.assertEqual(report["pcap_timing"]["alerts"], 0)
        self.assertIn("`missing_field:capture_id` — 1", (self.output / "results.md").read_text())

    def test_missing_inputs_report_errors_without_creating_output(self):
        missing = self.workspace / "absent"
        for flag, message in (
            ("--artifact", "model artifact is missing"),
            ("--thresholds", "threshold artifact is missing"),
            ("--config", str(missing)),
            ("--pcap", str(missing)),
        ):
            with self.subTest(flag=flag):
                status, stdout, stderr = self.run_evaluate(
                    flag, missing, "--output-dir", self.output
                )
                self.assertEqual((status, stdout), (1, ""))
                self.assertIn(message, stderr)
                self.assertFalse(self.output.exists())

        status, stdout, stderr = self.run_evaluate("--output-dir", self.output, test_path=missing)
        self.assertEqual((status, stdout), (1, ""))
        self.assertIn(str(missing), stderr)
        self.assertFalse(self.output.exists())

    def test_unusable_test_and_failed_timing_leave_previous_reports_intact(self):
        self.output.mkdir()
        json_path, md_path = self.output / "results.json", self.output / "results.md"
        json_path.write_text("old JSON")
        md_path.write_text("old Markdown")
        unusable = self.workspace / "unusable.jsonl"
        unusable.write_text("{}\n")

        status, stdout, stderr = self.run_evaluate("--output-dir", self.output, test_path=unusable)
        self.assertEqual((status, stdout), (1, ""))
        self.assertIn("no evaluable rows (1 excluded)", stderr)
        missing_pcap = self.workspace / "absent.pcap"
        status, stdout, stderr = self.run_evaluate("--output-dir", self.output, "--pcap", missing_pcap)
        self.assertEqual((status, stdout), (1, ""))
        self.assertIn(str(missing_pcap), stderr)
        self.assertEqual((json_path.read_text(), md_path.read_text()), ("old JSON", "old Markdown"))

    def test_output_cannot_overwrite_an_input(self):
        self.output.mkdir()
        test_path = self.output / "results.json"
        test_path.write_bytes(TEST_FILE.read_bytes())
        status, stdout, stderr = self.run_evaluate("--output-dir", self.output, test_path=test_path)
        self.assertEqual((status, stdout), (1, ""))
        self.assertIn("outputs must be different from the input files", stderr)
        self.assertEqual(test_path.read_bytes(), TEST_FILE.read_bytes())
        self.assertFalse((self.output / "results.md").exists())
