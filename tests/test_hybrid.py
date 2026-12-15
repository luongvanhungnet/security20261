import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from math import inf, nextafter
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import joblib

from sentinelnet.__main__ import main
from sentinelnet.hybrid import hybrid_score, score_connections
from sentinelnet.hybrid_pipeline import calibrate_thresholds, detect_pcap
from sentinelnet.model_artifact import DEFAULT_MODEL_PATH, load_artifact
from sentinelnet.rule_config import load_rule_config
from sentinelnet.thresholds import DEFAULT_THRESHOLDS_PATH, load_thresholds, predict_label, select_threshold

ROOT = Path(__file__).resolve().parent.parent
PCAP = ROOT / "examples" / "pcap" / "day01-tcp-dns.pcap"
VALIDATION = ROOT / "examples" / "iot23" / "prepared" / "validation.jsonl"


class HybridScoringTest(unittest.TestCase):
    def test_equal_weights(self):
        for rule, probability, expected in ((0, 0, 0), (1, 1, 1), (1, 0, 0.5), (0.2, 0.8, 0.5)):
            with self.subTest(rule=rule, probability=probability):
                self.assertAlmostEqual(hybrid_score(rule, probability), expected)

    @patch("sentinelnet.extraction.shutil.which", return_value=None)
    def test_scores_preserve_input_order_and_carry_rule_evidence(self, _which):
        dns, tcp = detect_pcap(PCAP).connections
        other_capture = replace(tcp, capture_id="other")
        config = replace(load_rule_config(), min_samples=2, connection_count_threshold=2)
        scores = score_connections([tcp, other_capture, dns], config, load_artifact(DEFAULT_MODEL_PATH))
        self.assertEqual([(s.capture_id, s.uid) for s in scores],
                         [(row.capture_id, row.uid) for row in (tcp, other_capture, dns)])
        self.assertEqual([s.rule_score for s in scores], [1 / 3, 0, 0])
        match, = scores[0].matched_rules
        self.assertEqual((match.rule_id, match.value, match.threshold), ("HIGH_CONNECTION_RATE", 2, 2))
        self.assertAlmostEqual(scores[0].ml_probability, scores[1].ml_probability)
        self.assertAlmostEqual(scores[0].hybrid_score, 0.5 / 3 + 0.5 * scores[0].ml_probability)


class ThresholdSelectionTest(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(self.enterContext(TemporaryDirectory()))

    def test_sweep_keeps_equal_scores_together_and_uses_inclusive_threshold(self):
        result = select_threshold([0, 1, 0, 1], [0.1, 0.4, 0.4, 0.8])
        self.assertEqual(result.threshold, 0.8)
        self.assertEqual((result.metrics.tn, result.metrics.fp, result.metrics.fn, result.metrics.tp),
                         (2, 0, 1, 1))
        self.assertEqual(predict_label(0.8, result.threshold), 1)
        self.assertEqual(predict_label(nextafter(0.8, 0.0), result.threshold), 0)

    def test_considers_all_benign_and_rejects_invalid_inputs(self):
        self.assertEqual(select_threshold([0, 1], [1, 1]).threshold, nextafter(1.0, inf))
        for labels, scores in (([1, 1], [0, 1]), ([0, 1], [0]), ([0, 1], [0, float("nan")])):
            with self.subTest(labels=labels, scores=scores):
                with self.assertRaisesRegex(ValueError, "validation"):
                    select_threshold(labels, scores)

    def test_cli_calibrates_only_validation_and_reproduces_committed_thresholds(self):
        validation = self.workspace / "validation.jsonl"
        validation.write_bytes(VALIDATION.read_bytes())
        output = self.workspace / "thresholds.json"
        summary = StringIO()
        with redirect_stdout(summary):
            self.assertEqual(main(["select-thresholds", str(validation), "--output", str(output)]), 0)
        thresholds = load_thresholds(output)
        self.assertEqual(thresholds, load_thresholds(DEFAULT_THRESHOLDS_PATH))
        self.assertEqual(json.loads(summary.getvalue())["thresholds"]["hybrid"], thresholds.hybrid)
        payload = json.loads(output.read_text())
        metrics = payload["validation_metrics"]
        self.assertEqual(metrics["rule_only"]["fn"], 2)
        for mode in ("ml_only", "hybrid"):
            self.assertEqual(metrics[mode]["macro_f1"], 1.0)
            self.assertEqual(metrics[mode]["tp"], 2)

    def test_validation_schema_errors_include_line_and_do_not_modify_artifact(self):
        validation = self.workspace / "validation.jsonl"
        original = VALIDATION.read_text().splitlines()[0]
        row = json.loads(original)
        del row["duration"]
        validation.write_text(original + "\n" + json.dumps(row) + "\n")
        output = self.workspace / "thresholds.json"
        output.write_text("previous")
        with self.assertRaisesRegex(ValueError, "validation.jsonl:2: missing feature columns: duration"):
            calibrate_thresholds(validation, output)
        self.assertEqual(output.read_text(), "previous")


class HybridDetectionTest(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(self.enterContext(TemporaryDirectory()))

    @patch("sentinelnet.extraction.shutil.which", return_value=None)
    def test_sample_pcap_cli_jsonl_has_expected_scores_and_labels(self, _which):
        output, report = StringIO(), StringIO()
        with redirect_stdout(output), redirect_stderr(report):
            self.assertEqual(main(["detect", str(PCAP), "--capture-id", "demo"]), 0)
        self.assertEqual(json.loads(report.getvalue()), {
            "log_source": "sample",
            "normalization": {"accepted": 2, "rejected": 0, "reasons": {}},
        })
        dns, tcp = [json.loads(line) for line in output.getvalue().splitlines()]
        for row, uid, probability, label in (
            (dns, "CDay01Dns", 0.000119889519325, 0),
            (tcp, "CDay01Tcp", 0.999880110480675, 1),
        ):
            self.assertEqual(set(row), {
                "capture_id", "uid", "rule_score", "ml_probability", "hybrid_score",
                "predicted_label", "matched_rules",
            })
            self.assertEqual((row["capture_id"], row["uid"], row["predicted_label"]), ("demo", uid, label))
            self.assertEqual((row["rule_score"], row["matched_rules"]), (0.0, []))
            self.assertAlmostEqual(row["ml_probability"], probability)
            self.assertAlmostEqual(row["hybrid_score"], 0.5 * probability)

    @patch("sentinelnet.extraction.shutil.which", return_value="/usr/bin/zeek")
    @patch("sentinelnet.extraction.subprocess")
    def test_zeek_must_produce_conn_log(self, _subprocess, _which):
        with self.assertRaisesRegex(FileNotFoundError, "did not produce conn.log"):
            detect_pcap(PCAP)

    @patch("sentinelnet.extraction.shutil.which", return_value="/usr/bin/zeek")
    @patch("sentinelnet.extraction.subprocess")
    def test_invalid_log_schema_reports_first_rejection(self, subprocess, _which):
        def fake_zeek(_command, *, cwd, check):
            (cwd / "conn.log").write_text("{}\n")

        subprocess.run.side_effect = fake_zeek
        with self.assertRaisesRegex(ValueError, "invalid conn.log schema.*missing_field:uid"):
            detect_pcap(PCAP)

    @patch("sentinelnet.extraction.shutil.which", return_value="/usr/bin/zeek")
    @patch("sentinelnet.extraction.subprocess")
    def test_reports_rejected_rows_and_scores_valid_rows(self, subprocess, _which):
        sample_log = ROOT / "examples" / "zeek" / "day01-tcp-dns" / "conn.log"

        def fake_zeek(_command, *, cwd, check):
            (cwd / "conn.log").write_text(sample_log.read_text() + "{}\n")

        subprocess.run.side_effect = fake_zeek
        capture = detect_pcap(PCAP)
        self.assertEqual((capture.log_source, len(capture.detections)), ("zeek", 2))
        self.assertEqual(capture.normalization.reasons, {"missing_field:uid": 1})

    def test_missing_model_and_threshold_artifacts(self):
        missing = self.workspace / "absent"
        for keyword, error in (("model_path", "model artifact"), ("thresholds_path", "threshold artifact")):
            with self.subTest(keyword=keyword):
                with self.assertRaisesRegex(FileNotFoundError, f"{error} is missing: .*absent"):
                    detect_pcap(PCAP, **{keyword: missing})

    def test_model_schema_error(self):
        model = self.workspace / "invalid.joblib"
        joblib.dump(replace(load_artifact(DEFAULT_MODEL_PATH), schema={}), model)
        with self.assertRaisesRegex(ValueError, "invalid model artifact .*schema is incompatible"):
            detect_pcap(PCAP, model_path=model)

    def test_invalid_threshold_schema_is_reported(self):
        thresholds = self.workspace / "invalid.json"
        for value in (True, -1, 2, float("nan")):
            with self.subTest(value=value):
                thresholds.write_text(json.dumps({
                    "version": 1, "comparison": ">=",
                    "thresholds": {"rule_only": 0.5, "ml_only": 0.5, "hybrid": value},
                }))
                with self.assertRaisesRegex(ValueError, "invalid threshold artifact .*invalid threshold for hybrid"):
                    detect_pcap(PCAP, thresholds_path=thresholds)


if __name__ == "__main__":
    unittest.main()
