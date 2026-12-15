import json
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from sentinelnet.evaluation import evaluate_test, time_pcap_detection
from sentinelnet.model_artifact import DEFAULT_MODEL_PATH, load_artifact
from sentinelnet.model_evaluation import ValidationMetrics
from sentinelnet.rule_config import DEFAULT_RULE_CONFIG, load_rule_config
from sentinelnet.thresholds import DEFAULT_THRESHOLDS_PATH, Thresholds, load_thresholds

ROOT = Path(__file__).resolve().parent.parent
TEST_FILE = ROOT / "examples" / "iot23" / "prepared" / "test.jsonl"
PCAP = ROOT / "examples" / "pcap" / "day01-tcp-dns.pcap"


class EvaluateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = load_artifact(DEFAULT_MODEL_PATH)
        cls.config = load_rule_config()
        cls.thresholds = load_thresholds()
        cls.lines = TEST_FILE.read_text().splitlines()

    def test_bundled_test_matches_all_three_frozen_modes(self):
        result = evaluate_test(self.lines, self.config, self.model, self.thresholds)
        self.assertEqual(
            (result.input_rows, result.scored_connections, result.evaluated_rows, result.excluded_rows),
            (4, 4, 4, 0),
        )
        self.assertEqual(result.exclusion_reasons, {})
        self.assertEqual(result.class_counts, {"Benign": 2, "Malicious": 2})
        self.assertEqual(result.metrics, {
            "rule_only": ValidationMetrics(1 / 3, 0.0, 0.0, 0.0, 2, 0, 2, 0),
            "ml_only": ValidationMetrics(1.0, 1.0, 1.0, 0.0, 2, 0, 0, 2),
            "hybrid": ValidationMetrics(1.0, 1.0, 1.0, 0.0, 2, 0, 0, 2),
        })

    def test_thresholds_are_independent_and_metrics_share_the_same_labels(self):
        result = evaluate_test(
            self.lines, self.config, self.model, Thresholds(0.0, 1.0, self.thresholds.hybrid)
        )
        self.assertEqual(result.metrics["rule_only"],
                         ValidationMetrics(1 / 3, 0.5, 1.0, 1.0, 0, 2, 0, 2))
        self.assertEqual(result.metrics["ml_only"],
                         ValidationMetrics(1 / 3, 0.0, 0.0, 0.0, 2, 0, 2, 0))
        self.assertEqual(result.metrics["hybrid"],
                         ValidationMetrics(1.0, 1.0, 1.0, 0.0, 2, 0, 0, 2))

    def test_rule_windows_use_unlabeled_history_timestamp_uid_order_and_capture_boundaries(self):
        target = dict(json.loads(self.lines[2]), uid="C")
        earlier_by_uid = dict(target, uid="B")
        del earlier_by_uid["label"]
        earlier_by_ts = dict(target, uid="D", ts=target["ts"] - 1, label="invalid")
        other_capture = dict(target, capture_id="other", label=0)
        config = replace(self.config, min_samples=3, connection_count_threshold=3)
        result = evaluate_test(
            map(json.dumps, (target, other_capture, earlier_by_uid, earlier_by_ts)),
            config, self.model, Thresholds(1 / 3, 0, 0),
        )
        self.assertEqual(result.exclusion_reasons, {"missing_label": 1, "invalid_label": 1})
        self.assertEqual((result.scored_connections, result.evaluated_rows), (4, 2))
        self.assertEqual(result.metrics["rule_only"],
                         ValidationMetrics(1.0, 1.0, 1.0, 0.0, 1, 0, 0, 1))

    def test_counts_each_bad_row_once_and_accepts_only_integer_binary_labels(self):
        row = json.loads(self.lines[0])
        lines = self.lines + [" ", "{", "[]", "\udcff", json.dumps(dict(row, uid=None, label=8))]
        lines.extend(json.dumps(dict(row, label=value)) for value in (True, 0.0, "1", 2, None))
        result = evaluate_test(lines, self.config, self.model, self.thresholds)
        self.assertEqual(
            (result.input_rows, result.scored_connections, result.evaluated_rows, result.excluded_rows),
            (13, 9, 4, 9),
        )
        self.assertEqual(result.exclusion_reasons, {
            "invalid_json": 1,
            "json_not_object": 1,
            "invalid_utf8": 1,
            "missing_field:uid": 1,
            "invalid_label": 4,
            "missing_label": 1,
        })
        for metrics in result.metrics.values():
            self.assertEqual((metrics.tn + metrics.fp, metrics.fn + metrics.tp), (2, 2))

    def test_single_class_uses_zero_for_undefined_ratios(self):
        result = evaluate_test(self.lines[2:], self.config, self.model, self.thresholds)
        self.assertEqual(result.class_counts, {"Benign": 0, "Malicious": 2})
        self.assertEqual(result.metrics["ml_only"],
                         ValidationMetrics(0.5, 1.0, 1.0, 0.0, 0, 0, 0, 2))
        self.assertEqual(result.metrics["rule_only"],
                         ValidationMetrics(0.0, 0.0, 0.0, 0.0, 0, 0, 2, 0))

    def test_no_evaluable_rows(self):
        unlabeled = json.loads(self.lines[0])
        del unlabeled["label"]
        for lines, excluded in (([], 0), (["{}"], 1), ([json.dumps(unlabeled)], 1)):
            with self.subTest(lines=lines):
                with self.assertRaisesRegex(ValueError, f"no evaluable rows .*{excluded} excluded"):
                    evaluate_test(lines, self.config, self.model, self.thresholds)


class PcapTimingTest(unittest.TestCase):
    @patch("sentinelnet.extraction.shutil.which", return_value=None)
    @patch("sentinelnet.evaluation.perf_counter", side_effect=[12.0, 12.25])
    def test_timing_records_duration_source_and_detection_summary(self, _clock, _which):
        result = time_pcap_detection(
            PCAP, model_path=DEFAULT_MODEL_PATH, thresholds_path=DEFAULT_THRESHOLDS_PATH,
            config_path=DEFAULT_RULE_CONFIG,
        )
        self.assertEqual((result.pcap, result.elapsed_seconds, result.log_source), (str(PCAP), 0.25, "sample"))
        self.assertEqual((result.normalization.accepted, result.normalization.rejected, result.alerts),
                         (2, 0, 1))
