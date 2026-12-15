import json
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict
from io import StringIO
from itertools import combinations
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory

import joblib
import numpy as np
import pandas as pd

from sentinelnet.__main__ import main
from sentinelnet.connection import Connection
from sentinelnet.data_split import grouped_split
from sentinelnet.dataset import prepare_dataset
from sentinelnet.features import build_preprocessor, feature_frame

CAPTURES = Path(__file__).resolve().parents[1] / "examples" / "iot23" / "captures"
EXPECTED_FEATURES = [
    "proto", "service", "resp_p", "duration", "orig_bytes", "resp_bytes",
    "orig_pkts", "resp_pkts", "conn_state",
]


class GroupedSplitTest(unittest.TestCase):
    def test_reproducible_coverage_with_mixed_and_single_class_captures(self) -> None:
        counts = {
            "a": {0: 99}, "b": {1: 12}, "c": {0: 1, 1: 10},
            "d": {0: 5}, "e": {1: 14}, "f": {0: 8}, "g": {0: 0, 1: 0},
        }
        splits = grouped_split(counts, seed=42)
        self.assertEqual(splits, grouped_split(dict(reversed(list(counts.items()))), seed=42))
        groups = list(map(set, splits.values()))
        self.assertEqual(set.union(*groups), set(counts) - {"g"})
        for first, second in combinations(groups, 2):
            self.assertTrue(first.isdisjoint(second))
        for group in groups:
            self.assertEqual({label for name in group for label in counts[name]}, {0, 1})

    def test_impossible_split_has_clear_error(self) -> None:
        with self.assertRaisesRegex(ValueError, "with both classes"):
            grouped_split({"a": {0: 4, 1: 5}, "b": {0: 5}, "c": {0: 9}}, seed=42)


class DatasetTest(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = Path(self.enterContext(TemporaryDirectory()))

    def test_cli_outputs_schema_manifest_and_metrics(self) -> None:
        output = self.workspace / "prepared"
        stdout = StringIO()
        with redirect_stdout(stdout):
            status = main(["prepare-data", str(CAPTURES), "--output-dir", str(output)])
        self.assertEqual(status, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual((report["missing_labels"], report["invalid_labels"]), (2, 1))
        schema = json.loads((output / "schema.json").read_text())
        self.assertEqual([field["name"] for field in schema["feature_columns"]], EXPECTED_FEATURES)
        self.assertEqual(schema["target"]["mapping"], {"Benign": 0, "Malicious": 1})
        self.assertEqual((output / "class-counts.csv").read_text(),
                         "split,Benign,Malicious,total\ntrain,8,8,16\nvalidation,2,2,4\ntest,2,2,4\n")
        manifest = json.loads((output / "split-manifest.json").read_text())
        self.assertEqual(manifest["seed"], 42)
        self.assertEqual(len(manifest["captures"]), 6)
        for name, split in manifest["splits"].items():
            records = [json.loads(line) for line in (output / split["file"]).read_text().splitlines()]
            self.assertEqual({row["label"] for row in records}, {0, 1})
            self.assertEqual({row["capture_id"] for row in records}, set(split["capture_ids"]))
            self.assertEqual(split["counts"], report["counts_by_split"][name])

    def test_sampling_is_reproducible_and_applies_only_to_train(self) -> None:
        full, sampled, repeated = (self.workspace / name for name in ("full", "sampled", "repeated"))
        prepare_dataset(CAPTURES, full)
        sampled.mkdir()
        prepare_dataset(CAPTURES, sampled, max_train_per_class=3)
        prepare_dataset(CAPTURES, repeated, max_train_per_class=3)
        for name in ("validation.jsonl", "test.jsonl"):
            self.assertEqual((sampled / name).read_bytes(), (full / name).read_bytes())
        for name in ("train.jsonl", "split-manifest.json"):
            self.assertEqual((sampled / name).read_bytes(), (repeated / name).read_bytes())
        rows = (sampled / "train.jsonl").read_text().splitlines()
        full_rows = (full / "train.jsonl").read_text().splitlines()
        self.assertEqual(rows, [row for row in full_rows if row in set(rows)])
        self.assertEqual(sorted(json.loads(row)["label"] for row in rows), [0, 0, 0, 1, 1, 1])
        manifest = json.loads((sampled / "split-manifest.json").read_text())
        self.assertEqual(manifest["train_sampling"], {
            "method": "uniform_without_replacement_per_class", "max_per_class": 3, "seed": 42,
        })
        self.assertEqual(manifest["splits"]["train"]["counts_before_sampling"], {"0": 8, "1": 8})

    def test_saved_preprocessor_uses_train_only_and_accepts_demo_connections(self) -> None:
        source = copytree(CAPTURES, self.workspace / "source")
        for capture in ("sample-01", "sample-05"):
            log = source / capture / "bro" / "conn.log.labeled"
            log.write_text(log.read_text().replace("\tdns\t0.01\t", "\theldout-service\t100000\t"))
        output = self.workspace / "prepared"
        prepare_dataset(source, output)
        preprocessor = joblib.load(output / "preprocessor.joblib")
        columns = preprocessor.named_steps["columns"]
        categorical = columns.named_transformers_["categorical"]
        self.assertNotIn("heldout-service", categorical.named_steps["encode"].categories_[1])
        self.assertAlmostEqual(columns.named_transformers_["numeric"].statistics_[1], 0.05)

        heldout_path = output / "validation.jsonl"
        heldout = pd.read_json(heldout_path, lines=True)
        with heldout_path.open() as stream:
            demo = Connection.from_normalized(json.loads(next(stream)))
        raw = pd.DataFrame([asdict(demo)])
        trained = preprocessor.transform(heldout.iloc[:1])
        np.testing.assert_array_equal(preprocessor.transform(raw), trained)
        self.assertTrue(np.isfinite(trained).all())

    def test_feature_matrix_ignores_all_metadata_and_labels(self) -> None:
        row = {
            "proto": "tcp", "service": None, "resp_p": 443, "duration": None,
            "orig_bytes": None, "resp_bytes": None, "orig_pkts": 1, "resp_pkts": None,
            "conn_state": "S0",
        }
        raw = pd.DataFrame([row])
        extra = pd.DataFrame([{
            **row, "orig_h": "192.0.2.1", "resp_h": "198.51.100.1", "orig_p": 12345,
            "uid": "id", "ts": 1, "capture_id": "capture", "label": 1, "detailed-label": "detail",
        }])
        self.assertEqual(list(feature_frame(extra)), EXPECTED_FEATURES)
        pd.testing.assert_frame_equal(feature_frame(raw), feature_frame(extra))
        preprocessor = build_preprocessor().fit(extra)
        matrix = preprocessor.transform(raw)
        self.assertTrue(np.isfinite(matrix).all())
        np.testing.assert_array_equal(matrix, preprocessor.transform(extra))
