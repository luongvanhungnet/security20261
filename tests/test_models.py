import json
import shutil
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier

from sentinelnet.features import FEATURE_COLUMNS
from sentinelnet.inference import predict_connections, predict_zeek_log
from sentinelnet.model_artifact import (
    SELECTED_FILENAME,
    ModelArtifact,
    load_artifact,
    publish_models,
    save_artifact,
)
from sentinelnet.model_evaluation import evaluate_validation, select_model
from sentinelnet.training import read_prepared_data, train_models
from sentinelnet.zeek_log import normalize_log

ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "examples/iot23/prepared"
ZEEK_LOG = ROOT / "examples/zeek/day01-tcp-dns/conn.log"


class ValidationTest(unittest.TestCase):
    def test_metrics_have_malicious_as_positive_and_benign_as_fpr_denominator(self) -> None:
        metrics = evaluate_validation([0] * 5 + [1] * 7, [0] * 3 + [1] * 2 + [0] * 3 + [1] * 4)
        self.assertEqual((metrics.tn, metrics.fp, metrics.fn, metrics.tp), (3, 2, 3, 4))
        self.assertAlmostEqual(metrics.macro_f1, (6 / 11 + 8 / 13) / 2)
        self.assertAlmostEqual(metrics.malicious_precision, 4 / 6)
        self.assertAlmostEqual(metrics.malicious_recall, 4 / 7)
        self.assertAlmostEqual(metrics.fpr, 2 / 5)

    def test_no_positive_predictions_gives_zero_precision_and_recall(self) -> None:
        metrics = evaluate_validation([0, 1], [0, 0])
        self.assertEqual((metrics.malicious_precision, metrics.malicious_recall, metrics.fpr), (0, 0, 0))
        self.assertAlmostEqual(metrics.macro_f1, 1 / 3)

    def test_validation_rejects_missing_classes_invalid_labels_and_unaligned_input(self) -> None:
        for actual, predicted in (([0], [0]), ([0, 1], [0, 2]), ([0, 1], [0])):
            with self.subTest(actual=actual, predicted=predicted), self.assertRaises(ValueError):
                evaluate_validation(actual, predicted)

    def test_selection_uses_each_criterion_in_order(self) -> None:
        base = evaluate_validation([0, 1], [0, 0])
        hgb = replace(base, macro_f1=0.6, fpr=0.2, malicious_recall=0.5)
        for changes, reason in (
            ({"macro_f1": 0.7, "fpr": 0.9}, "higher macro_f1"),
            ({"fpr": 0.1, "malicious_recall": 0.1}, "lower fpr"),
            ({"malicious_recall": 0.6}, "higher malicious_recall"),
        ):
            with self.subTest(changes=changes):
                selection = select_model({"hgb": hgb, "rf": replace(hgb, **changes)})
                self.assertEqual(selection.model_id, "rf")
                self.assertIn(reason, selection.reason)

        selection = select_model({"rf": hgb, "hgb": hgb})
        self.assertEqual(selection.model_id, "hgb")
        self.assertIn("tied", selection.reason)
        self.assertEqual(selection, select_model({"hgb": hgb, "rf": hgb}))


class ModelTrainingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = read_prepared_data(DATASET)
        cls.artifacts = train_models(cls.data, seed=42)
        cls.selection = select_model({
            name: artifact.metadata.validation for name, artifact in cls.artifacts.items()
        })

    def setUp(self) -> None:
        self.workspace = Path(self.enterContext(TemporaryDirectory()))

    def test_fit_uses_shared_day04_features_and_ignores_validation_categories(self) -> None:
        validation = self.data.validation.assign(service="validation-only")
        artifacts = train_models(replace(self.data, validation=validation), seed=7)
        preprocessor = artifacts["rf"].pipeline["preprocessor"]
        self.assertIs(preprocessor, artifacts["hgb"].pipeline["preprocessor"])
        columns = preprocessor["columns"]
        self.assertEqual(tuple(columns.feature_names_in_), FEATURE_COLUMNS)
        service_categories = columns.named_transformers_["categorical"]["encode"].categories_[1]
        self.assertNotIn("validation-only", service_categories)
        self.assertEqual(set(artifacts), {"rf", "hgb"})
        for name, estimator in (("rf", RandomForestClassifier), ("hgb", HistGradientBoostingClassifier)):
            with self.subTest(model=name):
                artifact = artifacts[name]
                model = artifact.pipeline["classifier"]
                self.assertIsInstance(model, estimator)
                self.assertEqual(artifact.metadata.seed, 7)
                self.assertEqual(artifact.metadata.parameters, model.get_params())
                self.assertEqual(artifact.metadata.parameters["random_state"], 7)
                self.assertEqual(set(artifact.metadata.versions), {
                    "python", "numpy", "pandas", "scikit-learn", "joblib",
                })
                predictions = artifact.pipeline.predict(validation)
                self.assertEqual(
                    artifact.metadata.validation,
                    evaluate_validation(validation["label"].to_numpy(), predictions),
                )

    def test_prepared_reader_honors_manifest_path_and_leaves_test_unread(self) -> None:
        for filename in ("schema.json", "train.jsonl"):
            shutil.copyfile(DATASET / filename, self.workspace / filename)
        shutil.copyfile(DATASET / "validation.jsonl", self.workspace / "holdout.jsonl")
        manifest = json.loads((DATASET / "split-manifest.json").read_text())
        manifest["splits"]["validation"]["file"] = "holdout.jsonl"
        manifest_path = self.workspace / "split-manifest.json"
        manifest_path.write_text(json.dumps(manifest))
        data = read_prepared_data(self.workspace)
        self.assertEqual(len(data.train), 16)
        self.assertEqual(len(data.validation), 4)

        manifest["splits"]["validation"]["capture_ids"] = ["sample-02"]
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "multiple splits"):
            read_prepared_data(self.workspace)

        manifest["splits"]["validation"]["capture_ids"] = ["other-capture"]
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "outside the split manifest"):
            read_prepared_data(self.workspace)

    def test_artifact_round_trip_preserves_both_models_and_schema(self) -> None:
        for name, artifact in self.artifacts.items():
            with self.subTest(model=name):
                path = self.workspace / f"{name}.joblib"
                save_artifact(artifact, path)
                loaded = load_artifact(path)
                self.assertEqual(loaded.schema, self.data.schema)
                self.assertEqual(loaded.metadata, artifact.metadata)
                np.testing.assert_array_equal(
                    loaded.pipeline.predict_proba(self.data.validation),
                    artifact.pipeline.predict_proba(self.data.validation),
                )
                with ZEEK_LOG.open() as log:
                    result = predict_zeek_log(loaded, log, capture_id="demo")
                self.assertEqual(result.normalization.accepted, 2)
                self.assertEqual([row.uid for row in result.predictions], ["CDay01Dns", "CDay01Tcp"])

    def test_load_rejects_invalid_schema_version_or_corrupt_file(self) -> None:
        path = self.workspace / "invalid.joblib"
        artifact = self.artifacts["rf"]
        for invalid in (
            replace(artifact, version=999),
            replace(artifact, schema={"feature_columns": []}),
        ):
            joblib.dump(invalid, path)
            with self.assertRaisesRegex(ValueError, "format|schema"):
                load_artifact(path)
        path.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "cannot load model artifact"):
            load_artifact(path)

    def test_raw_log_inference_preserves_order_probabilities_and_rejections(self) -> None:
        path = self.workspace / "model.joblib"
        save_artifact(self.artifacts[self.selection.model_id], path)
        artifact = load_artifact(path)
        raw = ZEEK_LOG.read_text().splitlines()
        result = predict_zeek_log(artifact, [raw[0], "{bad", raw[1]], capture_id="demo")
        self.assertEqual(result.normalization.reasons, {"invalid_json": 1})
        self.assertEqual((result.normalization.accepted, result.normalization.rejected), (2, 1))
        self.assertEqual(
            [(row.capture_id, row.uid) for row in result.predictions],
            [("demo", "CDay01Dns"), ("demo", "CDay01Tcp")],
        )
        connections = []
        normalize_log(raw, "demo", connections.append)
        self.assertEqual(result.predictions, predict_connections(artifact, connections))
        for prediction in result.predictions:
            self.assertGreaterEqual(prediction.malicious_probability, 0)
            self.assertLessEqual(prediction.malicious_probability, 1)
            self.assertEqual(prediction.predicted_label, int(prediction.malicious_probability > 0.5))

        empty = predict_zeek_log(artifact, ["{bad"], capture_id="demo")
        self.assertEqual(empty.predictions, ())
        self.assertEqual(empty.normalization.rejected, 1)

    def test_publication_failure_leaves_no_partial_run(self) -> None:
        output = self.workspace / "models"

        def fail_second_save(artifact: ModelArtifact, path: Path) -> None:
            if path.name == "hgb.joblib":
                raise OSError("write failed")
            save_artifact(artifact, path)

        with (
            patch("sentinelnet.model_artifact.save_artifact", side_effect=fail_second_save),
            self.assertRaisesRegex(OSError, "write failed"),
        ):
            publish_models(output, self.artifacts, self.selection)
        self.assertFalse(output.exists())
        self.assertEqual(list(self.workspace.iterdir()), [])


class ModelsCliTest(unittest.TestCase):
    def test_train_and_predict_cli(self) -> None:
        output = Path(self.enterContext(TemporaryDirectory())) / "models"
        cli = [sys.executable, "-m", "sentinelnet"]
        train = subprocess.run(
            [*cli, "train", str(DATASET), "--output-dir", str(output), "--seed", "19"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        selected = json.loads(train.stdout)["model_id"]
        report = json.loads((output / "validation.json").read_text())
        self.assertEqual(report["seed"], 19)
        self.assertEqual(report["split_manifest"]["seed"], 42)
        self.assertEqual(report["selection"]["model_id"], selected)
        self.assertEqual(set(report["models"]), {"rf", "hgb"})
        for name, entry in report["models"].items():
            saved = load_artifact(output / entry["artifact"])
            self.assertEqual(saved.metadata.model_id, name)
            self.assertEqual(saved.metadata.validation.macro_f1, entry["validation"]["macro_f1"])
        winner = output / SELECTED_FILENAME
        self.assertEqual(winner.read_bytes(), (output / f"{selected}.joblib").read_bytes())

        prediction = subprocess.run(
            [*cli, "predict", str(ZEEK_LOG), "--artifact", str(winner), "--capture-id", "demo"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        rows = [json.loads(line) for line in prediction.stdout.splitlines()]
        self.assertEqual([row["capture_id"] for row in rows], ["demo", "demo"])
        self.assertEqual([row["uid"] for row in rows], ["CDay01Dns", "CDay01Tcp"])
        self.assertEqual(json.loads(prediction.stderr), {"accepted": 2, "rejected": 0, "reasons": {}})
