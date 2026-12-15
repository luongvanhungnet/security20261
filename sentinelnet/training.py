"""Train RF and HGB on the prepared IoT-23 capture split."""

import json
import platform
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.pipeline import Pipeline

from .features import FEATURE_COLUMNS, build_preprocessor
from .iot23 import LABELS
from .model_artifact import (
    ARTIFACT_VERSION,
    ModelArtifact,
    ModelMetadata,
    publish_models,
    validate_schema,
)
from .model_evaluation import ModelSelection, evaluate_validation, select_model


@dataclass(frozen=True, slots=True)
class PreparedData:
    train: pd.DataFrame
    validation: pd.DataFrame
    schema: dict[str, object]
    manifest: dict[str, object]


def read_prepared_data(dataset_dir: Path) -> PreparedData:
    """Read the manifest-defined training and validation rows and check isolation."""
    schema = json.loads((dataset_dir / "schema.json").read_text(encoding="utf-8"))
    validate_schema(schema)
    manifest = json.loads((dataset_dir / "split-manifest.json").read_text(encoding="utf-8"))
    try:
        if manifest["version"] != 1:
            raise ValueError("unsupported split manifest version")
        splits = manifest["splits"]
        groups = {
            name: set(splits[name]["capture_ids"]) for name in ("train", "validation", "test")
        }
        train_file = Path(splits["train"]["file"])
        validation_file = Path(splits["validation"]["file"])
        train_counts = splits["train"]["counts"]
        validation_counts = splits["validation"]["counts"]
    except (KeyError, TypeError) as error:
        raise ValueError("invalid prepared split manifest") from error
    if (
        groups["train"] & groups["validation"]
        or groups["train"] & groups["test"]
        or groups["validation"] & groups["test"]
    ):
        raise ValueError("split manifest assigns some captures to multiple splits")

    train = _read_split(dataset_dir, "train", train_file, train_counts, groups["train"])
    validation = _read_split(
        dataset_dir, "validation", validation_file, validation_counts, groups["validation"]
    )
    return PreparedData(train, validation, schema, manifest)


def _read_split(
    dataset_dir: Path, name: str, relative: Path, expected_counts: object, captures: set[str]
) -> pd.DataFrame:
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"{name} split file must be relative to the prepared dataset")
    rows = pd.read_json(dataset_dir / relative, lines=True, dtype=False)
    required = {*FEATURE_COLUMNS, "capture_id", "label"}
    if missing := required.difference(rows.columns):
        raise ValueError(f"{name} is missing columns: {', '.join(sorted(missing))}")
    if not rows["capture_id"].isin(captures).all():
        raise ValueError(f"{name} rows contain captures outside the split manifest")
    labels = rows["label"]
    if not pd.api.types.is_integer_dtype(labels) or set(labels) != set(LABELS.values()):
        raise ValueError(f"{name} must contain both integer labels 0 and 1")
    counts = {str(label): int(count) for label, count in labels.value_counts().items()}
    if counts != expected_counts:
        raise ValueError(f"{name} label counts do not match the split manifest")
    return rows


def train_models(data: PreparedData, *, seed: int) -> dict[str, ModelArtifact]:
    """Fit one Day 4 preprocessor on train and attach it to both classifiers."""
    if not 0 <= seed < 2**32:
        raise ValueError("model seed must be in [0, 2**32)")
    preprocessor = build_preprocessor()
    train_features = preprocessor.fit_transform(data.train)
    validation_features = preprocessor.transform(data.validation)
    estimators = {
        "rf": RandomForestClassifier(n_estimators=100, random_state=seed),
        "hgb": HistGradientBoostingClassifier(
            max_iter=100, min_samples_leaf=2, early_stopping=False, random_state=seed
        ),
    }
    versions = {
        "python": platform.python_version(),
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "scikit-learn": sklearn.__version__,
        "joblib": joblib.__version__,
    }

    artifacts: dict[str, ModelArtifact] = {}
    for model_id, model in estimators.items():
        model.fit(train_features, data.train["label"])
        metrics = evaluate_validation(
            data.validation["label"].to_numpy(), model.predict(validation_features)
        )
        metadata = ModelMetadata(
            model_id, type(model).__name__, model.get_params(), seed, versions,
            data.manifest, metrics,
        )
        pipeline = Pipeline([("preprocessor", preprocessor), ("classifier", model)])
        artifacts[model_id] = ModelArtifact(ARTIFACT_VERSION, data.schema, metadata, pipeline)
    return artifacts


def train_from_prepared(dataset_dir: Path, output_dir: Path, *, seed: int) -> ModelSelection:
    """Train, select on validation, and publish a matched set of artifacts."""
    artifacts = train_models(read_prepared_data(dataset_dir), seed=seed)
    selection = select_model({
        model_id: artifact.metadata.validation for model_id, artifact in artifacts.items()
    })
    publish_models(output_dir, artifacts, selection)
    return selection
