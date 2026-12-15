"""Persist trained pipelines and their metadata for offline inference."""

import json
import pickle
import shutil
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

import joblib
from sklearn.pipeline import Pipeline
from sklearn.utils.validation import check_is_fitted

from .dataset import dataset_schema
from .iot23 import LABELS
from .model_evaluation import ModelSelection, ValidationMetrics

ARTIFACT_VERSION = 1
SELECTED_FILENAME = "selected.joblib"
DEFAULT_MODEL_PATH = (
    Path(__file__).resolve().parent.parent / "artifacts" / "models" / SELECTED_FILENAME
)


@dataclass(frozen=True, slots=True)
class ModelMetadata:
    model_id: str
    estimator: str
    parameters: dict[str, object]
    seed: int
    versions: dict[str, str]
    split_manifest: dict[str, object]
    validation: ValidationMetrics


@dataclass(frozen=True, slots=True)
class ModelArtifact:
    version: int
    schema: dict[str, object]
    metadata: ModelMetadata
    pipeline: Pipeline


def validate_schema(schema: object) -> None:
    expected = dataset_schema()
    if not isinstance(schema, dict) or any(
        schema.get(key) != expected[key]
        for key in ("version", "format", "feature_columns", "target")
    ):
        raise ValueError("schema is incompatible with the SentinelNet feature and label schema")


def save_artifact(artifact: ModelArtifact, path: Path) -> None:
    """Save a fitted pipeline with its schema and training metadata."""
    validate_schema(artifact.schema)
    joblib.dump(artifact, path, compress=3)


def load_artifact(path: Path) -> ModelArtifact:
    """Load a trusted joblib file and validate its inference contract."""
    try:
        artifact = joblib.load(path)
    except FileNotFoundError as error:
        raise FileNotFoundError(f"model artifact is missing: {path}") from error
    except (AttributeError, EOFError, ImportError, KeyError, pickle.UnpicklingError) as error:
        raise ValueError(f"cannot load model artifact: {path}") from error
    if not isinstance(artifact, ModelArtifact) or artifact.version != ARTIFACT_VERSION:
        raise ValueError(f"unsupported model artifact format: {path}")
    try:
        validate_schema(artifact.schema)
    except ValueError as error:
        raise ValueError(f"invalid model artifact {path}: {error}") from error
    pipeline = artifact.pipeline
    if not isinstance(pipeline, Pipeline) or not hasattr(pipeline, "predict_proba"):
        raise ValueError(f"artifact must contain a classifier pipeline: {path}")
    check_is_fitted(pipeline)
    if list(pipeline.classes_) != list(LABELS.values()):
        raise ValueError(f"artifact classes do not match the SentinelNet label schema: {path}")
    return artifact


def publish_models(
    output_dir: Path, artifacts: Mapping[str, ModelArtifact], selection: ModelSelection
) -> None:
    """Publish one complete training run into a new or empty directory."""
    if output_dir.is_symlink() or (
        output_dir.exists() and (not output_dir.is_dir() or any(output_dir.iterdir()))
    ):
        raise ValueError(f"output directory must be new or empty: {output_dir}")

    selected = artifacts[selection.model_id]
    report = {
        "artifact_version": ARTIFACT_VERSION,
        "schema": selected.schema,
        "seed": selected.metadata.seed,
        "versions": selected.metadata.versions,
        "split_manifest": selected.metadata.split_manifest,
        "selection": asdict(selection),
        "selected_artifact": SELECTED_FILENAME,
        "models": {
            model_id: {
                "estimator": artifact.metadata.estimator,
                "parameters": artifact.metadata.parameters,
                "validation": asdict(artifact.metadata.validation),
                "artifact": f"{model_id}.joblib",
            }
            for model_id, artifact in artifacts.items()
        },
    }
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".models-", dir=output_dir.parent) as temporary:
        stage = Path(temporary) / "models"
        stage.mkdir()
        for model_id, artifact in artifacts.items():
            save_artifact(artifact, stage / f"{model_id}.joblib")
        shutil.copyfile(stage / f"{selection.model_id}.joblib", stage / SELECTED_FILENAME)
        (stage / "validation.json").write_text(
            json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8"
        )
        stage.rename(output_dir)
