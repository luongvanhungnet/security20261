"""Score normalized connections and raw Zeek logs with a loaded artifact."""

from collections.abc import Iterable
from dataclasses import asdict, dataclass

import pandas as pd

from .connection import Connection
from .iot23 import LABELS
from .model_artifact import ModelArtifact
from .zeek_log import NormalizationReport, normalize_log


@dataclass(frozen=True, slots=True)
class Prediction:
    capture_id: str
    uid: str
    predicted_label: int
    malicious_probability: float


@dataclass(frozen=True, slots=True)
class ZeekPredictions:
    predictions: tuple[Prediction, ...]
    normalization: NormalizationReport


def predict_connections(
    artifact: ModelArtifact, connections: Iterable[Connection]
) -> tuple[Prediction, ...]:
    """Score connections in input order with the persisted preprocessing pipeline."""
    records = tuple(connections)
    if not records:
        return ()
    rows = pd.DataFrame(asdict(record) for record in records)
    probabilities = artifact.pipeline.predict_proba(rows)
    classes = artifact.pipeline.classes_
    malicious = list(classes).index(LABELS["Malicious"])
    return tuple(
        Prediction(
            record.capture_id, record.uid, int(classes[scores.argmax()]), float(scores[malicious])
        )
        for record, scores in zip(records, probabilities, strict=True)
    )


def predict_zeek_log(
    artifact: ModelArtifact, lines: Iterable[str], *, capture_id: str
) -> ZeekPredictions:
    """Normalize a raw Zeek JSON Lines or TSV stream, then score the accepted rows."""
    connections: list[Connection] = []
    report = normalize_log(lines, capture_id, connections.append)
    return ZeekPredictions(predict_connections(artifact, connections), report)
