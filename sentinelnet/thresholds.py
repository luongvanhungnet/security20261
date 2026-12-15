"""Select binary decision thresholds on validation and persist them for inference."""

import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from itertools import groupby
from math import inf, nextafter
from operator import itemgetter
from pathlib import Path
from tempfile import TemporaryDirectory

from .iot23 import LABELS
from .model_evaluation import ValidationMetrics, metrics_from_counts

_VERSION = 1
_NO_ALERTS = nextafter(1.0, inf)
DEFAULT_THRESHOLDS_PATH = Path(__file__).resolve().parent.parent / "artifacts" / "thresholds.json"
SELECTION_CRITERIA = ("higher macro_f1", "lower fpr", "higher malicious_recall", "higher threshold")
_BENIGN, _MALICIOUS = LABELS["Benign"], LABELS["Malicious"]


@dataclass(frozen=True, slots=True)
class Thresholds:
    rule_only: float
    ml_only: float
    hybrid: float

    def __post_init__(self) -> None:
        for mode, value in asdict(self).items():
            if type(value) not in (int, float) or not 0 <= value <= _NO_ALERTS:
                raise ValueError(
                    f"invalid threshold for {mode}: expected a score in [0, 1] "
                    f"or the no-alert threshold {_NO_ALERTS}"
                )


@dataclass(frozen=True, slots=True)
class ThresholdSelection:
    threshold: float
    metrics: ValidationMetrics


def predict_label(score: float, threshold: float) -> int:
    return _MALICIOUS if score >= threshold else _BENIGN


def select_threshold(labels: Sequence[int], scores: Sequence[float]) -> ThresholdSelection:
    """Sweep each distinct score once, also considering an all-Benign prediction."""
    if len(labels) != len(scores) or set(labels) != {_BENIGN, _MALICIOUS}:
        raise ValueError("validation requires aligned scores and both labels 0 and 1")
    if any(not 0 <= score <= 1 for score in scores):
        raise ValueError("validation scores must be in [0, 1]")

    fn = sum(label == _MALICIOUS for label in labels)
    tn = len(labels) - fn
    tp = fp = 0
    best = ThresholdSelection(_NO_ALERTS, metrics_from_counts(tn=tn, fp=fp, fn=fn, tp=tp))

    ordered = sorted(zip(scores, labels, strict=True), key=itemgetter(0), reverse=True)
    for score, tied in groupby(ordered, key=itemgetter(0)):
        group = [label for _, label in tied]
        positive = group.count(_MALICIOUS)
        negative = len(group) - positive
        tp += positive
        fn -= positive
        fp += negative
        tn -= negative
        candidate = ThresholdSelection(score, metrics_from_counts(tn=tn, fp=fp, fn=fn, tp=tp))
        if _rank(candidate) > _rank(best):
            best = candidate
    return best


def _rank(selection: ThresholdSelection) -> tuple[float, float, float, float]:
    metrics = selection.metrics
    return metrics.macro_f1, -metrics.fpr, metrics.malicious_recall, selection.threshold


def save_thresholds(
    path: Path, thresholds: Thresholds, selections: dict[str, ThresholdSelection],
    *, validation_file: str,
) -> None:
    payload = {
        "version": _VERSION,
        "comparison": ">=",
        "thresholds": asdict(thresholds),
        "validation_file": validation_file,
        "selection_criteria": SELECTION_CRITERIA,
        "validation_metrics": {mode: asdict(result.metrics) for mode, result in selections.items()},
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=path.parent) as temporary:
        staged = Path(temporary) / path.name
        staged.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        staged.replace(path)


def load_thresholds(path: Path = DEFAULT_THRESHOLDS_PATH) -> Thresholds:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if (
            not isinstance(data, dict)
            or type(data.get("version")) is not int
            or data["version"] != _VERSION
            or data.get("comparison") != ">="
        ):
            raise ValueError("unsupported threshold schema or comparison")
        return Thresholds(**data["thresholds"])
    except FileNotFoundError as error:
        raise FileNotFoundError(f"threshold artifact is missing: {path}") from error
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError(f"invalid threshold artifact {path}: {error}") from error
