"""Validation metrics and deterministic model selection."""

from collections.abc import Mapping
from dataclasses import dataclass

import numpy as np
from numpy.typing import ArrayLike
from sklearn.metrics import confusion_matrix

from .iot23 import LABELS

SELECTION_ORDER = (
    "higher macro_f1",
    "lower fpr",
    "higher malicious_recall",
    "model ID in alphabetical order",
)


@dataclass(frozen=True, slots=True)
class ValidationMetrics:
    macro_f1: float
    malicious_precision: float
    malicious_recall: float
    fpr: float
    tn: int
    fp: int
    fn: int
    tp: int


@dataclass(frozen=True, slots=True)
class ModelSelection:
    model_id: str
    reason: str
    criteria: tuple[str, ...] = SELECTION_ORDER


def evaluate_validation(actual: ArrayLike, predicted: ArrayLike) -> ValidationMetrics:
    """Compute binary metrics with Malicious as positive and Benign as negative."""
    actual, predicted = np.asarray(actual), np.asarray(predicted)
    if actual.ndim != 1 or actual.shape != predicted.shape:
        raise ValueError("validation labels and predictions must be aligned one-dimensional arrays")
    benign, malicious = LABELS["Benign"], LABELS["Malicious"]
    if set(actual) != {benign, malicious} or not set(predicted) <= {benign, malicious}:
        raise ValueError("validation requires both true classes and binary predictions")
    tn, fp, fn, tp = map(int, confusion_matrix(
        actual, predicted, labels=[benign, malicious]
    ).ravel())
    return metrics_from_counts(tn=tn, fp=fp, fn=fn, tp=tp)


def metrics_from_counts(*, tn: int, fp: int, fn: int, tp: int) -> ValidationMetrics:
    """Compute fixed-class binary metrics, using zero for undefined ratios."""
    def ratio(numerator: int, denominator: int) -> float:
        return numerator / denominator if denominator else 0.0

    benign_f1 = ratio(2 * tn, 2 * tn + fp + fn)
    malicious_f1 = ratio(2 * tp, 2 * tp + fp + fn)
    return ValidationMetrics(
        macro_f1=(benign_f1 + malicious_f1) / 2,
        malicious_precision=ratio(tp, tp + fp),
        malicious_recall=ratio(tp, tp + fn),
        fpr=ratio(fp, tn + fp),
        tn=tn,
        fp=fp,
        fn=fn,
        tp=tp,
    )


def select_model(metrics_by_model: Mapping[str, ValidationMetrics]) -> ModelSelection:
    """Rank by macro-F1, FPR, Malicious recall, then model ID."""
    if len(metrics_by_model) < 2:
        raise ValueError("model selection requires at least two models")

    def rank(model_id: str) -> tuple[float, float, float, str]:
        metrics = metrics_by_model[model_id]
        return -metrics.macro_f1, metrics.fpr, -metrics.malicious_recall, model_id

    winner, runner_up, *_ = sorted(metrics_by_model, key=rank)
    for criterion, first, second in zip(
        SELECTION_ORDER[:3], rank(winner)[:3], rank(runner_up)[:3], strict=True
    ):
        if first != second:
            return ModelSelection(winner, f"{winner} ranked above {runner_up} by {criterion}.")
    return ModelSelection(
        winner, f"{winner} and {runner_up} tied on the ranked metrics. "
        f"Selected {winner} by {SELECTION_ORDER[-1]}.",
    )
