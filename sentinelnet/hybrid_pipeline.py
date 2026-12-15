"""File-based validation and offline PCAP detection shared by CLI and Streamlit."""

import json
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from .connection import Connection
from .extraction import LogSource, extract_logs
from .features import FEATURE_COLUMNS
from .hybrid import DetectionResult, score_connections
from .iot23 import LABELS, LabeledConnection
from .model_artifact import DEFAULT_MODEL_PATH, load_artifact
from .rule_config import DEFAULT_RULE_CONFIG, load_rule_config
from .thresholds import (
    DEFAULT_THRESHOLDS_PATH,
    Thresholds,
    load_thresholds,
    predict_label,
    save_thresholds,
    select_threshold,
)
from .zeek_log import NormalizationReport, normalize_log


@dataclass(frozen=True, slots=True)
class CaptureDetection:
    log_source: LogSource
    normalization: NormalizationReport
    connections: tuple[Connection, ...]
    detections: tuple[DetectionResult, ...]
    thresholds: Thresholds


def calibrate_thresholds(
    validation_path: Path, output: Path, *,
    model_path: Path = DEFAULT_MODEL_PATH, config_path: Path = DEFAULT_RULE_CONFIG,
) -> Thresholds:
    """Use the labeled validation rows to fix thresholds for all three modes."""
    if any(output.resolve() == source.resolve() for source in (
        validation_path, model_path, config_path,
    )):
        raise ValueError("threshold output must be different from the input files")

    rows = _read_validation(validation_path)
    scores = score_connections(
        [row.connection for row in rows], load_rule_config(config_path), load_artifact(model_path),
    )
    labels = [row.label for row in rows]
    selections = {
        "rule_only": select_threshold(labels, [score.rule_score for score in scores]),
        "ml_only": select_threshold(labels, [score.ml_probability for score in scores]),
        "hybrid": select_threshold(labels, [score.hybrid_score for score in scores]),
    }
    thresholds = Thresholds(**{mode: result.threshold for mode, result in selections.items()})
    save_thresholds(output, thresholds, selections, validation_file=validation_path.name)
    return thresholds


def _read_validation(path: Path) -> list[LabeledConnection]:
    rows: list[LabeledConnection] = []
    with path.open(encoding="utf-8-sig", errors="surrogateescape") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            try:
                line.encode("utf-8")
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError("expected a JSON object")
                if missing := set(FEATURE_COLUMNS).difference(row):
                    raise ValueError(f"missing feature columns: {', '.join(sorted(missing))}")
                label = row.get("label")
                if type(label) is not int or label not in LABELS.values():
                    raise ValueError("expected integer label 0 or 1")
                rows.append(LabeledConnection(Connection.from_normalized(row), label))
            except (ValueError, RecursionError) as error:
                raise ValueError(f"invalid validation schema at {path}:{line_number}: {error}") from error
    return rows


def detect_pcap(
    pcap: Path, *, capture_id: str | None = None, model_path: Path = DEFAULT_MODEL_PATH,
    thresholds_path: Path = DEFAULT_THRESHOLDS_PATH, config_path: Path = DEFAULT_RULE_CONFIG,
) -> CaptureDetection:
    """Extract conn.log, normalize it, and use the saved hybrid threshold."""
    capture_id = pcap.stem if capture_id is None else capture_id
    if not capture_id.strip():
        raise ValueError("capture_id must not be blank")
    model = load_artifact(model_path)
    thresholds = load_thresholds(thresholds_path)
    config = load_rule_config(config_path)
    connections: list[Connection] = []
    with TemporaryDirectory(prefix="sentinelnet-") as temporary:
        work_dir = Path(temporary)
        log_source = extract_logs(pcap, work_dir, require_conn_log=True)
        with (work_dir / "conn.log").open(encoding="utf-8-sig", errors="surrogateescape") as log:
            normalization = normalize_log(log, capture_id, connections.append)

    if normalization.rejected and not normalization.accepted:
        reasons = ", ".join(f"{reason} ({count})" for reason, count in normalization.reasons.items())
        raise ValueError(f"invalid conn.log schema for {capture_id}: {reasons}")

    detections = tuple(
        DetectionResult(
            capture_id=score.capture_id,
            uid=score.uid,
            rule_score=score.rule_score,
            ml_probability=score.ml_probability,
            hybrid_score=score.hybrid_score,
            matched_rules=score.matched_rules,
            predicted_label=predict_label(score.hybrid_score, thresholds.hybrid),
        )
        for score in score_connections(connections, config, model)
    )
    return CaptureDetection(log_source, normalization, tuple(connections), detections, thresholds)
