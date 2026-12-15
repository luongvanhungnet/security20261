"""Compare fixed detection modes on a common labeled test set."""

import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from .connection import Connection, InvalidField
from .extraction import LogSource
from .hybrid import score_connections
from .hybrid_pipeline import detect_pcap
from .iot23 import LABELS
from .model_artifact import DEFAULT_MODEL_PATH, ModelArtifact, load_artifact
from .model_evaluation import ValidationMetrics, metrics_from_counts
from .rule_config import DEFAULT_RULE_CONFIG, RuleConfig, load_rule_config
from .thresholds import DEFAULT_THRESHOLDS_PATH, Thresholds, load_thresholds, predict_label
from .zeek_log import InvalidRow, NormalizationReport, read_json_rows

_PROJECT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_EVALUATION_DIR = _PROJECT_DIR / "artifacts" / "evaluation"
DEFAULT_BENCHMARK_PCAP = _PROJECT_DIR / "examples" / "pcap" / "day01-tcp-dns.pcap"
RESULTS_JSON = "results.json"
RESULTS_MARKDOWN = "results.md"
_BENIGN, _MALICIOUS = LABELS["Benign"], LABELS["Malicious"]


@dataclass(frozen=True, slots=True)
class TestEvaluation:
    input_rows: int
    scored_connections: int
    evaluated_rows: int
    excluded_rows: int
    exclusion_reasons: dict[str, int]
    class_counts: dict[str, int]
    metrics: dict[str, ValidationMetrics]


@dataclass(frozen=True, slots=True)
class PcapTiming:
    pcap: str
    elapsed_seconds: float
    log_source: LogSource
    normalization: NormalizationReport
    alerts: int


@dataclass(frozen=True, slots=True)
class EvaluationReport:
    test_file: str
    model_artifact: str
    model_id: str
    rule_config: str
    thresholds_file: str
    thresholds: Thresholds
    test: TestEvaluation
    pcap_timing: PcapTiming


def evaluate_test(
    lines: Iterable[str], config: RuleConfig, model: ModelArtifact, thresholds: Thresholds,
) -> TestEvaluation:
    """Score all usable connections before selecting the rows used in metrics."""
    connections: list[Connection] = []
    labels: list[int | None] = []
    exclusions: Counter[str] = Counter()
    input_rows = 0
    for input_rows, row in enumerate(read_json_rows(lines), start=1):
        if isinstance(row, InvalidRow):
            exclusions[str(row)] += 1
            continue
        try:
            connection = Connection.from_normalized(row)
        except InvalidField as error:
            exclusions[str(error)] += 1
            continue
        connections.append(connection)
        label = row.get("label")
        if type(label) is int and label in LABELS.values():
            labels.append(label)
        else:
            labels.append(None)
            exclusions["missing_label" if label is None else "invalid_label"] += 1

    class_counts = {name: labels.count(value) for name, value in LABELS.items()}
    evaluated_rows = sum(class_counts.values())
    if not evaluated_rows:
        raise ValueError(f"test has no evaluable rows ({sum(exclusions.values())} excluded)")

    scores = score_connections(connections, config, model)
    predictions: dict[str, Counter[tuple[int, int]]] = {
        "rule_only": Counter(),
        "ml_only": Counter(),
        "hybrid": Counter(),
    }
    for label, score in zip(labels, scores, strict=True):
        if label is None:
            continue
        predictions["rule_only"][label, predict_label(score.rule_score, thresholds.rule_only)] += 1
        predictions["ml_only"][label, predict_label(score.ml_probability, thresholds.ml_only)] += 1
        predictions["hybrid"][label, predict_label(score.hybrid_score, thresholds.hybrid)] += 1

    return TestEvaluation(
        input_rows=input_rows,
        scored_connections=len(connections),
        evaluated_rows=evaluated_rows,
        excluded_rows=sum(exclusions.values()),
        exclusion_reasons=dict(exclusions),
        class_counts=class_counts,
        metrics={
            mode: metrics_from_counts(
                tn=counts[_BENIGN, _BENIGN],
                fp=counts[_BENIGN, _MALICIOUS],
                fn=counts[_MALICIOUS, _BENIGN],
                tp=counts[_MALICIOUS, _MALICIOUS],
            )
            for mode, counts in predictions.items()
        },
    )


def time_pcap_detection(
    pcap: Path, *, model_path: Path, thresholds_path: Path, config_path: Path,
) -> PcapTiming:
    """Time one detect call, including artifact loading, extraction and scoring."""
    start = perf_counter()
    capture = detect_pcap(
        pcap, model_path=model_path, thresholds_path=thresholds_path, config_path=config_path,
    )
    elapsed = perf_counter() - start
    return PcapTiming(
        str(pcap), elapsed, capture.log_source, capture.normalization,
        sum(row.predicted_label == _MALICIOUS for row in capture.detections),
    )


def run_evaluation(
    test_path: Path, output_dir: Path = DEFAULT_EVALUATION_DIR, *,
    pcap: Path = DEFAULT_BENCHMARK_PCAP,
    model_path: Path = DEFAULT_MODEL_PATH,
    thresholds_path: Path = DEFAULT_THRESHOLDS_PATH,
    config_path: Path = DEFAULT_RULE_CONFIG,
) -> EvaluationReport:
    """Evaluate a prepared test file, time a PCAP and publish both reports."""
    outputs = (output_dir / RESULTS_JSON, output_dir / RESULTS_MARKDOWN)
    inputs = {path.resolve() for path in (test_path, model_path, thresholds_path, config_path, pcap)}
    if any(path.resolve() in inputs for path in outputs):
        raise ValueError("evaluation outputs must be different from the input files")
    if any(path.is_dir() for path in outputs):
        raise ValueError("evaluation output files cannot be directories")
    model = load_artifact(model_path)
    thresholds = load_thresholds(thresholds_path)
    config = load_rule_config(config_path)
    with test_path.open(encoding="utf-8-sig", errors="surrogateescape") as source:
        test = evaluate_test(source, config, model, thresholds)
    timing = time_pcap_detection(
        pcap, model_path=model_path, thresholds_path=thresholds_path, config_path=config_path,
    )
    report = EvaluationReport(
        str(test_path), str(model_path), model.metadata.model_id, str(config_path),
        str(thresholds_path), thresholds, test, timing,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output_dir) as temporary:
        stage = Path(temporary)
        (stage / RESULTS_JSON).write_text(
            json.dumps(asdict(report), indent=2, allow_nan=False) + "\n", encoding="utf-8",
        )
        (stage / RESULTS_MARKDOWN).write_text(render_markdown(report), encoding="utf-8")
        for path in outputs:
            (stage / path.name).replace(path)
    return report


def render_markdown(report: EvaluationReport) -> str:
    test = report.test
    timing = report.pcap_timing
    lines = [
        "# Kết quả đánh giá SentinelNet",
        "",
        f"Tập test `{report.test_file}`. Mô hình `{report.model_id}` từ `{report.model_artifact}`.",
        f"Cấu hình luật `{report.rule_config}`. Ngưỡng cố định từ `{report.thresholds_file}`.",
        "",
        f"Đọc {test.input_rows} dòng dữ liệu, chấm điểm {test.scored_connections} kết nối, "
        f"tính metric trên {test.evaluated_rows} dòng và loại {test.excluded_rows} dòng khỏi metric.",
        "",
    ]
    lines.extend(f"- `{reason}` — {count}" for reason, count in sorted(test.exclusion_reasons.items()))
    if test.exclusion_reasons:
        lines.append("")
    lines.extend([
        "| Chế độ | Ngưỡng (≥) | TN | FP | FN | TP | Macro-F1 | Precision Malicious | "
        "Recall Malicious | FPR Benign | Benign | Malicious |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    thresholds = asdict(report.thresholds)
    for mode, metrics in test.metrics.items():
        lines.append(
            f"| {mode.replace('_', '-')} | {thresholds[mode]} | {metrics.tn} | {metrics.fp} | "
            f"{metrics.fn} | {metrics.tp} | {metrics.macro_f1:.4f} | "
            f"{metrics.malicious_precision:.4f} | {metrics.malicious_recall:.4f} | "
            f"{metrics.fpr:.4f} | {test.class_counts['Benign']} | {test.class_counts['Malicious']} |"
        )
    lines.extend([
        "",
        "Macro-F1 lấy trung bình F1 của hai lớp. Tỷ số có mẫu số bằng 0 được quy ước là 0.",
        "",
        "## Thời gian xử lý PCAP",
        "",
        f"Một lần gọi detect trên `{timing.pcap}` mất **{timing.elapsed_seconds:.6f} giây** "
        f"với nguồn log `{timing.log_source}`. Kết quả có {timing.normalization.accepted} kết nối, "
        f"{timing.normalization.rejected} dòng log bị loại và {timing.alerts} cảnh báo.",
        "",
        "Phép đo gồm nạp artifact, lấy log, chuẩn hóa và chấm điểm hybrid. "
        "Nguồn `sample` dùng log đi kèm PCAP. Nguồn `zeek` chạy Zeek ngoại tuyến.",
        "",
    ])
    return "\n".join(lines)
