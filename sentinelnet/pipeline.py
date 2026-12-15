"""File I/O for log normalization and the offline capture workflow."""

import json
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from .connection import Connection
from .extraction import LOG_FILES, LogSource, extract_logs
from .rule_config import RuleConfig
from .rule_engine import RuleResult, evaluate_rules
from .zeek_log import NormalizationReport, normalize_log, read_normalized_log

_CONNECTIONS = "connections.jsonl"
_REPORT = "normalization-report.json"


@dataclass(frozen=True, slots=True)
class CaptureReport:
    capture_id: str
    log_source: LogSource
    normalization: NormalizationReport


def evaluate_rule_file(
    source: Path, config: RuleConfig, *, capture_id: str | None
) -> tuple[Iterator[RuleResult], NormalizationReport]:
    """Read Zeek with an explicit capture ID, or read normalized JSON Lines."""
    connections: list[Connection] = []
    with source.open(encoding="utf-8-sig", errors="surrogateescape") as input_log:
        if capture_id is None:
            report = read_normalized_log(input_log, connections.append)
        else:
            report = normalize_log(input_log, capture_id, connections.append)
    return evaluate_rules(connections, config), report


def normalize_file(source: Path, output: Path, capture_id: str) -> NormalizationReport:
    if source.resolve() == output.resolve():
        raise ValueError("input log and output must be different files")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temp_dir:
        staged_output = Path(temp_dir) / output.name
        report = _write_connections(source, staged_output, capture_id)
        staged_output.replace(output)
    return report


def run_capture(pcap: Path, output_dir: Path, capture_id: str) -> CaptureReport:
    if not capture_id.strip():
        raise ValueError("capture_id must not be blank")
    filenames = (*LOG_FILES, _CONNECTIONS, _REPORT)
    source_path = pcap.resolve()
    for filename in filenames:
        target = output_dir / filename
        if source_path == target.resolve():
            raise ValueError("input PCAP must be different from the generated files")
        if target.is_dir():
            raise IsADirectoryError(f"output file path is a directory: {target}")

    output_dir.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output_dir) as temp_dir:
        work_dir = Path(temp_dir)
        source = extract_logs(pcap, work_dir)
        normalization = _write_connections(
            work_dir / "conn.log", work_dir / _CONNECTIONS, capture_id
        )
        report = CaptureReport(capture_id, source, normalization)
        (work_dir / _REPORT).write_text(
            json.dumps(asdict(report), indent=2) + "\n", encoding="utf-8"
        )
        for filename in filenames:
            (work_dir / filename).replace(output_dir / filename)
    return report


def _write_connections(
    source: Path, output: Path, capture_id: str
) -> NormalizationReport:
    with source.open(encoding="utf-8-sig", errors="surrogateescape") as input_log:
        with output.open("w", encoding="utf-8") as normalized:
            def write_record(record: Connection) -> None:
                normalized.write(json.dumps(asdict(record), allow_nan=False) + "\n")

            return normalize_log(input_log, capture_id, write_record)
