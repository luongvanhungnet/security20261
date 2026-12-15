"""Prepare and publish a reusable IoT-23 dataset and training preprocessor."""

import csv
import json
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TextIO

import joblib
import pandas as pd

from .data_split import SPLIT_WEIGHTS, TrainSampler, grouped_split
from .features import FEATURE_TYPES, build_preprocessor
from .iot23 import LABELS, LabelReport, LabeledConnection, read_iot23

DEFAULT_SEED = 42
_METADATA_TYPES = {
    "capture_id": "string",
    "uid": "string",
    "ts": "number",
    "orig_h": "string",
    "orig_p": "integer",
    "resp_h": "string",
}


@dataclass(frozen=True, slots=True)
class Capture:
    capture_id: str
    source: str
    report: LabelReport


@dataclass(frozen=True, slots=True)
class DatasetReport:
    output_dir: str
    counts_by_split: dict[str, dict[int, int]]
    missing_labels: int
    invalid_labels: int


def prepare_dataset(
    input_dir: Path,
    output_dir: Path,
    *,
    seed: int = DEFAULT_SEED,
    max_train_per_class: int | None = None,
) -> DatasetReport:
    """Count captures, then stream partitions and fit the preprocessor on train."""
    if max_train_per_class is not None and max_train_per_class < 1:
        raise ValueError("max_train_per_class must be positive")
    if output_dir.is_symlink() or (
        output_dir.exists() and (not output_dir.is_dir() or any(output_dir.iterdir()))
    ):
        raise ValueError(f"output directory must be new or empty: {output_dir}")
    input_dir = input_dir.resolve()
    captures = _discover_captures(input_dir)
    groups = grouped_split(
        {name: capture.report.accepted_by_class for name, capture in captures.items()},
        seed=seed,
    )
    before_sampling = {
        split: {
            label: sum(captures[name].report.accepted_by_class[label] for name in names)
            for label in LABELS.values()
        }
        for split, names in groups.items()
    }
    sampler = (
        TrainSampler(before_sampling["train"], max_train_per_class, seed)
        if max_train_per_class is not None else None
    )
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".iot23-", dir=output_dir.parent) as temporary:
        stage = Path(temporary) / "dataset"
        stage.mkdir()
        counts = {
            split: _write_split(
                input_dir, stage / f"{split}.jsonl",
                [captures[name] for name in names], sampler if split == "train" else None,
            )
            for split, names in groups.items()
        }
        train = pd.read_json(stage / "train.jsonl", lines=True, dtype=False)
        preprocessor = build_preprocessor().fit(train)
        joblib.dump(preprocessor, stage / "preprocessor.joblib")
        _write_json(stage / "schema.json", dataset_schema())
        _write_json(stage / "split-manifest.json", {
            "version": 1,
            "seed": seed,
            "capture_weights": SPLIT_WEIGHTS,
            "captures": {name: asdict(capture) for name, capture in captures.items()},
            "splits": {
                split: {
                    "capture_ids": names,
                    "file": f"{split}.jsonl",
                    "counts_before_sampling": before_sampling[split],
                    "counts": counts[split],
                }
                for split, names in groups.items()
            },
            "train_sampling": {
                "method": "uniform_without_replacement_per_class" if sampler else "none",
                "max_per_class": max_train_per_class,
                "seed": seed if sampler else None,
            },
        })
        _write_counts(stage / "class-counts.csv", counts)
        stage.rename(output_dir)

    return DatasetReport(
        str(output_dir), counts,
        sum(capture.report.missing_labels for capture in captures.values()),
        sum(capture.report.invalid_labels for capture in captures.values()),
    )


def _discover_captures(root: Path) -> dict[str, Capture]:
    captures: dict[str, Capture] = {}
    for path in sorted(root.rglob("conn.log.labeled")):
        parent = path.parent
        capture_id = parent.parent.name if parent.name in {"bro", "zeek"} else parent.name
        if capture_id in captures:
            raise ValueError(f"duplicate capture ID {capture_id}: {path}")
        report = _scan(path, capture_id, lambda _: None)
        captures[capture_id] = Capture(capture_id, path.relative_to(root).as_posix(), report)
    if not captures:
        raise ValueError(f"no conn.log.labeled files under {root}")
    return captures


def _scan(
    path: Path, capture_id: str, write_record: Callable[[LabeledConnection], None]
) -> LabelReport:
    try:
        with path.open(encoding="utf-8-sig") as stream:
            return read_iot23(stream, capture_id, write_record)
    except ValueError as error:
        raise ValueError(f"{path}: {error}") from error


@dataclass(slots=True)
class _SplitWriter:
    output: TextIO
    counts: dict[int, int]
    sampler: TrainSampler | None

    def write(self, record: LabeledConnection) -> None:
        if self.sampler is not None and not self.sampler.keep(record.label):
            return
        row = asdict(record.connection)
        row["label"] = record.label
        self.output.write(json.dumps(row) + "\n")
        self.counts[record.label] += 1


def _write_split(
    input_dir: Path, output: Path, captures: list[Capture], sampler: TrainSampler | None
) -> dict[int, int]:
    counts = dict.fromkeys(LABELS.values(), 0)
    with output.open("w", encoding="utf-8") as stream:
        writer = _SplitWriter(stream, counts, sampler)
        for capture in captures:
            report = _scan(input_dir / capture.source, capture.capture_id, writer.write)
            if report != capture.report:
                raise ValueError(f"capture changed during dataset preparation: {capture.source}")
    return counts


def dataset_schema() -> dict[str, object]:
    """Describe the prepared rows and the raw features used by models."""
    return {
        "version": 1,
        "format": "jsonl",
        "feature_columns": [
            {"name": name, "type": kind, "nullable": name not in {"proto", "resp_p"}}
            for name, kind in FEATURE_TYPES.items()
        ],
        "metadata_columns": _METADATA_TYPES,
        "target": {"name": "label", "type": "integer", "mapping": LABELS.copy()},
    }


def _write_json(path: Path, payload: dict[str, object]) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _write_counts(path: Path, counts: dict[str, dict[int, int]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(("split", *LABELS, "total"))
        for split, by_class in counts.items():
            writer.writerow((split, *by_class.values(), sum(by_class.values())))
