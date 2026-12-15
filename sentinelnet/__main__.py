"""Command-line entry point for SentinelNet's offline workflows."""

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from subprocess import CalledProcessError

from .pipeline import evaluate_rule_file, normalize_file, run_capture
from .rule_config import DEFAULT_RULE_CONFIG, load_rule_config


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="extract Zeek logs from a PCAP and normalize")
    run.add_argument("pcap", type=Path)
    run.add_argument("--output-dir", type=Path, required=True)
    run.add_argument("--capture-id", help="capture identifier (defaults to the PCAP stem)")

    normalize = commands.add_parser("normalize", help="normalize a Zeek JSON or TSV log")
    normalize.add_argument("conn_log", type=Path)
    normalize.add_argument("--output", type=Path, required=True)
    normalize.add_argument("--capture-id", required=True)

    rules = commands.add_parser("rules", help="score connections using sliding-window rules")
    rules.add_argument("input", type=Path)
    rules.add_argument("--input-format", choices=("zeek", "normalized"), default="zeek")
    rules.add_argument("--capture-id", help="Zeek capture identifier (defaults to the input stem)")
    rules.add_argument("--config", type=Path, default=DEFAULT_RULE_CONFIG)

    prepare = commands.add_parser("prepare-data", help="prepare a grouped IoT-23 dataset")
    prepare.add_argument("input_dir", type=Path, help="root containing conn.log.labeled files")
    prepare.add_argument("--output-dir", type=Path, required=True)
    prepare.add_argument("--seed", type=int, help="split and sampling seed (default: 42)")
    prepare.add_argument("--max-train-per-class", type=int)

    train = commands.add_parser("train", help="train and compare RF and HGB on prepared IoT-23 splits")
    train.add_argument("dataset_dir", type=Path, help="directory produced by prepare-data")
    train.add_argument("--output-dir", type=Path, required=True)
    train.add_argument("--seed", type=int, help="model seed (default: 42)")

    predict = commands.add_parser("predict", help="score a raw Zeek log with a trained model")
    predict.add_argument("conn_log", type=Path)
    predict.add_argument("--artifact", type=Path, required=True)
    predict.add_argument("--capture-id", help="capture identifier (defaults to the log stem)")

    select = commands.add_parser("select-thresholds", help="fix decision thresholds on validation")
    select.add_argument("validation", type=Path, help="prepared validation.jsonl")
    select.add_argument("--output", type=Path, help="defaults to artifacts/thresholds.json")

    detect = commands.add_parser("detect", help="run hybrid detection on a local PCAP")
    detect.add_argument("pcap", type=Path)
    detect.add_argument("--thresholds", type=Path, help="defaults to artifacts/thresholds.json")
    detect.add_argument("--capture-id", help="capture identifier (defaults to the PCAP stem)")

    evaluate = commands.add_parser("evaluate", help="compare fixed thresholds on test and time a PCAP")
    evaluate.add_argument("test", type=Path, help="prepared test.jsonl")
    evaluate.add_argument("--thresholds", type=Path, help="defaults to artifacts/thresholds.json")
    evaluate.add_argument("--pcap", type=Path, help="defaults to examples/pcap/day01-tcp-dns.pcap")
    evaluate.add_argument("--output-dir", type=Path, help="defaults to artifacts/evaluation")

    for command in (select, detect, evaluate):
        command.add_argument("--artifact", type=Path, help="defaults to artifacts/models/selected.joblib")
        command.add_argument("--config", type=Path, default=DEFAULT_RULE_CONFIG)

    args = parser.parse_args(argv)

    try:
        if args.command == "run":
            capture_id = args.pcap.stem if args.capture_id is None else args.capture_id
            report = asdict(run_capture(args.pcap, args.output_dir, capture_id))
        elif args.command == "normalize":
            report = asdict(normalize_file(args.conn_log, args.output, args.capture_id))
        elif args.command == "prepare-data":
            from .dataset import DEFAULT_SEED, prepare_dataset

            report = asdict(prepare_dataset(
                args.input_dir,
                args.output_dir,
                seed=DEFAULT_SEED if args.seed is None else args.seed,
                max_train_per_class=args.max_train_per_class,
            ))
        elif args.command == "train":
            from .dataset import DEFAULT_SEED
            from .training import train_from_prepared

            selection = train_from_prepared(
                args.dataset_dir, args.output_dir,
                seed=DEFAULT_SEED if args.seed is None else args.seed,
            )
            report = {"output_dir": str(args.output_dir), **asdict(selection)}
        elif args.command == "predict":
            from .inference import predict_zeek_log
            from .model_artifact import load_artifact

            artifact = load_artifact(args.artifact)
            capture_id = args.conn_log.stem if args.capture_id is None else args.capture_id
            with args.conn_log.open(encoding="utf-8-sig", errors="surrogateescape") as log:
                result = predict_zeek_log(artifact, log, capture_id=capture_id)
            for prediction in result.predictions:
                print(json.dumps(asdict(prediction), sort_keys=True))
            print(json.dumps(asdict(result.normalization), sort_keys=True), file=sys.stderr)
            return 0
        elif args.command == "evaluate":
            from .evaluation import (
                DEFAULT_BENCHMARK_PCAP, DEFAULT_EVALUATION_DIR, RESULTS_JSON, RESULTS_MARKDOWN,
                run_evaluation,
            )
            from .model_artifact import DEFAULT_MODEL_PATH
            from .thresholds import DEFAULT_THRESHOLDS_PATH

            output = args.output_dir or DEFAULT_EVALUATION_DIR
            result = run_evaluation(
                args.test, output, pcap=args.pcap or DEFAULT_BENCHMARK_PCAP,
                model_path=args.artifact or DEFAULT_MODEL_PATH,
                thresholds_path=args.thresholds or DEFAULT_THRESHOLDS_PATH,
                config_path=args.config,
            )
            report = {
                "json": str(output / RESULTS_JSON),
                "markdown": str(output / RESULTS_MARKDOWN),
                "evaluated_rows": result.test.evaluated_rows,
                "excluded_rows": result.test.excluded_rows,
            }
        elif args.command in ("select-thresholds", "detect"):
            from .hybrid_pipeline import calibrate_thresholds, detect_pcap
            from .model_artifact import DEFAULT_MODEL_PATH
            from .thresholds import DEFAULT_THRESHOLDS_PATH

            model_path = args.artifact or DEFAULT_MODEL_PATH
            if args.command == "select-thresholds":
                output = args.output or DEFAULT_THRESHOLDS_PATH
                thresholds = calibrate_thresholds(
                    args.validation, output, model_path=model_path, config_path=args.config
                )
                report = {"output": str(output), "thresholds": asdict(thresholds)}
            else:
                capture = detect_pcap(
                    args.pcap, capture_id=args.capture_id, model_path=model_path,
                    thresholds_path=args.thresholds or DEFAULT_THRESHOLDS_PATH,
                    config_path=args.config,
                )
                for detection in capture.detections:
                    print(json.dumps(asdict(detection), sort_keys=True, allow_nan=False))
                print(json.dumps({
                    "log_source": capture.log_source,
                    "normalization": asdict(capture.normalization),
                }, sort_keys=True), file=sys.stderr)
                return 0
        else:
            capture_id = args.capture_id
            if args.input_format == "zeek":
                capture_id = args.input.stem if capture_id is None else capture_id
            elif capture_id is not None:
                raise ValueError("--capture-id only applies to Zeek input")
            results, normalization = evaluate_rule_file(
                args.input, load_rule_config(args.config), capture_id=capture_id
            )
            for result in results:
                print(json.dumps(asdict(result), sort_keys=True))
            print(json.dumps(asdict(normalization), sort_keys=True), file=sys.stderr)
            return 0
    except (OSError, ValueError, CalledProcessError) as error:
        print(f"sentinelnet: {error}", file=sys.stderr)
        return 1

    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
