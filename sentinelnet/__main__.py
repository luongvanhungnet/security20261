"""Command-line entry point for SentinelNet live Zeek + MLP v4 over SSH."""

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
from collections.abc import Sequence

from .mlp_v4 import MlpV4Detector
from .rule_config import DEFAULT_RULE_CONFIG, load_rule_config
from .rule_engine import evaluate_rules
from .zeek_capture import (
    DEFAULT_CONN_LOG,
    DEFAULT_INTERFACE,
    DEFAULT_SSH_HOST,
    DEFAULT_UI_PORT,
    build_capture_plan,
    detect_ssh_endpoints,
)
from .zeek_log import normalize_log


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    serve = commands.add_parser("serve", help="start the HTML live dashboard on a dedicated SSH-tunneled port")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=DEFAULT_UI_PORT)
    serve.add_argument("--conn-log", type=Path, default=DEFAULT_CONN_LOG)
    serve.add_argument("--interface", default=DEFAULT_INTERFACE)
    serve.add_argument("--ssh-host", default=DEFAULT_SSH_HOST)
    serve.add_argument("--client-ip", default=None)
    serve.add_argument("--server-ip", default=None)
    serve.add_argument("--config", type=Path, default=DEFAULT_RULE_CONFIG)

    zeek_cmd = commands.add_parser("zeek-cmd", help="print the Zeek live capture and SSH tunnel commands")
    zeek_cmd.add_argument("--port", type=int, default=DEFAULT_UI_PORT, help="HTML UI port excluded from Zeek")
    zeek_cmd.add_argument("--conn-log", type=Path, default=DEFAULT_CONN_LOG)
    zeek_cmd.add_argument("--interface", default=DEFAULT_INTERFACE)
    zeek_cmd.add_argument("--ssh-host", default=DEFAULT_SSH_HOST)
    zeek_cmd.add_argument("--client-ip", default=None)
    zeek_cmd.add_argument("--server-ip", default=None)

    inspect = commands.add_parser("inspect", help="score a Zeek conn.log file with MLP v4 and Zeek rules")
    inspect.add_argument("conn_log", type=Path)
    inspect.add_argument("--exclude-port", type=int, default=DEFAULT_UI_PORT)
    inspect.add_argument("--config", type=Path, default=DEFAULT_RULE_CONFIG)

    args = parser.parse_args(argv)

    try:
        if args.command == "serve":
            from app.server import main as serve_main

            serve_argv = [
                "--host", args.host,
                "--port", str(args.port),
                "--conn-log", str(args.conn_log),
                "--interface", args.interface,
                "--ssh-host", args.ssh_host,
                "--config", str(args.config),
            ]
            if args.client_ip:
                serve_argv.extend(["--client-ip", args.client_ip])
            if args.server_ip:
                serve_argv.extend(["--server-ip", args.server_ip])
            return serve_main(serve_argv)

        if args.command == "zeek-cmd":
            client_ip, server_ip = args.client_ip, args.server_ip
            if client_ip is None and server_ip is None:
                client_ip, server_ip = detect_ssh_endpoints(interface=args.interface)
            plan = build_capture_plan(
                ssh_host=args.ssh_host,
                interface=args.interface,
                ui_port=args.port,
                exclude_port=args.port,
                conn_log=args.conn_log,
                client_ip=client_ip,
                server_ip=server_ip,
            )
            print("# 1. Chạy Zeek trên dev-server-4g (loại trừ port hiển thị HTML):")
            print(plan.zeek_command)
            print()
            print("# 2. Mở đường hầm SSH từ máy cá nhân để xem trang HTML:")
            print(plan.ssh_tunnel_command)
            print(f"#    Sau đó mở: http://127.0.0.1:{plan.ui_port}/")
            return 0

        # inspect
        connections = []

        def keep(conn) -> None:
            if conn.orig_p == args.exclude_port or conn.resp_p == args.exclude_port:
                return
            connections.append(conn)

        with args.conn_log.open(encoding="utf-8-sig", errors="surrogateescape") as handle:
            report = normalize_log(handle, args.conn_log.stem, keep)

        detector = MlpV4Detector()
        predictions = detector.predict_connections(connections)
        rule_config = load_rule_config(args.config)
        rules_by_uid = {res.uid: res for res in evaluate_rules(connections, rule_config)}

        for conn, pred in zip(connections, predictions, strict=True):
            rule_res = rules_by_uid[conn.uid]
            matched = [asdict(m) for m in rule_res.matches]
            print(json.dumps({
                "ts": conn.ts,
                "uid": conn.uid,
                "orig_h": conn.orig_h,
                "orig_p": conn.orig_p,
                "resp_h": conn.resp_h,
                "resp_p": conn.resp_p,
                "proto": conn.proto,
                "service": conn.service or "-",
                "conn_state": conn.conn_state or "-",
                "ml_class": pred.predicted_class,
                "confidence": pred.confidence,
                "ml_alert": pred.ml_alert,
                "rule_score": rule_res.rule_score,
                "matched_rules": matched,
                "alert": pred.ml_alert or bool(matched),
            }, ensure_ascii=False))
        print(json.dumps(asdict(report), sort_keys=True), file=sys.stderr)
        return 0
    except (OSError, ValueError) as error:
        print(f"sentinelnet: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
