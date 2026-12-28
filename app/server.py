"""HTTP server for the live Zeek + MLP v4 HTML dashboard (tunneled over SSH)."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from urllib.parse import urlsplit

from sentinelnet.live_monitor import LiveZeekMonitor, MAX_RECORDS
from sentinelnet.rule_config import DEFAULT_RULE_CONFIG, load_rule_config
from sentinelnet.zeek_capture import (
    DEFAULT_CONN_LOG,
    DEFAULT_INTERFACE,
    DEFAULT_SSH_HOST,
    DEFAULT_UI_PORT,
    build_capture_plan,
    detect_ssh_endpoints,
)

INDEX_HTML = Path(__file__).with_name("index.html")


class DashboardServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address, handler_class, monitor: LiveZeekMonitor):
        self.monitor = monitor
        self.page = INDEX_HTML.read_bytes()
        super().__init__(server_address, handler_class)


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer

    def log_message(self, format: str, *args: object) -> None:
        return

    def _respond(self, status: int, content: object, content_type: str = "application/json") -> None:
        if content_type == "application/json":
            body = json.dumps(content, ensure_ascii=False).encode("utf-8")
        else:
            body = content if isinstance(content, bytes) else str(content).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path in ("/", "/index.html"):
            self._respond(200, INDEX_HTML.read_bytes(), "text/html")
        elif path == "/api/live":
            self._respond(200, self.server.monitor.refresh())
        elif path == "/api/health":
            self._respond(200, {"status": "ok", "ui_port": self.server.monitor.plan.ui_port})
        else:
            self._respond(404, {"error": "Không tìm thấy đường dẫn."})


def create_server(
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_UI_PORT,
    conn_log: Path = DEFAULT_CONN_LOG,
    interface: str = DEFAULT_INTERFACE,
    ssh_host: str = DEFAULT_SSH_HOST,
    client_ip: str | None = None,
    server_ip: str | None = None,
    rule_config_path: Path = DEFAULT_RULE_CONFIG,
    max_records: int = MAX_RECORDS,
    detector=None,
) -> DashboardServer:
    plan = build_capture_plan(
        ssh_host=ssh_host,
        interface=interface,
        ui_port=port,
        exclude_port=port,
        conn_log=conn_log,
        client_ip=client_ip,
        server_ip=server_ip,
    )
    monitor = LiveZeekMonitor(
        plan,
        detector=detector,
        rule_config=load_rule_config(rule_config_path),
        max_records=max_records,
    )
    return DashboardServer((host, port), DashboardHandler, monitor)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1 for SSH tunnel)")
    parser.add_argument("--port", type=int, default=DEFAULT_UI_PORT, help="Dedicated HTML UI port (excluded from Zeek)")
    parser.add_argument("--conn-log", type=Path, default=DEFAULT_CONN_LOG, help="Path to live Zeek conn.log")
    parser.add_argument("--interface", default=DEFAULT_INTERFACE, help="Network interface for Zeek capture")
    parser.add_argument("--ssh-host", default=DEFAULT_SSH_HOST, help="SSH host alias (default: dev-server-4g)")
    parser.add_argument("--client-ip", default=None, help="Optional client IP for Zeek BPF filter")
    parser.add_argument("--server-ip", default=None, help="Optional server IP for Zeek BPF filter")
    parser.add_argument("--config", type=Path, default=DEFAULT_RULE_CONFIG, help="Zeek rule config JSON")
    parser.add_argument("--max-records", type=int, default=MAX_RECORDS)
    args = parser.parse_args(argv)

    client_ip, server_ip = args.client_ip, args.server_ip
    if client_ip is None and server_ip is None:
        client_ip, server_ip = detect_ssh_endpoints(interface=args.interface)

    with create_server(
        host=args.host,
        port=args.port,
        conn_log=args.conn_log,
        interface=args.interface,
        ssh_host=args.ssh_host,
        client_ip=client_ip,
        server_ip=server_ip,
        rule_config_path=args.config,
        max_records=args.max_records,
    ) as server:
        plan = server.monitor.plan
        print(f"SentinelNet Live IDS · http://{args.host}:{server.server_port}/", flush=True)
        print(f"SSH Tunnel   : {plan.ssh_tunnel_command}", flush=True)
        print(f"Zeek Capture : {plan.zeek_command}", flush=True)
        print(f"Zeek Log     : {plan.conn_log} (loại trừ port {plan.exclude_port})", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
