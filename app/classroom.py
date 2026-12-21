"""Serve the classroom demo and score synthetic connection records."""

import argparse
from collections import deque
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from random import Random
from time import time
from urllib.parse import urlsplit
from uuid import uuid4

from sentinelnet.hybrid import score_connections
from sentinelnet.model_artifact import DEFAULT_MODEL_PATH, load_artifact
from sentinelnet.rule_config import DEFAULT_RULE_CONFIG, load_rule_config
from sentinelnet.thresholds import DEFAULT_THRESHOLDS_PATH, load_thresholds, predict_label
from sentinelnet.zeek_log import normalize_log


SCENARIOS = {
    "normal": ("Lưu lượng bình thường", 5, 12),
    "ports": ("Quét cổng mô phỏng", 30, 48),
    "burst": ("Đột biến kết nối mô phỏng", 115, 155),
}


def generate_logs(scenario, random, started):
    _, minimum, maximum = SCENARIOS[scenario]
    source = f"192.0.2.{random.randint(1, 254)}"
    destination = f"198.51.100.{random.randint(1, 254)}"
    timestamp = started
    for index in range(random.randint(minimum, maximum)):
        timestamp += random.uniform(0.03, 0.25)
        established = random.random() < {"normal": 0.98, "ports": 0.10, "burst": 0.25}[scenario]
        port = random.randint(1024, 65535) if scenario == "ports" else 443
        yield json.dumps({
            "ts": timestamp,
            "uid": f"SIM-{index + 1}",
            "id.orig_h": source,
            "id.orig_p": random.randint(49152, 65535),
            "id.resp_h": destination,
            "id.resp_p": port,
            "proto": "tcp",
            "duration": round(random.uniform(0.05, 2.0), 3),
            "orig_bytes": random.randint(50, 3000) if established else 0,
            "resp_bytes": random.randint(100, 12000) if established else 0,
            "orig_pkts": random.randint(4, 20) if established else 1,
            "resp_pkts": random.randint(4, 20) if established else 0,
            "conn_state": "SF" if established else "S0",
        })


class Classroom:
    def __init__(self):
        self.model = load_artifact(DEFAULT_MODEL_PATH)
        self.config = load_rule_config(DEFAULT_RULE_CONFIG)
        self.threshold = load_thresholds(DEFAULT_THRESHOLDS_PATH).hybrid
        self.runs = deque(maxlen=100)
        self.page = Path(__file__).with_name("classroom.html").read_bytes()

    def run(self, name, scenario):
        run_id = uuid4().hex
        started = time()
        connections = []
        report = normalize_log(generate_logs(scenario, Random(), started), run_id, connections.append)
        scores = score_connections(connections, self.config, self.model)
        rows = [
            {**asdict(connection), **asdict(score),
             "alert": bool(predict_label(score.hybrid_score, self.threshold))}
            for connection, score in zip(connections, scores, strict=True)
        ]
        summary = {
            "id": run_id,
            "name": name,
            "scenario": SCENARIOS[scenario][0],
            "time": started,
            "connections": report.accepted,
            "alerts": sum(row["alert"] for row in rows),
            "peak": max(row["hybrid_score"] for row in rows),
            "threshold": self.threshold,
        }
        self.runs.appendleft((summary, rows))
        return summary


class Handler(BaseHTTPRequestHandler):
    def respond(self, status, content, kind="application/json"):
        body = json.dumps(content, ensure_ascii=False).encode() if kind == "application/json" else content
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        demo = self.server.demo
        if path in ("/", "/live"):
            self.respond(200, demo.page, "text/html")
        elif path == "/api/scenarios":
            self.respond(200, {key: value[0] for key, value in SCENARIOS.items()})
        elif path == "/api/runs":
            self.respond(200, [summary for summary, _ in demo.runs])
        else:
            for summary, rows in demo.runs:
                if path == f"/api/runs/{summary['id']}":
                    self.respond(200, {"summary": summary, "rows": rows})
                    return
            self.respond(404, {"error": "Không tìm thấy lượt chạy."})

    def do_POST(self):
        if self.path != "/api/runs":
            self.respond(404, {"error": "Không tìm thấy đường dẫn."})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2048:
                raise ValueError
            payload = json.loads(self.rfile.read(size))
            name = payload.get("name") if isinstance(payload, dict) else None
            scenario = payload.get("scenario") if isinstance(payload, dict) else None
            if not isinstance(name, str) or not 0 < len(name.strip()) <= 60:
                raise ValueError
            if not isinstance(scenario, str) or scenario not in SCENARIOS:
                raise ValueError
        except (ValueError, UnicodeError):
            self.respond(400, {"error": "Tên hoặc kịch bản không hợp lệ."})
            return
        self.respond(201, self.server.demo.run(name.strip(), scenario))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=8080, type=int)
    args = parser.parse_args()
    demo = Classroom()
    with HTTPServer((args.host, args.port), Handler) as server:
        server.demo = demo
        print(f"SentinelNet Classroom · http://{args.host}:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
