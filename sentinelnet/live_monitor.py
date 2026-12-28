"""Live Zeek conn.log monitor powered by MLP v4 and sliding-window Zeek rules."""

from collections import Counter, deque
from dataclasses import asdict
from os import fstat
from pathlib import Path
from threading import Lock
from time import time

from .connection import Connection
from .mlp_v4 import MlpV4Detector
from .rule_config import DEFAULT_RULE_CONFIG, RuleConfig, load_rule_config
from .rule_engine import evaluate_rules
from .zeek_capture import CapturePlan
from .zeek_log import normalize_log

MAX_RECORDS = 1000
READ_CHUNK_BYTES = 256 * 1024


class LiveZeekMonitor:
    """Incrementally tails a Zeek conn.log file and scores connections with MLP v4 + rules."""

    def __init__(
        self,
        plan: CapturePlan,
        *,
        detector: MlpV4Detector | None = None,
        rule_config: RuleConfig | None = None,
        max_records: int = MAX_RECORDS,
    ):
        self.plan = plan
        self.detector = detector or MlpV4Detector()
        self.rule_config = rule_config or load_rule_config(DEFAULT_RULE_CONFIG)
        self.max_records = max_records

        self._lock = Lock()
        self._identity: tuple[int, int] | None = None
        self._offset = 0
        self._pending = b""
        self._connections: deque[Connection] = deque(maxlen=max_records)
        self._scored_rows: list[dict[str, object]] = []
        self._ignored_ui_port = 0
        self._rejected_lines = 0
        self._status = "waiting_file"
        self._error: str | None = None
        self._updated_at = time()

    def _reset_file_state(self, identity: tuple[int, int]) -> None:
        self._identity = identity
        self._offset = 0
        self._pending = b""
        self._connections.clear()
        self._scored_rows = []
        self._ignored_ui_port = 0
        self._rejected_lines = 0

    def refresh(self) -> dict[str, object]:
        """Read any new lines from conn.log, re-score if needed, and return a snapshot."""
        with self._lock:
            changed = self._poll_file()
            if changed:
                self._rescore()
            return self._build_snapshot()

    def _poll_file(self) -> bool:
        path = self.plan.conn_log
        try:
            with path.open("rb") as source:
                info = fstat(source.fileno())
                identity = (info.st_dev, info.st_ino)
                reset = False
                if self._identity != identity or self._offset > info.st_size:
                    self._reset_file_state(identity)
                    reset = True
                source.seek(self._offset)
                chunk = source.read(READ_CHUNK_BYTES)
                self._offset = source.tell()
        except FileNotFoundError:
            self._status = "waiting_file"
            self._error = None
            return False
        except OSError as exc:
            self._status = "error"
            self._error = str(exc)
            return False

        self._error = None
        if not chunk:
            self._status = "active" if self._connections else "waiting_records"
            return reset

        parts = (self._pending + chunk).split(b"\n")
        self._pending = parts.pop()

        exclude_port = self.plan.exclude_port
        accepted_kept = 0

        def accept(conn: Connection) -> None:
            nonlocal accepted_kept
            if conn.orig_p == exclude_port or conn.resp_p == exclude_port:
                self._ignored_ui_port += 1
                return
            self._connections.append(conn)
            accepted_kept += 1

        report = normalize_log(
            (line.decode("utf-8", errors="surrogateescape") for line in parts),
            self.plan.interface,
            accept,
        )
        self._rejected_lines += report.rejected
        self._status = "active" if self._connections else "waiting_records"
        return reset or accepted_kept > 0

    def _rescore(self) -> None:
        connections = tuple(self._connections)
        if not connections:
            self._scored_rows = []
            self._updated_at = time()
            return

        predictions = self.detector.predict_connections(connections)
        rule_results = list(evaluate_rules(connections, self.rule_config))
        rules_by_uid = {result.uid: result for result in rule_results}

        rows: list[dict[str, object]] = []
        for conn, pred in zip(connections, predictions, strict=True):
            rule_result = rules_by_uid[conn.uid]
            matched_rules = [asdict(match) for match in rule_result.matches]
            rule_alert = bool(matched_rules)
            rows.append({
                "ts": conn.ts,
                "uid": conn.uid,
                "orig_h": conn.orig_h,
                "orig_p": conn.orig_p,
                "resp_h": conn.resp_h,
                "resp_p": conn.resp_p,
                "proto": conn.proto,
                "service": conn.service or "-",
                "conn_state": conn.conn_state or "-",
                "duration": conn.duration,
                "orig_bytes": conn.orig_ip_bytes if conn.orig_ip_bytes is not None else conn.orig_bytes,
                "resp_bytes": conn.resp_ip_bytes if conn.resp_ip_bytes is not None else conn.resp_bytes,
                "orig_pkts": conn.orig_pkts,
                "resp_pkts": conn.resp_pkts,
                "ml_class": pred.predicted_class,
                "confidence": pred.confidence,
                "probabilities": pred.probabilities,
                "ml_alert": pred.ml_alert,
                "rule_score": rule_result.rule_score,
                "matched_rules": matched_rules,
                "rule_alert": rule_alert,
                "alert": pred.ml_alert or rule_alert,
            })

        # Most recent connections first
        rows.reverse()
        self._scored_rows = rows
        self._updated_at = time()

    def _build_snapshot(self) -> dict[str, object]:
        class_counts = Counter(row["ml_class"] for row in self._scored_rows)
        ml_alerts = sum(1 for row in self._scored_rows if row["ml_alert"])
        rule_alerts = sum(1 for row in self._scored_rows if row["rule_alert"])
        total_alerts = sum(1 for row in self._scored_rows if row["alert"])

        return {
            "status": self._status,
            "error": self._error,
            "updated_at": self._updated_at,
            "capture": {
                "ssh_host": self.plan.ssh_host,
                "interface": self.plan.interface,
                "ui_port": self.plan.ui_port,
                "exclude_port": self.plan.exclude_port,
                "conn_log": str(self.plan.conn_log),
                "bpf_filter": self.plan.bpf_filter,
                "zeek_command": self.plan.zeek_command,
                "ssh_tunnel_command": self.plan.ssh_tunnel_command,
            },
            "model": {
                "experiment": self.detector.experiment,
                "num_features": len(self.detector.features),
                "classes": list(self.detector.classes),
                "tau": self.detector.tau,
            },
            "summary": {
                "total_connections": len(self._scored_rows),
                "total_alerts": total_alerts,
                "ml_alerts": ml_alerts,
                "rule_alerts": rule_alerts,
                "ignored_ui_port": self._ignored_ui_port,
                "rejected_lines": self._rejected_lines,
                "class_counts": dict(class_counts.most_common()),
            },
            "connections": self._scored_rows,
        }
