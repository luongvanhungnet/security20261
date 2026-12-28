"""Tests for live Zeek tailing, UI port exclusion, and Zeek capture command generation."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sentinelnet.live_monitor import LiveZeekMonitor
from sentinelnet.mlp_v4 import MlpV4Prediction
from sentinelnet.zeek_capture import build_bpf_filter, build_capture_plan, detect_ssh_endpoints


class FakeDetector:
    experiment = "v4_no_ttl · fake"
    features = tuple(f"f{i}" for i in range(39))
    classes = ("Normal", "DoS")
    tau = 0.25

    def predict_connections(self, connections):
        return [
            MlpV4Prediction(
                predicted_class="DoS" if conn.conn_state == "S0" else "Normal",
                confidence=0.91,
                probabilities={"Normal": 0.09, "DoS": 0.91} if conn.conn_state == "S0" else {"Normal": 0.91, "DoS": 0.09},
                ml_alert=conn.conn_state == "S0",
            )
            for conn in connections
        ]


class LiveMonitorTest(unittest.TestCase):
    def test_bpf_and_capture_plan_exclude_ui_port(self) -> None:
        bpf = build_bpf_filter(8585, client_ip="100.86.230.106", server_ip="100.111.201.103")
        self.assertEqual(bpf, "host 100.86.230.106 and host 100.111.201.103 and not port 8585")

        plan = build_capture_plan(ssh_host="dev-server-4g", interface="tailscale0", ui_port=8585)
        self.assertIn("not port 8585", plan.zeek_command)
        self.assertEqual(plan.ssh_tunnel_command, "ssh -N -L 8585:127.0.0.1:8585 dev-server-4g")

    def test_detect_ssh_endpoints(self) -> None:
        client, server = detect_ssh_endpoints({"SSH_CONNECTION": "100.86.230.106 54321 100.111.201.103 22"})
        self.assertEqual((client, server), ("100.86.230.106", "100.111.201.103"))

    def test_monitor_tails_conn_log_and_ignores_ui_port(self) -> None:
        with TemporaryDirectory() as tmp:
            conn_log = Path(tmp) / "conn.log"
            plan = build_capture_plan(ui_port=8585, conn_log=conn_log)
            monitor = LiveZeekMonitor(plan, detector=FakeDetector())

            # Before file exists
            snap0 = monitor.refresh()
            self.assertEqual(snap0["status"], "waiting_file")

            # Write two records: one on excluded UI port 8585, one normal SSH record
            records = [
                {
                    "ts": 1700000000.0,
                    "uid": "C_UI",
                    "id.orig_h": "100.86.230.106",
                    "id.orig_p": 55000,
                    "id.resp_h": "100.111.201.103",
                    "id.resp_p": 8585,
                    "proto": "tcp",
                    "conn_state": "SF",
                },
                {
                    "ts": 1700000001.0,
                    "uid": "C_OK",
                    "id.orig_h": "100.86.230.106",
                    "id.orig_p": 55001,
                    "id.resp_h": "100.111.201.103",
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "conn_state": "S0",
                },
            ]
            conn_log.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

            snap1 = monitor.refresh()
            self.assertEqual(snap1["status"], "active")
            self.assertEqual(snap1["summary"]["total_connections"], 1)
            self.assertEqual(snap1["summary"]["ignored_ui_port"], 1)
            self.assertEqual(snap1["summary"]["ml_alerts"], 1)
            self.assertEqual(snap1["connections"][0]["uid"], "C_OK")
            self.assertEqual(snap1["connections"][0]["ml_class"], "DoS")


if __name__ == "__main__":
    unittest.main()
