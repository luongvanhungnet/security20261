"""Integration tests for the live HTML dashboard HTTP server."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.request import urlopen

from app.server import create_server
from tests.test_live_monitor import FakeDetector


class WebServerTest(unittest.TestCase):
    def test_html_and_live_api_endpoints(self) -> None:
        with TemporaryDirectory() as tmp:
            conn_log = Path(tmp) / "conn.log"
            conn_log.write_text(
                json.dumps({
                    "ts": 1700000002.0,
                    "uid": "C_WEB",
                    "id.orig_h": "100.86.230.106",
                    "id.orig_p": 51234,
                    "id.resp_h": "100.111.201.103",
                    "id.resp_p": 22,
                    "proto": "tcp",
                    "service": "ssh",
                    "conn_state": "SF",
                }) + "\n",
                encoding="utf-8",
            )
            server = create_server(host="127.0.0.1", port=0, conn_log=conn_log, detector=FakeDetector())
            port = server.server_port
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with urlopen(f"http://127.0.0.1:{port}/") as res:
                    self.assertEqual(res.status, 200)
                    html = res.read().decode("utf-8")
                    self.assertIn("SentinelNet Live IDS", html)
                    self.assertIn("MLP v4", html)

                with urlopen(f"http://127.0.0.1:{port}/api/live") as res:
                    self.assertEqual(res.status, 200)
                    payload = json.loads(res.read().decode("utf-8"))
                    self.assertEqual(payload["status"], "active")
                    self.assertEqual(payload["summary"]["total_connections"], 1)
                    self.assertEqual(payload["connections"][0]["uid"], "C_WEB")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
