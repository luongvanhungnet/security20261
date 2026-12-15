import json
import unittest
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from sentinelnet.hybrid_pipeline import detect_pcap

APP = Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py"


class StreamlitAppTest(unittest.TestCase):
    @patch("sentinelnet.extraction.shutil.which", return_value=None)
    def test_sample_metrics_filter_and_alert_evidence(self, _which):
        app = AppTest.from_file(str(APP)).run()
        app.button[0].click().run()
        self.assertFalse(app.exception)
        self.assertEqual({metric.label: metric.value for metric in app.metric}, {
            "Tổng số kết nối": "2",
            "Số cảnh báo": "1",
        })
        self.assertEqual(app.dataframe[0].value["uid"].tolist(), ["CDay01Dns", "CDay01Tcp"])
        self.assertEqual(json.loads(app.json[0].value)["uid"], "CDay01Tcp")
        self.assertIn("Không có luật khớp.", [item.value for item in app.caption])

        app.selectbox[1].select("Xác suất ML")
        app.slider[0].set_range(0.9, 1.0).run()
        self.assertFalse(app.exception)
        self.assertEqual(app.dataframe[0].value["uid"].tolist(), ["CDay01Tcp"])
        self.assertEqual(app.metric[0].value, "2")

    @patch("sentinelnet.extraction.shutil.which", return_value=None)
    def test_alert_shows_rule_measurement_and_threshold(self, _which):
        workspace = Path(self.enterContext(TemporaryDirectory()))
        config = workspace / "rules.json"
        config.write_text(json.dumps({
            "window_seconds": 60, "connection_count_threshold": 2, "distinct_port_threshold": 20,
            "failure_rate_threshold": 0.6, "failure_states": ["S0"], "min_samples": 2,
        }))
        with patch("sentinelnet.hybrid_pipeline.detect_pcap",
                   side_effect=partial(detect_pcap, config_path=config)):
            app = AppTest.from_file(str(APP)).run()
            app.button[0].click().run()
        self.assertFalse(app.exception)
        self.assertEqual(app.dataframe[1].value.to_dict("records"), [
            {"rule_id": "HIGH_CONNECTION_RATE", "value": 2, "threshold": 2},
        ])

    def test_missing_local_capture_is_reported(self):
        workspace = Path(self.enterContext(TemporaryDirectory()))
        app = AppTest.from_file(str(APP)).run()
        app.radio[0].set_value("Đường dẫn cục bộ").run()
        app.text_input[0].set_value(str(workspace / "absent.pcap"))
        app.button[0].click().run()
        self.assertFalse(app.exception)
        self.assertIn("absent.pcap", app.error[0].value)


if __name__ == "__main__":
    unittest.main()
