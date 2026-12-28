"""Tests for Zeek -> UNSW-NB15 no_ttl feature extraction and MLP v4 inference."""

import unittest

from sentinelnet.connection import Connection
from sentinelnet.mlp_v4 import MlpV4Detector
from sentinelnet.zeek_features import MLP_V4_FEATURES, connections_to_unsw_frame


def _sample_connections() -> list[Connection]:
    return [
        Connection(
            capture_id="live",
            uid="C1",
            ts=1700000000.0,
            orig_h="100.86.230.106",
            orig_p=51000,
            resp_h="100.111.201.103",
            resp_p=22,
            proto="tcp",
            service="ssh",
            duration=1.25,
            orig_bytes=640,
            resp_bytes=1280,
            orig_pkts=10,
            resp_pkts=12,
            conn_state="SF",
            orig_ip_bytes=1040,
            resp_ip_bytes=1760,
            missed_bytes=0,
        ),
        Connection(
            capture_id="live",
            uid="C2",
            ts=1700000001.0,
            orig_h="100.86.230.106",
            orig_p=51001,
            resp_h="100.111.201.103",
            resp_p=53,
            proto="udp",
            service="dns",
            duration=0.05,
            orig_bytes=48,
            resp_bytes=96,
            orig_pkts=1,
            resp_pkts=1,
            conn_state="SF",
            orig_ip_bytes=76,
            resp_ip_bytes=124,
            missed_bytes=0,
        ),
    ]


class MlpV4Test(unittest.TestCase):
    def test_feature_extraction_produces_exact_39_no_ttl_columns(self) -> None:
        frame = connections_to_unsw_frame(_sample_connections())
        self.assertEqual(tuple(frame.columns), MLP_V4_FEATURES)
        self.assertEqual(len(frame.columns), 39)
        self.assertEqual(len(frame), 2)
        self.assertEqual(frame.loc[0, "state"], "FIN")
        self.assertEqual(frame.loc[0, "service"], "ssh")
        self.assertEqual(frame.loc[1, "ct_dst_ltm"], 2.0)

    def test_detector_loads_v4_weights_and_predicts(self) -> None:
        detector = MlpV4Detector()
        self.assertEqual(len(detector.features), 39)
        self.assertNotIn("sttl", detector.features)
        self.assertNotIn("dttl", detector.features)
        self.assertNotIn("ct_state_ttl", detector.features)
        self.assertEqual(len(detector.classes), 10)

        preds = detector.predict_connections(_sample_connections())
        self.assertEqual(len(preds), 2)
        for pred in preds:
            self.assertIn(pred.predicted_class, detector.classes)
            self.assertAlmostEqual(sum(pred.probabilities.values()), 1.0, places=4)
            self.assertGreaterEqual(pred.confidence, 0.0)
            self.assertLessEqual(pred.confidence, 1.0)


if __name__ == "__main__":
    unittest.main()
