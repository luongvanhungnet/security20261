"""SentinelNet: Live Zeek + MLP v4 (UNSW-NB15 no_ttl) IDS over SSH."""

from .connection import Connection
from .live_monitor import LiveZeekMonitor
from .mlp_v4 import MlpV4Detector, MlpV4Prediction
from .rule_config import DEFAULT_RULE_CONFIG, RuleConfig, load_rule_config
from .rule_engine import RuleMatch, RuleResult, evaluate_rules
from .zeek_capture import CapturePlan, build_capture_plan, detect_ssh_endpoints
from .zeek_features import MLP_V4_FEATURES, connections_to_unsw_frame
from .zeek_log import NormalizationReport, normalize_log

__all__ = [
    "CapturePlan",
    "Connection",
    "DEFAULT_RULE_CONFIG",
    "LiveZeekMonitor",
    "MLP_V4_FEATURES",
    "MlpV4Detector",
    "MlpV4Prediction",
    "NormalizationReport",
    "RuleConfig",
    "RuleMatch",
    "RuleResult",
    "build_capture_plan",
    "connections_to_unsw_frame",
    "detect_ssh_endpoints",
    "evaluate_rules",
    "load_rule_config",
    "normalize_log",
]
