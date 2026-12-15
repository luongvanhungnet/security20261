"""Load and validate the offline rule engine configuration."""

import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_RULE_CONFIG = Path(__file__).resolve().parent.parent / "configs" / "rules.json"


@dataclass(frozen=True, slots=True)
class RuleConfig:
    window_seconds: int
    connection_count_threshold: int
    distinct_port_threshold: int
    failure_rate_threshold: float
    failure_states: frozenset[str]
    min_samples: int


def load_rule_config(path: Path = DEFAULT_RULE_CONFIG) -> RuleConfig:
    values = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(values, dict):
        raise ValueError("rule config must be a JSON object")

    failure_rate = values.get("failure_rate_threshold")
    if type(failure_rate) not in (int, float) or not 0 < failure_rate <= 1:
        raise ValueError("failure_rate_threshold must be in (0, 1]")

    states = values.get("failure_states")
    if not isinstance(states, list) or not states or any(
        not isinstance(state, str) or not state.strip() for state in states
    ):
        raise ValueError("failure_states must be a non-empty list of non-blank strings")

    return RuleConfig(
        window_seconds=_positive_integer(values.get("window_seconds"), "window_seconds"),
        connection_count_threshold=_positive_integer(
            values.get("connection_count_threshold"), "connection_count_threshold"
        ),
        distinct_port_threshold=_positive_integer(
            values.get("distinct_port_threshold"), "distinct_port_threshold"
        ),
        failure_rate_threshold=float(failure_rate),
        failure_states=frozenset(states),
        min_samples=_positive_integer(values.get("min_samples"), "min_samples"),
    )


def _positive_integer(value: object, field: str) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"{field} must be a positive integer")
    return value
