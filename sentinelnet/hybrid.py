"""Combine sliding-window rule evidence with Malicious model probabilities."""

from collections import defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass

from .connection import Connection
from .inference import predict_connections
from .model_artifact import ModelArtifact
from .rule_config import RuleConfig
from .rule_engine import RuleMatch, RuleResult, evaluate_rules


@dataclass(frozen=True, slots=True)
class ConnectionScores:
    capture_id: str
    uid: str
    rule_score: float
    ml_probability: float
    hybrid_score: float
    matched_rules: tuple[RuleMatch, ...]


@dataclass(frozen=True, slots=True)
class DetectionResult(ConnectionScores):
    predicted_label: int


def hybrid_score(rule_score: float, ml_probability: float) -> float:
    return 0.5 * rule_score + 0.5 * ml_probability


def score_connections(
    connections: Sequence[Connection], config: RuleConfig, model: ModelArtifact
) -> tuple[ConnectionScores, ...]:
    """Evaluate rules chronologically per capture and return scores in input order."""
    rules: dict[tuple[str, str, float], deque[RuleResult]] = defaultdict(deque)
    for result in evaluate_rules(connections, config):
        rules[result.capture_id, result.uid, result.ts].append(result)

    scores = []
    for connection, prediction in zip(
        connections, predict_connections(model, connections), strict=True
    ):
        rule = rules[connection.capture_id, connection.uid, connection.ts].popleft()
        scores.append(ConnectionScores(
            capture_id=connection.capture_id,
            uid=connection.uid,
            rule_score=rule.rule_score,
            ml_probability=prediction.malicious_probability,
            hybrid_score=hybrid_score(rule.rule_score, prediction.malicious_probability),
            matched_rules=rule.matches,
        ))
    return tuple(scores)
