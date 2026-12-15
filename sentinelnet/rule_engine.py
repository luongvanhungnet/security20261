"""Score normalized connections using per-source sliding windows."""

from collections import Counter, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from operator import attrgetter

from .connection import Connection
from .rule_config import RuleConfig


@dataclass(frozen=True, slots=True)
class RuleMatch:
    rule_id: str
    value: int | float
    threshold: int | float


@dataclass(frozen=True, slots=True)
class RuleResult:
    capture_id: str
    uid: str
    ts: float
    orig_h: str
    rule_score: float
    matches: tuple[RuleMatch, ...]


@dataclass(slots=True)
class _SourceWindow:
    connections: int = 0
    failures: int = 0
    ports: Counter[int] = field(default_factory=Counter)

    def add(self, port: int, failed: bool) -> None:
        self.connections += 1
        self.failures += failed
        self.ports[port] += 1

    def remove(self, port: int, failed: bool) -> None:
        self.connections -= 1
        self.failures -= failed
        self.ports[port] -= 1
        if self.ports[port] == 0:
            del self.ports[port]


def evaluate_rules(
    connections: Iterable[Connection], config: RuleConfig
) -> Iterator[RuleResult]:
    """Process each capture independently, in order of first appearance."""
    captures: dict[str, list[Connection]] = {}
    for connection in connections:
        captures.setdefault(connection.capture_id, []).append(connection)

    for capture in captures.values():
        capture.sort(key=attrgetter("ts", "uid"))
        yield from _evaluate_capture(capture, config)


def _evaluate_capture(
    connections: Iterable[Connection], config: RuleConfig
) -> Iterator[RuleResult]:
    active: deque[Connection] = deque()
    windows: dict[str, _SourceWindow] = {}
    for connection in connections:
        while active and connection.ts - active[0].ts > config.window_seconds:
            expired = active.popleft()
            previous = windows[expired.orig_h]
            previous.remove(expired.resp_p, expired.conn_state in config.failure_states)
            if previous.connections == 0:
                del windows[expired.orig_h]

        window = windows.get(connection.orig_h)
        if window is None:
            window = windows[connection.orig_h] = _SourceWindow()
        window.add(connection.resp_p, connection.conn_state in config.failure_states)
        active.append(connection)
        yield _score(connection, window, config)


def _score(
    connection: Connection, window: _SourceWindow, config: RuleConfig
) -> RuleResult:
    signals = (
        ("HIGH_CONNECTION_RATE", window.connections, config.connection_count_threshold),
        ("DISTINCT_DESTINATION_PORTS", len(window.ports), config.distinct_port_threshold),
        (
            "HIGH_FAILURE_RATE",
            window.failures / window.connections,
            config.failure_rate_threshold,
        ),
    )
    matches = tuple(
        RuleMatch(rule_id, value, threshold)
        for rule_id, value, threshold in signals
        if window.connections >= config.min_samples and value >= threshold
    )
    return RuleResult(
        capture_id=connection.capture_id,
        uid=connection.uid,
        ts=connection.ts,
        orig_h=connection.orig_h,
        rule_score=len(matches) / len(signals),
        matches=matches,
    )
