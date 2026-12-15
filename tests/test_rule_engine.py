import json
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinelnet.connection import Connection
from sentinelnet.rule_config import RuleConfig, load_rule_config
from sentinelnet.rule_engine import RuleMatch, evaluate_rules

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "rules"


def connection(
    uid: str, ts: float, port: int = 443, state: str | None = "SF",
    *, capture_id: str = "capture-a", orig_h: str = "192.0.2.10",
) -> Connection:
    return Connection(
        capture_id=capture_id, uid=uid, ts=ts, orig_h=orig_h, orig_p=49152,
        resp_h="192.0.2.20", resp_p=port, proto="tcp", service=None,
        duration=None, orig_bytes=None, resp_bytes=None, orig_pkts=None,
        resp_pkts=None, conn_state=state,
    )


class RuleEngineTest(unittest.TestCase):
    def setUp(self) -> None:
        self.config = load_rule_config(FIXTURES / "config.json")

    def test_match_and_non_match_fixtures(self) -> None:
        cases = json.loads((FIXTURES / "cases.json").read_text(encoding="utf-8"))
        for name, case in cases.items():
            with self.subTest(case=name):
                rows = [
                    connection(str(index), ts, port, state)
                    for index, (ts, port, state) in enumerate(case["rows"])
                ]
                *_, result = evaluate_rules(rows, self.config)
                self.assertEqual(result.matches, tuple(RuleMatch(*m) for m in case["matches"]))
                self.assertEqual(result.rule_score, case["score"])

    def test_timestamp_order_uid_tie_break_and_stable_duplicate_uid(self) -> None:
        rows = [
            connection("z", 4, state="SF"),
            connection("a", 4, state="REJ"),
            connection("a", 4, state="SF"),
            connection("b", 3, state="S0"),
        ]
        results = list(evaluate_rules(rows, self.config))
        self.assertEqual([row.uid for row in results], ["b", "a", "a", "z"])
        self.assertEqual(results[1].matches, (RuleMatch("HIGH_FAILURE_RATE", 1.0, 0.75),))
        self.assertEqual(results[2].matches, (RuleMatch("HIGH_CONNECTION_RATE", 3, 3),))

    def test_capture_reset_and_independent_timestamp_order(self) -> None:
        rows = [
            connection("a2", 101, 443, "REJ"),
            connection("b1", 100, 8080, "S0", capture_id="capture-b"),
            connection("a1", 100, 80, "S0"),
        ]
        results = list(evaluate_rules(rows, self.config))
        self.assertEqual(
            [(row.capture_id, row.uid, row.rule_score) for row in results],
            [("capture-a", "a1", 0), ("capture-a", "a2", 1 / 3), ("capture-b", "b1", 0)],
        )
        self.assertEqual(results[-1].matches, ())

    def test_windows_are_isolated_by_source_ip(self) -> None:
        rows = [
            connection("a1", 0, 80, "S0"),
            connection("b1", 1, 443, "REJ", orig_h="192.0.2.11"),
            connection("a2", 2, 8080, "REJ"),
        ]
        results = list(evaluate_rules(rows, self.config))
        self.assertEqual([row.rule_score for row in results], [0, 0, 1 / 3])
        self.assertEqual(results[-1].matches, (RuleMatch("HIGH_FAILURE_RATE", 1.0, 0.75),))

    def test_window_boundary_expiration_and_repeated_ports(self) -> None:
        rows = [
            connection("a", 0, 80, "S0"),
            connection("b", 1, 80, "REJ"),
            connection("c", 60, 443, "S0"),
            connection("d", 60.25, 8080),
            connection("e", 61.25, 8080),
            connection("f", 130, 80),
        ]
        results = list(evaluate_rules(rows, self.config))
        count = RuleMatch("HIGH_CONNECTION_RATE", 3, 3)
        self.assertEqual(results[2].matches, (count, RuleMatch("HIGH_FAILURE_RATE", 1.0, 0.75)))
        self.assertEqual(results[3].matches, (count, RuleMatch("DISTINCT_DESTINATION_PORTS", 3, 3)))
        self.assertEqual(results[4].matches, (count,))
        self.assertEqual(results[5].matches, ())

    def test_min_samples_gates_all_rules_and_thresholds_are_inclusive(self) -> None:
        config = replace(self.config, min_samples=4)
        rows = [
            connection("a", 0, 80, "S0"), connection("b", 1, 443, "REJ"),
            connection("c", 2, 8080, "S0"), connection("d", 3, 8080),
        ]
        results = list(evaluate_rules(rows, config))
        self.assertEqual([row.rule_score for row in results], [0, 0, 0, 1])
        self.assertEqual(results[-1].matches, (
            RuleMatch("HIGH_CONNECTION_RATE", 4, 3),
            RuleMatch("DISTINCT_DESTINATION_PORTS", 3, 3),
            RuleMatch("HIGH_FAILURE_RATE", 0.75, 0.75),
        ))

    def test_configured_window_duration_changes_expiration(self) -> None:
        rows = [connection("a", 0), connection("b", 2), connection("c", 3)]
        longer = list(evaluate_rules(rows, self.config))
        shorter = list(evaluate_rules(rows, replace(self.config, window_seconds=2)))
        self.assertEqual(longer[-1].rule_score, 1 / 3)
        self.assertEqual(shorter[-1].rule_score, 0)

    def test_empty_capture_has_no_results(self) -> None:
        self.assertEqual(list(evaluate_rules([], self.config)), [])


class RuleConfigTest(unittest.TestCase):
    def test_default_config(self) -> None:
        self.assertEqual(load_rule_config(), RuleConfig(
            window_seconds=60, connection_count_threshold=100,
            distinct_port_threshold=20, failure_rate_threshold=0.6,
            failure_states=frozenset({"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"}),
            min_samples=10,
        ))

    def test_invalid_config_fields(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "rules.json"
            values = json.loads((FIXTURES / "config.json").read_text(encoding="utf-8"))
            for field, invalid in (
                ("window_seconds", 0),
                ("connection_count_threshold", True),
                ("distinct_port_threshold", 1.5),
                ("failure_rate_threshold", 1.01),
                ("failure_rate_threshold", float("nan")),
                ("failure_states", []),
                ("failure_states", [None]),
                ("min_samples", -1),
            ):
                with self.subTest(field=field, invalid=invalid):
                    path.write_text(json.dumps({**values, field: invalid}), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, field):
                        load_rule_config(path)
