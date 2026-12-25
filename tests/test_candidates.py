"""Candidate IP selection: no resending of active blocks and no repeats in cooldown."""

from unittest.mock import MagicMock, patch

import pytest

from hawksift import cli
from hawksift.adapters.database import DatabaseManager
from hawksift.services.candidates import CandidateSelector
from hawksift.services.monitor import WindowMonitor
from hawksift.services.whitelist import Whitelist

ATTACK_LINES = [
    "sshd: Failed password for root from 203.0.113.9 port 1 ssh2",
    "sshd: Failed password for root from 203.0.113.9 port 2 ssh2",
    "sshd: Failed password for root from 203.0.113.9 port 3 ssh2",
]


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def database(tmp_path) -> DatabaseManager:
    return DatabaseManager(str(tmp_path / "threats.db"))


def test_is_actively_blocked_only_for_active_unexpired_rows(database: DatabaseManager) -> None:
    database.record_threat("203.0.113.1", "ES", "Scanner", "Medium", 1)
    database.record_threat("203.0.113.2", "ES", "Scanner", "Medium", -1)
    database.record_threat("203.0.113.3", "ES", "Scanner", "Medium", 1)
    with database._connection() as connection:
        connection.execute("UPDATE threats SET active = 0 WHERE ip = ?", ("203.0.113.3",))

    assert database.is_actively_blocked("203.0.113.1") is True
    assert database.is_actively_blocked("203.0.113.2") is False  # expirada
    assert database.is_actively_blocked("203.0.113.3") is False  # inactiva
    assert database.is_actively_blocked("203.0.113.4") is False  # desconocida


def test_is_actively_blocked_normalizes_ipv6(database: DatabaseManager) -> None:
    database.record_threat("2001:db8::1", "ES", "Scanner", "Medium", 1)

    assert database.is_actively_blocked("2001:0DB8:0::0001") is True


def test_selector_applies_threshold(database: DatabaseManager) -> None:
    selector = CandidateSelector(database, threshold=3, cooldown_seconds=60)

    result = selector.select({"203.0.113.9": ATTACK_LINES, "198.51.100.1": ATTACK_LINES[:2]})

    assert result == {"203.0.113.9": ATTACK_LINES}


def test_selector_excludes_ips_with_active_block(database: DatabaseManager) -> None:
    database.record_threat("203.0.113.9", "ES", "Brute Force", "High", 1)
    selector = CandidateSelector(database, threshold=1, cooldown_seconds=60)

    assert selector.select({"203.0.113.9": ATTACK_LINES}) == {}


def test_selector_cooldown_suppresses_resend_until_it_expires(database: DatabaseManager) -> None:
    clock = FakeClock()
    selector = CandidateSelector(database, threshold=1, cooldown_seconds=60, clock=clock)
    grouped = {"203.0.113.9": ATTACK_LINES}

    assert selector.select(grouped) == grouped
    selector.mark_sent(grouped)
    clock.now += 59
    assert selector.select(grouped) == {}
    clock.now += 1
    assert selector.select(grouped) == grouped


def test_selector_rejects_invalid_configuration(database: DatabaseManager) -> None:
    with pytest.raises(ValueError):
        CandidateSelector(database, threshold=0, cooldown_seconds=60)
    with pytest.raises(ValueError):
        CandidateSelector(database, threshold=1, cooldown_seconds=-1)


def test_cycle_does_not_resend_same_window_in_dry_run(database: DatabaseManager) -> None:
    clock = FakeClock()
    selector = CandidateSelector(database, threshold=3, cooldown_seconds=60, clock=clock)
    analyzer = MagicMock()
    analyzer.process.return_value = {"actions": ["Simulated: 203.0.113.9 - X"]}

    first = cli.run_analysis_cycle(ATTACK_LINES, selector, analyzer)
    clock.now += 10
    second = cli.run_analysis_cycle(ATTACK_LINES, selector, analyzer)

    analyzer.process.assert_called_once_with({"203.0.113.9": ATTACK_LINES})
    assert first == {"actions": ["Simulated: 203.0.113.9 - X"]}
    assert second is None


def test_cycle_skips_ip_blocked_in_previous_cycle(database: DatabaseManager) -> None:
    clock = FakeClock()
    selector = CandidateSelector(database, threshold=3, cooldown_seconds=1, clock=clock)
    analyzer = MagicMock()

    def block(grouped: dict[str, list[str]]) -> dict[str, list[str]]:
        for ip in grouped:
            database.record_threat(ip, "ES", "Brute Force", "High", 1)
        return {"actions": [f"Blocked: {ip}" for ip in grouped]}

    analyzer.process.side_effect = block

    cli.run_analysis_cycle(ATTACK_LINES, selector, analyzer)
    clock.now += 10  # cooldown over: only the active block prevents resending
    cli.run_analysis_cycle(ATTACK_LINES, selector, analyzer)

    analyzer.process.assert_called_once()
    with database._connection() as connection:
        rows = connection.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
    assert rows == 1


def test_cli_cooldown_defaults_to_window_seconds() -> None:
    args = cli.build_parser().parse_args(["--log", "auth.log", "--window-seconds", "90"])
    assert cli.resolve_cooldown(args) == 90
    args = cli.build_parser().parse_args(["--log", "auth.log", "--cooldown-seconds", "30"])
    assert cli.resolve_cooldown(args) == 30


def test_selector_excludes_whitelisted_ips_before_llm(database: DatabaseManager) -> None:
    selector = CandidateSelector(
        database, threshold=1, cooldown_seconds=60, whitelist=Whitelist(["203.0.113.0/24"])
    )
    analyzer = MagicMock()
    lines = [*ATTACK_LINES, "sshd: Failed password for root from 198.51.100.50 port 9 ssh2"]

    cli.run_analysis_cycle(lines, selector, analyzer)

    analyzer.process.assert_called_once_with(
        {"198.51.100.50": ["sshd: Failed password for root from 198.51.100.50 port 9 ssh2"]}
    )


def test_selector_excludes_loopback_by_default(database: DatabaseManager) -> None:
    selector = CandidateSelector(database, threshold=1, cooldown_seconds=60)

    assert selector.select({"127.0.0.1": ["error"], "::1": ["error"]}) == {}


def test_cli_shares_whitelist_between_selector_and_analyzer(tmp_path) -> None:
    whitelist_file = tmp_path / "whitelist.txt"
    whitelist_file.write_text("10.0.0.0/8\n", encoding="utf-8")
    tailer = MagicMock()
    tailer.follow.side_effect = cli.GracefulShutdown
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.DatabaseManager"),
        patch("hawksift.cli.UfwAdapter"),
        patch("hawksift.cli.HTTPXGeoIPAdapter"),
        patch("hawksift.providers.OpenAICompatibleDetector"),
        patch("hawksift.cli.SOCAnalyzer") as analyzer_class,
        patch("hawksift.cli.CandidateSelector") as selector_class,
        patch("hawksift.cli.RollbackWorker"),
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.install_signal_handlers", return_value={}),
        patch("hawksift.cli.restore_signal_handlers"),
    ):
        cli.main(["--log", "a", "--groq-key", "k", "--whitelist", str(whitelist_file)])

    selector_whitelist = selector_class.call_args.kwargs["whitelist"]
    assert "10.1.2.3" in selector_whitelist
    assert selector_whitelist is analyzer_class.call_args.args[6]


def test_candidates_of_failed_cycle_are_retried_in_the_next_one(database: DatabaseManager) -> None:
    clock = FakeClock()
    selector = CandidateSelector(database, threshold=3, cooldown_seconds=60, clock=clock)
    analyzer = MagicMock()
    analyzer.process.side_effect = [RuntimeError("database is locked"), {}]
    monitor = WindowMonitor(
        lambda lines: cli.run_analysis_cycle(lines, selector, analyzer),
        window_seconds=60,
        interval=10,
        clock=clock,
    )
    for line in ATTACK_LINES:
        monitor.add_line(line)

    for _ in range(3):  # fails, is retried successfully and stays in cooldown
        clock.now += 10
        monitor.tick()

    assert [call.args[0] for call in analyzer.process.call_args_list] == [
        {"203.0.113.9": ATTACK_LINES},
        {"203.0.113.9": ATTACK_LINES},
    ]
