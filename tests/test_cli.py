import signal
from unittest.mock import MagicMock, patch

import pytest

from hawksift import cli


def test_cli_defaults_and_exclusive_modes() -> None:
    args = cli.build_parser().parse_args(["--log", "auth.log"])

    assert args.ban_time == 24
    assert args.threshold == 3
    assert args.window_seconds == 60
    assert args.auto_block is False
    assert args.dry_run is False
    assert args.json_logs is False
    assert (args.long_window_hours, args.slow_threshold, args.campaign_min_ips) == (6.0, 10, 10)
    correlator = cli.build_correlator(args)
    assert (correlator.long_window_seconds, correlator.grace_seconds) == (6 * 3600, 60)
    assert cli.build_parser().parse_args(["--log", "auth.log", "--dry-run"]).dry_run is True
    assert cli.build_parser().parse_args(["--log", "auth.log", "--auto-block"]).auto_block is True
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["--log", "auth.log", "--dry-run", "--auto-block"])


@pytest.mark.parametrize(
    "argument",
    [
        "--threshold",
        "--ban-time",
        "--window-seconds",
        "--long-window-hours",
        "--slow-threshold",
        "--campaign-min-ips",
    ],
)
def test_cli_rejects_non_positive_values(argument: str) -> None:
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["--log", "auth.log", argument, "0"])


def test_cli_json_logs_configures_structured_logging(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with (
        patch("hawksift.cli.setup_logging") as setup_logging,
        pytest.raises(SystemExit, match="GROQ_API_KEY is missing"),
    ):
        cli.main(["--log", "auth.log", "--json-logs", "--llm", "groq"])

    setup_logging.assert_called_once_with(json_format=True)


def test_cli_signal_handler_stops_rollback_worker() -> None:
    worker = MagicMock()

    with pytest.raises(cli.GracefulShutdown):
        cli._shutdown_handler(signal.SIGINT, None, worker)

    worker.stop.assert_called_once_with()


def test_cli_installs_and_restores_signal_handlers() -> None:
    worker = MagicMock()
    previous_handler = MagicMock()
    with patch("hawksift.cli.signal.signal", return_value=previous_handler) as signal_call:
        previous = cli.install_signal_handlers(worker)
        cli.restore_signal_handlers(previous)

    assert previous == {signal.SIGINT: previous_handler, signal.SIGTERM: previous_handler}
    assert signal_call.call_count == 4


def test_cli_cycle_collects_only_suspicious_lines() -> None:
    selector = MagicMock()
    selector.select.return_value = {}

    cli.run_analysis_cycle(
        [
            "sshd: Failed password for root from 203.0.113.8 port 1 ssh2",
            "sshd: Accepted password for juan from 203.0.113.8 port 1 ssh2",
            "sshd: Invalid user test from 198.51.100.4 port 1",
        ],
        selector,
        MagicMock(),
    )

    selector.select.assert_called_once_with(
        {
            "203.0.113.8": ["sshd: Failed password for root from 203.0.113.8 port 1 ssh2"],
            "198.51.100.4": ["sshd: Invalid user test from 198.51.100.4 port 1"],
        }
    )


def test_cli_main_stops_cleanly_after_shutdown() -> None:
    tailer = MagicMock()
    tailer.follow.side_effect = cli.GracefulShutdown
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.DatabaseManager"),
        patch("hawksift.cli.UfwAdapter"),
        patch("hawksift.cli.HTTPXGeoIPAdapter"),
        patch("hawksift.providers.OpenAICompatibleDetector"),
        patch("hawksift.cli.SOCAnalyzer"),
        patch("hawksift.cli.RollbackWorker") as worker_class,
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.install_signal_handlers", return_value={}),
        patch("hawksift.cli.restore_signal_handlers"),
    ):
        result = cli.main(["--log", "auth.log", "--groq-key", "test-key"])

    assert result == 0
    worker_class.return_value.start.assert_called_once_with()
    worker_class.return_value.stop.assert_called_once_with()


def test_cli_stops_with_an_error_if_clients_can_write_whole_lines(
    tmp_path, caplog: pytest.LogCaptureFixture
) -> None:
    forged = "Dec  2 10:00:00 web01 sshd[1]: Failed password for root from 198.51.100.7 port 1 ssh2"
    tailer = MagicMock()
    tailer.follow.return_value = iter(
        ['2026/12/02 10:00:00 [error] 1#1: *1 open() "/usr/share/nginx/html/\n', *[forged] * 9]
    )
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.UfwAdapter") as firewall_class,
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.RollbackWorker") as worker_class,
        patch("hawksift.cli.run_analysis_cycle") as cycle,
    ):
        whitelist = tmp_path / "whitelist.txt"
        whitelist.touch()
        result = cli.main(
            [
                *("--log", "error.log", "--auto-block"),
                *("--db", str(tmp_path / "threats.db"), "--whitelist", str(whitelist)),
            ]
        )

    assert result == 1
    assert "Nginx error log" in caplog.text
    assert "198.51.100.7" not in caplog.text
    cycle.assert_not_called()
    firewall_class.return_value.block_ip.assert_not_called()
    worker_class.return_value.stop.assert_called_once_with()


def test_cli_says_which_ips_were_waiting_when_it_stops(
    tmp_path, caplog: pytest.LogCaptureFixture
) -> None:
    tailer = MagicMock()
    tailer.follow.return_value = iter(())
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.RollbackWorker"),
        patch("hawksift.cli.CandidateSelector") as selector_class,
    ):
        selector_class.return_value.waiting_ips.return_value = ["203.0.113.9"]
        assert cli.main(["--log", "auth.log", "--db", str(tmp_path / "threats.db")]) == 0

    assert "before analyzing" in caplog.text
    assert "203.0.113.9" in caplog.text


def test_cli_db_option_defaults_and_is_passed_to_database_manager(tmp_path) -> None:
    assert cli.build_parser().parse_args(["--log", "auth.log"]).db == "threat_intel.db"
    db_path = str(tmp_path / "data" / "threats.db")
    tailer = MagicMock()
    tailer.follow.side_effect = cli.GracefulShutdown
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.DatabaseManager") as database_class,
        patch("hawksift.cli.UfwAdapter"),
        patch("hawksift.cli.HTTPXGeoIPAdapter"),
        patch("hawksift.providers.OpenAICompatibleDetector"),
        patch("hawksift.cli.SOCAnalyzer"),
        patch("hawksift.cli.RollbackWorker"),
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.install_signal_handlers", return_value={}),
        patch("hawksift.cli.restore_signal_handlers"),
    ):
        cli.main(["--log", "auth.log", "--groq-key", "k", "--db", db_path])

    database_class.assert_called_once_with(db_path)


def test_graceful_shutdown_is_not_swallowed_by_llm_fallback() -> None:
    """A SIGTERM during the LLM call must not be treated as an LLM failure."""
    from hawksift.services.analyzer import SOCAnalyzer
    from hawksift.services.heuristic import HeuristicFallbackAnalyzer
    from hawksift.services.sanitizer import LogSanitizer

    detector = MagicMock()
    detector.analyze.side_effect = cli.GracefulShutdown
    fallback = MagicMock(spec=HeuristicFallbackAnalyzer)
    analyzer = SOCAnalyzer(
        detector, fallback, LogSanitizer(), MagicMock(), MagicMock(), MagicMock(), set(), 1
    )

    with pytest.raises(cli.GracefulShutdown):
        analyzer.process({"203.0.113.5": ["Failed password from 203.0.113.5"]})

    fallback.analyze.assert_not_called()
    assert not issubclass(cli.GracefulShutdown, Exception)
