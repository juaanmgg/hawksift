"""Sliding window: the periodic analysis happens even when no new lines arrive."""

import logging
from unittest.mock import MagicMock, patch

import pytest

from hawksift import cli
from hawksift.services.monitor import WindowMonitor

ATTACK = [f"sshd: Failed password for root from 203.0.113.50 port {port} ssh2" for port in range(5)]


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_burst_followed_by_silence_is_analyzed_on_idle_tick() -> None:
    """E2E regression: 5 lines at once followed by silence were never analyzed."""
    clock = FakeClock()
    cycle = MagicMock()
    monitor = WindowMonitor(cycle, window_seconds=60, interval=10, clock=clock)

    clock.now = 3
    for line in ATTACK:
        monitor.add_line(line)
    cycle.assert_not_called()  # 10 s have not passed since startup yet

    clock.now = 13
    monitor.tick()  # no new lines: the tailer calls it when it goes idle

    cycle.assert_called_once()
    assert list(cycle.call_args.args[0]) == ATTACK


def test_tick_respects_interval_and_skips_empty_window() -> None:
    clock = FakeClock()
    cycle = MagicMock()
    monitor = WindowMonitor(cycle, window_seconds=60, interval=10, clock=clock)

    clock.now = 10
    monitor.tick()
    cycle.assert_not_called()  # empty window

    monitor.add_line(ATTACK[0])
    clock.now = 15
    monitor.tick()
    cycle.assert_not_called()  # the interval counts from the last check
    clock.now = 20
    monitor.tick()
    cycle.assert_called_once()


def test_lines_older_than_window_are_dropped_even_without_new_lines() -> None:
    clock = FakeClock()
    cycle = MagicMock()
    monitor = WindowMonitor(cycle, window_seconds=60, interval=10, clock=clock)

    clock.now = 1
    monitor.add_line(ATTACK[0])
    clock.now = 100
    monitor.tick()

    cycle.assert_not_called()


def test_cli_wires_idle_ticks_from_tailer_to_monitor() -> None:
    tailer = MagicMock()
    tailer.follow.side_effect = cli.GracefulShutdown
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.DatabaseManager"),
        patch("hawksift.cli.UfwAdapter"),
        patch("hawksift.cli.HTTPXGeoIPAdapter"),
        patch("hawksift.providers.OpenAICompatibleDetector"),
        patch("hawksift.cli.SOCAnalyzer"),
        patch("hawksift.cli.RollbackWorker"),
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.install_signal_handlers", return_value={}),
        patch("hawksift.cli.restore_signal_handlers"),
        patch("hawksift.cli.WindowMonitor") as monitor_class,
    ):
        cli.main(["--log", "a", "--groq-key", "k"])

    assert tailer.follow.call_args.kwargs["on_idle"] == monitor_class.return_value.tick


def test_failed_cycle_is_logged_and_next_cycle_runs(caplog: pytest.LogCaptureFixture) -> None:
    clock = FakeClock()
    cycle = MagicMock(side_effect=[RuntimeError("database is locked"), None])
    monitor = WindowMonitor(cycle, window_seconds=60, interval=10, clock=clock)
    monitor.add_line(ATTACK[0])

    clock.now = 10
    with caplog.at_level(logging.ERROR, logger="hawksift.services.monitor"):
        monitor.tick()
    clock.now = 20
    monitor.tick()

    assert cycle.call_count == 2
    assert list(cycle.call_args.args[0]) == [ATTACK[0]]
    assert len(caplog.records) == 1
    assert caplog.records[0].exc_info is not None


@pytest.mark.parametrize("stop", [cli.GracefulShutdown, KeyboardInterrupt])
def test_shutdown_inside_cycle_stops_the_monitor(stop: type[BaseException]) -> None:
    clock = FakeClock()
    monitor = WindowMonitor(
        MagicMock(side_effect=stop), window_seconds=60, interval=10, clock=clock
    )
    monitor.add_line(ATTACK[0])

    clock.now = 10
    with pytest.raises(stop):
        monitor.tick()


def test_slow_failed_cycle_waits_full_interval_before_retrying() -> None:
    """A cycle that takes longer than the interval and fails must not repeat without a pause."""
    clock = FakeClock()

    def slow_failure(_lines: object) -> None:
        clock.now += 15
        raise RuntimeError("timeout")

    cycle = MagicMock(side_effect=slow_failure)
    monitor = WindowMonitor(cycle, window_seconds=60, interval=10, clock=clock)
    monitor.add_line(ATTACK[0])

    clock.now = 10
    monitor.tick()  # fails at t=25
    monitor.tick()
    clock.now = 34
    monitor.tick()
    assert cycle.call_count == 1

    clock.now = 35
    monitor.tick()
    assert cycle.call_count == 2


def test_short_window_is_still_analyzed() -> None:
    """Regression: with --window-seconds < 10 the lines expired before being analyzed."""
    clock = FakeClock()
    cycle = MagicMock()
    monitor = WindowMonitor(cycle, window_seconds=5, clock=clock)

    clock.now = 1
    for line in ATTACK:
        monitor.add_line(line)
    # Idle ticks every 3 s; with the fixed 10 s interval the lines had already left the
    # 5 s window when the analysis was due.
    for now in (4, 7, 10, 13):
        clock.now = now
        monitor.tick()

    cycle.assert_called_once()
    assert list(cycle.call_args.args[0]) == ATTACK


def test_default_interval_is_bounded_by_window() -> None:
    assert WindowMonitor(MagicMock(), window_seconds=60).interval == 10.0
    assert WindowMonitor(MagicMock(), window_seconds=4).interval == 2.0


def test_interval_longer_than_window_is_rejected() -> None:
    with pytest.raises(ValueError, match="interval"):
        WindowMonitor(MagicMock(), window_seconds=5, interval=10)
