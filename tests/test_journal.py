"""JournalTailer and the --journal option.

``journalctl`` is never run: the tailer gets a small Python script as its command,
which plays the journal's role through a real pipe.
"""

import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

from hawksift import cli
from hawksift.adapters.journal import (
    JournalTailer,
    JournalUnavailableError,
    build_journal_command,
)

SSH_FAILURE = (
    "Dec 10 11:00:00 host sshd[123]: Failed password for root from 203.0.113.7 port 22 ssh2"
)


def _script(code: str) -> list[str]:
    return [sys.executable, "-I", "-c", code]


def test_journal_command_follows_new_lines_in_syslog_format() -> None:
    assert build_journal_command() == [
        "journalctl",
        "--follow",
        "--lines=0",
        "--output=short",
        "--no-pager",
    ]
    assert build_journal_command(["ssh", "nginx"])[-4:] == ["--unit", "ssh", "--unit", "nginx"]


def test_journal_tailer_yields_lines_and_fails_explicitly_when_journalctl_stops() -> None:
    tailer = JournalTailer(
        command=_script(f"print({SSH_FAILURE!r}); print('second line')"), poll_interval=0.05
    )

    lines: list[str] = []
    with pytest.raises(JournalUnavailableError, match="exit code 0"):
        for line in tailer.follow():
            lines.append(line)

    assert lines == [SSH_FAILURE + "\n", "second line\n"]


def test_journal_tailer_calls_on_idle_while_the_journal_is_silent() -> None:
    tailer = JournalTailer(
        command=_script("import time; print('burst', flush=True); time.sleep(30)"),
        poll_interval=0.05,
    )
    idle_calls = 0

    def on_idle() -> None:
        nonlocal idle_calls
        idle_calls += 1
        if idle_calls == 3:
            raise KeyboardInterrupt

    follower = tailer.follow(on_idle=on_idle)
    assert next(follower) == "burst\n"
    with pytest.raises(KeyboardInterrupt):
        next(follower)
    assert idle_calls == 3


def test_journal_tailer_stops_journalctl_when_the_consumer_closes_it() -> None:
    tailer = JournalTailer(
        command=_script("import time; print('line', flush=True); time.sleep(30)"),
        poll_interval=0.05,
    )
    started: list[subprocess.Popen[str]] = []
    original_start = JournalTailer._start

    def recording_start(self: JournalTailer) -> subprocess.Popen[str]:
        process = original_start(self)
        started.append(process)
        return process

    with patch.object(JournalTailer, "_start", recording_start):
        follower = tailer.follow()
        assert next(follower) == "line\n"
        follower.close()

    assert started[0].poll() is not None


def test_journal_tailer_reports_a_missing_journalctl() -> None:
    tailer = JournalTailer(command=["hawksift-no-such-journalctl"])

    with pytest.raises(JournalUnavailableError, match="Could not start"):
        next(tailer.follow())


def test_journal_tailer_rejects_a_non_positive_interval() -> None:
    with pytest.raises(ValueError, match="poll_interval"):
        JournalTailer(poll_interval=0)


def test_cli_journal_and_log_are_mutually_exclusive_and_one_is_required() -> None:
    parser = cli.build_parser()
    assert parser.parse_args(["--journal"]).journal is True
    with pytest.raises(SystemExit):
        parser.parse_args(["--journal", "--log", "auth.log"])
    with pytest.raises(SystemExit):
        parser.parse_args([])


def test_cli_journal_unit_requires_journal() -> None:
    with pytest.raises(SystemExit):
        cli.main(["--log", "auth.log", "--journal-unit", "ssh"])


def test_cli_builds_a_journal_tailer_with_the_units() -> None:
    args = cli.build_parser().parse_args(
        ["--journal", "--journal-unit", "ssh", "--journal-unit", "sshd"]
    )

    tailer = cli.build_tailer(args)

    assert isinstance(tailer, JournalTailer)
    assert tailer.command[-4:] == ["--unit", "ssh", "--unit", "sshd"]


def test_cli_exits_with_an_error_when_the_journal_is_unavailable() -> None:
    tailer = MagicMock()
    tailer.follow.side_effect = JournalUnavailableError("journalctl stopped")
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.DatabaseManager"),
        patch("hawksift.cli.UfwAdapter"),
        patch("hawksift.cli.HTTPXGeoIPAdapter"),
        patch("hawksift.providers.OpenAICompatibleDetector"),
        patch("hawksift.cli.SOCAnalyzer"),
        patch("hawksift.cli.RollbackWorker") as worker_class,
        patch("hawksift.cli.JournalTailer", return_value=tailer),
        patch("hawksift.cli.install_signal_handlers", return_value={}),
        patch("hawksift.cli.restore_signal_handlers"),
    ):
        result = cli.main(["--journal", "--groq-key", "test-key"])

    assert result == 1
    worker_class.return_value.stop.assert_called_once_with()
