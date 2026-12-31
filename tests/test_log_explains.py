"""Every decision says in the log which IP it is about, and why."""

import logging
from unittest.mock import MagicMock

import pytest

from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.common.logging import TextFormatter
from hawksift.domain.models import SeverityEnum
from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.sanitizer import LogSanitizer

IP = "203.0.113.5"
LINES = [
    f"Dec  2 10:00:0{n} web sshd[{n}]: Failed password for root from {IP} port 4000{n} ssh2"
    for n in range(4)
]
THREAT = f'ip={IP} type="SSH Brute Force" severity=High'


def _log(
    caplog: pytest.LogCaptureFixture,
    context: dict[str, str] | None = None,
    works: bool = True,
    auto_block: bool = False,
    min_severity: SeverityEnum = SeverityEnum.MEDIUM,
) -> str:
    firewall = MagicMock(spec=FirewallAdapter)
    firewall.block_ip.return_value = works
    database = MagicMock()
    database.is_actively_blocked.return_value = False
    database.record_threat.return_value = False
    analyzer = SOCAnalyzer(
        None,
        HeuristicFallbackAnalyzer(),
        LogSanitizer(),
        database,
        firewall,
        None,
        [],
        24,
        auto_block=auto_block,
        min_severity=min_severity,
    )
    with caplog.at_level(logging.INFO):
        analyzer.process({IP: LINES}, context)
    formatter = TextFormatter("%(message)s")
    return "\n".join(formatter.format(record) for record in caplog.records)


def test_simulation_says_which_ip_and_why(caplog: pytest.LogCaptureFixture) -> None:
    assert _log(caplog) == f'Simulated action: {THREAT} reason="4 suspicious lines in the log"'


def test_a_long_pattern_is_the_reason(caplog: pytest.LogCaptureFixture) -> None:
    note = "Slow pattern: 12 SSH authentication failures from this IP in 5.0 h"

    assert _log(caplog, {IP: note}).endswith(f'reason="{note}"')


def test_a_block_says_which_ip_and_why(caplog: pytest.LogCaptureFixture) -> None:
    assert _log(caplog, auto_block=True).startswith(f"IP blocked: {THREAT} reason=")


def test_a_refused_block_says_which_ip(caplog: pytest.LogCaptureFixture) -> None:
    log = _log(caplog, auto_block=True, works=False)

    assert log.startswith(f"Could not block the IP: {THREAT} reason=")


def test_a_threat_below_the_minimum_says_which_ip(caplog: pytest.LogCaptureFixture) -> None:
    log = _log(caplog, min_severity=SeverityEnum.CRITICAL)

    assert log.startswith(f"Threat below the minimum severity: {THREAT} min_severity=Critical")
