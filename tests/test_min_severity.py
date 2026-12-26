"""Minimum severity threshold to block (--min-severity)."""

import itertools
from unittest.mock import MagicMock, patch

import pytest

from hawksift import cli
from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.adapters.geo import GeoIPProvider
from hawksift.domain.models import SeverityEnum, ThreatItem, ThreatReport
from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.sanitizer import LogSanitizer

IP = "203.0.113.30"
ORDER = [SeverityEnum.LOW, SeverityEnum.MEDIUM, SeverityEnum.HIGH, SeverityEnum.CRITICAL]


def _process(severity: SeverityEnum, **kwargs: object) -> tuple[dict[str, list[str]], MagicMock]:
    detector = MagicMock()
    detector.analyze.return_value = ThreatReport(
        threats=[ThreatItem(ip=IP, type="Brute Force", severity=severity)]
    )
    firewall = MagicMock(spec=FirewallAdapter)
    firewall.block_ip.return_value = True
    geoip = MagicMock(spec=GeoIPProvider)
    geoip.get_country.return_value = "ES"
    analyzer = SOCAnalyzer(
        detector=detector,
        fallback=HeuristicFallbackAnalyzer(),
        sanitizer=LogSanitizer(),
        database=MagicMock(
            is_actively_blocked=MagicMock(return_value=False),
            record_threat=MagicMock(return_value=False),
        ),
        firewall=firewall,
        geoip=geoip,
        whitelist=set(),
        ban_time_hours=1,
        auto_block=True,
        **kwargs,  # type: ignore[arg-type]
    )
    return analyzer.process({IP: ["Failed password from " + IP]}), firewall


def test_severity_rank_follows_enum_order_not_alphabetical() -> None:
    assert [severity.rank for severity in ORDER] == [0, 1, 2, 3]
    # Comparing the values as text would give "Critical" < "High": it must not be used.
    assert SeverityEnum.HIGH.rank > SeverityEnum.LOW.rank


@pytest.mark.parametrize(("minimum", "severity"), list(itertools.product(ORDER, ORDER)))
def test_blocks_only_at_or_above_minimum(minimum: SeverityEnum, severity: SeverityEnum) -> None:
    result, firewall = _process(severity, min_severity=minimum)

    if ORDER.index(severity) >= ORDER.index(minimum):
        firewall.block_ip.assert_called_once_with(IP)
    else:
        firewall.block_ip.assert_not_called()
        assert result["actions"] == [
            f"Ignored (severity {severity.value} < minimum {minimum.value}): {IP}"
        ]


def test_default_minimum_is_medium() -> None:
    low, low_firewall = _process(SeverityEnum.LOW)
    _, medium_firewall = _process(SeverityEnum.MEDIUM)

    low_firewall.block_ip.assert_not_called()
    assert low["actions"] == [f"Ignored (severity Low < minimum Medium): {IP}"]
    medium_firewall.block_ip.assert_called_once_with(IP)


def test_below_minimum_is_not_reported_as_simulated() -> None:
    result, _ = _process(SeverityEnum.LOW, dry_run=True)

    assert result["actions"] == [f"Ignored (severity Low < minimum Medium): {IP}"]


def test_cli_min_severity_choices_and_default() -> None:
    parser = cli.build_parser()

    assert parser.parse_args(["--log", "a"]).min_severity == "Medium"
    assert (
        parser.parse_args(["--log", "a", "--min-severity", "Critical"]).min_severity == "Critical"
    )
    with pytest.raises(SystemExit):
        parser.parse_args(["--log", "a", "--min-severity", "Severe"])
    assert "{Low,Medium,High,Critical}" in parser.format_help()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Low", SeverityEnum.LOW),
        ("high", SeverityEnum.HIGH),
        (" CRITICAL ", SeverityEnum.CRITICAL),
        ("Baja", SeverityEnum.LOW),
        ("Media", SeverityEnum.MEDIUM),
        ("alta", SeverityEnum.HIGH),
        ("Crítica", SeverityEnum.CRITICAL),
    ],
)
def test_severity_parse_accepts_english_and_legacy_spanish(
    value: str, expected: SeverityEnum
) -> None:
    assert SeverityEnum.parse(value) is expected


def test_severity_parse_rejects_unknown_values() -> None:
    with pytest.raises(ValueError, match="unknown severity"):
        SeverityEnum.parse("Severe")


def test_legacy_min_severity_still_works_but_warns(caplog: pytest.LogCaptureFixture) -> None:
    parser = cli.build_parser()
    args = parser.parse_args(["--log", "a", "--min-severity", "Media"])

    assert cli.resolve_min_severity(args.min_severity) is SeverityEnum.MEDIUM
    assert "deprecated" in caplog.text and "Medium" in caplog.text


def test_english_min_severity_does_not_warn(caplog: pytest.LogCaptureFixture) -> None:
    assert cli.resolve_min_severity("High") is SeverityEnum.HIGH
    assert caplog.text == ""


def test_cli_passes_min_severity_to_analyzer() -> None:
    tailer = MagicMock()
    tailer.follow.side_effect = cli.GracefulShutdown
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.DatabaseManager"),
        patch("hawksift.cli.UfwAdapter"),
        patch("hawksift.cli.HTTPXGeoIPAdapter"),
        patch("hawksift.providers.OpenAICompatibleDetector"),
        patch("hawksift.cli.SOCAnalyzer") as analyzer_class,
        patch("hawksift.cli.RollbackWorker"),
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.install_signal_handlers", return_value={}),
        patch("hawksift.cli.restore_signal_handlers"),
    ):
        cli.main(["--log", "a", "--groq-key", "k", "--min-severity", "High"])

    assert analyzer_class.call_args.kwargs["min_severity"] is SeverityEnum.HIGH
