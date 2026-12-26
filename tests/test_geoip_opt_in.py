"""GeoIP sends IPs to a third party: only if the person asks, and never before blocking."""

import sqlite3
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from hawksift import cli
from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.adapters.geo import GeoIPProvider
from hawksift.services import analyzer as analyzer_module
from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.sanitizer import LogSanitizer

IPS = ["203.0.113.5", "203.0.113.6"]


def ssh_failures(ip: str) -> list[str]:
    return [
        f"Dec  2 10:00:0{n} web01 sshd[{n}]: Failed password for root from {ip} port {n} ssh2"
        for n in range(1, 9)
    ]


def make(tmp_path: Path, geoip: GeoIPProvider | None, events: list[str]) -> SOCAnalyzer:
    firewall = MagicMock(spec=FirewallAdapter)
    firewall.block_ip.side_effect = lambda ip: events.append(f"block {ip}") or True
    return SOCAnalyzer(
        None,
        HeuristicFallbackAnalyzer(),
        LogSanitizer(),
        DatabaseManager(str(tmp_path / "threats.db")),
        firewall,
        geoip,
        [],
        24,
        auto_block=True,
    )


def countries(tmp_path: Path) -> list[str]:
    with sqlite3.connect(tmp_path / "threats.db") as connection:
        return [row[0] for row in connection.execute("SELECT country FROM threats ORDER BY ip")]


def test_every_ip_is_blocked_and_recorded_before_the_first_lookup(tmp_path: Path) -> None:
    events: list[str] = []
    geoip = MagicMock(spec=GeoIPProvider)

    def look_up(ip: str) -> str:
        events.append(f"look up {ip}, {len(countries(tmp_path))} recorded")
        return "ES"

    geoip.get_country.side_effect = look_up
    make(tmp_path, geoip, events).process({ip: ssh_failures(ip) for ip in IPS})

    assert events == [
        *(f"block {ip}" for ip in IPS),
        *(f"look up {ip}, 2 recorded" for ip in IPS),
    ]
    assert countries(tmp_path) == ["ES", "ES"]


def test_without_geoip_the_country_is_unknown(tmp_path: Path) -> None:
    make(tmp_path, None, []).process({ip: ssh_failures(ip) for ip in IPS})

    assert countries(tmp_path) == ["Unknown", "Unknown"]


def test_a_slow_provider_does_not_hold_the_analysis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [0.0]
    monkeypatch.setattr(analyzer_module.time, "monotonic", lambda: clock[0])
    geoip = MagicMock(spec=GeoIPProvider)

    def look_up(_: str) -> str:
        clock[0] += analyzer_module.LOOKUP_SECONDS
        return "ES"

    geoip.get_country.side_effect = look_up
    make(tmp_path, geoip, []).process({ip: ssh_failures(ip) for ip in IPS})

    assert geoip.get_country.call_count == 1
    assert countries(tmp_path) == ["ES", "Unknown"]


@pytest.mark.parametrize("asked", [False, True])
def test_cli_only_creates_the_geoip_client_if_asked(tmp_path: Path, asked: bool) -> None:
    whitelist = tmp_path / "whitelist.txt"
    whitelist.touch()
    tailer = MagicMock()
    tailer.follow.return_value = iter(ssh_failures(IPS[0]))
    with (
        patch("hawksift.cli.setup_logging"),
        patch("hawksift.cli.LogTailer", return_value=tailer),
        patch("hawksift.cli.RollbackWorker"),
        patch("hawksift.cli.UfwAdapter"),
        patch("hawksift.cli.HTTPXGeoIPAdapter") as geoip_class,
    ):
        arguments = ["--log", "a", "--auto-block", "--whitelist", str(whitelist)]
        arguments += ["--db", str(tmp_path / "threats.db"), *(["--geoip"] if asked else [])]
        assert cli.main(arguments) == 0

    assert geoip_class.called is asked
    assert geoip_class.return_value.close.called is asked
