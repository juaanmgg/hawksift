"""GeoIP sends IPs to a third party: only if the person asks, and never before blocking."""

import gzip
import sqlite3
from pathlib import Path
from threading import Event
from unittest.mock import MagicMock, patch

import httpx
import pytest

from hawksift import cli
from hawksift.adapters.database import DatabaseManager
from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.adapters.geo import GeoIPProvider, HTTPXGeoIPAdapter
from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.countries import MAX_WAITING, CountryRecorder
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


def look_up_all(analyzer: SOCAnalyzer) -> None:
    analyzer.process({ip: ssh_failures(ip) for ip in IPS})
    assert analyzer.countries is not None
    analyzer.countries.wait()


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
    look_up_all(make(tmp_path, geoip, events))

    assert events == [
        *(f"block {ip}" for ip in IPS),
        *(f"look up {ip}, 2 recorded" for ip in IPS),
    ]
    assert countries(tmp_path) == ["ES", "ES"]


def test_without_geoip_the_country_is_unknown(tmp_path: Path) -> None:
    make(tmp_path, None, []).process({ip: ssh_failures(ip) for ip in IPS})

    assert countries(tmp_path) == ["Unknown", "Unknown"]


def test_a_provider_that_never_answers_does_not_hold_the_analysis(tmp_path: Path) -> None:
    answer = Event()
    geoip = MagicMock(spec=GeoIPProvider)
    geoip.get_country.side_effect = lambda _: answer.wait(30) and "ES"
    events: list[str] = []
    analyzer = make(tmp_path, geoip, events)

    analyzer.process({IPS[0]: ssh_failures(IPS[0])})
    analyzer.process({IPS[1]: ssh_failures(IPS[1])})

    assert events == [f"block {ip}" for ip in IPS]
    assert countries(tmp_path) == ["Unknown", "Unknown"]
    answer.set()
    assert analyzer.countries is not None
    analyzer.countries.wait()
    assert countries(tmp_path) == ["ES", "ES"]


def test_a_failed_lookup_does_not_stop_the_next_ones(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    geoip = MagicMock(spec=GeoIPProvider)
    geoip.get_country.side_effect = [RuntimeError("odd"), "ES"]
    look_up_all(make(tmp_path, geoip, []))

    assert countries(tmp_path) == ["Unknown", "ES"]
    assert "Could not record the country" in caplog.text


def test_the_ips_waiting_for_a_country_are_bounded(caplog: pytest.LogCaptureFixture) -> None:
    release = Event()
    geoip = MagicMock(spec=GeoIPProvider)
    geoip.get_country.side_effect = lambda _: release.wait(30) and "ES"
    recorder = CountryRecorder(geoip, MagicMock())

    recorder.add(["203.0.113.1"] * (MAX_WAITING + 5))
    release.set()

    assert "some countries will not be recorded" in caplog.text


@pytest.mark.parametrize(
    ("answer", "country"),
    [
        (b'{"country": "Spain"}', "Spain"),
        ('{"country": "Côte d\'Ivoire"}'.encode(), "Côte d'Ivoire"),
        (b'{"country": "' + b"x" * 101 + b'"}', "Unknown"),
        (b'{"country": "' + b"x" * 100_000 + b'"}', "Unknown"),
        (rb'{"country": "\ud800"}', "Unknown"),
        (rb'{"country": "Spain\nforged line"}', "Unknown"),
        (b'{"country": ["Spain"]}', "Unknown"),
        (b"[" * 60_000, "Unknown"),
        (b"", "Unknown"),
    ],
)
def test_odd_answers_of_the_provider_are_an_unknown_country(answer: bytes, country: str) -> None:
    transport = httpx.MockTransport(lambda _: httpx.Response(200, content=answer))
    with httpx.Client(transport=transport) as client:
        assert HTTPXGeoIPAdapter(client=client).get_country(IPS[0]) == country


def test_a_compressed_answer_is_not_expanded() -> None:
    bomb = gzip.compress(b'{"country": "Spain"}')
    headers = {"Content-Encoding": "gzip"}
    transport = httpx.MockTransport(
        lambda _: httpx.Response(200, headers=headers, stream=httpx.ByteStream(bomb))
    )
    with httpx.Client(transport=transport) as client:
        assert HTTPXGeoIPAdapter(client=client).get_country(IPS[0]) == "Unknown"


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
