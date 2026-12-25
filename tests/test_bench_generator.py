"""Synthetic scenario generator of the benchmark."""

import ipaddress
import json
import random
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from hawksift import cli
from hawksift.bench import generate_dataset, write_dataset
from hawksift.bench.generator import SCENARIOS, IPPool
from hawksift.services.collector import collect_suspicious_logs, extract_source_ip

DOC_NETWORKS = [
    ipaddress.ip_network(network)
    for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]
SYSLOG_LINE = re.compile(r"^[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d srv01 sshd\[\d+\]: .+$")
ACCESS_LINE = re.compile(
    r'^\S+ - - \[\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d \+0000\] "(GET|POST) \S+ HTTP/1\.1" '
    r'\d{3} \d+ "-" "[^"]+"$'
)


@pytest.fixture(scope="module")
def dataset():
    return generate_dataset(seed=42, hours=6)


def _events_by_ip(dataset) -> dict[str, list[datetime]]:
    grouped: dict[str, list[datetime]] = defaultdict(list)
    for event in dataset.events:
        ip = extract_source_ip(event.line)
        assert ip is not None
        grouped[ip].append(event.timestamp)
    return grouped


def _ips(dataset, scenario: str) -> list[str]:
    return [label.ip for label in dataset.labels if label.scenario == scenario]


def test_same_seed_writes_identical_files(tmp_path: Path) -> None:
    first = write_dataset(generate_dataset(seed=7, hours=2), tmp_path / "a")
    second = write_dataset(generate_dataset(seed=7, hours=2), tmp_path / "b")

    for key, path in first.items():
        assert path.read_bytes() == second[key].read_bytes(), key


def test_different_seed_changes_the_dataset() -> None:
    assert generate_dataset(seed=1, hours=2).events != generate_dataset(seed=2, hours=2).events


def test_every_scenario_is_present_and_labels_are_unique(dataset) -> None:
    ips = [label.ip for label in dataset.labels]

    assert {label.scenario for label in dataset.labels} == set(SCENARIOS)
    assert len(ips) == len(set(ips))
    for label in dataset.labels:
        assert label.malicious == (label.type is not None)


def test_only_documentation_addresses_are_used(dataset) -> None:
    for label in dataset.labels:
        address = ipaddress.ip_address(label.ip)
        assert any(address in network for network in DOC_NETWORKS), label.ip


def test_every_line_maps_to_a_labelled_ip(dataset) -> None:
    labelled = {label.ip for label in dataset.labels}

    assert set(_events_by_ip(dataset)) == labelled


def test_lines_follow_syslog_and_combined_formats(dataset) -> None:
    for line in dataset.lines("auth"):
        assert SYSLOG_LINE.match(line), line
    for line in dataset.lines("access"):
        assert ACCESS_LINE.match(line), line


def test_events_are_sorted_and_inside_the_capture(dataset) -> None:
    timestamps = [event.timestamp for event in dataset.events]

    assert timestamps == sorted(timestamps)
    assert timestamps[0] >= dataset.start
    assert timestamps[-1] < dataset.start + dataset.duration


def test_slow_brute_force_never_reaches_three_attempts_per_minute(dataset) -> None:
    by_ip = _events_by_ip(dataset)
    for ip in _ips(dataset, "slow_brute_force"):
        attempts = by_ip[ip]
        assert len(attempts) >= 30
        for index in range(len(attempts) - 2):
            assert attempts[index + 2] - attempts[index] > timedelta(seconds=60)


def test_distributed_attack_uses_many_ips_with_few_attempts(dataset) -> None:
    by_ip = _events_by_ip(dataset)
    ips = _ips(dataset, "distributed_attack")

    assert len(ips) >= 30
    assert all(len(by_ip[ip]) <= 2 for ip in ips)


def test_fast_brute_force_and_web_scan_are_bursts(dataset) -> None:
    by_ip = _events_by_ip(dataset)
    for scenario, minimum in (("fast_brute_force", 30), ("web_scan", 40)):
        for ip in _ips(dataset, scenario):
            attempts = by_ip[ip]
            assert len(attempts) >= minimum
            assert attempts[-1] - attempts[0] < timedelta(minutes=10)


def test_false_positive_traps_look_suspicious_but_are_benign(dataset) -> None:
    """The careless user and the broken link have 3 or more suspicious lines and are legitimate."""
    # Without the successful logins, after which the collector leaves out the failures.
    suspicious = collect_suspicious_logs(
        event.line for event in dataset.events if "Accepted " not in event.line
    )
    traps = _ips(dataset, "careless_user") + _ips(dataset, "broken_link")

    assert traps
    for ip in traps:
        assert len(suspicious[ip]) >= 3
    for ip in _ips(dataset, "careless_user"):
        last_line = [e.line for e in dataset.events if extract_source_ip(e.line) == ip][-1]
        assert "Accepted password" in last_line


def test_scenario_subset_and_validation() -> None:
    subset = generate_dataset(seed=3, hours=1, scenarios=["web_scan"])

    assert {label.scenario for label in subset.labels} == {"web_scan"}
    assert subset.lines("auth") == []
    with pytest.raises(ValueError, match="Unknown"):
        generate_dataset(scenarios=["no_existe"])
    with pytest.raises(ValueError, match="positive"):
        generate_dataset(hours=0)


def test_ip_pool_falls_back_to_ipv6_and_never_repeats() -> None:
    pool = IPPool(random.Random(0))
    pool._v4 = []

    taken = [pool.take() for _ in range(50)]

    assert len(set(taken)) == 50
    assert all(ipaddress.ip_address(ip).version == 6 for ip in taken)


def test_meta_and_labels_files(tmp_path: Path) -> None:
    dataset = generate_dataset(seed=5, hours=1)
    paths = write_dataset(dataset, tmp_path / "out")

    meta = json.loads(paths["meta"].read_text(encoding="utf-8"))
    labels = [json.loads(line) for line in paths["labels"].read_text("utf-8").splitlines()]
    assert meta["seed"] == 5
    assert meta["hours"] == 1
    assert sum(meta["scenarios"].values()) == len(labels) == len(dataset.labels)
    assert set(labels[0]) == {"ip", "scenario", "malicious", "type"}


def test_cli_generate_writes_dataset(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "bench"

    assert cli.main(["generate", "--out", str(out), "--seed", "9", "--hours", "1"]) == 0

    assert {p.name for p in out.iterdir()} == {
        "auth.log",
        "access.log",
        "labels.jsonl",
        "meta.json",
    }
    assert "labeled IPs" in capsys.readouterr().out


def test_cli_generate_rejects_non_positive_hours(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        cli.main(["generate", "--out", str(tmp_path), "--hours", "0"])


@pytest.mark.parametrize("prefix", [[], ["watch"]])
def test_cli_without_subcommand_still_watches(prefix: list[str]) -> None:
    with patch("hawksift.cli.watch_main", return_value=0) as watch_main:
        assert cli.main([*prefix, "--log", "auth.log"]) == 0

    watch_main.assert_called_once_with(["--log", "auth.log"])


def test_cli_help_mentions_generate_and_keeps_watch_options() -> None:
    help_text = cli.build_parser().format_help()

    assert "generate" in help_text
    assert "--db" in help_text
    assert "--min-severity" in help_text
