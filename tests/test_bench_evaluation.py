"""Benchmark evaluation: replay, metrics, baseline and subcommand."""

import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from hawksift import cli
from hawksift.bench import generate_dataset, write_dataset
from hawksift.bench.evaluation import (
    OfflineGeoIP,
    RecordingFirewall,
    ReplaySettings,
    compare_with_baseline,
    evaluate,
    format_report,
    load_dataset,
    replay,
    score,
)
from hawksift.bench.generator import Label, LogEvent
from hawksift.domain.models import SeverityEnum, ThreatItem, ThreatReport
from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.heuristic import HeuristicFallbackAnalyzer
from hawksift.services.sanitizer import LogSanitizer

ROOT = Path(__file__).resolve().parents[1]
START = datetime(2026, 1, 5, tzinfo=timezone.utc)
ATTACKER = "203.0.113.9"
OTHER = "198.51.100.7"


def _burst(ip: str, count: int, start: datetime = START, gap: int = 2) -> list[LogEvent]:
    return [
        LogEvent(
            start + timedelta(seconds=index * gap),
            "auth",
            f"Jan  5 00:00:00 srv01 sshd[1]: Failed password for root from {ip} port 4000 ssh2",
        )
        for index in range(count)
    ]


class FixedDetector:
    def __init__(self, threats: list[tuple[str, SeverityEnum]]) -> None:
        self.threats = threats

    def analyze(self, evidence: str) -> ThreatReport:
        return ThreatReport(
            threats=[
                ThreatItem(ip=ipaddress.ip_address(ip), type="Prueba", severity=severity)
                for ip, severity in self.threats
            ]
        )


def test_burst_followed_by_silence_is_detected_by_idle_ticks() -> None:
    outcome = replay(_burst(ATTACKER, 5), None)

    assert outcome.blocked == {ATTACKER}
    assert outcome.analysis_cycles == 1
    assert outcome.detector_calls == 0


def test_spread_out_attempts_are_caught_by_the_long_window_only() -> None:
    """The 60 s window does not see one attempt every 5 min; the long correlation does, from 10 on."""
    assert replay(_burst(ATTACKER, 9, gap=300), None).blocked == frozenset()
    assert replay(_burst(ATTACKER, 10, gap=300), None).blocked == frozenset({ATTACKER})


def test_whitelisted_ip_is_never_blocked() -> None:
    outcome = replay(_burst(ATTACKER, 5), None, ReplaySettings(whitelist=("203.0.113.0/24",)))

    assert outcome.blocked == frozenset()


def test_detector_decides_and_is_called_once_per_cycle() -> None:
    events = sorted(_burst(ATTACKER, 5) + _burst(OTHER, 5))
    detector = FixedDetector([(ATTACKER, SeverityEnum.HIGH), ("192.0.2.1", SeverityEnum.HIGH)])

    outcome = replay(events, detector)

    # OTHER is not flagged and 192.0.2.1 is not in the evidence.
    assert outcome.blocked == {ATTACKER}
    assert outcome.detector_calls == outcome.analysis_cycles >= 1


def test_min_severity_filters_low_findings() -> None:
    detector = FixedDetector([(ATTACKER, SeverityEnum.LOW)])

    assert replay(_burst(ATTACKER, 5), detector).blocked == frozenset()
    settings = ReplaySettings(min_severity=SeverityEnum.LOW)
    assert replay(_burst(ATTACKER, 5), detector, settings).blocked == {ATTACKER}


def test_empty_replay() -> None:
    assert replay([], None).blocked == frozenset()


def test_analyzer_without_detector_goes_straight_to_heuristics() -> None:
    fallback = MagicMock(spec=HeuristicFallbackAnalyzer)
    fallback.analyze.return_value = ThreatReport(threats=[])
    analyzer = SOCAnalyzer(
        None, fallback, LogSanitizer(), MagicMock(), MagicMock(), MagicMock(), set(), 1
    )

    analyzer.analyze({ATTACKER: ["Failed password"]})

    fallback.analyze.assert_called_once_with({ATTACKER: ["Failed password"]})


def test_score_counts_per_ip_and_per_scenario() -> None:
    labels = [
        Label("192.0.2.1", "ataque", True, "SSH"),
        Label("192.0.2.2", "ataque", True, "SSH"),
        Label("192.0.2.3", "normal", False),
        Label("192.0.2.4", "normal", False),
    ]

    result = score(labels, {"192.0.2.1", "192.0.2.3"}, "x")

    assert (result.true_positives, result.false_positives) == (1, 1)
    assert (result.false_negatives, result.true_negatives) == (1, 1)
    assert result.precision == result.recall == result.f1 == 0.5
    assert result.false_positive_rate == 0.5
    assert result.false_positive_ips == ["192.0.2.3"]
    assert [(s.scenario, s.flagged) for s in result.scenarios] == [("ataque", 1), ("normal", 1)]


def test_score_edge_cases() -> None:
    empty = score([], set())
    assert (empty.precision, empty.recall, empty.false_positive_rate) == (1.0, 1.0, 0.0)
    missed = score([Label("192.0.2.1", "ataque", True, "SSH")], set())
    assert (missed.precision, missed.recall, missed.f1) == (1.0, 0.0, 0.0)


def test_report_shows_metrics_and_false_positives() -> None:
    labels = [Label("192.0.2.1", "ataque", True, "SSH"), Label("192.0.2.3", "normal", False)]

    report = format_report(score(labels, {"192.0.2.1", "192.0.2.3"}, "heuristic"))

    assert "Precision" in report
    assert "False positives: 192.0.2.3" in report
    assert "legitimate" in report


def _summary(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "precision": 0.5,
        "recall": 0.5,
        "false_positives": 2,
        "scenarios": {
            "ataque": {"malicious": True, "flagged": 3},
            "normal": {"malicious": False, "flagged": 1},
        },
    }
    base.update(overrides)
    return base


def test_baseline_comparison() -> None:
    baseline = _summary()

    assert compare_with_baseline(_summary(), baseline) == []
    assert compare_with_baseline(_summary(precision=0.6, false_positives=1), baseline) == []
    regressions = compare_with_baseline(
        _summary(
            precision=0.4,
            recall=0.3,
            false_positives=3,
            scenarios={"ataque": {"malicious": True, "flagged": 2}},
        ),
        baseline,
    )
    assert len(regressions) == 5
    assert any("no longer in the dataset" in item for item in regressions)
    worse_benign = _summary(
        scenarios={
            "ataque": {"malicious": True, "flagged": 3},
            "normal": {"malicious": False, "flagged": 2},
        }
    )
    assert compare_with_baseline(worse_benign, baseline) == ["scenario normal: 1 → 2 flagged"]


def test_long_term_correlation_finds_slow_and_distributed_attacks() -> None:
    """v0.4: the 60 s window does not see them; the long correlation does, with no new false positives."""
    dataset = generate_dataset(seed=42, hours=6)
    without = ReplaySettings(slow_threshold=10_000, campaign_min_ips=10_000)

    before = evaluate(dataset, None, "heuristic", without).to_dict()
    after = evaluate(dataset, None, "heuristic").to_dict()

    for name in ("slow_brute_force", "distributed_attack"):
        assert before["scenarios"][name]["flagged"] == 0
        assert after["scenarios"][name]["flagged"] == after["scenarios"][name]["total"]
    assert after["false_positive_ips"] == before["false_positive_ips"]


def test_cli_evaluate_passes_long_term_settings(capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["evaluate", "--json", "--slow-threshold", "10000", "--campaign-min-ips", "10000"]

    assert cli.main(argv) == 0

    summary = json.loads(capsys.readouterr().out)
    assert summary["scenarios"]["slow_brute_force"]["flagged"] == 0


def test_committed_baseline_matches_current_detection() -> None:
    """The same thing CI checks: the repo baseline reflects the current detection."""
    baseline = json.loads((ROOT / "bench" / "baseline.json").read_text(encoding="utf-8"))

    result = evaluate(generate_dataset(seed=42, hours=6), None, "heuristic").to_dict()

    assert compare_with_baseline(result, baseline) == []


def test_load_dataset_round_trip(tmp_path: Path) -> None:
    dataset = generate_dataset(seed=11, hours=1)
    write_dataset(dataset, tmp_path)

    loaded = load_dataset(tmp_path)

    assert loaded.events == dataset.events
    assert loaded.labels == dataset.labels
    assert (loaded.seed, loaded.start, loaded.duration) == (11, dataset.start, dataset.duration)


@pytest.mark.parametrize("source", ["auth", "access"])
def test_load_dataset_reports_unparseable_lines(tmp_path: Path, source: str) -> None:
    write_dataset(generate_dataset(seed=1, hours=1), tmp_path)
    (tmp_path / f"{source}.log").write_text("line without a date\n", encoding="utf-8")

    with pytest.raises(ValueError, match=rf"{source}\.log:1"):
        load_dataset(tmp_path)


def test_recording_firewall_and_offline_geoip_have_no_side_effects() -> None:
    firewall = RecordingFirewall()

    assert firewall.block_ip(ATTACKER) and firewall.unblock_ip(ATTACKER)
    assert firewall.blocked == [ATTACKER]
    assert OfflineGeoIP().get_country(ATTACKER) == "Unknown"


def test_cli_evaluate_text_json_and_write_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = tmp_path / "baseline.json"

    assert cli.main(["evaluate", "--hours", "1", "--write-baseline", str(baseline)]) == 0
    assert "Precision" in capsys.readouterr().out
    assert cli.main(["evaluate", "--hours", "1", "--json", "--baseline", str(baseline)]) == 0
    assert json.loads(capsys.readouterr().out) == json.loads(baseline.read_text("utf-8"))


def test_cli_evaluate_fails_on_regression(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = tmp_path / "data"
    write_dataset(generate_dataset(seed=42, hours=1), data)
    baseline = tmp_path / "baseline.json"
    cli.main(["evaluate", "--dataset", str(data), "--write-baseline", str(baseline)])
    summary = json.loads(baseline.read_text("utf-8"))
    summary["recall"] = 1.0
    baseline.write_text(json.dumps(summary), encoding="utf-8")

    assert cli.main(["evaluate", "--dataset", str(data), "--baseline", str(baseline)]) == 1
    assert "Regression compared to the baseline" in capsys.readouterr().err


def test_cli_evaluate_with_groq_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="GROQ_API_KEY is missing"):
        cli.main(["evaluate", "--llm", "groq", "--groq-key", ""])


def test_cli_evaluate_with_groq_uses_the_detector(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("hawksift.providers.OpenAICompatibleDetector") as detector_class:
        detector_class.return_value.analyze.return_value = ThreatReport(threats=[])
        assert cli.main(["evaluate", "--hours", "1", "--llm", "groq", "--groq-key", "k"]) == 0

    detector_class.assert_called_once_with(
        "https://api.groq.com/openai/v1", "openai/gpt-oss-20b", api_key="k", timeout=60.0
    )
    assert detector_class.return_value.analyze.called
    assert '"groq"' in capsys.readouterr().out


def test_llm_failures_are_counted_and_fall_back_to_heuristics() -> None:
    """With the LLM down, the evaluation must say so instead of passing for LLM figures."""

    class BrokenDetector:
        def analyze(self, evidence: str) -> ThreatReport:
            raise ConnectionError("no server")

    events = sorted(_burst(ATTACKER, 5))
    labels = [Label(ATTACKER, "ataque", True, "SSH")]
    dataset = generate_dataset(seed=1, hours=1, scenarios=[])
    dataset.events, dataset.labels = events, labels

    result = evaluate(dataset, BrokenDetector(), "roto")

    assert result.detector_failures == result.detector_calls == 1
    assert result.true_positives == 1  # the heuristic decided
    assert result.to_dict()["detector_failures"] == 1
    assert "LLM failures            1" in format_report(result)
